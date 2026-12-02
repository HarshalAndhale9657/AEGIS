# A.E.G.I.S. architecture

This document describes how a scan runs, stage by stage, with pointers to the code.
For a short overview see the [README](../README.md).

- [Components](#components)
- [Scan lifecycle](#scan-lifecycle)
- [Orchestration state machine](#orchestration-state-machine)
- [Stages](#stages)
- [The patch gate](#the-patch-gate)
- [Isolation and secret handling](#isolation-and-secret-handling)
- [Event stream (SSE)](#event-stream-sse)
- [HTTP API](#http-api)
- [Data contracts](#data-contracts)
- [Persistence and tracing](#persistence-and-tracing)
- [Deployment](#deployment)
- [Known gaps](#known-gaps)

## Components

```mermaid
flowchart LR
    subgraph Browser
        UI[React + Vite dashboard]
    end
    subgraph Backend[FastAPI, single process]
        API[api.py / auth.py]
        PIPE["pipeline.py<br/>asyncio task + per-scan queue"]
        SM[graph.py<br/>state machine]
        AG[agents/<br/>recon, exploiter, verifier, patcher]
        SBX[sandbox.py<br/>AST-filtered subprocess]
        GATE[patch_validator.py<br/>re-exploit gate]
        CT["container_runtime.py<br/>docker run --network none"]
        DB[(SQLite WAL<br/>checkpoints)]
    end
    GH[GitHub<br/>OAuth, git clone, REST API]
    OAI[OpenAI API]

    UI -- "POST /api/scan, SSE stream" --> API
    API --> PIPE --> SM --> AG
    AG --> SBX
    AG --> GATE --> CT
    SM --> DB
    AG --> OAI
    API --> GH
    AG --> GH
```

There is no message broker and no worker pool. A scan is an `asyncio` task in the API
process; the blocking state-machine run is pushed to a thread with `asyncio.to_thread`
(`pipeline.py`). Scan registry, SSE queues and rate limits are in memory, which is why
`render.yaml` runs one instance with one worker.

## Scan lifecycle

1. **Admission** (`api.py`, `guardrails.py`). `POST /api/scan` requires a session
   cookie, validates the repo URL and branch name (`schemas.ScanRequest`), checks the
   repo owner against `SCAN_ALLOWED_OWNERS`, then applies per-user and global
   concurrency limits and rolling 24-hour quotas. Returns `202` with a stream URL.
2. **Clone** (`github_service.clone_repo`). Shallow `git clone`. The user's token is
   passed as an HTTP auth header through `GIT_CONFIG_*` environment variables, so it
   is not written to `.git/config` where the scanned app could read it.
3. **State machine** (`graph.build_web_cpn`). Recon, exploit, verify, patch; see below.
4. **Result**. A `ScanResult` is stored in memory for one hour and the cloned repo is
   deleted.

## Orchestration state machine

`graph.py` implements a small hand-written state machine. The code and the UI call it
a Coloured Petri Net: places are states, transitions are agent actions, and a single
`MasterState` object (the "token") carries all data. In practice exactly one token
moves through it, so it behaves like a deterministic finite state machine. Routing is
plain Python inside each transition; no LLM decides what runs next.

```mermaid
stateDiagram-v2
    [*] --> ingress
    ingress --> recon_ready: t1 start
    recon_ready --> exploit_ready: t2 findings
    recon_ready --> end_safe: t2 no findings
    recon_ready --> end_error: t2 error
    exploit_ready --> exploit_done: t3 exploit ran
    exploit_ready --> end_error: t3 error
    exploit_done --> patch_ready: t4 verified
    exploit_done --> exploit_ready: t4 rejected, retries left
    exploit_done --> dead_letter: t4 rejected, retries used
    exploit_done --> end_error: t4 error
    patch_ready --> patch_done: t5 PR opened
    patch_ready --> end_error: t5 no valid patch or error
    patch_done --> [*]
    end_safe --> [*]
    dead_letter --> [*]
    end_error --> [*]
```

- 9 places (4 terminal: `patch_done`, `end_safe`, `dead_letter`, `end_error`) and
  5 transitions.
- Retries: `SANDBOX_MAX_RETRIES` (default 3) retries after the first exploit attempt,
  so at most 4 exploit runs. Each failed attempt is recorded in
  `MasterState.attempt_history` and fed back into the next exploit prompt.
- Hard cap of 20 steps per run (`CPNEngine.run`).
- The state (minus the GitHub token, which is excluded from serialisation) is written
  to SQLite after every transition.

## Stages

### Recon (`agents/recon.py`)

- Reads source files ranked by security relevance (`github_service.read_repo_files`),
  splits them into batches of about 120k characters, and analyses at most 4 batches
  with the configured model (default `gpt-4o`, JSON mode).
- Always also runs a regex rule set (path traversal, SQL injection, command injection,
  insecure deserialisation, XSS, SSRF, hard-coded secrets) and merges the results, so
  recon still returns findings if the LLM call fails.
- Output: `ReconOutput` with `file:line`, method and a description per finding.

### Exploit (`agents/exploiter.py`, `agents/exploit_agent.py`)

Two modes, chosen automatically:

- **Live** (preferred). `detect_entry_point` looks for a Python file with a
  `__main__` guard and `app.run(`/`uvicorn.run(`, then well-known names (`app.py`,
  `main.py`, ...), then any Flask/FastAPI/Django import. The entry file is copied to a
  launcher with debug forced off, host forced to `127.0.0.1` and a free port, and
  started as a subprocess with a scrubbed environment. Target dependencies are **not**
  installed (installing an untrusted repo's requirements runs arbitrary code), so the
  app only starts if its imports are already available.
- **Code-only** (fallback). If no app comes up, the model is asked for a standalone
  proof-of-concept that demonstrates the flaw without HTTP, for example by
  reproducing the vulnerable logic inline.

In live mode the model writes a Python exploit script that must print
`EXPLOIT_SUCCESS` and `EXTRACTED_DATA: <evidence>` on success. If its output has no
evidence, a deterministic template for the detected class is tried (deserialisation,
path traversal, SQL injection, command injection, XSS/SSTI, SSRF).

With `AGENTIC_EXPLOIT=true` (off by default) the model first probes the running app
through two tools, `http_request` and `read_source`, for up to 8 steps, then returns a
standalone script. That script still runs through the same sandbox and verifier.

### Verify (`agents/verifier.py`)

Plain Python, no LLM. A run is accepted only if all three hold:

1. the exploit reported `vulnerability_confirmed` (the sandbox exited 0 and printed
   the marker);
2. stdout contains `EXPLOIT_SUCCESS`;
3. stdout has positive proof (`EXTRACTED_DATA:`, `CONFIRMED:` or a `[+]` line) or at
   least 5 characters of evidence that are not failure lines (`failed`, `refused`,
   `timeout`, a traceback, ...).

The verifier checks the *form* of the evidence, not its meaning: it trusts the
exploit script's own success check.

### Patch and PR (`agents/patcher.py`, `github_service.py`)

1. Pick the recon finding the exploit actually proved (`_select_exploited_endpoint`
   matches the exploit script and type against each finding's description).
2. Ask the model for the complete fixed file, with instructions to keep the diff
   minimal. Other findings in the same file are listed in the prompt so they can be
   fixed too.
3. Run the static check, then the live re-exploit gate (next section). A rejection is
   fed back to the model with the reason; at most `PATCH_MAX_ATTEMPTS` (default 3)
   attempts. If none is accepted, or the LLM call fails, the scan ends with no PR.
4. Push branch `anvil/fix-<trace id>` and open a PR with the finding, the exploit
   output, the model's explanation, the validation result and any other findings in
   the file (marked as not proven). If the user cannot push to the repo it is forked
   into their account and, unless `ALLOW_UPSTREAM_PRS=true`, the PR is opened inside
   the fork. The PR is authored by the signed-in user's token.

## The patch gate

**Static check** (`patcher._static_patch_validation`): the file must change, Python
must parse, the module docstring must survive, and the patch must either add a known
safe pattern (`realpath`, `commonpath`, `safe_join`, `shlex.quote`, `json.loads`, ...)
or remove a known unsafe one (`pickle.loads(`, `os.system(`, `shell=True`, ...). This
is a heuristic.

**Live re-exploit gate** (`patch_validator.validate_patch_by_reexploit`), on by default
(`LIVE_PATCH_GATE=true`):

1. Copy the repo to a temp dir.
2. **Baseline**: start the unpatched app and replay the original exploit. It must
   reproduce.
3. **Patched**: apply the fix, start the app again. It must start, a `GET /` must not
   return 5xx (host path only), and the replayed exploit must no longer print
   `EXPLOIT_SUCCESS`.

The gate runs inside a Docker container
(`--network none --memory 512m --pids-limit 256 --cpus 2`, non-root user from
`backend/docker/anvil-sandbox.Dockerfile`) when Docker and the `anvil-sandbox:latest`
image are available, and as host subprocesses otherwise.

**When the gate can't run, it does not block the PR.** If there is no launchable entry
point, the exploit is not an HTTP exploit (for example a code-only proof), the
baseline does not reproduce, or the gate itself errors, the result is "not applicable"
and a patch that passed the static check is accepted. The PR's Validation section then
says `Static analysis: ...` instead of `Live re-exploit gate ...`. A patch is rejected
only on a definite result: the patched app fails to start, returns 5xx, or is still
exploitable.

## Isolation and secret handling

| Layer | What the code does | Where |
|---|---|---|
| Exploit scripts | AST check before running: blocks imports such as `subprocess`, `shutil`, `ctypes`, `socket`, `importlib`, calls such as `os.system`, `eval`, `exec`, `pickle.loads`, and write-mode `open()`. Runs in a temp dir with a timeout (default 15 s). | `sandbox.py` |
| Child environment | Allowlist of env vars (PATH, locale, TLS, proxy, Python). Everything else, including `OPENAI_API_KEY`, `GITHUB_CLIENT_SECRET` and `SESSION_SECRET`, is dropped for exploit scripts and for the scanned app. | `sandbox.safe_subprocess_env` |
| Process cleanup | On POSIX the scanned app starts in its own session; the whole process group gets SIGTERM, then SIGKILL. | `sandbox.kill_process_tree` |
| Server memory | On Linux the API process marks itself non-dumpable (`PR_SET_DUMPABLE=0`) so same-uid children can't read `/proc/<pid>/environ`. | `hardening.py` |
| Repeated payloads | SHA-256 of each payload; a payload is blocked after 3 failed runs within a scan. | `sandbox.execute_payload` |
| GitHub token | Not in the clone URL or `.git/config`; excluded from checkpoints; redacted from clone errors. | `github_service.py`, `schemas.MasterState` |
| Session | Token stored in an HttpOnly cookie encrypted with Fernet (AES-CBC + HMAC), 7-day TTL; OAuth `state` checked against a signed cookie. Startup refuses the placeholder secret when `COOKIE_SECURE=true`. | `auth.py`, `config.py` |
| Admission | Repo-owner allowlist, per-user and global concurrency, rolling 24 h quotas. | `guardrails.py` |
| Patch gate container | `--network none`, memory/pid/CPU caps, non-root, removed after the run. Only used for the patch gate. | `container_runtime.py` |

The AST filter is a guard against careless generated code, not a security boundary;
Python offers many ways around a static import/call check. The exploit stage always
runs on the host.

## Event stream (SSE)

`GET /api/scan/{id}/stream` sends a `connected` event, then one event per progress
update, keep-alives every 15 to 30 seconds, and closes after `completed` or `failed`.
A client that connects after the scan finished gets the terminal event straight away.

```
cloning -> recon -> exploit -> verify -> patch -> pushing -> completed
                     ^            |
                     +-- retry ---+            (any stage) -> failed
```

```json
{
  "scan_id": "a1b2c3d4e5f6a7b8",
  "stage": "verify",
  "status": "running",
  "message": "Verifying exploit (deterministic)...",
  "detail": null,
  "pr_url": null,
  "vuln_count": null,
  "progress_pct": 60
}
```

Progress never moves backwards during retries (`pipeline._emit`).

## HTTP API

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/auth/github` | no | Redirect to GitHub OAuth |
| `GET` | `/api/auth/callback` | no | Code exchange, `state` check, sets the session cookie |
| `GET` | `/api/auth/me` | yes | Current GitHub user |
| `POST` | `/api/auth/logout` | no | Clears the session cookie |
| `POST` | `/api/scan` | yes | `{"repo_url": "...", "base_branch": "main"}`. `202`, or `403` (owner not allowed), `422` (bad URL/branch), `429`/`503` (limits) |
| `GET` | `/api/scan/{id}/stream` | owner | SSE progress stream |
| `GET` | `/api/scan/{id}` | owner | `ScanResult` (404 for other users) |
| `GET` | `/api/scans` | yes | The caller's scans |
| `GET` | `/api/config` | no | Public deployment policy (demo repo, allowed owners, scope, limits) |
| `GET` | `/api/health`, `/health` | no | Health check |

FastAPI's generated docs are at `/docs` when running locally.

## Data contracts

Pydantic v2 models in `backend/app/schemas.py` (unknown fields are ignored, not
rejected).

| Model | Produced by | Key fields |
|---|---|---|
| `ReconOutput` | recon | `target_url`, `detected_framework`, `vulnerable_endpoints[]` (`path`, `method`, `injection_vector`) |
| `ExploitOutput` | exploiter | `vulnerability_confirmed`, `exploit_payload_used`, `sandbox_stdout`, `exploit_evidence` |
| `VerificationResult` | verifier | `verified`, `reason`, `expected_pattern`, `actual_value`, `failure_category` |
| `PatchOutput` | patcher | `file_modified`, `unified_diff`, `pull_request_title`, `pull_request_body`, `confidence_score` (model self-reported), `pr_url` |
| `MasterState` | state machine | all of the above plus `current_node`, `retry_count`, `attempt_history`, `repo_dir` |
| `ScanEvent` | pipeline | SSE payload shown above |
| `ScanResult` | pipeline | `status`, `vulnerabilities[]`, `exploited_finding`, `recon`, `exploit`, `verification`, `patch`, `pr_url`, timestamps |

## Persistence and tracing

- **SQLite (WAL)**, `db.py`: one row per `(trace_id, place)` with the serialised state.
  It is an audit trail; nothing reads it back to resume a scan.
- **Tracing**, `telemetry.py`: each stage opens an OpenTelemetry span with attributes
  such as `cpn.transition`, `cpn.retry_count`, `llm.prompt_tokens`,
  `verification.result` and `patch.confidence`. Spans are only exported when the Omium
  SDK is installed and `OMIUM_API_KEY` is set; otherwise they are no-ops. The hosted
  demo runs without it (`/api/config` reports `"telemetry": false`). Helpers for W3C
  `traceparent` propagation exist in `telemetry.py` but are not called anywhere.

## Deployment

```
browser -> Vercel (static React build) --/api/* rewrite--> Render (FastAPI, 1 worker)
           anvil-aegis.vercel.app                          anvil-api-64f5.onrender.com
```

The browser only talks to the Vercel origin; `frontend/vercel.json` proxies `/api/*`
to the backend, so the session cookie is first-party.

1. **GitHub OAuth App** for production (keep a separate one for localhost). Homepage
   `https://<frontend>`, callback `https://<frontend>/api/auth/callback`.
2. **Backend on Render**: New, Blueprint, select this repo (`render.yaml`). Render asks
   for `OPENAI_API_KEY` and `GITHUB_CLIENT_SECRET`; `SESSION_SECRET` is generated. In a
   fork, change `GITHUB_CLIENT_ID`, `FRONTEND_URL` and `GITHUB_REDIRECT_URI` in
   `render.yaml`.
3. **Frontend on Vercel**: root directory `frontend`, and point the rewrite in
   `frontend/vercel.json` at your Render URL.

Production settings used by the hosted demo (`render.yaml`):

| Variable | Value | Why |
|---|---|---|
| `GITHUB_OAUTH_SCOPE` | `public_repo` | the token cannot read private repos |
| `COOKIE_SECURE` / `COOKIE_SAMESITE` | `true` / `lax` | HTTPS-only first-party cookie |
| `SCAN_ALLOWED_OWNERS` | `HarshalAndhale9657` | scans execute the target's code and Render has no Docker, so only the curated demo repo is scanned |
| `ALLOW_UPSTREAM_PRS` | `false` | PRs stay in the user's fork |
| `MAX_CONCURRENT_SCANS`, `MAX_SCANS_PER_USER_PER_DAY`, `MAX_SCANS_PER_DAY` | `1`, `5`, `40` | free-tier capacity and LLM budget |
| `DEMO_REPO_URL` | `anvil-demo-target` | one-click demo target |

The Render free tier sleeps when idle; the first request after a pause can take about
a minute.

## Known gaps

- The exploit stage runs on the host; only the patch gate uses a container.
- No resume from checkpoints; a restart loses in-flight scans.
- One exploited finding per scan.
- Live exploitation is limited to Python web apps whose dependencies are already
  installed in the backend environment.
- The benchmark corpus (`backend/evaluation/targets/`) is six small Flask apps whose
  routes match the fallback exploit templates in `exploiter.py`.
