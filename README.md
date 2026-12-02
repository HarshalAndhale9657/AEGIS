<h1 align="center">A.E.G.I.S.</h1>

<p align="center"><b>A multi-agent pipeline that scans a GitHub repo for vulnerabilities, exploits one in a sandbox, writes a fix and opens a pull request.</b><br>
It opens a PR only after its exploit has run and passed a deterministic check, and where the app can be launched it accepts a fix only if replaying the exploit against the patched app now fails.</p>

<p align="center"><a href="https://anvil-aegis.vercel.app">Live demo</a> · <a href="#how-it-works">How it works</a> · <a href="#results">Results</a> · <a href="#quickstart">Quickstart</a> · <a href="docs/architecture.md">Architecture</a></p>

<p align="center"><a href="https://github.com/HarshalAndhale9657/AEGIS/actions/workflows/ci.yml"><img src="https://github.com/HarshalAndhale9657/AEGIS/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

<p align="center"><img src="docs/assets/demo-pr.png" width="760" alt="Pull request opened by A.E.G.I.S. on the demo target: the finding, the exploit output, the fix, and 'Live re-exploit gate (attempt 1/3): Patch validated live'"></p>
<p align="center"><sub>A real PR it opened on <a href="https://github.com/HarshalAndhale9657/anvil-demo-target/pull/3">anvil-demo-target#3</a>.</sub></p>

A.E.G.I.S. (Autonomous Exploit Generation and Intelligent Security) started as a
four-person hackathon prototype (Multi-Agent Autonomy Hackathon, May 2026) and was
later extended with the re-exploit patch gate, a sealed Docker runtime, a benchmark
harness, tests, CI and a hosted demo. The code and some identifiers still use the
earlier name, ANVIL.

## What it does

- **Finds candidates.** Clones a repo you authorise through GitHub OAuth. GPT-4o and a
  regex rule set list likely vulnerabilities with file and line.
- **Exploits one.** Starts the target app on a loopback port (Python web apps with a
  detectable entry point) and runs a generated Python exploit against it from an
  AST-filtered subprocess. Fixed templates cover six common classes when the model's
  script finds no evidence.
- **Checks the proof without an LLM.** The verifier accepts a run only if stdout
  contains `EXPLOIT_SUCCESS` plus non-failure evidence. On failure the reason goes back
  to the model and the exploit is regenerated, up to 3 retries.
- **Fixes and re-tests.** GPT-4o writes a minimal patch for the exploited finding. The
  patched app is relaunched and the same exploit replayed, inside a `--network none`
  container when Docker is available. A rejected patch is regenerated with the failure
  reason, up to 3 attempts; if none passes, no PR is opened.
- **Opens the PR.** The PR carries the exploit output, the validation result and the
  diff. Without push access it forks the repo and opens the PR inside your fork.
- **Shows its work.** Every stage streams to a React dashboard over Server-Sent Events.

## Results

Benchmark run recorded in [`backend/evaluation/RESULTS.md`](backend/evaluation/RESULTS.md)
(2026-09-08): six small, intentionally vulnerable Flask apps, one per class, full
GPT-4o pipeline, GitHub push stubbed out.

| Metric | Value | How measured | Caveats |
|---|---|---|---|
| Detected | 6 / 6 | recon output keyword-matched to each target's `benchmark.json` ([`harness.py`](backend/evaluation/harness.py)) | loose matching; recon also reports extra findings |
| Exploited and verified | 5 / 6 | sandbox run printed proof and the verifier accepted it | SSRF was detected but not exploited: the offline harness has no internal service to reach |
| Patch accepted | 3 / 6 | patcher produced a patch that passed validation within 3 attempts | 2 rejected: an SSTI fix imported `flask.escape` (removed in Flask 2.1) so the app no longer started, and no path-traversal fix stopped the exploit |
| Backend tests | 128 collected | `pytest` in [CI](https://github.com/HarshalAndhale9657/AEGIS/actions/workflows/ci.yml): 124 passed, 4 skipped (Docker-only tests) | 107 test functions; parametrised cases make up the rest |

Read these numbers with care:

- It is one run on six targets written for this project. The fallback exploit templates
  in [`exploiter.py`](backend/app/agents/exploiter.py) target the same routes these apps
  use, so the corpus is not an independent test of how well it generalises.
- The harness counts any accepted patch. If the live gate could not run for a target, a
  patch that passed the static check alone would also count. The raw run output is
  gitignored, so the repo does not record which path each accepted patch took.
- Reproduce with `cd backend && python -m evaluation.run_eval` (`--no-patch` for a
  cheaper pass). It needs an OpenAI key and, for the sealed gate, Docker with the
  `anvil-sandbox` image.

## How it works

```mermaid
flowchart TD
    A[Clone repo] --> B[Recon: GPT-4o + regex rules]
    B -->|no findings| Z1([End: clean])
    B --> C[Exploit: start the app, run a generated script]
    C --> D{Verifier, no LLM}
    D -->|no proof, retries left| C
    D -->|no proof, retries used| Z2([End: no PR])
    D -->|proof found| E[Patch: GPT-4o writes a minimal fix]
    E --> F{Static check}
    F -->|reject| E
    F -->|pass| G{Live gate runnable?}
    G -->|yes| H{Replay exploit}
    H -->|still exploitable or app broken| E
    H -->|app starts, exploit fails| P([Open PR, validated by re-exploit])
    G -->|no| Q([Open PR, labelled static analysis])
```

1. **Admission.** `POST /api/scan` checks the session, the repo owner allowlist and
   per-user and global rate limits ([`guardrails.py`](backend/app/guardrails.py)).
2. **Clone.** Shallow `git clone`; the OAuth token is passed as a header, never written
   to `.git/config`.
3. **Recon, exploit, verify, patch.** Run by a small hand-written state machine in
   [`graph.py`](backend/app/graph.py) (the code calls it a Coloured Petri Net): 9 places,
   5 transitions, routing in plain Python, a 20-step cap, and state written to SQLite
   after every transition.
4. **Patch gate.** The live gate first reproduces the exploit on an unpatched copy, then
   applies the fix and requires the app to start and the exploit to fail
   ([`patch_validator.py`](backend/app/patch_validator.py)). Patch attempts are capped
   at 3; after that the scan ends with no PR.
5. **PR.** Branch `anvil/fix-<id>`, opened with the signed-in user's token
   ([`github_service.py`](backend/app/github_service.py)).

When the live gate cannot run (no launchable entry point, an exploit that isn't an HTTP
exploit, or a baseline that won't reproduce), the static heuristic decides and the PR
says so. Stage details, the isolation layers, the SSE events, the API and the data
contracts are in [`docs/architecture.md`](docs/architecture.md).

## Quickstart

> **Warning:** a scan runs code from the target repository on your machine. Point it
> only at repositories you trust, such as
> [`anvil-demo-target`](https://github.com/HarshalAndhale9657/anvil-demo-target).

**Prerequisites:** Python 3.11+ (CI uses 3.12), Node.js 20+ (CI uses 22), git, an OpenAI
API key, and a [GitHub OAuth App](https://github.com/settings/developers) with callback
`http://localhost:8000/api/auth/callback`. Docker is optional (sealed patch gate).

Copy `backend/.env.example` to `backend/.env` and fill in:

| Variable | Required | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | yes | recon, exploit and patch calls |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | yes | your OAuth app |
| `SESSION_SECRET` | yes | encrypts the session cookie: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `GITHUB_OAUTH_SCOPE` | no (`repo`) | `public_repo` limits the token to public repos |
| `SCAN_ALLOWED_OWNERS` | no (`*`) | whose repos may be scanned; `@self` = your own |
| `LIVE_PATCH_GATE` | no (`true`) | replay the exploit against the patched app |
| `AGENTIC_EXPLOIT` | no (`false`) | tool-using exploit agent that probes the app first |
| `OMIUM_API_KEY` | no | export trace spans; tracing is off without it |

The full list, with defaults, is in [`backend/.env.example`](backend/.env.example).

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000 --reload

# Frontend (second terminal); Vite proxies /api to :8000
cd frontend
npm install
npm run dev                        # http://localhost:5173

# Optional: image for the sealed patch gate
docker build -t anvil-sandbox:latest -f backend/docker/anvil-sandbox.Dockerfile backend/docker

# Tests (no secrets or network needed; Docker tests skip without the image)
cd backend && pytest -q
```

`./start.sh` starts both servers on macOS and Linux. Deploying to Render and Vercel is
covered in [`docs/architecture.md`](docs/architecture.md#deployment).

## Project structure

```
backend/
  app/
    main.py, api.py, auth.py   FastAPI app, scan + SSE endpoints, GitHub OAuth
    guardrails.py              repo-owner allowlist, concurrency and daily limits
    pipeline.py                runs a scan as an asyncio task, emits SSE events
    graph.py                   state machine: recon -> exploit -> verify -> patch
    agents/recon.py            GPT-4o + regex vulnerability scan
    agents/exploiter.py        launches the target, generates and runs the exploit
    agents/exploit_agent.py    optional tool-using exploit loop
    agents/verifier.py         deterministic proof check (no LLM)
    agents/patcher.py          patch generation, static check, retry loop, PR body
    patch_validator.py         live re-exploit gate (container or host)
    container_runtime.py       docker run --network none wrapper
    sandbox.py                 AST filter, env allowlist, timeouts, process cleanup
    github_service.py          clone, entry-point detection, fork, branch, PR
  docker/                      sandbox image for the patch gate
  evaluation/                  benchmark harness, 6 target apps, RESULTS.md
  tests/                       pytest suite (CI)
frontend/                      React + Vite dashboard; vercel.json proxies /api
docs/                          architecture notes, screenshots, archived hackathon notes
render.yaml                    Render blueprint for the API
.github/workflows/ci.yml       backend tests + frontend build
```

## Tech stack

- **Backend:** Python 3.12, FastAPI, Pydantic v2, sse-starlette, SQLite (WAL), PyGithub
- **LLM:** OpenAI API (`gpt-4o` by default; JSON mode and tool calls)
- **Isolation:** AST-filtered subprocesses; Docker for the patch gate when available
- **Frontend:** React 18, Vite 5, CSS Modules
- **Ops:** GitHub Actions, Render (API), Vercel (static site + `/api` rewrite); optional
  OpenTelemetry spans exported through the Omium SDK

## Limitations

- **The sandbox is not a security boundary.** Exploit scripts and the scanned app run
  as host subprocesses with an AST filter, an environment allowlist and timeouts. Only
  the patch gate uses a container, and only if Docker and the image are present. The
  hosted demo has no Docker, so it scans only the curated demo repo.
- **Not fail-closed end to end.** When the live gate can't run, a patch that passes
  the static heuristic still gets a PR, labelled as statically validated.
- **Narrow live coverage.** Live exploitation needs a Python web app whose dependencies
  are already installed in the backend's environment; target requirements are not
  installed. Otherwise it falls back to a code-level proof that may reproduce the
  vulnerable logic instead of attacking the app.
- **The verifier checks form, not meaning.** It trusts the exploit script's own success
  test. The deserialisation template, for example, counts a `500` response to a crafted
  pickle as proof.
- **One finding per scan.** Other findings in the same file are passed to the patch
  prompt and listed in the PR as not proven.
- **Single process.** Scans, SSE queues and rate limits live in memory. SQLite
  checkpoints are an audit trail; nothing resumes from them.
- **Small benchmark.** See the caveats under [Results](#results).

## Team

Built by a team of four at the Multi-Agent Autonomy Hackathon (May 2026). Roles below come
from git history. The original hackathon codebase landed in a single commit, so history
does not show who wrote which part of it.

| Member | Commits | Contribution in this repo |
|---|---|---|
| [Harshal Andhale](https://github.com/HarshalAndhale9657) (HarshalAndhale9657) | 29 | Hackathon fixes (fork-based PRs, deploy config, handling of varied repos). After the hackathon: security hardening, the live re-exploit gate and patch retry loop, the Docker runtime, the benchmark harness and corpus, the tool-using exploiter, guardrails, CI, all test files except `test_sandbox.py`, and the Render/Vercel deployment. |
| [Sumeet Ravindra Gite](https://github.com/Sumeet2386) (Sumeet2386) | 8 | Committed the original codebase: FastAPI backend, agents, state machine, sandbox and React dashboard; frontend polish. |
| [Ansh Jaiswal](https://github.com/Ansh-1019) (Ansh-1019) | 3 | README edits. |
| [Aniket Krishna Ingale](https://github.com/DevOpsDreamer) (DevOpsDreamer) | 0 | Hackathon team member; no commits in this repository. |

## License

No license file yet. Until the authors add one, default copyright applies and the code
is not licensed for reuse.
