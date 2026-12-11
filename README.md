# AutoImmune

Autonomous runtime defense that pairs Cilium Tetragon eBPF kernel containment, Gemini-powered minimal patch synthesis, deterministic Proof-Gated verification, live container hot-swapping, and automated GitOps Pull Request remediation.

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Cilium Tetragon eBPF](https://img.shields.io/badge/Cilium%20Tetragon-eBPF-F8C517?logo=cilium&logoColor=black)
![Google Gemini API](https://img.shields.io/badge/Google%20Gemini-API-4285F4?logo=googlegemini&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Containers-2496ED?logo=docker&logoColor=white)
![Tests 19/19 passing](https://img.shields.io/badge/Tests-19%2F19%20passing-brightgreen?logo=pytest&logoColor=white)
![License](https://img.shields.io/github/license/Induvardhan116/AutoImmune)

---

## Overview & Key Highlights

When a zero-day exploit hits a running microservice, traditional security workflows leave an exposed window between detection, triage, and human patch deployment. **AutoImmune** closes that window autonomously: it terminates malicious execution at the Linux kernel boundary with eBPF `SIGKILL` enforcement, captures the live exploit payload, synthesizes and deterministically verifies a minimal source-level patch in **4.8 seconds**, hot-swaps a hardened container, and opens an evidence-backed GitHub Pull Request.

- **eBPF Kernel & Edge Containment:** Cilium Tetragon `TracingPolicies` (`sys_execve` in `deploy/tetragon/block_shell_exec.yaml` and `security_file_open` in `deploy/tetragon/block_secret_access.yaml`) terminate unauthorized shells and secret reads immediately, paired with the Flight-Recorder HTTP proxy (`:8080`).
- **Multi-CWE Autonomous Healing:** Remediates OS Command Injection (`CWE-78`), SQL Injection (`CWE-89`), Path Traversal (`CWE-22`), plus Phase 1 C memory-safety targets (`CWE-121`, `CWE-190`) via standardized `target.json` contracts.
- **Deterministic Proof Gate:** Enforces syntax/build verification, Proof-of-Vulnerability (`pov.py` / manifest PoV) exploit replay, and functional regression tests (`test_functional.py` / manifest checks) before any candidate patch is trusted.
- **Live Container Hot-Swap & GitOps PR Automation:** Rebuilds and hot-swaps hardened Docker images (`autoimmune-live:v2-healed` on `:9000`) while optionally publishing verified fixes to `autoimmune/fix-<cwe>-<timestamp>` branches and GitHub Pull Requests (`--create-pr`).

---

## Closed-Loop Architecture

```mermaid
flowchart TD
    A["Client / Attacker Traffic"] --> B["Flight-Recorder HTTP Proxy (:8080)"]
    B --> C["Live Target Microservice (:9000)"]
    C -. "Kernel Hooks" .-> D["Cilium Tetragon eBPF Policies (block_shell_exec.yaml / block_secret_access.yaml)"]
    D -- "SIGKILL / Malicious Execution Blocked" --> E["TetragonLogWatcher (/var/run/tetragon/tetragon.log)"]
    B -- "HTTP 403 + Captured Exploit Payload" --> F["Exploit Capture & PoV Dispatch"]
    E --> F
    F --> G["Autonomous Healer (src/autoimmune/healer/llm_client.py via Gemini)"]
    G -- "Minimal Unified Diff" --> H["Deterministic Proof Gate (src/autoimmune/verifier/sandbox_runner.py)"]
    H -- "Build + PoV Exploit Replay + Functional Tests Failed" --> G
    H -- "Verified Patch Passed" --> I["Live Docker Container Hot-Swap (daemon.py - autoimmune-live:v2-healed on :9000)"]
    H -- "Verified Patch Passed (--create-pr)" --> J["Automated GitOps PR (pr_manager.py - autoimmune/fix-cwe-timestamp)"]
```

---

## Verified End-to-End Benchmark (4.8s Live Healing Loop)

Executed on **Ubuntu 6.8 (GitHub Codespaces)** against a live `CWE-78` vulnerable HTTP health microservice (`targets/live_web_service/`):

```text
─────────────────────────────── Phase 2: Live Runtime Defense & Container Hot-Swap Demo ───────────────────────────────
Telemetry Mode: Live Cilium Tetragon eBPF Kernel Stream
Building and deploying initial vulnerable service (autoimmune-live:v1)...
Live microservice running on :9000 behind Flight-Recorder Proxy on :8080

[Normal Traffic] HTTP 200 -> SERVICE_OK:payments-api.internal
[Zero-Day Exploit Sent] Blocked immediately -> HTTP Error 403: Forbidden

╭─────────────────────────────────────────────────────────────────────────────────────╮
│ KERNEL REFLEX TRIGGERED (SIGKILL on sys_execve)                                     │
│ Flight-Recorder captured zero-day payload: payments-api.internal_$(expr 31337 + 42) │
│ Dispatching to Autonomous Healer & Proof Gate...                                    │
╰─────────────────────────────────────────────────────────────────────────────────────╯
╭──────────────────────────────────────────────────────────────────╮
│ Target: Live HTTP Health Microservice (CWE-78) — Reproducing PoV │
╰──────────────────────────────────────────────────────────────────╯
Exploit confirmed (CWE-78)! Trace captured.
Attempt 1/3: Synthesizing minimal patch...
Running Deterministic Proof Gate (build + PoV replay + functional tests)...
╭─────────────────────────────────────────────────────────────────────────────────────────────╮
│ IMMUNITY ACQUIRED in 4.8s (Attempt 1)                                                       │
│                                                                                             │
│ --- a/src/app.py                                                                            │
│ +++ b/src/app.py                                                                            │
│ @@ -7,8 +7,7 @@                                                                             │
│                                                                                             │
│  def run_ping_check(host: str) -> str:                                                      │
│ -    # VULNERABLE: shell=True allows OS command injection via HTTP query parameter (CWE-78) │
│ -    cmd = f"printf 'SERVICE_OK:%s' {host}"                                                 │
│ -    return subprocess.check_output(cmd, shell=True, text=True)                             │
│ +    return f"SERVICE_OK:{host}"                                                            │
│                                                                                             │
│                                                                                             │
│  class Handler(BaseHTTPRequestHandler):                                                     │
│                                                                                             │
╰─────────────────────────────────────────────────────────────────────────────────────────────╯
Building hardened production image (autoimmune-live:v2-healed)...
Hot-swapping live container on port 9000...
╭────────────────────────────────────────────────────────────────────────╮
│ LIVE CONTAINER HOT-SWAPPED (autoimmune-live:v2-healed) in 4.8s         │
│ Zero-day vulnerability neutralized at source. Service fully immunized. │
╰────────────────────────────────────────────────────────────────────────╯

[Post-Swap Normal Traffic] HTTP 200 -> SERVICE_OK:payments-api.internal
[Post-Swap Exploit Replay] HTTP 200 -> SERVICE_OK:payments-api.internal_$(expr 31337 + 42)
```

For Phase 1 multi-CWE evaluation metrics (**100% (4/4)** Proof-Gated vs. **25% (1/4)** naive single-shot, **4.6s** median time-to-heal), see [BENCHMARK.md](BENCHMARK.md).

---

## Repository Structure

```text
AutoImmune/
├── .github/workflows/ci.yml              # GitHub Actions pytest CI workflow
├── BENCHMARK.md                          # Phase 1 multi-CWE benchmark results
├── pyproject.toml                        # Package metadata & pytest configuration
├── deploy/
│   └── tetragon/
│       ├── block_shell_exec.yaml         # eBPF sys_execve SIGKILL TracingPolicy (CWE-78)
│       ├── block_secret_access.yaml      # eBPF security_file_open SIGKILL TracingPolicy (CWE-22)
│       └── install_tetragon.sh           # Cilium Tetragon VM setup script
├── src/
│   └── autoimmune/
│       ├── cli.py                        # Autonomous heal_target() CLI & --create-pr entrypoint
│       ├── benchmark.py                  # Multi-target evaluation harness
│       ├── healer/
│       │   └── llm_client.py             # Gemini patch synthesis with target.json context injection
│       ├── verifier/
│       │   └── sandbox_runner.py         # Deterministic Proof Gate (Docker & local script targets)
│       ├── runtime/
│       │   ├── daemon.py                 # Flight-Recorder proxy (:8080) & container hot-swap (:9000)
│       │   ├── tetragon_stream.py        # Direct /var/run/tetragon/tetragon.log tailer & CWE parser
│       │   └── tetragon_watcher.py       # `tetra getevents -o json` subprocess stream watcher
│       └── gitops/
│           └── pr_manager.py             # Automated branch, commit, push, and `gh pr create`
├── targets/
│   ├── py_sql_injection/                 # CWE-89 SQLite HTTP service (src/app.py, pov.py, test_functional.py)
│   ├── py_path_traversal/                # CWE-22 Document service (src/app.py, public/, private/, pov.py, test_functional.py)
│   ├── py_cmd_injection/                 # CWE-78 Dockerized Python command injection target
│   ├── live_web_service/                 # CWE-78 Live HTTP microservice for Phase 2 hot-swap demo
│   ├── c_buffer_overflow/                # CWE-121 ASan-instrumented C stack overflow target
│   └── c_integer_overflow/               # CWE-190 ASan-instrumented C integer wrap target
└── tests/
    ├── test_core.py                      # Diff extraction, manifest, and Tetragon SIGKILL parser tests
    ├── test_multi_cwe.py                 # Offline CWE-89 & CWE-22 PoV, functional, and mocked heal tests
    ├── test_gitops.py                    # Branch naming, PR formatting, dry-run, and mocked git/gh tests
    └── test_tetragon_stream.py           # Tetragon log parsing, file tailing, and daemon dedup tests
```

---

## Quickstart & Usage

### Prerequisites

- **Python 3.12+** (compatible with `>=3.11` per `pyproject.toml`)
- **Docker** (required for containerized proof verification and live container hot-swapping)
- **`GEMINI_API_KEY`** environment variable (for live LLM patch synthesis)
- **GitHub CLI (`gh`)** (optional, required only when opening real Pull Requests with `--create-pr`)
- **Linux kernel 6.1+ with BTF** (optional, required only for live Cilium Tetragon kernel enforcement)

### Installation

```bash
git clone https://github.com/Induvardhan116/AutoImmune.git
cd AutoImmune
python -m venv .venv
source .venv/bin/activate        # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e .
```

### Run Multi-CWE Healing & GitOps PR Dry-Run

```bash
export GEMINI_API_KEY="your-api-key"

# Remediate CWE-89 SQL Injection and verify via Deterministic Proof Gate
python -m autoimmune.cli targets/py_sql_injection

# Remediate CWE-22 Path Traversal and preview automated GitOps PR payload without pushing
python -m autoimmune.cli targets/py_path_traversal --create-pr --dry-run
```

### Run Live eBPF Defense & Container Hot-Swap Demo

```bash
export GEMINI_API_KEY="your-api-key"

# Preserves GEMINI_API_KEY under sudo for Tetragon eBPF access; add --create-pr to open a GitHub PR
sudo -E $(which python3) -m autoimmune.runtime.daemon --demo
```

### Run the Test Suite

All **19** unit and integration tests run offline without external Gemini API calls or Docker:

```bash
pytest -v
```

---

## Roadmap

| Phase | Milestone | Status |
| :--- | :--- | :---: |
| **Phase 1** | Core Autonomous Healer, Deterministic Proof Gate & C/Python Benchmarks | Completed |
| **Phase 2** | Live Runtime Defense (Cilium Tetragon eBPF, Flight-Recorder Proxy & 4.8s Container Hot-Swap) | Completed |
| **Phase 3** | Multi-CWE Expansion (`CWE-78`, `CWE-89`, `CWE-22`), Direct Tetragon Log Streamer & GitOps PR Pipeline | Completed |
| **Phase 4** | Kubernetes DaemonSet Deployment, `CWE-918` SSRF Target & Live eBPF Container CI Matrix | Planned |
