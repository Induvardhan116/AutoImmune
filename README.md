# AutoImmune
## Phase 2: Live Runtime Defense & Container Hot-Swap

AutoImmune pairs eBPF kernel enforcement and a Flight-Recorder HTTP proxy with an LLM-driven autonomous healer and Deterministic Proof Gate. When a zero-day exploit hits a running container, AutoImmune blocks execution immediately, synthesizes and verifies a source-level patch, and hot-swaps a hardened container image on `:9000`.

### Closed-Loop Defense Architecture

1. **Kernel & Edge Containment (`deploy/tetragon/`, `src/autoimmune/runtime/`):** Cilium Tetragon eBPF `TracingPolicies` (`block_shell_exec.yaml` and `block_secret_access.yaml`) monitor `sys_execve` and sensitive file paths at the kernel level, while the Flight-Recorder proxy (`:8080`) inspects and records live HTTP traffic fronting the microservice (`:9000`).
2. **Exploit Capture & PoV Reproduction:** Malicious payloads (such as CWE-78 OS command injection) are blocked (`HTTP 403`) and dispatched to the Autonomous Healer, which reproduces the Proof-of-Vulnerability (PoV) trace against an isolated target replica.
3. **Autonomous Patch Synthesis & Deterministic Proof Gate:** Gemini synthesizes a minimal source diff (`src/app.py`). Before any deployment occurs, the Proof Gate compiles the fix, replays the captured zero-day exploit to confirm neutralization, and runs functional regression tests.
4. **Live Container Hot-Swap:** Once validated, the daemon builds `autoimmune-live:v2-healed` and hot-swaps the active container on `:9000`, restoring full service immunity.

---

### Verified Phase 2 Benchmark (4.8s End-to-End Healing)

Executed on Ubuntu 6.8 (GitHub Codespaces) against a live CWE-78 vulnerable HTTP health microservice:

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

---

## Phase 3: Multi-CWE Expansion, Automated GitOps & Direct eBPF Streaming

1. **Multi-CWE Support (`targets/`, `src/autoimmune/healer/`, `src/autoimmune/verifier/`):**
   - Expanded autonomous PoV reproduction and Deterministic Proof Gate verification beyond **CWE-78** (OS Command Injection) to **CWE-89** (`targets/py_sql_injection/`, SQLite SQL injection) and **CWE-22** (`targets/py_path_traversal/`, HTTP document path traversal).
   - `heal_target()` and `generate_patch()` dynamically read `target.json` metadata (`cwe_id`/`cwe`, target service name, source file) into Gemini synthesis prompts while supporting both Docker sandboxes and script-verified (`pov.py` + `test_functional.py`) targets.

2. **Automated GitOps PR Pipeline (`src/autoimmune/gitops/pr_manager.py`):**
   - Passing `--create-pr` to `python -m autoimmune.cli` or `python -m autoimmune.runtime.daemon --demo` invokes `publish_verified_patch()` immediately after the Deterministic Proof Gate succeeds.
   - Creates branch `autoimmune/fix-<cwe_lower>-<utc_timestamp>`, commits with `fix(security): remediate <CWE_ID> in <target_name>`, pushes to `origin`, opens a Pull Request via `gh pr create` with PoV trace and verified diff (with `--dry-run` and graceful fallback when `gh` is unavailable), and restores the original branch.

3. **Direct Cilium Tetragon eBPF Event Streaming (`src/autoimmune/runtime/tetragon_stream.py`):**
   - `TetragonLogWatcher` tails `/var/run/tetragon/tetragon.log` (overridable via `TETRAGON_LOG_PATH`) and `parse_tetragon_event()` parses `process_kprobe` / `process_exec` JSON entries for `SIGKILL` and policy matches (`autoimmune-block-rogue-execve` -> `CWE-78`, `autoimmune-block-secret-vault` -> `CWE-22`).
   - Integrated with deduplication into `src/autoimmune/runtime/daemon.py`, falling back cleanly to the Flight-Recorder HTTP proxy when the kernel log path is absent.

### Roadmap

| Phase | Scope | Status |
| :--- | :--- | :---: |
| Phase 1 | Autonomous Patch Synthesis & Deterministic Proof Gate (`BENCHMARK.md`) | Completed |
| Phase 2 | Live Runtime Defense (Cilium Tetragon eBPF, Flight-Recorder Proxy & Hot-Swap) | Completed |
| Phase 3 | Multi-CWE Expansion (CWE-78/89/22), Automated GitOps PRs & Direct eBPF Log Streaming | Completed |


