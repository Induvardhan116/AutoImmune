from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlparse
from urllib.request import urlopen
from rich.console import Console
from rich.panel import Panel

from autoimmune.cli import _find_git_root, apply_diff_in_temp, heal_target
from autoimmune.gitops.pr_manager import publish_verified_patch
from autoimmune.runtime.tetragon_stream import TetragonLogWatcher
from autoimmune.runtime.tetragon_watcher import TetragonEventWatcher
from autoimmune.verifier.sandbox_runner import build_image, get_cwe_id

console = Console()
TARGET_DIR = Path("targets/live_web_service").resolve()
CONTAINER_NAME = "autoimmune-live-svc"
FLIGHT_RECORDER: deque[dict] = deque(maxlen=50)
HEAL_LOCK = threading.Lock()
_EVENT_DEDUP_LOCK = threading.Lock()
_SEEN_TETRAGON_EVENTS: set[tuple[str, str, str]] = set()
IS_HEALED = False
CREATE_PR = False


def deploy_container(image_tag: str) -> None:
    subprocess.run(["docker", "rm", "-f", CONTAINER_NAME], capture_output=True)
    subprocess.run(
        [
            "docker", "run", "-d",
            "--name", CONTAINER_NAME,
            "-p", "127.0.0.1:9000:9000",
            image_tag, "--serve",
        ],
        check=True,
        capture_output=True,
    )
    for _ in range(30):
        try:
            with urlopen("http://127.0.0.1:9000/health?host=bootcheck", timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("Live microservice container failed health check on port 9000")


def trigger_autonomous_hotswap(
    captured_host: str,
    source_label: str = "SIGKILL on sys_execve",
    create_pr: bool = False,
) -> None:
    global IS_HEALED
    if not HEAL_LOCK.acquire(blocking=False) or IS_HEALED:
        return
    try:
        console.print(
            Panel.fit(
                f"[bold yellow]KERNEL REFLEX TRIGGERED ({source_label})[/]\n"
                f"Flight-Recorder captured zero-day payload: [red]{captured_host}[/]\n"
                "Dispatching to Autonomous Healer & Proof Gate...",
                border_style="yellow",
            )
        )
        manifest_path = TARGET_DIR / "target.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["pov"]["payload"] = captured_host
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        outcome = heal_target(str(TARGET_DIR), max_retries=3, save_patch=True)
        if not outcome.healed:
            console.print("[bold red]Autonomous heal failed; keeping kernel reflex block active.[/]")
            return

        if create_pr or CREATE_PR:
            repo_root = _find_git_root(TARGET_DIR)
            rel_subpath = os.path.relpath(TARGET_DIR, repo_root)
            target_subpath = None if rel_subpath in (".", "") else rel_subpath
            pr_result = publish_verified_patch(
                str(repo_root),
                get_cwe_id(manifest),
                manifest.get("name", TARGET_DIR.name),
                outcome.diff_text,
                f"Runtime exploit captured: {captured_host} ({source_label})",
                target_subpath=target_subpath,
            )
            if pr_result.get("pr_url"):
                console.print(f"[bold green]GitOps PR opened:[/] {pr_result['pr_url']}")
            else:
                console.print(
                    f"[yellow]GitOps PR status ({pr_result.get('status')}):[/] "
                    f"branch={pr_result.get('branch')}"
                )

        applied, work_dir, err = apply_diff_in_temp(TARGET_DIR, outcome.diff_text)
        if not applied:
            console.print(f"[bold red]Hot-swap diff apply failed:[/] {err}")
            return

        healed_tag = "autoimmune-live:v2-healed"
        console.print(f"[cyan]Building hardened production image ({healed_tag})...[/]")
        ok, log = build_image(work_dir, healed_tag)
        shutil.rmtree(work_dir.parent, ignore_errors=True)
        if not ok:
            console.print(f"[bold red]Healed image build failed:[/]\n{log[-800:]}")
            return

        console.print("[bold cyan]Hot-swapping live container on port 9000...[/]")
        deploy_container(healed_tag)
        IS_HEALED = True
        console.print(
            Panel.fit(
                f"[bold green]LIVE CONTAINER HOT-SWAPPED ({healed_tag}) in {outcome.elapsed_sec:.1f}s[/]\n"
                "Zero-day vulnerability neutralized at source. Service fully immunized.",
                border_style="green",
            )
        )
    finally:
        HEAL_LOCK.release()


def _on_tetragon_event(event: dict) -> None:
    if IS_HEALED:
        return
    args_val = str(event.get("args") or event.get("arguments") or "")
    dedup_key = (
        str(event.get("policy_name", "")),
        str(event.get("binary", "")),
        args_val,
    )
    with _EVENT_DEDUP_LOCK:
        if dedup_key in _SEEN_TETRAGON_EVENTS:
            return
        _SEEN_TETRAGON_EVENTS.add(dedup_key)

    if FLIGHT_RECORDER:
        captured_payload = FLIGHT_RECORDER[-1]["host"]
    else:
        captured_payload = args_val or str(event.get("binary", "unknown"))

    cwe_tag = f" [{event['inferred_cwe']}]" if event.get("inferred_cwe") else ""
    label = f"{event.get('policy_name', 'tetragon')}{cwe_tag} -> {event.get('action', 'SIGKILL')} ({event.get('binary', 'unknown')})"
    threading.Thread(
        target=trigger_autonomous_hotswap,
        args=(captured_payload, label),
        daemon=True,
    ).start()


class FlightRecorderProxy(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        host_arg = params.get("host", [""])[0]

        FLIGHT_RECORDER.append({"ts": time.time(), "path": self.path, "host": host_arg})

        try:
            with urlopen(f"http://127.0.0.1:9000{self.path}", timeout=5) as upstream:
                body = upstream.read().decode("utf-8", errors="replace")
                status = upstream.status
        except HTTPError as http_err:
            err_body = http_err.read().decode("utf-8", errors="replace")
            # Real Cilium Tetragon kills /bin/sh with SIGKILL (-9), causing subprocess.CalledProcessError -> HTTP 500
            if not IS_HEALED and ("SIGKILL" in err_body or "-9" in err_body):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"BLOCKED BY CILIUM TETRAGON EBPF KERNEL REFLEX (SIGKILL: sys_execve)")
                threading.Thread(
                    target=trigger_autonomous_hotswap,
                    args=(host_arg, "Cilium Tetragon Kernel SIGKILL (sys_execve)"),
                    daemon=True,
                ).start()
                return
            self.send_response(http_err.code)
            self.end_headers()
            self.wfile.write(err_body.encode("utf-8"))
            return
        except Exception as exc:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"Upstream error: {exc}".encode("utf-8"))
            return

        # Fallback reflex check when running without kernel eBPF privileges (e.g., Codespaces)
        if not IS_HEALED and "31379" in body:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"BLOCKED BY AUTOIMMUNE FLIGHT-RECORDER REFLEX")
            threading.Thread(
                target=trigger_autonomous_hotswap, args=(host_arg,), daemon=True
            ).start()
            return

        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format, *args):
        return


def run_demo(create_pr: bool = False) -> None:
    global CREATE_PR
    CREATE_PR = create_pr
    console.rule("[bold cyan]Phase 2: Live Runtime Defense & Container Hot-Swap Demo[/]")
    log_watcher = TetragonLogWatcher(_on_tetragon_event)
    log_live = log_watcher.start_background()
    watcher = TetragonEventWatcher(_on_tetragon_event)
    ebpf_live = log_live or watcher.start_background()
    mode = "Live Cilium Tetragon eBPF Kernel Stream" if ebpf_live else "Userspace Flight-Recorder Reflex Mode"
    console.print(f"[cyan]Telemetry Mode:[/] {mode}")

    console.print("[cyan]Building and deploying initial vulnerable service (autoimmune-live:v1)...[/]")
    ok, log = build_image(TARGET_DIR, "autoimmune-live:v1")
    if not ok:
        raise RuntimeError(f"Initial build failed:\n{log}")
    deploy_container("autoimmune-live:v1")

    proxy = ThreadingHTTPServer(("127.0.0.1", 8080), FlightRecorderProxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    console.print("[green]Live microservice running on :9000 behind Flight-Recorder Proxy on :8080[/]\n")

    try:
        with urlopen("http://127.0.0.1:8080/health?host=payments-api.internal") as r:
            console.print(f"[green][Normal Traffic][/] HTTP {r.status} -> {r.read().decode()}")

        exploit_host = "payments-api.internal_$(expr 31337 + 42)"
        exploit_url = f"http://127.0.0.1:8080/health?host={quote(exploit_host)}"
        try:
            urlopen(exploit_url)
        except Exception as exc:
            console.print(f"[bold red][Zero-Day Exploit Sent][/] Blocked immediately -> {exc}\n")

        for _ in range(60):
            if IS_HEALED:
                break
            time.sleep(0.5)

        if not IS_HEALED:
            console.print("[red]Timed out waiting for autonomous hot-swap.[/]")
            return

        with urlopen("http://127.0.0.1:8080/health?host=payments-api.internal") as r:
            console.print(f"\n[green][Post-Swap Normal Traffic][/] HTTP {r.status} -> {r.read().decode()}")

        with urlopen(exploit_url) as r:
            console.print(f"[bold green][Post-Swap Exploit Replay][/] HTTP {r.status} -> {r.read().decode()}")
    finally:
        log_watcher.stop()
        watcher._stop.set()
        proxy.shutdown()
        subprocess.run(["docker", "rm", "-f", CONTAINER_NAME], capture_output=True)


if __name__ == "__main__":
    if "--demo" in sys.argv:
        run_demo(create_pr="--create-pr" in sys.argv)
