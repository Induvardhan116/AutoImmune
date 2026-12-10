import json
import os
import shutil
import subprocess
import threading
from typing import Callable, Iterable


def parse_tetragon_kill_event(raw_line: str) -> dict | None:
    """Return event metadata if a JSON line represents an AutoImmune Tetragon SIGKILL."""
    try:
        event = json.loads(raw_line)
    except json.JSONDecodeError:
        return None

    kprobe = event.get("process_kprobe")
    if not isinstance(kprobe, dict):
        return None

    policy = kprobe.get("policy_name", "")
    action = kprobe.get("action", "")
    if action == "SIGKILL" or policy.startswith("autoimmune-"):
        proc = kprobe.get("process", {})
        return {
            "policy_name": policy,
            "action": action or "SIGKILL",
            "binary": proc.get("binary", "unknown"),
            "arguments": proc.get("arguments", ""),
        }
    return None


class TetragonEventWatcher:
    """Streams `tetra getevents -o json` and triggers hot-swap healing on kernel SIGKILL."""

    def __init__(self, on_kill: Callable[[dict], None]) -> None:
        self.on_kill = on_kill
        self._stop = threading.Event()

    def consume_lines(self, lines: Iterable[str]) -> int:
        triggered = 0
        for line in lines:
            if self._stop.is_set():
                break
            hit = parse_tetragon_kill_event(line)
            if hit:
                triggered += 1
                self.on_kill(hit)
        return triggered

    def start_background(self) -> bool:
        if shutil.which("tetra") is None:
            return False

        cmd = ["tetra", "getevents", "-o", "json"]
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            cmd = ["sudo", "-n", *cmd]

        def _worker() -> None:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            if proc.stdout:
                self.consume_lines(proc.stdout)

        threading.Thread(target=_worker, daemon=True).start()
        return True
