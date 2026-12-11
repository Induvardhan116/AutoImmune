import json
import os
from pathlib import Path
import threading
import time
from typing import Callable, Iterable

DEFAULT_TETRAGON_LOG_PATH = "/var/run/tetragon/tetragon.log"

POLICY_CWE_MAP = {
    "autoimmune-block-rogue-execve": "CWE-78",
    "autoimmune-block-secret-vault": "CWE-22",
}


def parse_tetragon_event(line: str) -> dict | None:
    """Parse a single Tetragon JSON log line into structured alert metadata.

    Returns None for benign events, unrecognized schemas, or malformed lines.
    """
    if not isinstance(line, str) or not line.strip():
        return None

    try:
        event = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return None

    if not isinstance(event, dict):
        return None

    payload = event.get("process_kprobe")
    if not isinstance(payload, dict):
        payload = event.get("process_exec")
    if not isinstance(payload, dict):
        return None

    policy_name = payload.get("policy_name") or ""
    action = payload.get("action") or ""
    if action != "SIGKILL" and policy_name not in POLICY_CWE_MAP:
        return None

    process = payload.get("process")
    if not isinstance(process, dict):
        process = {}

    binary = process.get("binary") or "unknown"
    raw_args = process.get("arguments", "")
    if isinstance(raw_args, list):
        args = " ".join(str(a) for a in raw_args)
    else:
        args = str(raw_args) if raw_args is not None else ""

    return {
        "policy_name": policy_name,
        "inferred_cwe": POLICY_CWE_MAP.get(policy_name, "UNKNOWN"),
        "binary": binary,
        "args": args,
        "action": action or "SIGKILL",
    }


class TetragonLogWatcher:
    """Tails the Cilium Tetragon JSON log file and emits deduplicated security alerts."""

    def __init__(
        self,
        on_event: Callable[[dict], None],
        log_path: str | Path | None = None,
        poll_interval: float = 0.1,
    ) -> None:
        self.on_event = on_event
        resolved = log_path or os.getenv("TETRAGON_LOG_PATH", DEFAULT_TETRAGON_LOG_PATH)
        self.log_path = Path(resolved)
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._seen_lock = threading.Lock()
        self._seen_keys: set[tuple[str, str, str, str]] = set()
        self._thread: threading.Thread | None = None

    def _emit_if_new(self, parsed: dict) -> bool:
        key = (
            parsed.get("policy_name", ""),
            parsed.get("action", ""),
            parsed.get("binary", ""),
            parsed.get("args", ""),
        )
        with self._seen_lock:
            if key in self._seen_keys:
                return False
            self._seen_keys.add(key)
        self.on_event(parsed)
        return True

    def consume_lines(self, lines: Iterable[str]) -> int:
        triggered = 0
        for line in lines:
            if self._stop.is_set():
                break
            parsed = parse_tetragon_event(line)
            if parsed and self._emit_if_new(parsed):
                triggered += 1
        return triggered

    def _tail_loop(self) -> None:
        with self.log_path.open("r", encoding="utf-8", errors="replace") as handle:
            while not self._stop.is_set():
                line = handle.readline()
                if line:
                    parsed = parse_tetragon_event(line)
                    if parsed:
                        self._emit_if_new(parsed)
                else:
                    time.sleep(self.poll_interval)

    def start_background(self) -> bool:
        if not self.log_path.is_file():
            return False

        self._stop.clear()
        self._thread = threading.Thread(target=self._tail_loop, daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
