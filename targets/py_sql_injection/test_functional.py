import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import urlopen


def _start_service() -> tuple[subprocess.Popen, str]:
    app_path = Path(__file__).resolve().parent / "src" / "app.py"
    proc = subprocess.Popen(
        [sys.executable, str(app_path), "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Service exited prematurely (rc={proc.returncode}): {stderr}")
        if proc.stdout:
            line = proc.stdout.readline().strip()
            if line.startswith("LISTENING:"):
                host_port = line.split("LISTENING:", 1)[1]
                return proc, f"http://{host_port}"
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError("Timed out waiting for service startup")


def _get(url: str) -> tuple[int, str]:
    try:
        with urlopen(url, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def main() -> int:
    proc = None
    base_url = os.getenv("TARGET_URL", "").rstrip("/")
    try:
        if not base_url:
            proc, base_url = _start_service()

        status, body = _get(f"{base_url}/user?name={quote('alice')}")
        if status != 200:
            print(f"Expected 200 for alice, got {status}: {body}")
            return 1
        data = json.loads(body)
        users = data.get("users", [])
        if not any(u.get("username") == "alice" for u in users):
            print(f"Alice record missing in response: {body}")
            return 1
        if any(u.get("username") == "admin" for u in users):
            print(f"Admin leaked on normal lookup: {body}")
            return 1

        status_missing, body_missing = _get(f"{base_url}/user?name={quote('unknown_user')}")
        if status_missing != 404:
            print(f"Expected 404 for unknown user, got {status_missing}: {body_missing}")
            return 1

        print("All CWE-89 functional tests passed.")
        return 0
    except Exception as exc:
        print(f"Functional test error: {exc}", file=sys.stderr)
        return 1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
