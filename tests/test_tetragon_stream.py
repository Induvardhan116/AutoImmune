import json
import time

from autoimmune.runtime import daemon
from autoimmune.runtime.tetragon_stream import TetragonLogWatcher, parse_tetragon_event


def test_parse_cwe78_kprobe_event():
    line = json.dumps(
        {
            "process_kprobe": {
                "policy_name": "autoimmune-block-rogue-execve",
                "action": "SIGKILL",
                "process": {
                    "binary": "/bin/sh",
                    "arguments": "-c printf 'SERVICE_OK:%s' payments-api.internal_$(expr 31337 + 42)",
                },
            }
        }
    )
    parsed = parse_tetragon_event(line)
    assert parsed == {
        "policy_name": "autoimmune-block-rogue-execve",
        "inferred_cwe": "CWE-78",
        "binary": "/bin/sh",
        "args": "-c printf 'SERVICE_OK:%s' payments-api.internal_$(expr 31337 + 42)",
        "action": "SIGKILL",
    }


def test_parse_cwe22_secret_vault_event():
    line = json.dumps(
        {
            "process_kprobe": {
                "policy_name": "autoimmune-block-secret-vault",
                "action": "SIGKILL",
                "process": {
                    "binary": "/usr/bin/python3",
                    "arguments": ["src/app.py", "../private/secret.key"],
                },
            }
        }
    )
    parsed = parse_tetragon_event(line)
    assert parsed == {
        "policy_name": "autoimmune-block-secret-vault",
        "inferred_cwe": "CWE-22",
        "binary": "/usr/bin/python3",
        "args": "src/app.py ../private/secret.key",
        "action": "SIGKILL",
    }


def test_ignore_benign_and_corrupt_lines():
    benign_exec = json.dumps(
        {
            "process_exec": {
                "process": {"binary": "/usr/bin/ls", "arguments": "-la"},
            }
        }
    )
    benign_kprobe = json.dumps(
        {
            "process_kprobe": {
                "policy_name": "other-observability-policy",
                "action": "Post",
                "process": {"binary": "/usr/bin/python3", "arguments": ""},
            }
        }
    )

    assert parse_tetragon_event(benign_exec) is None
    assert parse_tetragon_event(benign_kprobe) is None
    assert parse_tetragon_event("") is None
    assert parse_tetragon_event("{not-valid-json") is None
    assert parse_tetragon_event("[]") is None


def test_tetragon_log_watcher_tails_file_and_deduplicates(monkeypatch, tmp_path):
    missing_log = tmp_path / "does_not_exist.log"
    monkeypatch.setenv("TETRAGON_LOG_PATH", str(missing_log))
    missing_watcher = TetragonLogWatcher(lambda e: None)
    assert missing_watcher.start_background() is False

    log_file = tmp_path / "tetragon.log"
    cwe78_line = json.dumps(
        {
            "process_kprobe": {
                "policy_name": "autoimmune-block-rogue-execve",
                "action": "SIGKILL",
                "process": {"binary": "/usr/bin/expr", "arguments": "31337 + 42"},
            }
        }
    )
    cwe22_line = json.dumps(
        {
            "process_kprobe": {
                "policy_name": "autoimmune-block-secret-vault",
                "action": "SIGKILL",
                "process": {"binary": "/bin/cat", "arguments": "/app/secret_vault"},
            }
        }
    )
    log_file.write_text(f"{cwe78_line}\n{cwe78_line}\nbad json\n", encoding="utf-8")

    monkeypatch.setenv("TETRAGON_LOG_PATH", str(log_file))
    captured: list[dict] = []
    watcher = TetragonLogWatcher(captured.append, poll_interval=0.02)
    assert watcher.start_background() is True
    try:
        deadline = time.time() + 2.0
        while len(captured) < 1 and time.time() < deadline:
            time.sleep(0.02)
        assert len(captured) == 1
        assert captured[0]["inferred_cwe"] == "CWE-78"

        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(f"{cwe22_line}\n")
            handle.flush()

        deadline = time.time() + 2.0
        while len(captured) < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert len(captured) == 2
        assert captured[1]["inferred_cwe"] == "CWE-22"
    finally:
        watcher.stop()


def test_daemon_deduplicates_repeated_tetragon_events(monkeypatch):
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(daemon, "IS_HEALED", False)
    monkeypatch.setattr(daemon, "_SEEN_TETRAGON_EVENTS", set())
    monkeypatch.setattr(
        daemon,
        "trigger_autonomous_hotswap",
        lambda host, label="": calls.append((host, label)),
    )

    event = {
        "policy_name": "autoimmune-block-rogue-execve",
        "inferred_cwe": "CWE-78",
        "binary": "/bin/sh",
        "args": "payments-api.internal_$(expr 31337 + 42)",
        "action": "SIGKILL",
    }
    daemon._on_tetragon_event(event)
    daemon._on_tetragon_event(event)
    time.sleep(0.1)

    assert len(calls) == 1
    assert "CWE-78" in calls[0][1]
