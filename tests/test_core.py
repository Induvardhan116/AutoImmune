import json
from pathlib import Path
import shutil

from autoimmune.cli import apply_diff_in_temp
from autoimmune.healer.llm_client import _extract_diff
from autoimmune.runtime.tetragon_watcher import TetragonEventWatcher, parse_tetragon_kill_event
from autoimmune.verifier.sandbox_runner import build_pov_payload, load_manifest


def test_extract_diff_strips_fences_and_prose():
    raw = (
        "Here is the fix:\n"
        "```diff\n"
        "--- a/src/parser.c\n"
        "+++ b/src/parser.c\n"
        "@@ -4,2 +4,2 @@\n"
        "-strcpy(path, input);\n"
        "+snprintf(path, sizeof(path), \"%s\", input);\n"
        "```\n"
    )
    extracted = _extract_diff(raw)
    assert extracted.startswith("--- a/src/parser.c\n+++ b/src/parser.c")
    assert "```" not in extracted


def test_manifests_and_pov_builders():
    c_manifest = load_manifest(Path("targets/c_buffer_overflow"))
    assert c_manifest["cwe"] == "CWE-121"
    assert build_pov_payload(c_manifest) == "A" * 256


def test_apply_verified_diff_in_temp():
    target_dir = Path("targets/c_buffer_overflow")
    diff_text = (target_dir / "verified_patch.diff").read_text(encoding="utf-8")
    ok, work_dir, err = apply_diff_in_temp(target_dir, diff_text)
    try:
        assert ok, err
        patched_src = (work_dir / "src/parser.c").read_text(encoding="utf-8")
        assert "snprintf" in patched_src
    finally:
        shutil.rmtree(work_dir.parent, ignore_errors=True)


def test_tetragon_sigkill_event_parser():
    sample_event = json.dumps({
        "process_kprobe": {
            "policy_name": "autoimmune-block-rogue-execve",
            "action": "SIGKILL",
            "process": {"binary": "/usr/bin/expr", "arguments": "31337 + 42"},
        }
    })
    parsed = parse_tetragon_kill_event(sample_event)
    assert parsed is not None
    assert parsed["action"] == "SIGKILL"
    assert parsed["binary"] == "/usr/bin/expr"

    captured = []
    watcher = TetragonEventWatcher(captured.append)
    assert watcher.consume_lines(["invalid", sample_event]) == 1
