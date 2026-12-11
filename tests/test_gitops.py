from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

from autoimmune import cli
from autoimmune.gitops.pr_manager import (
    build_branch_name,
    build_pr_body,
    build_pr_title,
    publish_verified_patch,
)
from autoimmune.verifier.sandbox_runner import VerificationResult

SAMPLE_DIFF = """--- a/src/app.py
+++ b/src/app.py
@@ -1,3 +1,3 @@
-query = f"SELECT * FROM users WHERE username = '{username}'"
+query = "SELECT * FROM users WHERE username = ?"
"""


def test_branch_naming_and_pr_formatting():
    fixed_branch = build_branch_name("CWE-89", utc_timestamp="20261211153000")
    assert fixed_branch == "autoimmune/fix-cwe-89-20261211153000"

    auto_branch = build_branch_name("CWE-22")
    assert re.match(r"^autoimmune/fix-cwe-22-\d{14}$", auto_branch)

    title = build_pr_title("CWE-89", "User Profile SQLite Service")
    assert title == "fix(security): remediate CWE-89 in User Profile SQLite Service"

    body = build_pr_body("CWE-89", "User Profile SQLite Service", SAMPLE_DIFF, "SQLi leaked admin row")
    assert "CWE-89" in body
    assert "User Profile SQLite Service" in body
    assert "SQLi leaked admin row" in body
    assert "Deterministic Proof Gate" in body
    assert "```diff" in body


def test_publish_verified_patch_dry_run(monkeypatch, tmp_path):
    def _fail_if_called(*args, **kwargs):
        raise AssertionError("subprocess.run should not be called during dry_run=True")

    monkeypatch.setattr("autoimmune.gitops.pr_manager.subprocess.run", _fail_if_called)

    res = publish_verified_patch(
        repo_dir=str(tmp_path),
        cwe_id="CWE-22",
        target_name="Document Retrieval Service",
        diff_text=SAMPLE_DIFF,
        exploit_summary="Path traversal returned SECRET_CANARY_99182",
        dry_run=True,
    )
    assert res["status"] == "dry_run"
    assert res["branch"].startswith("autoimmune/fix-cwe-22-")
    assert res["pr_title"] == "fix(security): remediate CWE-22 in Document Retrieval Service"
    assert "SECRET_CANARY_99182" in res["pr_body"]
    assert res["pr_url"] is None
    assert res["pushed"] is False


def test_publish_verified_patch_mocked_git_and_gh(monkeypatch, tmp_path):
    commands: list[list[str]] = []

    def fake_run(cmd, cwd=None, capture_output=True, text=True):
        commands.append(cmd)
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[:2] == ["gh", "pr"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="https://github.com/org/repo/pull/42\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("autoimmune.gitops.pr_manager.subprocess.run", fake_run)

    res = publish_verified_patch(
        repo_dir=str(tmp_path),
        cwe_id="CWE-89",
        target_name="User Profile SQLite Service",
        diff_text=SAMPLE_DIFF,
        exploit_summary="SQLi leaked admin row",
        dry_run=False,
    )

    assert res["status"] == "pr_created"
    assert res["pushed"] is True
    assert res["pr_url"] == "https://github.com/org/repo/pull/42"
    assert res["branch"].startswith("autoimmune/fix-cwe-89-")
    assert any(c[:3] == ["git", "checkout", "-b"] for c in commands)
    assert any(c[:3] == ["git", "add", "--"] and "src/app.py" in c for c in commands)
    assert any(c[:2] == ["git", "commit"] and "fix(security): remediate CWE-89" in c[3] for c in commands)
    assert any(c[:3] == ["git", "push", "-u"] for c in commands)
    assert any(c[:3] == ["gh", "pr", "create"] for c in commands)
    assert commands[-1] == ["git", "checkout", "main"]


def test_publish_verified_patch_missing_gh_cli_graceful_fallback(monkeypatch, tmp_path):
    commands: list[list[str]] = []

    def fake_run(cmd, cwd=None, capture_output=True, text=True):
        commands.append(cmd)
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[0] == "gh":
            raise FileNotFoundError("gh not found")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("autoimmune.gitops.pr_manager.subprocess.run", fake_run)

    res = publish_verified_patch(
        repo_dir=str(tmp_path),
        cwe_id="CWE-22",
        target_name="Document Retrieval Service",
        diff_text=SAMPLE_DIFF,
        exploit_summary="Traversed ../private/secret.key",
        dry_run=False,
    )

    assert res["status"] == "pushed_no_pr"
    assert res["pushed"] is True
    assert res["pr_url"] is None
    assert res["branch"].startswith("autoimmune/fix-cwe-22-")
    assert res["pr_title"] == "fix(security): remediate CWE-22 in Document Retrieval Service"
    assert "gh CLI is not installed" in res["error"]
    assert commands[-1] == ["git", "checkout", "main"]


def test_publish_verified_patch_dirty_working_tree(monkeypatch, tmp_path):
    def fake_run(cmd, cwd=None, capture_output=True, text=True):
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=" M src/app.py\n", stderr="")
        raise AssertionError(f"Unexpected command on dirty tree: {cmd}")

    monkeypatch.setattr("autoimmune.gitops.pr_manager.subprocess.run", fake_run)

    res = publish_verified_patch(
        repo_dir=str(tmp_path),
        cwe_id="CWE-89",
        target_name="User Profile SQLite Service",
        diff_text=SAMPLE_DIFF,
        exploit_summary="SQLi",
    )

    assert res["status"] == "dirty_working_tree"
    assert res["pushed"] is False
    assert res["pr_url"] is None


def test_cli_create_pr_flag_invokes_publish_verified_patch(monkeypatch, tmp_path):
    captured: dict = {}

    monkeypatch.setattr(
        cli,
        "verify_target",
        lambda d, tag="": (
            VerificationResult(True, False, False, "PoV trace", "still vuln")
            if ":vuln" in tag
            else VerificationResult(True, True, True, "", "")
        ),
    )
    monkeypatch.setattr(cli, "generate_patch", lambda *a, **kw: SAMPLE_DIFF)
    monkeypatch.setattr(cli, "apply_diff_in_temp", lambda t, diff: (True, tmp_path / "work", ""))
    monkeypatch.setattr(cli, "_find_git_root", lambda p: Path(".").resolve())

    def fake_publish(repo_dir, cwe_id, target_name, diff_text, exploit_summary, dry_run=False, target_subpath=None):
        captured.update(
            {
                "repo_dir": repo_dir,
                "cwe_id": cwe_id,
                "target_name": target_name,
                "dry_run": dry_run,
                "target_subpath": target_subpath,
            }
        )
        return {
            "status": "dry_run",
            "branch": "autoimmune/fix-cwe-89-20261211153000",
            "pr_title": "fix(security): remediate CWE-89 in User Profile SQLite Service",
            "pr_body": "...",
            "pr_url": None,
            "pushed": False,
        }

    monkeypatch.setattr(cli, "publish_verified_patch", fake_publish)

    outcome = cli.main(["targets/py_sql_injection", "--create-pr", "--dry-run"])
    assert outcome.healed is True
    assert outcome.pr_result is not None
    assert outcome.pr_result["status"] == "dry_run"
    assert captured["cwe_id"] == "CWE-89"
    assert captured["dry_run"] is True
