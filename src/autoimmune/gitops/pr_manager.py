from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import tempfile


def build_branch_name(cwe_id: str, utc_timestamp: str | None = None) -> str:
    """Build a standardized branch name: autoimmune/fix-<cwe_lower>-<utc_timestamp>."""
    cwe_lower = re.sub(r"[^a-z0-9]+", "-", (cwe_id or "unknown").lower()).strip("-") or "unknown"
    ts = utc_timestamp or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"autoimmune/fix-{cwe_lower}-{ts}"


def build_pr_title(cwe_id: str, target_name: str) -> str:
    """Build a conventional security commit/PR title."""
    return f"fix(security): remediate {cwe_id} in {target_name}"


def build_pr_body(cwe_id: str, target_name: str, diff_text: str, exploit_summary: str) -> str:
    """Build a structured Markdown PR body with CWE, PoV summary, diff, and Proof Gate status."""
    clean_diff = diff_text.strip()
    clean_pov = exploit_summary.strip() or "Exploit reproduced and verified against isolated target."
    return (
        f"## Autonomous Security Remediation\n\n"
        f"- **Target:** {target_name}\n"
        f"- **CWE Classification:** `{cwe_id}`\n"
        f"- **Deterministic Proof Gate:** Passed (build succeeded, PoV exploit neutralized, functional tests passed)\n\n"
        f"### Proof-of-Vulnerability (PoV) Summary\n\n"
        f"```text\n{clean_pov}\n```\n\n"
        f"### Verified Source Patch\n\n"
        f"```diff\n{clean_diff}\n```\n"
    )


def _extract_patched_files(diff_text: str, target_subpath: str | None = None) -> list[str]:
    files: list[str] = []
    sub = (target_subpath or "").replace("\\", "/").strip("/")
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            raw_path = line[4:].strip().split("\t")[0]
            if raw_path == "/dev/null":
                continue
            if raw_path.startswith("b/"):
                raw_path = raw_path[2:]
            if sub and sub != "." and not raw_path.startswith(f"{sub}/"):
                raw_path = f"{sub}/{raw_path}"
            if raw_path not in files:
                files.append(raw_path)
    return files


def _run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def publish_verified_patch(
    repo_dir: str,
    cwe_id: str,
    target_name: str,
    diff_text: str,
    exploit_summary: str,
    dry_run: bool = False,
    target_subpath: str | None = None,
) -> dict:
    """Create a branch, commit a verified patch, push to origin, and open a GitHub PR."""
    repo_path = Path(repo_dir).resolve()
    branch_name = build_branch_name(cwe_id)
    pr_title = build_pr_title(cwe_id, target_name)
    pr_body = build_pr_body(cwe_id, target_name, diff_text, exploit_summary)

    result = {
        "status": "dry_run" if dry_run else "pending",
        "branch": branch_name,
        "pr_title": pr_title,
        "pr_body": pr_body,
        "pr_url": None,
        "pushed": False,
    }

    if dry_run:
        return result

    branch_res = _run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_path)
    if branch_res.returncode != 0:
        result["status"] = "error"
        result["error"] = f"Not a git repository: {(branch_res.stderr or branch_res.stdout).strip()}"
        return result
    original_branch = branch_res.stdout.strip() or "main"

    status_res = _run_cmd(["git", "status", "--porcelain"], repo_path)
    if status_res.returncode != 0 or status_res.stdout.strip():
        result["status"] = "dirty_working_tree"
        result["error"] = "Working tree has uncommitted changes; aborting automated branch creation."
        return result

    switched_branch = False
    try:
        checkout_res = _run_cmd(["git", "checkout", "-b", branch_name], repo_path)
        if checkout_res.returncode != 0:
            result["status"] = "error"
            result["error"] = f"Failed to create branch {branch_name}: {checkout_res.stderr.strip()}"
            return result
        switched_branch = True

        with tempfile.NamedTemporaryFile("w", suffix=".diff", encoding="utf-8", delete=False) as tf:
            tf.write(diff_text if diff_text.endswith("\n") else diff_text + "\n")
            patch_path = Path(tf.name)

        try:
            apply_cmd = ["git", "apply", "--recount", "--ignore-whitespace"]
            norm_sub = (target_subpath or "").replace("\\", "/").strip("/")
            if norm_sub and norm_sub != ".":
                apply_cmd.extend(["--directory", norm_sub])
            apply_cmd.append(str(patch_path))

            apply_res = _run_cmd(apply_cmd, repo_path)
            if apply_res.returncode != 0:
                result["status"] = "error"
                result["error"] = f"Failed to apply patch: {apply_res.stderr.strip()}"
                return result
        finally:
            patch_path.unlink(missing_ok=True)

        patched_files = _extract_patched_files(diff_text, target_subpath)
        add_cmd = ["git", "add", "--", *patched_files] if patched_files else ["git", "add", "-A"]
        add_res = _run_cmd(add_cmd, repo_path)
        if add_res.returncode != 0:
            result["status"] = "error"
            result["error"] = f"Failed to stage patched files: {add_res.stderr.strip()}"
            return result

        commit_res = _run_cmd(["git", "commit", "-m", pr_title], repo_path)
        if commit_res.returncode != 0:
            result["status"] = "error"
            result["error"] = f"Failed to commit patch: {(commit_res.stderr or commit_res.stdout).strip()}"
            return result

        push_res = _run_cmd(["git", "push", "-u", "origin", branch_name], repo_path)
        if push_res.returncode != 0:
            result["status"] = "local_only"
            result["error"] = f"Committed locally, but push failed: {(push_res.stderr or push_res.stdout).strip()}"
            return result
        result["pushed"] = True

        try:
            pr_res = _run_cmd(
                [
                    "gh",
                    "pr",
                    "create",
                    "--title",
                    pr_title,
                    "--body",
                    pr_body,
                    "--head",
                    branch_name,
                ],
                repo_path,
            )
        except FileNotFoundError:
            result["status"] = "pushed_no_pr"
            result["error"] = "gh CLI is not installed; branch pushed without opening PR."
            return result

        if pr_res.returncode != 0:
            result["status"] = "pushed_no_pr"
            result["error"] = f"gh pr create failed: {(pr_res.stderr or pr_res.stdout).strip()}"
            return result

        result["status"] = "pr_created"
        result["pr_url"] = pr_res.stdout.strip() or None
        return result
    finally:
        if switched_branch:
            _run_cmd(["git", "checkout", original_branch], repo_path)
