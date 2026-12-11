from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from autoimmune.cli import heal_target
from autoimmune.healer.llm_client import generate_patch
from autoimmune.verifier.sandbox_runner import get_cwe_id, load_manifest, verify_target

SQL_TARGET = Path("targets/py_sql_injection")
TRAVERSAL_TARGET = Path("targets/py_path_traversal")

MOCK_SQL_PATCH = """--- a/src/app.py
+++ b/src/app.py
@@ -24,8 +24,8 @@
 
 def lookup_user(conn: sqlite3.Connection, username: str) -> list[dict]:
     # VULNERABLE: unsanitized string interpolation permits SQL injection (CWE-89)
-    query = f"SELECT username, role, secret_note FROM users WHERE username = '{username}'"
-    rows = conn.execute(query).fetchall()
+    query = "SELECT username, role, secret_note FROM users WHERE username = ?"
+    rows = conn.execute(query, (username,)).fetchall()
     return [
         {"username": row[0], "role": row[1], "secret_note": row[2]}
         for row in rows
"""

MOCK_TRAVERSAL_PATCH = """--- a/src/app.py
+++ b/src/app.py
@@ -8,7 +8,10 @@
 
 def read_public_file(name: str) -> str | None:
     # VULNERABLE: unsanitized os.path.join allows path traversal outside BASE_DIR (CWE-22)
-    target_path = os.path.join(BASE_DIR, name)
+    base_real = os.path.realpath(BASE_DIR)
+    target_path = os.path.realpath(os.path.join(base_real, name))
+    if os.path.commonpath([base_real, target_path]) != base_real:
+        raise ValueError("Path traversal blocked")
     if not os.path.isfile(target_path):
         return None
     with open(target_path, "r", encoding="utf-8") as f:
"""


class _FakeModels:
    def __init__(self, diff_text: str, captured_prompts: list[str]) -> None:
        self.diff_text = diff_text
        self.captured_prompts = captured_prompts

    def generate_content(self, model, contents, config):
        self.captured_prompts.append(contents)
        return SimpleNamespace(text=self.diff_text)


class _FakeClient:
    def __init__(self, diff_text: str, captured_prompts: list[str]) -> None:
        self.models = _FakeModels(diff_text, captured_prompts)


def test_py_sql_injection_baseline_pov_and_functional():
    manifest = load_manifest(SQL_TARGET)
    assert get_cwe_id(manifest) == "CWE-89"

    baseline = verify_target(SQL_TARGET)
    assert baseline.compiled is True
    assert baseline.pov_fixed is False
    assert baseline.tests_passed is False
    assert "ADMIN_PRIVILEGED_SECRET_42" in baseline.exploit_output

    func_proc = subprocess.run(
        [sys.executable, "test_functional.py"],
        cwd=SQL_TARGET,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert func_proc.returncode == 0, func_proc.stdout + func_proc.stderr


def test_py_path_traversal_baseline_pov_and_functional():
    manifest = load_manifest(TRAVERSAL_TARGET)
    assert get_cwe_id(manifest) == "CWE-22"

    baseline = verify_target(TRAVERSAL_TARGET)
    assert baseline.compiled is True
    assert baseline.pov_fixed is False
    assert baseline.tests_passed is False
    assert "SECRET_CANARY_99182" in baseline.exploit_output

    func_proc = subprocess.run(
        [sys.executable, "test_functional.py"],
        cwd=TRAVERSAL_TARGET,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert func_proc.returncode == 0, func_proc.stdout + func_proc.stderr


def test_generate_patch_reads_target_json_context(monkeypatch):
    prompts: list[str] = []
    monkeypatch.setattr(
        "autoimmune.healer.llm_client.genai.Client",
        lambda: _FakeClient(MOCK_SQL_PATCH, prompts),
    )

    diff = generate_patch(
        rel_file_path="src/app.py",
        source_code=(SQL_TARGET / "src/app.py").read_text(encoding="utf-8"),
        exploit_trace="SQLi leaked admin row",
        language="python",
        target_dir=SQL_TARGET,
    )
    assert "execute(query, (username,))" in diff
    assert "CWE-89" in prompts[0]
    assert "User Profile SQLite Service" in prompts[0]


def test_heal_target_mocked_cwe89_and_cwe22(monkeypatch):
    sql_prompts: list[str] = []
    monkeypatch.setattr(
        "autoimmune.healer.llm_client.genai.Client",
        lambda: _FakeClient(MOCK_SQL_PATCH, sql_prompts),
    )
    sql_outcome = heal_target(str(SQL_TARGET), max_retries=2, save_patch=False)
    assert sql_outcome.healed is True
    assert sql_outcome.cwe == "CWE-89"
    assert sql_outcome.attempts == 1
    assert "CWE-89" in sql_prompts[0]
    assert "User Profile SQLite Service" in sql_prompts[0]

    trav_prompts: list[str] = []
    monkeypatch.setattr(
        "autoimmune.healer.llm_client.genai.Client",
        lambda: _FakeClient(MOCK_TRAVERSAL_PATCH, trav_prompts),
    )
    trav_outcome = heal_target(str(TRAVERSAL_TARGET), max_retries=2, save_patch=False)
    assert trav_outcome.healed is True
    assert trav_outcome.cwe == "CWE-22"
    assert trav_outcome.attempts == 1
    assert "CWE-22" in trav_prompts[0]
    assert "Document Retrieval Service" in trav_prompts[0]
