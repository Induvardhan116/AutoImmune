from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys

HARDENED_FLAGS = [
    "docker", "run", "--rm", "-i",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--pids-limit=64",
    "--memory=256m",
]


@dataclass
class VerificationResult:
    compiled: bool
    pov_fixed: bool
    tests_passed: bool
    exploit_output: str
    error_summary: str


def load_manifest(target_dir: Path) -> dict:
    manifest_path = target_dir / "target.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def get_cwe_id(manifest: dict) -> str:
    return manifest.get("cwe_id") or manifest.get("cwe") or "UNKNOWN"


def build_pov_payload(manifest: dict) -> str:
    pov = manifest["pov"]
    if "payload" in pov:
        return pov["payload"]
    return pov["char"] * int(pov["count"])


def build_image(target_dir: Path, image_tag: str) -> tuple[bool, str]:
    proc = subprocess.run(
        ["docker", "build", "-t", image_tag, str(target_dir)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc.returncode == 0, proc.stdout + proc.stderr


def run_input(image_tag: str, payload: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*HARDENED_FLAGS, image_tag],
        input=payload + "\n",
        capture_output=True,
        text=True,
        timeout=15,
    )


def _exploit_triggered(res: subprocess.CompletedProcess, check: dict) -> bool:
    if check.get("fail_on_crash_signal", False) and (res.returncode < 0 or res.returncode >= 128):
        return True
    if check.get("fail_on_nonzero_rc", False) and res.returncode != 0:
        return True
    for needle in check.get("stderr_substrings", []):
        if needle in res.stderr:
            return True
    for needle in check.get("stdout_substrings", []):
        if needle in res.stdout:
            return True
    return False


def _verify_python_script_target(target_dir: Path, manifest: dict) -> VerificationResult:
    target_dir = target_dir.resolve()
    source_file = manifest.get("source_file", "src/app.py")
    src_path = target_dir / source_file
    if source_file.endswith(".py") and src_path.is_file():
        comp = subprocess.run(
            [sys.executable, "-m", "py_compile", str(src_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if comp.returncode != 0:
            return VerificationResult(
                compiled=False,
                pov_fixed=False,
                tests_passed=False,
                exploit_output="",
                error_summary=f"Build failed:\n{(comp.stdout + comp.stderr)[-1500:]}",
            )

    pov_res = subprocess.run(
        [sys.executable, str(target_dir / "pov.py")],
        cwd=target_dir,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if pov_res.returncode == 0:
        trace = (
            f"PoV Script: pov.py\n"
            f"Return Code: {pov_res.returncode}\n"
            f"STDOUT:\n{pov_res.stdout[-800:]}\n"
            f"STDERR:\n{pov_res.stderr[-1200:]}"
        )
        return VerificationResult(
            compiled=True,
            pov_fixed=False,
            tests_passed=False,
            exploit_output=trace,
            error_summary=f"PoV exploit still succeeds:\n{trace[-1200:]}",
        )
    if pov_res.returncode != 1:
        trace = (
            f"PoV Script errored (rc={pov_res.returncode}):\n"
            f"STDOUT:\n{pov_res.stdout[-800:]}\n"
            f"STDERR:\n{pov_res.stderr[-1200:]}"
        )
        return VerificationResult(
            compiled=True,
            pov_fixed=False,
            tests_passed=False,
            exploit_output=trace,
            error_summary=f"PoV verification errored:\n{trace[-1200:]}",
        )

    test_res = subprocess.run(
        [sys.executable, str(target_dir / "test_functional.py")],
        cwd=target_dir,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if test_res.returncode != 0:
        return VerificationResult(
            compiled=True,
            pov_fixed=True,
            tests_passed=False,
            exploit_output="",
            error_summary=(
                f"Functional tests failed (rc={test_res.returncode}):\n"
                f"STDOUT:\n{test_res.stdout[-800:]}\n"
                f"STDERR:\n{test_res.stderr[-800:]}"
            ),
        )

    return VerificationResult(True, True, True, "", "")


def verify_target(target_dir: Path, image_tag: str = "") -> VerificationResult:
    target_dir = Path(target_dir).resolve()
    manifest = load_manifest(target_dir) if (target_dir / "target.json").is_file() else {}
    if (target_dir / "pov.py").is_file() and (target_dir / "test_functional.py").is_file():
        return _verify_python_script_target(target_dir, manifest)

    resolved_tag = image_tag or f"autoimmune-{target_dir.name}:verify"
    ok, build_log = build_image(target_dir, resolved_tag)
    if not ok:
        return VerificationResult(False, False, False, "", f"Build failed:\n{build_log[-1500:]}")

    pov_payload = build_pov_payload(manifest)
    pov_res = run_input(resolved_tag, pov_payload)
    if _exploit_triggered(pov_res, manifest["exploit_check"]):
        trace = (
            f"PoV Input: {pov_payload[:120]!r}\n"
            f"Return Code: {pov_res.returncode}\n"
            f"STDOUT:\n{pov_res.stdout[-800:]}\n"
            f"STDERR:\n{pov_res.stderr[-1200:]}"
        )
        return VerificationResult(
            compiled=True,
            pov_fixed=False,
            tests_passed=False,
            exploit_output=trace,
            error_summary=f"PoV exploit still succeeds:\n{trace[-1200:]}",
        )

    for case in manifest["functional_tests"]:
        res = run_input(resolved_tag, case["input"])
        expected_rc = case.get("expected_rc", 0)
        expected_out = case["expected_stdout"]
        if res.returncode != expected_rc or expected_out not in res.stdout:
            return VerificationResult(
                compiled=True,
                pov_fixed=True,
                tests_passed=False,
                exploit_output="",
                error_summary=(
                    f"Functional test failed for {case['input']!r}: "
                    f"rc={res.returncode} (expected {expected_rc}), "
                    f"stdout={res.stdout!r}, stderr={res.stderr!r}"
                ),
            )

    return VerificationResult(True, True, True, "", "")
