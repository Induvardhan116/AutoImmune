from dataclasses import dataclass
from pathlib import Path
import subprocess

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
    crash_output: str
    error_summary: str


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


def verify_target(target_dir: Path, image_tag: str) -> VerificationResult:
    ok, build_log = build_image(target_dir, image_tag)
    if not ok:
        return VerificationResult(False, False, False, "", f"Build failed:\n{build_log[-1500:]}")

    pov_res = run_input(image_tag, "A" * 256)
    asan_hit = "AddressSanitizer" in pov_res.stderr or pov_res.returncode != 0
    if asan_hit:
        return VerificationResult(
            compiled=True,
            pov_fixed=False,
            tests_passed=False,
            crash_output=pov_res.stderr,
            error_summary=f"PoV still triggers failure (rc={pov_res.returncode}):\n{pov_res.stderr[-1200:]}",
        )

    functional_cases = [
        ("GET /api/health", "PARSED_PATH: GET /api/health"),
        ("/users/42/profile", "PARSED_PATH: /users/42/profile"),
    ]
    for sample_in, expected_out in functional_cases:
        res = run_input(image_tag, sample_in)
        if res.returncode != 0 or expected_out not in res.stdout:
            return VerificationResult(
                compiled=True,
                pov_fixed=True,
                tests_passed=False,
                crash_output="",
                error_summary=(
                    f"Functional test failed for '{sample_in}': "
                    f"rc={res.returncode}, stdout={res.stdout!r}, stderr={res.stderr!r}"
                ),
            )

    return VerificationResult(True, True, True, "", "")