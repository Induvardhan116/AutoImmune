from dataclasses import dataclass
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from rich.console import Console
from rich.panel import Panel

from autoimmune.healer.llm_client import generate_patch
from autoimmune.verifier.sandbox_runner import get_cwe_id, load_manifest, verify_target

console = Console()


@dataclass
class HealOutcome:
    target_name: str
    cwe: str
    healed: bool
    attempts: int
    elapsed_sec: float
    diff_text: str


def apply_diff_in_temp(target_dir: Path, diff_text: str) -> tuple[bool, Path, str]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="autoimmune_"))
    work_dir = tmp_dir / target_dir.name
    shutil.copytree(target_dir, work_dir)

    subprocess.run(["git", "init", "-q"], cwd=work_dir, check=True)
    patch_file = work_dir / "candidate.diff"
    patch_file.write_text(diff_text, encoding="utf-8")

    proc = subprocess.run(
        ["git", "apply", "--recount", "--ignore-whitespace", str(patch_file)],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return False, work_dir, f"git apply failed:\n{proc.stderr}"
    return True, work_dir, ""


def heal_target(target_path: str, max_retries: int = 3, save_patch: bool = True) -> HealOutcome:
    start = time.perf_counter()
    target_dir = Path(target_path).resolve()
    manifest = load_manifest(target_dir) if (target_dir / "target.json").is_file() else {}
    target_name = manifest.get("name", target_dir.name)
    cwe_id = get_cwe_id(manifest)
    rel_src = manifest.get("source_file", "src/app.py")
    language = manifest.get("language", "python" if rel_src.endswith(".py") else "c")
    source_code = (target_dir / rel_src).read_text(encoding="utf-8")

    console.print(Panel.fit(f"[bold red]Target: {target_name} ({cwe_id}) — Reproducing PoV[/]"))
    baseline = verify_target(target_dir, f"autoimmune-{target_dir.name}:vuln")
    if not baseline.compiled:
        console.print(f"[bold red]Baseline build failed:[/]\n{baseline.error_summary}")
        return HealOutcome(target_name, cwe_id, False, 0, time.perf_counter() - start, "")
    if baseline.pov_fixed:
        console.print("[yellow]Target did not trigger exploit on PoV. Check target setup.[/]")
        return HealOutcome(target_name, cwe_id, False, 0, time.perf_counter() - start, "")

    console.print(f"[red]Exploit confirmed ({cwe_id})! Trace captured.[/]")
    feedback = ""

    for attempt in range(1, max_retries + 1):
        console.print(f"[bold cyan]Attempt {attempt}/{max_retries}: Synthesizing minimal patch...[/]")
        diff_text = generate_patch(
            rel_src,
            source_code,
            baseline.exploit_output,
            language,
            feedback,
            target_dir=target_dir,
            cwe_id=cwe_id,
            target_name=target_name,
            target_context=manifest,
        )

        applied, work_dir, apply_err = apply_diff_in_temp(target_dir, diff_text)
        if not applied:
            console.print(f"[yellow]Patch rejected by git apply:[/] {apply_err.strip()}")
            feedback = apply_err
            shutil.rmtree(work_dir.parent, ignore_errors=True)
            continue

        console.print("[cyan]Running Deterministic Proof Gate (build + PoV replay + functional tests)...[/]")
        result = verify_target(work_dir, f"autoimmune-{target_dir.name}:patch-{attempt}")
        shutil.rmtree(work_dir.parent, ignore_errors=True)

        if result.compiled and result.pov_fixed and result.tests_passed:
            elapsed = time.perf_counter() - start
            if save_patch:
                out_patch = target_dir / "verified_patch.diff"
                out_patch.write_text(diff_text, encoding="utf-8")
            console.print(
                Panel.fit(
                    f"[bold green]IMMUNITY ACQUIRED in {elapsed:.1f}s (Attempt {attempt})[/]\n\n{diff_text}",
                    border_style="green",
                )
            )
            return HealOutcome(target_name, cwe_id, True, attempt, elapsed, diff_text)

        console.print(f"[yellow]Proof Gate rejected candidate patch:[/] {result.error_summary[:240]}")
        feedback = result.error_summary

    elapsed = time.perf_counter() - start
    console.print("[bold red]Failed to synthesize a verified patch within retry budget.[/]")
    return HealOutcome(target_name, cwe_id, False, max_retries, elapsed, "")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "targets/c_buffer_overflow"
    heal_target(target)
