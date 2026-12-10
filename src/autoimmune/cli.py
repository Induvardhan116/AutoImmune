import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from rich.console import Console
from rich.panel import Panel

from autoimmune.healer.llm_client import generate_patch
from autoimmune.verifier.sandbox_runner import verify_target

console = Console()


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


def run_phase1(target_path: str = "targets/c_buffer_overflow", max_retries: int = 3) -> None:
    start = time.perf_counter()
    target_dir = Path(target_path).resolve()
    rel_src = "src/parser.c"
    source_code = (target_dir / rel_src).read_text(encoding="utf-8")

    console.print(Panel.fit("[bold red]Stage 1: Reproducing Exploit (PoV) in Isolated Sandbox[/]"))
    baseline = verify_target(target_dir, "autoimmune-target:vulnerable")
    if not baseline.compiled:
        console.print(f"[bold red]Baseline build failed:[/]\n{baseline.error_summary}")
        return
    if baseline.pov_fixed:
        console.print("[yellow]Target did not crash on PoV. Check target setup.[/]")
        return

    console.print("[red]Exploit confirmed! AddressSanitizer stack-buffer-overflow captured.[/]")
    feedback = ""

    for attempt in range(1, max_retries + 1):
        console.print(f"\n[bold cyan]Attempt {attempt}/{max_retries}: Synthesizing minimal patch...[/]")
        diff_text = generate_patch(rel_src, source_code, baseline.crash_output, feedback)

        applied, work_dir, apply_err = apply_diff_in_temp(target_dir, diff_text)
        if not applied:
            console.print(f"[yellow]Patch rejected by git apply:[/] {apply_err}")
            feedback = apply_err
            shutil.rmtree(work_dir.parent, ignore_errors=True)
            continue

        console.print("[cyan]Running Deterministic Proof Gate (compile + PoV replay + functional tests)...[/]")
        result = verify_target(work_dir, f"autoimmune-target:patched-{attempt}")
        shutil.rmtree(work_dir.parent, ignore_errors=True)

        if result.compiled and result.pov_fixed and result.tests_passed:
            elapsed = time.perf_counter() - start
            out_patch = target_dir / "verified_patch.diff"
            out_patch.write_text(diff_text, encoding="utf-8")
            console.print(
                Panel.fit(
                    f"[bold green]IMMUNITY ACQUIRED in {elapsed:.1f}s (Attempt {attempt})[/]\n"
                    f"Saved verified patch -> {out_patch}\n\n{diff_text}",
                    border_style="green",
                )
            )
            return

        console.print(f"[yellow]Proof Gate rejected candidate patch:[/] {result.error_summary[:300]}")
        feedback = result.error_summary

    console.print("[bold red]Failed to synthesize a verified patch within retry budget.[/]")


if __name__ == "__main__":
    run_phase1()