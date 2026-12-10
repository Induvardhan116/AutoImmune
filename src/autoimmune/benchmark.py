from pathlib import Path
from statistics import median
from rich.console import Console
from rich.table import Table

from autoimmune.cli import heal_target

console = Console()


def run_benchmark() -> None:
    target_dirs = sorted(p.parent for p in Path("targets").glob("*/target.json"))
    naive_results = []
    gated_results = []

    console.rule("[bold yellow]Baseline 1: Single-Shot Naive LLM (No Proof-Gate Retries)[/]")
    for tdir in target_dirs:
        naive_results.append(heal_target(str(tdir), max_retries=1, save_patch=False))

    console.rule("[bold green]System: AutoImmune (Deterministic Proof Gate + Feedback Loop)[/]")
    for tdir in target_dirs:
        gated_results.append(heal_target(str(tdir), max_retries=3, save_patch=True))

    table = Table(title="AutoImmune Phase 1 Evaluation (Multi-CWE C & Python Suite)")
    table.add_column("Target", style="cyan")
    table.add_column("CWE", style="magenta")
    table.add_column("Naive (1-Shot)", justify="center")
    table.add_column("AutoImmune (Proof-Gated)", justify="center")
    table.add_column("Attempts", justify="center")
    table.add_column("Time-to-Heal", justify="right")

    md_lines = [
        "# AutoImmune Phase 1 Benchmark Results",
        "",
        "| Target | CWE | Naive (1-Shot) | AutoImmune (Proof-Gated) | Attempts | Time-to-Heal |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]

    for n_res, g_res in zip(naive_results, gated_results):
        n_badge = "[green]PASS[/]" if n_res.healed else "[red]FAIL[/]"
        g_badge = "[bold green]VERIFIED[/]" if g_res.healed else "[bold red]FAIL[/]"
        t_str = f"{g_res.elapsed_sec:.1f}s"
        table.add_row(g_res.target_name, g_res.cwe, n_badge, g_badge, str(g_res.attempts), t_str)
        md_lines.append(
            f"| {g_res.target_name} | {g_res.cwe} | {'PASS' if n_res.healed else 'FAIL'} | "
            f"{'VERIFIED' if g_res.healed else 'FAIL'} | {g_res.attempts} | {t_str} |"
        )

    naive_rate = 100.0 * sum(r.healed for r in naive_results) / len(naive_results)
    gated_rate = 100.0 * sum(r.healed for r in gated_results) / len(gated_results)
    healed_times = [r.elapsed_sec for r in gated_results if r.healed]
    med_time = f"{median(healed_times):.1f}s" if healed_times else "N/A"

    console.print("\n", table)
    console.print(
        f"[bold]Verified Heal Rate:[/] Naive = [yellow]{naive_rate:.0f}%[/] vs. "
        f"AutoImmune = [bold green]{gated_rate:.0f}%[/] | Median Time-to-Heal = [cyan]{med_time}[/]"
    )

    md_lines.extend([
        "",
        f"- **Naive Single-Shot Verified Rate:** {naive_rate:.0f}% ({sum(r.healed for r in naive_results)}/{len(naive_results)})",
        f"- **AutoImmune Proof-Gated Verified Rate:** {gated_rate:.0f}% ({sum(r.healed for r in gated_results)}/{len(gated_results)})",
        f"- **Median Time-to-Heal:** {med_time}",
    ])
    Path("BENCHMARK.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_benchmark()
