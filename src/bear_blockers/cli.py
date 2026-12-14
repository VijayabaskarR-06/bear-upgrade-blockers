from __future__ import annotations

import sys
from pathlib import Path

import httpx
import typer
import yaml
from rich.console import Console
from rich.table import Table

from bear_blockers.analyze import analyze_pilot
from bear_blockers.cache import CachedHttpClient, SqliteCache
from bear_blockers.enrich import enrich_nodes
from bear_blockers.graph import collect_dependency_graph
from bear_blockers.guac_export import export_guac_bundle
from bear_blockers.models import DependencyGraph, DependencyNode, SampleProject
from bear_blockers.report import (
    print_terminal_summary,
    write_dataset_json,
    write_gatekeepers_csv,
    write_markdown_report,
    write_risk_paths_csv,
    write_top_interventions_csv,
)

app = typer.Typer(
    name="bear-blockers",
    help="OpenSSF BEAR research pilot: measure who controls the fix along inherited dependency risk paths.",
    no_args_is_help=True,
)
console = Console()


def load_sample_projects(sample_path: Path) -> list[SampleProject]:
    raw = yaml.safe_load(sample_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "projects" in raw:
        items = raw["projects"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"Expected a 'projects' list in {sample_path}")
    return [SampleProject.model_validate(item) for item in items]


@app.command()
def doctor() -> None:
    """Verify Python version and live reachability of all upstream APIs."""
    py_ok = sys.version_info >= (3, 11)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    checks: list[tuple[str, str, str, dict | None]] = [
        ("deps.dev API", "GET", "https://api.deps.dev/v3/systems/npm/packages/express/versions/4.21.2", None),
        (
            "OSV API",
            "POST",
            "https://api.osv.dev/v1/querybatch",
            {"queries": [{"package": {"purl": "pkg:npm/express@4.21.2"}}]},
        ),
        (
            "OpenSSF Scorecard API",
            "GET",
            "https://api.securityscorecards.dev/projects/github.com/expressjs/express",
            None,
        ),
        ("npm Registry", "GET", "https://registry.npmjs.org/express/4.21.2", None),
        ("PyPI JSON API", "GET", "https://pypi.org/pypi/requests/2.32.3/json", None),
    ]

    table = Table(title="bear-blockers doctor", show_lines=True)
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")

    all_ok = py_ok
    table.add_row(
        "Python >= 3.11",
        "[green]OK[/green]" if py_ok else "[red]FAIL[/red]",
        py_ver,
    )

    with httpx.Client(
        timeout=15.0,
        follow_redirects=True,
        headers={"User-Agent": "bear-upgrade-blockers/0.1.0 (doctor)"},
    ) as client:
        for label, method, url, payload in checks:
            try:
                if method == "GET":
                    resp = client.get(url)
                else:
                    resp = client.post(url, json=payload)
                ok = resp.status_code == 200
                all_ok = all_ok and ok
                table.add_row(
                    label,
                    "[green]OK[/green]" if ok else f"[red]HTTP {resp.status_code}[/red]",
                    url,
                )
            except Exception as exc:
                all_ok = False
                table.add_row(label, "[red]ERROR[/red]", f"{type(exc).__name__}: {exc}")

    console.print(table)
    if not all_ok:
        raise typer.Exit(code=1)


@app.command()
def run(
    sample: Path = typer.Option(
        Path("samples/projects.yaml"),
        "--sample",
        "-s",
        help="Path to YAML sample file containing pinned root projects.",
    ),
    out: Path = typer.Option(
        Path("outputs/pilot_run"),
        "--out",
        "-o",
        help="Output directory for dataset, CSVs, report, and GUAC bundle.",
    ),
    cache_path: Path = typer.Option(
        Path(".cache/bear_blockers.sqlite"),
        "--cache",
        help="Path to SQLite HTTP cache.",
    ),
    threshold: float = typer.Option(
        5.0,
        "--threshold",
        help="Scorecard score threshold below which a dependency is classified as weak.",
    ),
) -> None:
    """Run the end-to-end inherited upgrade blocker pipeline."""
    projects = load_sample_projects(sample)
    console.print(f"[bold]Loaded {len(projects)} pinned root projects from {sample}[/bold]")

    cache = SqliteCache(cache_path)
    http = CachedHttpClient(cache=cache)
    try:
        graphs: list[DependencyGraph] = []
        all_nodes: dict[str, DependencyNode] = {}

        for idx, proj in enumerate(projects, start=1):
            console.print(
                f"  [{idx}/{len(projects)}] Collecting runtime graph: "
                f"[cyan]{proj.ecosystem}:{proj.name}@{proj.version}[/cyan]"
            )
            graph = collect_dependency_graph(http, proj)
            graphs.append(graph)
            for purl, node in graph.nodes.items():
                if purl not in all_nodes or (node.github_repo and not all_nodes[purl].github_repo):
                    all_nodes[purl] = node

        console.print(
            f"[bold]Enriching {len(all_nodes)} unique runtime packages "
            "(OSV + Scorecard + Latest Version)...[/bold]"
        )
        enrichment_bundle = enrich_nodes(http, all_nodes, scorecard_threshold=threshold)

        console.print("[bold]Classifying inherited risk paths & gatekeeper intermediaries...[/bold]")
        dataset = analyze_pilot(
            graphs,
            enrichment_bundle.enrichments,
            scorecard_threshold=threshold,
        )

        out.mkdir(parents=True, exist_ok=True)
        write_dataset_json(dataset, out / "dataset.json")
        write_risk_paths_csv(dataset, out / "risk_paths.csv")
        write_gatekeepers_csv(dataset, out / "gatekeeper_intermediaries.csv", cross_repo_only=False)
        write_gatekeepers_csv(dataset, out / "cross_repo_gatekeepers.csv", cross_repo_only=True)
        write_top_interventions_csv(dataset, out / "top_interventions.csv")
        write_markdown_report(dataset, out / "report.md")
        export_guac_bundle(
            graphs,
            enrichment_bundle,
            out_dir=out,
            repo_guac_dir=Path("guac"),
        )

        console.print(f"[green]Outputs written to {out}[/green]")
        print_terminal_summary(dataset, console=console)
    finally:
        http.close()
        cache.close()


if __name__ == "__main__":
    app()
