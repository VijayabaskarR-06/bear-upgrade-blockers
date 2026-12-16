from __future__ import annotations

import csv
import json
from pathlib import Path

import httpx
import respx
from rich.console import Console
from typer.testing import CliRunner

from bear_blockers.analyze import analyze_pilot, enumerate_simple_paths
from bear_blockers.cache import CachedHttpClient, SqliteCache
from bear_blockers.cli import app, load_sample_projects
from bear_blockers.enrich import _extract_fixed_versions, enrich_nodes
from bear_blockers.graph import extract_github_repo
from bear_blockers.guac_export import export_guac_bundle
from bear_blockers.models import (
    DependencyEdge,
    DependencyGraph,
    DependencyNode,
    SampleProject,
)
from bear_blockers.report import (
    print_terminal_summary,
    write_dataset_json,
    write_gatekeepers_csv,
    write_markdown_report,
    write_risk_paths_csv,
)
from bear_blockers.semver import make_purl, satisfies_npm_range


def test_github_repo_extraction_variants() -> None:
    assert extract_github_repo("https://github.com/expressjs/express") == "expressjs/express"
    assert extract_github_repo("git+https://github.com/psf/requests.git") == "psf/requests"
    assert extract_github_repo("ssh://git@github.com/org/repo.git") == "org/repo"
    assert extract_github_repo("github:owner/project") == "owner/project"
    assert extract_github_repo("https://gitlab.com/org/repo") is None
    assert extract_github_repo(None) is None


def test_osv_extract_fixed_versions_ignores_git_commit_shas() -> None:
    vuln = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Twisted"},
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [{"introduced": "0"}, {"fixed": "046a164f89a0f08d3239ecebd750360f8914df33"}],
                    },
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "24.7.0"}],
                    },
                ],
            }
        ]
    }
    assert _extract_fixed_versions(vuln, "pypi", "twisted") == ["24.7.0"]


def test_npm_semver_additional_edge_cases() -> None:
    assert satisfies_npm_range("1.4.2", "1.x") is True
    assert satisfies_npm_range("2.0.0", "1.x") is False
    assert satisfies_npm_range("1.2.9", "1.2.*") is True
    assert satisfies_npm_range("1.3.0", "1.2.*") is False
    assert satisfies_npm_range("1.5.0", ">= 1.0.0 < 2.0.0") is True
    assert satisfies_npm_range("2.0.0", ">= 1.0.0 < 2.0.0") is False
    assert satisfies_npm_range("1.5.0", "npm:alias-pkg@^1.2.0") is True
    assert satisfies_npm_range("2.0.0", "npm:alias-pkg@^1.2.0") is False
    assert satisfies_npm_range("2.0.0-alpha.1", "^1.0.0") is False
    assert make_purl("npm", "@scope/pkg", "1.0.0") == "pkg:npm/%40scope/pkg@1.0.0"
    assert make_purl("pypi", "My_Pkg", "1.0.0") == "pkg:pypi/my-pkg@1.0.0"


def test_cycle_safe_path_enumeration() -> None:
    root_p = "pkg:npm/a@1.0.0"
    b_p = "pkg:npm/b@1.0.0"
    c_p = "pkg:npm/c@1.0.0"
    graph = DependencyGraph(
        root=SampleProject(name="a", ecosystem="npm", version="1.0.0"),
        root_purl=root_p,
        nodes={
            root_p: DependencyNode(ecosystem="npm", name="a", version="1.0.0", purl=root_p, relation="SELF"),
            b_p: DependencyNode(ecosystem="npm", name="b", version="1.0.0", purl=b_p, relation="DIRECT"),
            c_p: DependencyNode(ecosystem="npm", name="c", version="1.0.0", purl=c_p, relation="INDIRECT"),
        },
        edges=[
            DependencyEdge(source_purl=root_p, target_purl=b_p, requirement="^1.0.0"),
            DependencyEdge(source_purl=b_p, target_purl=c_p, requirement="^1.0.0"),
            DependencyEdge(source_purl=c_p, target_purl=b_p, requirement="^1.0.0"),
        ],
    )
    paths = enumerate_simple_paths(graph, {c_p})
    assert paths == [[root_p, b_p, c_p]]


@respx.mock
def test_enrichment_guac_and_reporting_end_to_end(tmp_path: Path) -> None:
    root_p = "pkg:pypi/app@1.0.0"
    mid_p = "pkg:pypi/mid@1.0.0"
    leaf_p = "pkg:pypi/leaf@1.0.0"

    nodes = {
        root_p: DependencyNode(
            ecosystem="pypi", name="app", version="1.0.0", purl=root_p, relation="SELF", github_repo="org/app"
        ),
        mid_p: DependencyNode(
            ecosystem="pypi", name="mid", version="1.0.0", purl=mid_p, relation="DIRECT", github_repo="org/mid"
        ),
        leaf_p: DependencyNode(
            ecosystem="pypi", name="leaf", version="1.0.0", purl=leaf_p, relation="INDIRECT", github_repo="other/leaf"
        ),
    }
    graph = DependencyGraph(
        root=SampleProject(name="app", ecosystem="pypi", version="1.0.0", repo="org/app"),
        root_purl=root_p,
        nodes=nodes,
        edges=[
            DependencyEdge(source_purl=root_p, target_purl=mid_p, requirement=">=1.0.0", source_origin="native_registry"),
            DependencyEdge(source_purl=mid_p, target_purl=leaf_p, requirement=">=1.0,<2.0", source_origin="native_registry"),
        ],
    )

    respx.post("https://api.osv.dev/v1/querybatch").mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {},
                    {"vulns": [{"id": "GHSA-TEST-0001"}]},
                    {},
                ]
            },
        )
    )
    respx.get("https://api.osv.dev/v1/vulns/GHSA-TEST-0001").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "GHSA-TEST-0001",
                "summary": "Test advisory",
                "aliases": ["CVE-2026-0001"],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "leaf"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}],
                    }
                ],
            },
        )
    )
    respx.get("https://api.securityscorecards.dev/projects/github.com/org/app").mock(
        return_value=httpx.Response(200, json={"score": 8.0, "date": "2026-12-01", "checks": [{"name": "Maintained", "score": 10}]})
    )
    respx.get("https://api.securityscorecards.dev/projects/github.com/org/mid").mock(
        return_value=httpx.Response(200, json={"score": 7.2, "date": "2026-12-01", "checks": []})
    )
    respx.get("https://api.securityscorecards.dev/projects/github.com/other/leaf").mock(
        return_value=httpx.Response(200, json={"score": 3.5, "date": "2026-12-01", "checks": []})
    )
    respx.get("https://pypi.org/pypi/leaf/json").mock(
        return_value=httpx.Response(
            200,
            json={
                "info": {"version": "2.2.0a1"},
                "releases": {
                    "1.0.0": [{"yanked": False}],
                    "2.1.0": [{"yanked": False}],
                    "2.1.5": [{"yanked": True}],
                    "2.2.0a1": [{"yanked": False}],
                },
            },
        )
    )

    cache = SqliteCache(tmp_path / "cache.sqlite")
    http = CachedHttpClient(cache=cache, base_delay=0.0, max_retries=1)
    try:
        bundle = enrich_nodes(http, nodes)
    finally:
        http.close()
        cache.close()

    leaf_enr = bundle.enrichments[leaf_p]
    assert leaf_enr.is_vulnerable is True
    assert leaf_enr.is_weak is True
    assert leaf_enr.latest_version == "2.1.0"
    assert leaf_enr.advisories[0].fixed_versions == ["2.1.0"]

    dataset = analyze_pilot([graph], bundle.enrichments)
    assert dataset.overall_stats.intermediary_blocked == 1
    assert dataset.overall_stats.intermediary_blocked_osv_fix == 1
    assert dataset.overall_stats.intermediary_blocked_cross_repo == 1
    assert len(dataset.cross_repo_gatekeepers) == 1
    assert dataset.cross_repo_gatekeepers[0].name == "mid"

    out_dir = tmp_path / "out"
    write_dataset_json(dataset, out_dir / "dataset.json")
    write_risk_paths_csv(dataset, out_dir / "risk_paths.csv")
    write_gatekeepers_csv(dataset, out_dir / "gatekeeper_intermediaries.csv", cross_repo_only=False)
    write_gatekeepers_csv(dataset, out_dir / "cross_repo_gatekeepers.csv", cross_repo_only=True)
    write_markdown_report(dataset, out_dir / "report.md")
    guac_dir = export_guac_bundle([graph], bundle, out_dir=out_dir, repo_guac_dir=tmp_path / "guac")

    assert (out_dir / "dataset.json").exists()
    with (out_dir / "risk_paths.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["bucket"] == "intermediary_blocked"
    assert rows[0]["blocks_osv_fix"] == "true"
    assert rows[0]["intra_monorepo_pin"] == "false"

    md = (out_dir / "report.md").read_text(encoding="utf-8")
    assert "### 4a. All `intermediary_blocked` Gatekeepers" in md
    assert "### 4b. Cross-Repo Gatekeepers Only" in md

    manifest = json.loads((guac_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["sbom_count"] == 1
    assert manifest["osv_count"] == 1
    assert manifest["scorecard_count"] == 3
    assert (tmp_path / "guac" / "blocker_paths.graphql").exists()

    console = Console(record=True, width=120)
    print_terminal_summary(dataset, console=console)
    rendered = console.export_text()
    assert "Top 5 Cross-Repo Gatekeeper Intermediaries" in rendered
    assert "mid@1.0.0" in rendered


def test_curated_sample_yaml_structure() -> None:
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "projects.yaml"
    projects = load_sample_projects(sample_path)
    assert len(projects) == 16
    assert sum(1 for p in projects if p.ecosystem == "npm") == 8
    assert sum(1 for p in projects if p.ecosystem == "pypi") == 8
    assert all(p.version and p.repo for p in projects)


@respx.mock
def test_cli_run_command_end_to_end(tmp_path: Path) -> None:
    sample_yaml = tmp_path / "sample.yaml"
    sample_yaml.write_text(
        "projects:\n  - name: demo\n    ecosystem: npm\n    version: '1.0.0'\n    repo: org/demo\n",
        encoding="utf-8",
    )

    respx.get("https://api.deps.dev/v3/systems/npm/packages/demo/versions/1.0.0:dependencies").mock(
        return_value=httpx.Response(
            200,
            json={
                "nodes": [
                    {"versionKey": {"system": "NPM", "name": "demo", "version": "1.0.0"}, "relation": "SELF"},
                ],
                "edges": [],
            },
        )
    )
    respx.get("https://registry.npmjs.org/demo/1.0.0").mock(
        return_value=httpx.Response(200, json={"dependencies": {}, "repository": {"url": "https://github.com/org/demo"}})
    )
    respx.post("https://api.osv.dev/v1/querybatch").mock(
        return_value=httpx.Response(200, json={"results": [{}]})
    )
    respx.get("https://api.securityscorecards.dev/projects/github.com/org/demo").mock(
        return_value=httpx.Response(200, json={"score": 8.5, "date": "2026-12-01", "checks": []})
    )

    out_dir = tmp_path / "pilot_out"
    cache_db = tmp_path / "cache.sqlite"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["run", "--sample", str(sample_yaml), "--out", str(out_dir), "--cache", str(cache_db)],
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "dataset.json").exists()
    assert (out_dir / "report.md").exists()
    assert (out_dir / "cross_repo_gatekeepers.csv").exists()
    assert (out_dir / "top_interventions.csv").exists()
    assert (out_dir / "guac_bundle" / "manifest.json").exists()
