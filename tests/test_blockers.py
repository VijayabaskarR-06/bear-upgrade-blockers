from __future__ import annotations

import pytest

from bear_blockers.analyze import analyze_pilot, classify_path
from bear_blockers.models import (
    DependencyEdge,
    DependencyGraph,
    DependencyNode,
    OsvAdvisory,
    PackageEnrichment,
    SampleProject,
    ScorecardResult,
)
from bear_blockers.semver import satisfies_constraint, satisfies_npm_range


def _make_chain_graph(
    ecosystem: str,
    root_name: str,
    inter_name: str,
    leaf_name: str,
    leaf_ver: str,
    inter_constraint: str,
) -> DependencyGraph:
    root_purl = f"pkg:{ecosystem}/{root_name}@1.0.0"
    inter_purl = f"pkg:{ecosystem}/{inter_name}@1.0.0"
    leaf_purl = f"pkg:{ecosystem}/{leaf_name}@{leaf_ver}"
    return DependencyGraph(
        root=SampleProject(name=root_name, ecosystem=ecosystem, version="1.0.0"),  # type: ignore[arg-type]
        root_purl=root_purl,
        nodes={
            root_purl: DependencyNode(
                ecosystem=ecosystem, name=root_name, version="1.0.0", purl=root_purl, relation="SELF"  # type: ignore[arg-type]
            ),
            inter_purl: DependencyNode(
                ecosystem=ecosystem, name=inter_name, version="1.0.0", purl=inter_purl, relation="DIRECT"  # type: ignore[arg-type]
            ),
            leaf_purl: DependencyNode(
                ecosystem=ecosystem, name=leaf_name, version=leaf_ver, purl=leaf_purl, relation="INDIRECT"  # type: ignore[arg-type]
            ),
        },
        edges=[
            DependencyEdge(source_purl=root_purl, target_purl=inter_purl, requirement=">=1.0.0"),
            DependencyEdge(
                source_purl=inter_purl,
                target_purl=leaf_purl,
                requirement=inter_constraint,
                source_origin="native_registry",
            ),
        ],
    )


def test_pypi_pep440_blocking_and_actionable() -> None:
    graph = _make_chain_graph("pypi", "root-app", "mid-lib", "leaf-pkg", "1.5.0", ">=1.0,<2.0")
    root_purl = graph.root_purl
    inter_purl = "pkg:pypi/mid-lib@1.0.0"
    leaf_purl = "pkg:pypi/leaf-pkg@1.5.0"
    edge_lookup = {(e.source_purl, e.target_purl): e for e in graph.edges}

    enrich_blocked = {
        leaf_purl: PackageEnrichment(
            purl=leaf_purl,
            ecosystem="pypi",
            name="leaf-pkg",
            version="1.5.0",
            advisories=[OsvAdvisory(id="GHSA-1", fixed_versions=["2.0.1"])],
            is_vulnerable=True,
        ),
        inter_purl: PackageEnrichment(
            purl=inter_purl,
            ecosystem="pypi",
            name="mid-lib",
            version="1.0.0",
            scorecard=ScorecardResult(repo="github.com/org/mid-lib", score=7.8, date="2026-01-01"),
        ),
    }

    rp_blocked = classify_path(graph, [root_purl, inter_purl, leaf_purl], edge_lookup, enrich_blocked)
    assert rp_blocked.bucket == "intermediary_blocked"
    assert rp_blocked.target_version == "2.0.1"
    assert len(rp_blocked.blocking_intermediaries) == 1
    assert rp_blocked.blocking_intermediaries[0].name == "mid-lib"
    assert rp_blocked.blocking_intermediaries[0].constraint == ">=1.0,<2.0"

    enrich_actionable = {
        leaf_purl: PackageEnrichment(
            purl=leaf_purl,
            ecosystem="pypi",
            name="leaf-pkg",
            version="1.5.0",
            advisories=[OsvAdvisory(id="GHSA-2", fixed_versions=["1.9.2"])],
            is_vulnerable=True,
        ),
    }
    rp_actionable = classify_path(graph, [root_purl, inter_purl, leaf_purl], edge_lookup, enrich_actionable)
    assert rp_actionable.bucket == "root_actionable"
    assert rp_actionable.target_version == "1.9.2"
    assert rp_actionable.blocking_intermediaries == []


@pytest.mark.parametrize(
    ("version", "constraint", "expected"),
    [
        ("2.0.0", "^1.2.0", False),
        ("1.5.0", "^1.2.0", True),
        ("1.3.0", "~1.2.0", False),
        ("1.2.9", "~1.2.0", True),
        ("1.2.4", "1.2.3", False),
        ("1.2.3", "1.2.3", True),
        ("0.3.0", "^0.2.3", False),
        ("0.2.9", "^0.2.3", True),
        ("2.1.0", "^1.0.0 || ^2.0.0", True),
        ("3.0.0", "^1.0.0 || ^2.0.0", False),
        ("1.4.0", "1.0.0 - 1.5.0", True),
        ("1.6.0", "1.0.0 - 1.5.0", False),
        ("2.0.0", ">=1.0.0 <2.0.0", False),
        ("1.9.9", ">=1.0.0 <2.0.0", True),
    ],
)
def test_npm_semver_ranges(version: str, constraint: str, expected: bool) -> None:
    assert satisfies_npm_range(version, constraint) is expected
    assert satisfies_constraint("npm", version, constraint) is expected


def test_npm_intermediary_blocking_and_upstream_unfixed() -> None:
    graph = _make_chain_graph("npm", "web-app", "router-mid", "old-leaf", "1.2.3", "1.2.3")
    edge_lookup = {(e.source_purl, e.target_purl): e for e in graph.edges}
    path = [graph.root_purl, "pkg:npm/router-mid@1.0.0", "pkg:npm/old-leaf@1.2.3"]

    # Exact pin 1.2.3 blocks patch fix 1.2.4.
    enr_pinned = {
        "pkg:npm/old-leaf@1.2.3": PackageEnrichment(
            purl="pkg:npm/old-leaf@1.2.3",
            ecosystem="npm",
            name="old-leaf",
            version="1.2.3",
            advisories=[OsvAdvisory(id="GHSA-PIN", fixed_versions=["1.2.4"])],
            is_vulnerable=True,
        )
    }
    rp = classify_path(graph, path, edge_lookup, enr_pinned)
    assert rp.bucket == "intermediary_blocked"
    assert rp.blocking_intermediaries[0].constraint == "1.2.3"

    # No OSV fixed version -> upstream_unfixed.
    enr_unfixed_osv = {
        "pkg:npm/old-leaf@1.2.3": PackageEnrichment(
            purl="pkg:npm/old-leaf@1.2.3",
            ecosystem="npm",
            name="old-leaf",
            version="1.2.3",
            advisories=[OsvAdvisory(id="GHSA-NOFIX", fixed_versions=[])],
            is_vulnerable=True,
        )
    }
    rp_osv = classify_path(graph, path, edge_lookup, enr_unfixed_osv)
    assert rp_osv.bucket == "upstream_unfixed"
    assert rp_osv.target_reason == "no_osv_fix"

    # Weak Scorecard already on latest -> upstream_unfixed.
    enr_weak_latest = {
        "pkg:npm/old-leaf@1.2.3": PackageEnrichment(
            purl="pkg:npm/old-leaf@1.2.3",
            ecosystem="npm",
            name="old-leaf",
            version="1.2.3",
            scorecard=ScorecardResult(repo="github.com/org/old-leaf", score=3.2, date="2026-01-01"),
            latest_version="1.2.3",
            is_weak=True,
        )
    }
    rp_weak = classify_path(graph, path, edge_lookup, enr_weak_latest)
    assert rp_weak.bucket == "upstream_unfixed"
    assert rp_weak.target_reason == "already_latest"


def test_gatekeeper_aggregation_and_fair_reporting_split() -> None:
    g1 = _make_chain_graph("npm", "app-one", "shared-mid", "weak-leaf", "1.0.0", "^1.0.0")
    g2 = _make_chain_graph("npm", "app-two", "shared-mid", "weak-leaf", "1.0.0", "^1.0.0")
    enrichments = {
        "pkg:npm/app-one@1.0.0": PackageEnrichment(purl="pkg:npm/app-one@1.0.0", ecosystem="npm", name="app-one", version="1.0.0"),
        "pkg:npm/app-two@1.0.0": PackageEnrichment(purl="pkg:npm/app-two@1.0.0", ecosystem="npm", name="app-two", version="1.0.0"),
        "pkg:npm/shared-mid@1.0.0": PackageEnrichment(
            purl="pkg:npm/shared-mid@1.0.0",
            ecosystem="npm",
            name="shared-mid",
            version="1.0.0",
            scorecard=ScorecardResult(repo="github.com/org/shared-mid", score=8.1, date="2026-01-01"),
        ),
        "pkg:npm/weak-leaf@1.0.0": PackageEnrichment(
            purl="pkg:npm/weak-leaf@1.0.0",
            ecosystem="npm",
            name="weak-leaf",
            version="1.0.0",
            advisories=[OsvAdvisory(id="GHSA-X", fixed_versions=["2.0.0"])],
            is_vulnerable=True,
        ),
    }

    dataset = analyze_pilot([g1, g2], enrichments)
    assert dataset.overall_stats.total_paths == 2
    assert dataset.overall_stats.intermediary_blocked == 2
    assert dataset.overall_stats.outside_root_control == 2
    assert dataset.overall_stats.outside_root_control_pct == 100.0
    assert len(dataset.gatekeepers) == 1
    assert dataset.gatekeepers[0].name == "shared-mid"
    assert dataset.gatekeepers[0].blocked_root_count == 2
    assert dataset.gatekeepers[0].blocked_path_count == 2


def test_intra_monorepo_pin_and_blocks_osv_fix_tagging() -> None:
    # Monorepo self-pin: @mono/parent and @mono/child share org/monorepo (case-insensitive).
    g_mono = _make_chain_graph("npm", "root-mono", "@mono/parent", "@mono/child", "1.13.2", "1.13.2")
    g_mono.nodes["pkg:npm/@mono/parent@1.0.0"].github_repo = "Org/MonoRepo"
    g_mono.nodes["pkg:npm/@mono/child@1.13.2"].github_repo = "org/monorepo"

    # Cross-repo OSV-fix blocker: ext-mid (org/ext-mid) blocks vuln-leaf (other/vuln-leaf).
    g_osv = _make_chain_graph("pypi", "root-osv", "ext-mid", "vuln-leaf", "1.0.0", "<2.0.0")
    g_osv.nodes["pkg:pypi/ext-mid@1.0.0"].github_repo = "org/ext-mid"
    g_osv.nodes["pkg:pypi/vuln-leaf@1.0.0"].github_repo = "other/vuln-leaf"

    # Cross-repo version-lag blocker: lag-mid (org/lag-mid) blocks weak-leaf (other/weak-leaf).
    g_lag = _make_chain_graph("npm", "root-lag", "lag-mid", "weak-leaf", "1.0.0", "^1.0.0")
    g_lag.nodes["pkg:npm/lag-mid@1.0.0"].github_repo = "org/lag-mid"
    g_lag.nodes["pkg:npm/weak-leaf@1.0.0"].github_repo = "other/weak-leaf"

    enrichments = {
        "pkg:npm/root-mono@1.0.0": PackageEnrichment(purl="pkg:npm/root-mono@1.0.0", ecosystem="npm", name="root-mono", version="1.0.0"),
        "pkg:npm/@mono/parent@1.0.0": PackageEnrichment(
            purl="pkg:npm/@mono/parent@1.0.0", ecosystem="npm", name="@mono/parent", version="1.0.0", github_repo="Org/MonoRepo"
        ),
        "pkg:npm/@mono/child@1.13.2": PackageEnrichment(
            purl="pkg:npm/@mono/child@1.13.2",
            ecosystem="npm",
            name="@mono/child",
            version="1.13.2",
            github_repo="org/monorepo",
            scorecard=ScorecardResult(repo="github.com/org/monorepo", score=2.1, date="2026-01-01"),
            latest_version="1.14.1",
            is_weak=True,
        ),
        "pkg:pypi/root-osv@1.0.0": PackageEnrichment(purl="pkg:pypi/root-osv@1.0.0", ecosystem="pypi", name="root-osv", version="1.0.0"),
        "pkg:pypi/ext-mid@1.0.0": PackageEnrichment(
            purl="pkg:pypi/ext-mid@1.0.0", ecosystem="pypi", name="ext-mid", version="1.0.0", github_repo="org/ext-mid"
        ),
        "pkg:pypi/vuln-leaf@1.0.0": PackageEnrichment(
            purl="pkg:pypi/vuln-leaf@1.0.0",
            ecosystem="pypi",
            name="vuln-leaf",
            version="1.0.0",
            github_repo="other/vuln-leaf",
            advisories=[OsvAdvisory(id="GHSA-OSV-1", fixed_versions=["2.0.1"])],
            is_vulnerable=True,
        ),
        "pkg:npm/root-lag@1.0.0": PackageEnrichment(purl="pkg:npm/root-lag@1.0.0", ecosystem="npm", name="root-lag", version="1.0.0"),
        "pkg:npm/lag-mid@1.0.0": PackageEnrichment(
            purl="pkg:npm/lag-mid@1.0.0", ecosystem="npm", name="lag-mid", version="1.0.0", github_repo="org/lag-mid"
        ),
        "pkg:npm/weak-leaf@1.0.0": PackageEnrichment(
            purl="pkg:npm/weak-leaf@1.0.0",
            ecosystem="npm",
            name="weak-leaf",
            version="1.0.0",
            github_repo="other/weak-leaf",
            scorecard=ScorecardResult(repo="github.com/other/weak-leaf", score=3.4, date="2026-01-01"),
            latest_version="2.0.0",
            is_weak=True,
        ),
    }

    dataset = analyze_pilot([g_mono, g_osv, g_lag], enrichments)
    by_root = {rp.root_name: rp for rp in dataset.risk_paths}

    assert by_root["root-mono"].intra_monorepo_pin is True
    assert by_root["root-mono"].blocks_osv_fix is False
    assert by_root["root-mono"].blocking_intermediaries[0].intra_monorepo_pin is True

    assert by_root["root-osv"].intra_monorepo_pin is False
    assert by_root["root-osv"].blocks_osv_fix is True
    assert by_root["root-osv"].blocking_intermediaries[0].blocks_osv_fix is True

    assert by_root["root-lag"].intra_monorepo_pin is False
    assert by_root["root-lag"].blocks_osv_fix is False

    assert dataset.overall_stats.intermediary_blocked == 3
    assert dataset.overall_stats.intermediary_blocked_intra_monorepo == 1
    assert dataset.overall_stats.intermediary_blocked_cross_repo == 2
    assert dataset.overall_stats.intermediary_blocked_osv_fix == 1
    assert dataset.overall_stats.intermediary_blocked_version_lag == 2

    # All gatekeepers includes @mono/parent; cross_repo_gatekeepers excludes it.
    assert len(dataset.gatekeepers) == 3
    assert len(dataset.cross_repo_gatekeepers) == 2
    assert all(gk.name != "@mono/parent" for gk in dataset.cross_repo_gatekeepers)
    # OSV-fix blocker ranks ahead of version-lag blocker at equal root count.
    assert dataset.cross_repo_gatekeepers[0].name == "ext-mid"
    assert dataset.cross_repo_gatekeepers[0].osv_fix_blocked_paths == 1
    assert dataset.cross_repo_gatekeepers[1].name == "lag-mid"
    assert dataset.cross_repo_gatekeepers[1].version_lag_blocked_paths == 1

