from __future__ import annotations

import pytest

from bear_blockers.analyze import (
    analyze_pilot,
    classify_path,
    classify_risk_signal,
    compute_top_interventions,
    resolve_target_version,
)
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
    assert rp_osv.target_reason == "no_osv_fixed_version_recorded"
    assert rp_osv.upgrade_type == "none"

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
    assert rp_weak.target_reason == "already_at_latest_release"
    assert rp_weak.upgrade_type == "none"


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


def test_risk_signal_separation_and_incomplete_observation_exclusion() -> None:
    root_p = "pkg:pypi/root-app@1.0.0"
    osv_p = "pkg:pypi/vuln-dep@1.0.0"
    weak_p = "pkg:pypi/weak-dep@1.0.0"
    unmapped_p = "pkg:pypi/unmapped-dep@1.0.0"
    missing_sc_p = "pkg:pypi/missing-sc-dep@1.0.0"

    graph = DependencyGraph(
        root=SampleProject(name="root-app", ecosystem="pypi", version="1.0.0"),
        root_purl=root_p,
        nodes={
            root_p: DependencyNode(ecosystem="pypi", name="root-app", version="1.0.0", purl=root_p, relation="SELF"),
            osv_p: DependencyNode(ecosystem="pypi", name="vuln-dep", version="1.0.0", purl=osv_p, relation="DIRECT", github_repo="org/vuln"),
            weak_p: DependencyNode(ecosystem="pypi", name="weak-dep", version="1.0.0", purl=weak_p, relation="DIRECT", github_repo="org/weak"),
            unmapped_p: DependencyNode(ecosystem="pypi", name="unmapped-dep", version="1.0.0", purl=unmapped_p, relation="DIRECT"),
            missing_sc_p: DependencyNode(ecosystem="pypi", name="missing-sc-dep", version="1.0.0", purl=missing_sc_p, relation="DIRECT", github_repo="org/no-sc"),
        },
        edges=[
            DependencyEdge(source_purl=root_p, target_purl=osv_p, requirement=">=1.0"),
            DependencyEdge(source_purl=root_p, target_purl=weak_p, requirement=">=1.0"),
            DependencyEdge(source_purl=root_p, target_purl=unmapped_p, requirement=">=1.0"),
            DependencyEdge(source_purl=root_p, target_purl=missing_sc_p, requirement=">=1.0"),
        ],
    )
    enrichments = {
        root_p: PackageEnrichment(
            purl=root_p, ecosystem="pypi", name="root-app", version="1.0.0",
            scorecard=ScorecardResult(repo="github.com/org/root-app", score=8.0, date="2026-01-01"),
        ),
        osv_p: PackageEnrichment(
            purl=osv_p, ecosystem="pypi", name="vuln-dep", version="1.0.0", github_repo="org/vuln",
            advisories=[OsvAdvisory(id="GHSA-V1", fixed_versions=["1.2.0"])],
            is_vulnerable=True,
        ),
        weak_p: PackageEnrichment(
            purl=weak_p, ecosystem="pypi", name="weak-dep", version="1.0.0", github_repo="org/weak",
            scorecard=ScorecardResult(repo="github.com/org/weak", score=3.1, date="2026-01-01"),
            latest_version="2.0.0",
            is_weak=True,
        ),
        unmapped_p: PackageEnrichment(
            purl=unmapped_p, ecosystem="pypi", name="unmapped-dep", version="1.0.0",
        ),
        missing_sc_p: PackageEnrichment(
            purl=missing_sc_p, ecosystem="pypi", name="missing-sc-dep", version="1.0.0", github_repo="org/no-sc",
        ),
    }

    assert classify_risk_signal(enrichments[osv_p]) == "confirmed_osv_exposure"
    assert classify_risk_signal(enrichments[weak_p]) == "scorecard_practice_weakness"
    assert classify_risk_signal(enrichments[unmapped_p]) == "incomplete_observation"
    assert classify_risk_signal(enrichments[missing_sc_p]) == "incomplete_observation"

    dataset = analyze_pilot([graph], enrichments)
    # Only the 2 observed risk paths enter the risk denominator; incomplete observations stay separate.
    assert dataset.overall_stats.total_paths == 2
    assert dataset.signal_stats["confirmed_osv_exposure"].total_paths == 1
    assert dataset.signal_stats["scorecard_practice_weakness"].total_paths == 1
    assert len(dataset.incomplete_observations) == 2
    reasons = {o.leaf_name: o.reason for o in dataset.incomplete_observations}
    assert reasons == {"unmapped-dep": "unmapped_repository", "missing-sc-dep": "missing_scorecard"}

    by_leaf = {rp.leaf_name: rp for rp in dataset.risk_paths}
    assert by_leaf["vuln-dep"].upgrade_type == "confirmed_security_fix"
    assert by_leaf["weak-dep"].upgrade_type == "version_lag_upgrade"
    assert by_leaf["weak-dep"].target_reason == "version_lag_upgrade"


def test_greedy_top_k_intervention_overlap_deduplication() -> None:
    # Two roots share leaf-1 (repo/shared-leaf) via gatekeeper-a (repo/gk-a),
    # and root-2 also has leaf-2 (repo/leaf-2) via gatekeeper-a.
    # Picking repo/gk-a first covers all 3 (root, leaf) pairs; repo/shared-leaf must then add 0 new pairs!
    g1 = _make_chain_graph("npm", "root-1", "gk-a", "leaf-1", "1.0.0", "^1.0.0")
    g1.nodes["pkg:npm/gk-a@1.0.0"].github_repo = "org/gk-a"
    g1.nodes["pkg:npm/leaf-1@1.0.0"].github_repo = "org/shared-leaf"

    root2 = "pkg:npm/root-2@1.0.0"
    gka = "pkg:npm/gk-a@1.0.0"
    leaf1 = "pkg:npm/leaf-1@1.0.0"
    leaf2 = "pkg:npm/leaf-2@1.0.0"
    leaf3 = "pkg:npm/leaf-3@1.0.0"
    g2 = DependencyGraph(
        root=SampleProject(name="root-2", ecosystem="npm", version="1.0.0"),
        root_purl=root2,
        nodes={
            root2: DependencyNode(ecosystem="npm", name="root-2", version="1.0.0", purl=root2, relation="SELF"),
            gka: DependencyNode(ecosystem="npm", name="gk-a", version="1.0.0", purl=gka, relation="DIRECT", github_repo="org/gk-a"),
            leaf1: DependencyNode(ecosystem="npm", name="leaf-1", version="1.0.0", purl=leaf1, relation="INDIRECT", github_repo="org/shared-leaf"),
            leaf2: DependencyNode(ecosystem="npm", name="leaf-2", version="1.0.0", purl=leaf2, relation="INDIRECT", github_repo="org/leaf-2"),
            leaf3: DependencyNode(ecosystem="npm", name="leaf-3", version="1.0.0", purl=leaf3, relation="DIRECT", github_repo="org/leaf-3"),
        },
        edges=[
            DependencyEdge(source_purl=root2, target_purl=gka, requirement="^1.0.0"),
            DependencyEdge(source_purl=gka, target_purl=leaf1, requirement="^1.0.0"),
            DependencyEdge(source_purl=gka, target_purl=leaf2, requirement="^1.0.0"),
            DependencyEdge(source_purl=root2, target_purl=leaf3, requirement="^1.0.0"),
        ],
    )

    enrichments = {
        "pkg:npm/root-1@1.0.0": PackageEnrichment(purl="pkg:npm/root-1@1.0.0", ecosystem="npm", name="root-1", version="1.0.0"),
        root2: PackageEnrichment(purl=root2, ecosystem="npm", name="root-2", version="1.0.0"),
        gka: PackageEnrichment(purl=gka, ecosystem="npm", name="gk-a", version="1.0.0", github_repo="org/gk-a"),
        leaf1: PackageEnrichment(
            purl=leaf1, ecosystem="npm", name="leaf-1", version="1.0.0", github_repo="org/shared-leaf",
            scorecard=ScorecardResult(repo="github.com/org/shared-leaf", score=3.0, date="2026-01-01"),
            latest_version="2.0.0", is_weak=True,
        ),
        leaf2: PackageEnrichment(
            purl=leaf2, ecosystem="npm", name="leaf-2", version="1.0.0", github_repo="org/leaf-2",
            scorecard=ScorecardResult(repo="github.com/org/leaf-2", score=3.0, date="2026-01-01"),
            latest_version="2.0.0", is_weak=True,
        ),
        leaf3: PackageEnrichment(
            purl=leaf3, ecosystem="npm", name="leaf-3", version="1.0.0", github_repo="org/leaf-3",
            scorecard=ScorecardResult(repo="github.com/org/leaf-3", score=2.5, date="2026-01-01"),
            latest_version="1.0.0", is_weak=True,
        ),
    }

    dataset = analyze_pilot([g1, g2], enrichments)
    steps = compute_top_interventions(dataset.risk_paths, budget=5)

    # Universe = 4 distinct (root, leaf) pairs: (r1,l1), (r2,l1), (r2,l2), (r2,l3).
    assert len(steps) == 2
    assert steps[0].step == 1
    assert steps[0].target_repo == "org/gk-a"
    assert steps[0].role == "Gatekeeper"
    assert steps[0].new_pairs_covered == 3
    assert steps[0].cumulative_pairs_covered == 3
    assert steps[0].cumulative_coverage_pct == 75.0
    assert steps[0].distinct_roots_helped == 2

    # org/shared-leaf and org/leaf-2 are already 100% covered by org/gk-a, so next pick must be org/leaf-3.
    assert steps[1].step == 2
    assert steps[1].target_repo == "org/leaf-3"
    assert steps[1].role == "Shared Leaf"
    assert steps[1].new_pairs_covered == 1
    assert steps[1].cumulative_pairs_covered == 4
    assert steps[1].cumulative_coverage_pct == 100.0
    assert sum(s.new_pairs_covered for s in steps) == 4


def test_osv_alias_deduplication_merges_fixed_versions() -> None:
    enr = PackageEnrichment(
        purl="pkg:pypi/twisted@22.10.0",
        ecosystem="pypi",
        name="twisted",
        version="22.10.0",
        advisories=[
            OsvAdvisory(id="GHSA-abc", aliases=["CVE-2026-9999", "PYSEC-2026-1"], fixed_versions=["24.7.0"]),
            OsvAdvisory(id="PYSEC-2026-1", aliases=["CVE-2026-9999", "GHSA-abc"], fixed_versions=[]),
        ],
        is_vulnerable=True,
    )
    target, reason, upgrade_type = resolve_target_version(enr)
    assert target == "24.7.0"
    assert reason == "osv_fixed_version_recorded"
    assert upgrade_type == "confirmed_security_fix"



