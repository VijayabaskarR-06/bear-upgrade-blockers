from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from bear_blockers.models import (
    BlockerBucket,
    BlockingIntermediary,
    BucketStats,
    DependencyEdge,
    DependencyGraph,
    Ecosystem,
    GatekeeperIntermediary,
    IncompleteObservation,
    InterventionStep,
    PackageEnrichment,
    PilotDataset,
    RiskPath,
    RiskSignal,
    RootProjectSummary,
    UpgradeType,
)
from bear_blockers.semver import compare_versions, is_prerelease, satisfies_constraint


def _canonical_repo(repo: str | None) -> str | None:
    if not repo:
        return None
    cleaned = repo.strip().lower().removeprefix("github.com/").strip("/")
    return cleaned or None


def classify_risk_signal(enrichment: PackageEnrichment) -> RiskSignal | None:
    """Classify a dependency into its exact evidence signal, or None if observed healthy."""
    if enrichment.is_vulnerable:
        return "confirmed_osv_exposure"
    if enrichment.is_weak:
        return "scorecard_practice_weakness"
    if enrichment.scorecard is None:
        return "incomplete_observation"
    return None


def _group_advisories_by_alias(enrichment: PackageEnrichment) -> list[list[str]]:
    """Merge fixed_versions across alias-linked OSV records (e.g. GHSA + PYSEC for the same CVE)."""
    advs = enrichment.advisories
    n = len(advs)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    id_to_idx: dict[str, int] = {}
    for idx, adv in enumerate(advs):
        keys = [adv.id, *adv.aliases]
        for k in keys:
            if k in id_to_idx:
                union(idx, id_to_idx[k])
            else:
                id_to_idx[k] = idx

    groups: dict[int, set[str]] = {}
    for idx, adv in enumerate(advs):
        root = find(idx)
        groups.setdefault(root, set()).update(adv.fixed_versions)
    return [sorted(v) for v in groups.values()]


def resolve_target_version(
    enrichment: PackageEnrichment,
) -> tuple[str | None, str, UpgradeType]:
    """Determine the target version, exact reason label, and upgrade type."""
    eco = enrichment.ecosystem
    cur = enrichment.version

    if enrichment.is_vulnerable:
        per_adv_min_fixes: list[str] = []
        for fixed_versions in _group_advisories_by_alias(enrichment):
            candidates = [
                fv
                for fv in fixed_versions
                if compare_versions(eco, fv, cur) > 0
            ]
            if not candidates:
                return None, "no_osv_fixed_version_recorded", "none"
            stable_candidates = [fv for fv in candidates if not is_prerelease(eco, fv)]
            pool = stable_candidates or candidates
            min_fix = pool[0]
            for fv in pool[1:]:
                if compare_versions(eco, fv, min_fix) < 0:
                    min_fix = fv
            per_adv_min_fixes.append(min_fix)

        target = per_adv_min_fixes[0]
        for fv in per_adv_min_fixes[1:]:
            if compare_versions(eco, fv, target) > 0:
                target = fv
        return target, "osv_fixed_version_recorded", "confirmed_security_fix"

    if enrichment.is_weak:
        latest = enrichment.latest_version
        if latest and compare_versions(eco, latest, cur) > 0:
            return latest, "version_lag_upgrade", "version_lag_upgrade"
        return None, "already_at_latest_release", "none"

    return None, "not_at_risk", "none"


def classify_path(
    graph: DependencyGraph,
    path_purls: list[str],
    edge_lookup: dict[tuple[str, str], DependencyEdge],
    enrichments: dict[str, PackageEnrichment],
) -> RiskPath:
    leaf_purl = path_purls[-1]
    leaf_node = graph.nodes[leaf_purl]
    leaf_enr = enrichments[leaf_purl]
    eco = graph.root.ecosystem

    risk_signal = classify_risk_signal(leaf_enr) or "scorecard_practice_weakness"
    risk_reasons: list[str] = []
    if leaf_enr.is_vulnerable:
        risk_reasons.append("osv_advisory")
    if leaf_enr.is_weak:
        risk_reasons.append("low_scorecard")

    target_version, target_reason, upgrade_type = resolve_target_version(leaf_enr)
    leaf_repo = _canonical_repo(leaf_node.github_repo or leaf_enr.github_repo)

    path_constraints: list[str] = []
    for u, v in zip(path_purls, path_purls[1:]):
        edge = edge_lookup.get((u, v))
        path_constraints.append(edge.requirement if edge else "")

    blocking: list[BlockingIntermediary] = []
    bucket: BlockerBucket

    if target_version is None:
        bucket = "upstream_unfixed"
    elif len(path_purls) == 2:
        bucket = "root_actionable"
    else:
        # Intermediate package directly constraining the leaf is path_purls[-2].
        inter_purl = path_purls[-2]
        inter_node = graph.nodes[inter_purl]
        inter_edge = edge_lookup.get((inter_purl, leaf_purl))
        constraint = inter_edge.requirement if inter_edge else ""

        if constraint and not satisfies_constraint(eco, target_version, constraint):
            inter_enr = enrichments.get(inter_purl)
            inter_sc = (
                inter_enr.scorecard.score
                if inter_enr and inter_enr.scorecard is not None
                else None
            )
            inter_repo = _canonical_repo(
                inter_node.github_repo or (inter_enr.github_repo if inter_enr else None)
            )
            is_monorepo = bool(inter_repo and leaf_repo and inter_repo == leaf_repo)
            is_osv_fix = upgrade_type == "confirmed_security_fix"

            blocking.append(
                BlockingIntermediary(
                    purl=inter_purl,
                    name=inter_node.name,
                    version=inter_node.version,
                    target_purl=leaf_purl,
                    target_name=leaf_node.name,
                    constraint=constraint,
                    target_version=target_version,
                    scorecard_score=inter_sc,
                    intermediary_repo=inter_repo,
                    target_repo=leaf_repo,
                    intra_monorepo_pin=is_monorepo,
                    blocks_osv_fix=is_osv_fix,
                )
            )
            bucket = "intermediary_blocked"
        else:
            bucket = "root_actionable"

    path_display = " -> ".join(
        f"{graph.nodes[p].name}@{graph.nodes[p].version}" for p in path_purls
    )

    return RiskPath(
        root_name=graph.root.name,
        root_version=graph.root.version,
        root_purl=graph.root_purl,
        ecosystem=eco,
        path_purls=path_purls,
        path_display=path_display,
        path_constraints=path_constraints,
        depth=len(path_purls) - 1,
        leaf_purl=leaf_purl,
        leaf_name=leaf_node.name,
        leaf_version=leaf_node.version,
        leaf_repo=leaf_repo,
        leaf_scorecard=leaf_enr.scorecard.score if leaf_enr.scorecard else None,
        leaf_advisory_ids=[a.id for a in leaf_enr.advisories],
        risk_signal=risk_signal,
        risk_reasons=risk_reasons,
        target_version=target_version,
        target_reason=target_reason,
        upgrade_type=upgrade_type,
        bucket=bucket,
        intra_monorepo_pin=any(bi.intra_monorepo_pin for bi in blocking),
        blocks_osv_fix=any(bi.blocks_osv_fix for bi in blocking),
        blocking_intermediaries=blocking,
    )


def enumerate_simple_paths(
    graph: DependencyGraph,
    target_purls: set[str],
    max_paths_per_leaf: int = 25,
    max_depth: int = 10,
) -> list[list[str]]:
    """Enumerate deterministic shortest-first simple paths from root to each target leaf."""
    if not target_purls:
        return []

    adj: dict[str, list[str]] = {}
    for edge in graph.edges:
        adj.setdefault(edge.source_purl, []).append(edge.target_purl)
    for src in adj:
        adj[src].sort()

    # Precompute nodes that can reach at least one target to prune dead branches.
    rev_adj: dict[str, list[str]] = {}
    for edge in graph.edges:
        rev_adj.setdefault(edge.target_purl, []).append(edge.source_purl)

    can_reach_target: set[str] = set(target_purls)
    rev_q: deque[str] = deque(target_purls)
    while rev_q:
        cur = rev_q.popleft()
        for prev in rev_adj.get(cur, []):
            if prev not in can_reach_target:
                can_reach_target.add(prev)
                rev_q.append(prev)

    if graph.root_purl not in can_reach_target:
        return []

    paths: list[list[str]] = []
    counts_by_leaf: dict[str, int] = {t: 0 for t in target_purls}
    queue: deque[list[str]] = deque([[graph.root_purl]])

    while queue:
        path = queue.popleft()
        last = path[-1]
        if len(path) - 1 >= max_depth:
            continue

        for nxt in adj.get(last, []):
            if nxt not in can_reach_target or nxt in path:
                continue
            new_path = path + [nxt]
            if nxt in target_purls and counts_by_leaf[nxt] < max_paths_per_leaf:
                paths.append(new_path)
                counts_by_leaf[nxt] += 1
            if any(counts_by_leaf[t] < max_paths_per_leaf for t in target_purls):
                queue.append(new_path)

    return paths


def _pct(count: int, total: int) -> float:
    return round((100.0 * count / total), 1) if total > 0 else 0.0


@dataclass
class _GatekeeperAccumulator:
    ecosystem: Ecosystem
    purl: str
    name: str
    version: str
    github_repo: str | None
    scorecard_score: float | None
    blocked_roots: set[str] = field(default_factory=set)
    blocked_path_count: int = 0
    osv_fix_blocked_paths: int = 0
    version_lag_blocked_paths: int = 0
    all_monorepo: bool = True
    blocked_leaves: set[str] = field(default_factory=set)
    blocking_constraints: set[str] = field(default_factory=set)


def compute_bucket_stats(paths: list[RiskPath]) -> BucketStats:
    total = len(paths)
    ra = sum(1 for p in paths if p.bucket == "root_actionable")
    ib_paths = [p for p in paths if p.bucket == "intermediary_blocked"]
    ib = len(ib_paths)
    ib_osv = sum(1 for p in ib_paths if p.blocks_osv_fix)
    ib_lag = ib - ib_osv
    ib_mono = sum(1 for p in ib_paths if p.intra_monorepo_pin)
    ib_cross = ib - ib_mono
    uu = sum(1 for p in paths if p.bucket == "upstream_unfixed")
    outside = ib + uu
    return BucketStats(
        total_paths=total,
        root_actionable=ra,
        intermediary_blocked=ib,
        intermediary_blocked_osv_fix=ib_osv,
        intermediary_blocked_version_lag=ib_lag,
        intermediary_blocked_cross_repo=ib_cross,
        intermediary_blocked_intra_monorepo=ib_mono,
        upstream_unfixed=uu,
        root_actionable_pct=_pct(ra, total),
        intermediary_blocked_pct=_pct(ib, total),
        upstream_unfixed_pct=_pct(uu, total),
        outside_root_control=outside,
        outside_root_control_pct=_pct(outside, total),
    )


def compute_gatekeepers(
    paths: list[RiskPath],
    cross_repo_only: bool = False,
) -> list[GatekeeperIntermediary]:
    grouped: dict[tuple[Ecosystem, str], _GatekeeperAccumulator] = {}

    for rp in paths:
        if rp.bucket != "intermediary_blocked":
            continue
        root_label = f"{rp.root_name}@{rp.root_version}"
        for bi in rp.blocking_intermediaries:
            if cross_repo_only and bi.intra_monorepo_pin:
                continue
            key = (rp.ecosystem, bi.purl)
            acc = grouped.get(key)
            if acc is None:
                acc = _GatekeeperAccumulator(
                    ecosystem=rp.ecosystem,
                    purl=bi.purl,
                    name=bi.name,
                    version=bi.version,
                    github_repo=bi.intermediary_repo,
                    scorecard_score=bi.scorecard_score,
                )
                grouped[key] = acc
            acc.blocked_roots.add(root_label)
            acc.blocked_path_count += 1
            if bi.blocks_osv_fix:
                acc.osv_fix_blocked_paths += 1
            else:
                acc.version_lag_blocked_paths += 1
            if not bi.intra_monorepo_pin:
                acc.all_monorepo = False
            acc.blocked_leaves.add(bi.target_name)
            tag = "confirmed_security_fix" if bi.blocks_osv_fix else "version_lag_upgrade"
            acc.blocking_constraints.add(
                f"{bi.target_name}: {bi.constraint} (needs {bi.target_version}, {tag})"
            )

    gatekeepers = [
        GatekeeperIntermediary(
            ecosystem=acc.ecosystem,
            purl=acc.purl,
            name=acc.name,
            version=acc.version,
            github_repo=acc.github_repo,
            scorecard_score=acc.scorecard_score,
            blocked_roots=sorted(acc.blocked_roots),
            blocked_root_count=len(acc.blocked_roots),
            blocked_path_count=acc.blocked_path_count,
            osv_fix_blocked_paths=acc.osv_fix_blocked_paths,
            version_lag_blocked_paths=acc.version_lag_blocked_paths,
            intra_monorepo_only=acc.all_monorepo,
            blocked_leaves=sorted(acc.blocked_leaves),
            blocking_constraints=sorted(acc.blocking_constraints),
        )
        for acc in grouped.values()
    ]

    gatekeepers.sort(
        key=lambda g: (
            -g.blocked_root_count,
            -g.osv_fix_blocked_paths,
            -g.blocked_path_count,
            -(g.scorecard_score if g.scorecard_score is not None else -1.0),
            g.purl,
        )
    )
    return gatekeepers


def compute_top_interventions(
    paths: list[RiskPath],
    budget: int = 5,
) -> list[InterventionStep]:
    """Greedy overlap-aware Top-K selection of cross-repo interventions over (root, leaf) risk pairs."""
    all_pairs: set[tuple[str, str]] = {(rp.root_purl, rp.leaf_purl) for rp in paths}
    if not all_pairs or budget <= 0:
        return []

    cand_pairs: dict[str, set[tuple[str, str]]] = {}
    cand_roles: dict[str, set[str]] = {}
    pair_root_label: dict[tuple[str, str], str] = {}

    for rp in paths:
        pair = (rp.root_purl, rp.leaf_purl)
        pair_root_label[pair] = f"{rp.root_name}@{rp.root_version}"
        if rp.bucket == "intermediary_blocked":
            for bi in rp.blocking_intermediaries:
                if not bi.intra_monorepo_pin and bi.intermediary_repo:
                    cand_pairs.setdefault(bi.intermediary_repo, set()).add(pair)
                    cand_roles.setdefault(bi.intermediary_repo, set()).add("Gatekeeper")
        if rp.leaf_repo:
            cand_pairs.setdefault(rp.leaf_repo, set()).add(pair)
            cand_roles.setdefault(rp.leaf_repo, set()).add("Shared Leaf")

    covered: set[tuple[str, str]] = set()
    chosen: set[str] = set()
    steps: list[InterventionStep] = []

    for k in range(1, budget + 1):
        best_repo: str | None = None
        best_new: set[tuple[str, str]] = set()
        best_roots: set[str] = set()

        for repo in sorted(cand_pairs.keys()):
            if repo in chosen:
                continue
            new_cov = cand_pairs[repo] - covered
            if not new_cov:
                continue
            roots_helped = {pair_root_label[p] for p in new_cov}
            if (
                len(new_cov) > len(best_new)
                or (len(new_cov) == len(best_new) and len(roots_helped) > len(best_roots))
            ):
                best_repo = repo
                best_new = new_cov
                best_roots = roots_helped

        if best_repo is None:
            break
        chosen.add(best_repo)
        covered |= best_new
        role_label = " + ".join(sorted(cand_roles[best_repo]))
        steps.append(
            InterventionStep(
                step=k,
                target_repo=best_repo,
                role=role_label,
                new_pairs_covered=len(best_new),
                cumulative_pairs_covered=len(covered),
                total_risk_pairs=len(all_pairs),
                cumulative_coverage_pct=_pct(len(covered), len(all_pairs)),
                distinct_roots_helped=len(best_roots),
                roots_helped=sorted(best_roots),
            )
        )
    return steps


def analyze_pilot(
    graphs: list[DependencyGraph],
    enrichments: dict[str, PackageEnrichment],
    scorecard_threshold: float = 5.0,
) -> PilotDataset:
    all_risk_paths: list[RiskPath] = []
    all_incomplete: list[IncompleteObservation] = []
    root_summaries: list[RootProjectSummary] = []

    for graph in graphs:
        edge_lookup = {(e.source_purl, e.target_purl): e for e in graph.edges}
        osv_purls: set[str] = set()
        weak_purls: set[str] = set()
        incomplete_purls: set[str] = set()

        for purl, node in graph.nodes.items():
            if purl == graph.root_purl or purl not in enrichments:
                continue
            enr = enrichments[purl]
            signal = classify_risk_signal(enr)
            if signal == "confirmed_osv_exposure":
                osv_purls.add(purl)
            elif signal == "scorecard_practice_weakness":
                weak_purls.add(purl)
            elif signal == "incomplete_observation":
                incomplete_purls.add(purl)
                leaf_repo = _canonical_repo(node.github_repo or enr.github_repo)
                all_incomplete.append(
                    IncompleteObservation(
                        root_name=graph.root.name,
                        root_version=graph.root.version,
                        root_purl=graph.root_purl,
                        ecosystem=graph.root.ecosystem,
                        leaf_purl=purl,
                        leaf_name=node.name,
                        leaf_version=node.version,
                        leaf_repo=leaf_repo,
                        reason="missing_scorecard" if leaf_repo else "unmapped_repository",
                    )
                )

        at_risk_purls = osv_purls | weak_purls
        raw_paths = enumerate_simple_paths(graph, at_risk_purls)
        root_paths = [
            classify_path(graph, p, edge_lookup, enrichments)
            for p in raw_paths
        ]
        all_risk_paths.extend(root_paths)

        root_enr = enrichments.get(graph.root_purl)
        root_node = graph.nodes[graph.root_purl]
        root_summaries.append(
            RootProjectSummary(
                name=graph.root.name,
                ecosystem=graph.root.ecosystem,
                version=graph.root.version,
                purl=graph.root_purl,
                github_repo=root_node.github_repo,
                scorecard_score=(
                    root_enr.scorecard.score
                    if root_enr and root_enr.scorecard is not None
                    else None
                ),
                total_runtime_deps=max(0, len(graph.nodes) - 1),
                weak_or_vulnerable_deps=len(at_risk_purls),
                confirmed_osv_deps=len(osv_purls),
                scorecard_weak_deps=len(weak_purls),
                incomplete_observation_deps=len(incomplete_purls),
                stats=compute_bucket_stats(root_paths),
            )
        )

    overall_stats = compute_bucket_stats(all_risk_paths)
    ecosystem_stats = {
        eco: compute_bucket_stats([p for p in all_risk_paths if p.ecosystem == eco])
        for eco in ("npm", "pypi")
    }
    signal_stats = {
        sig: compute_bucket_stats([p for p in all_risk_paths if p.risk_signal == sig])
        for sig in ("confirmed_osv_exposure", "scorecard_practice_weakness")
    }
    gatekeepers = compute_gatekeepers(all_risk_paths, cross_repo_only=False)
    cross_repo_gatekeepers = compute_gatekeepers(all_risk_paths, cross_repo_only=True)
    top_interventions = compute_top_interventions(all_risk_paths, budget=5)

    return PilotDataset(
        generated_at=datetime.now(timezone.utc).isoformat(),
        scorecard_threshold=scorecard_threshold,
        roots=root_summaries,
        overall_stats=overall_stats,
        ecosystem_stats=ecosystem_stats,
        signal_stats=signal_stats,
        incomplete_observations=all_incomplete,
        gatekeepers=gatekeepers,
        cross_repo_gatekeepers=cross_repo_gatekeepers,
        top_interventions=top_interventions,
        risk_paths=all_risk_paths,
        enrichments=enrichments,
    )
