from __future__ import annotations

import csv
from pathlib import Path

from rich.console import Console
from rich.table import Table

from bear_blockers.models import PilotDataset


def write_dataset_json(dataset: PilotDataset, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(dataset.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return output_path


def write_risk_paths_csv(dataset: PilotDataset, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ecosystem",
        "root_name",
        "root_version",
        "depth",
        "path_display",
        "leaf_name",
        "leaf_version",
        "leaf_purl",
        "leaf_repo",
        "leaf_scorecard",
        "leaf_advisory_ids",
        "risk_signal",
        "risk_reasons",
        "target_version",
        "target_reason",
        "upgrade_type",
        "bucket",
        "intra_monorepo_pin",
        "blocks_osv_fix",
        "blocking_intermediaries",
        "blocking_constraints",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for rp in dataset.risk_paths:
            writer.writerow(
                {
                    "ecosystem": rp.ecosystem,
                    "root_name": rp.root_name,
                    "root_version": rp.root_version,
                    "depth": rp.depth,
                    "path_display": rp.path_display,
                    "leaf_name": rp.leaf_name,
                    "leaf_version": rp.leaf_version,
                    "leaf_purl": rp.leaf_purl,
                    "leaf_repo": rp.leaf_repo or "",
                    "leaf_scorecard": "" if rp.leaf_scorecard is None else f"{rp.leaf_scorecard:.1f}",
                    "leaf_advisory_ids": "; ".join(rp.leaf_advisory_ids),
                    "risk_signal": rp.risk_signal,
                    "risk_reasons": "; ".join(rp.risk_reasons),
                    "target_version": rp.target_version or "",
                    "target_reason": rp.target_reason,
                    "upgrade_type": rp.upgrade_type,
                    "bucket": rp.bucket,
                    "intra_monorepo_pin": str(rp.intra_monorepo_pin).lower(),
                    "blocks_osv_fix": str(rp.blocks_osv_fix).lower(),
                    "blocking_intermediaries": "; ".join(
                        f"{bi.name}@{bi.version}" for bi in rp.blocking_intermediaries
                    ),
                    "blocking_constraints": "; ".join(
                        f"{bi.target_name}: {bi.constraint} (needs {bi.target_version})"
                        for bi in rp.blocking_intermediaries
                    ),
                }
            )
    return output_path


def write_gatekeepers_csv(
    dataset: PilotDataset,
    output_path: Path,
    cross_repo_only: bool = False,
) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ecosystem",
        "name",
        "version",
        "purl",
        "github_repo",
        "scorecard_score",
        "intra_monorepo_only",
        "blocked_root_count",
        "blocked_path_count",
        "osv_fix_blocked_paths",
        "version_lag_blocked_paths",
        "blocked_roots",
        "blocked_leaves",
        "blocking_constraints",
    ]
    rows = dataset.cross_repo_gatekeepers if cross_repo_only else dataset.gatekeepers
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for gk in rows:
            writer.writerow(
                {
                    "ecosystem": gk.ecosystem,
                    "name": gk.name,
                    "version": gk.version,
                    "purl": gk.purl,
                    "github_repo": gk.github_repo or "",
                    "scorecard_score": "" if gk.scorecard_score is None else f"{gk.scorecard_score:.1f}",
                    "intra_monorepo_only": str(gk.intra_monorepo_only).lower(),
                    "blocked_root_count": gk.blocked_root_count,
                    "blocked_path_count": gk.blocked_path_count,
                    "osv_fix_blocked_paths": gk.osv_fix_blocked_paths,
                    "version_lag_blocked_paths": gk.version_lag_blocked_paths,
                    "blocked_roots": "; ".join(gk.blocked_roots),
                    "blocked_leaves": "; ".join(gk.blocked_leaves),
                    "blocking_constraints": "; ".join(gk.blocking_constraints),
                }
            )
    return output_path


def write_top_interventions_csv(dataset: PilotDataset, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "step",
        "target_repo",
        "role",
        "new_pairs_covered",
        "cumulative_pairs_covered",
        "total_risk_pairs",
        "cumulative_coverage_pct",
        "distinct_roots_helped",
        "roots_helped",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for step in dataset.top_interventions:
            writer.writerow(
                {
                    "step": step.step,
                    "target_repo": step.target_repo,
                    "role": step.role,
                    "new_pairs_covered": step.new_pairs_covered,
                    "cumulative_pairs_covered": step.cumulative_pairs_covered,
                    "total_risk_pairs": step.total_risk_pairs,
                    "cumulative_coverage_pct": f"{step.cumulative_coverage_pct:.1f}",
                    "distinct_roots_helped": step.distinct_roots_helped,
                    "roots_helped": "; ".join(step.roots_helped),
                }
            )
    return output_path


def write_markdown_report(dataset: PilotDataset, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ov = dataset.overall_stats
    osv_st = dataset.signal_stats.get("confirmed_osv_exposure")
    sc_st = dataset.signal_stats.get("scorecard_practice_weakness")

    incomplete_total = len(dataset.incomplete_observations)
    incomplete_unmapped = sum(
        1 for obs in dataset.incomplete_observations if obs.reason == "unmapped_repository"
    )
    incomplete_missing_sc = sum(
        1 for obs in dataset.incomplete_observations if obs.reason == "missing_scorecard"
    )
    unique_incomplete_purls = len({obs.leaf_purl for obs in dataset.incomplete_observations})

    lines: list[str] = [
        "# OpenSSF BEAR Pilot Report (v2): Inherited Upgrade Blockers & Signal Separation",
        "",
        f"Generated: `{dataset.generated_at}`  ",
        f"Scorecard Practice-Weakness Threshold: `< {dataset.scorecard_threshold:.1f}`  ",
        f"Roots Analyzed: `{len(dataset.roots)}` ({sum(1 for r in dataset.roots if r.ecosystem == 'npm')} npm, {sum(1 for r in dataset.roots if r.ecosystem == 'pypi')} PyPI) — **production runtime dependencies only**.",
        "",
        "## 1. Executive Summary & Evidence-Type Separation",
        "",
        f"- **Observed risk paths analyzed (`confirmed_osv_exposure` + `scorecard_practice_weakness`):** `{ov.total_paths}`",
        f"  - **`confirmed_osv_exposure`** (active OSV advisory on resolved version): `{osv_st.total_paths if osv_st else 0}` paths",
        f"  - **`scorecard_practice_weakness`** (0 OSV advisories, Scorecard `< {dataset.scorecard_threshold:.1f}`): `{sc_st.total_paths if sc_st else 0}` paths",
        f"- **`incomplete_observation` (excluded from risk percentages):** `{incomplete_total}` root-to-dependency pairs across `{unique_incomplete_purls}` unique packages (`{incomplete_unmapped}` unmapped repository URL, `{incomplete_missing_sc}` missing Scorecard result).",
        f"- **`root_actionable`:** `{ov.root_actionable}` / `{ov.total_paths}` (`{ov.root_actionable_pct:.1f}%`) — a newer/fixed version exists upstream and no intermediate constraint blocks upgrading.",
        f"- **`intermediary_blocked`:** `{ov.intermediary_blocked}` / `{ov.total_paths}` (`{ov.intermediary_blocked_pct:.1f}%`) — a newer/fixed release exists upstream, but an intermediate dependency constraint blocks the upgrade.",
        f"  - By blocker scope: `{ov.intermediary_blocked_cross_repo}` cross-repo vs. `{ov.intermediary_blocked_intra_monorepo}` intra-monorepo pin (`intra_monorepo_pin == true`).",
        f"  - By upgrade evidence: `{ov.intermediary_blocked_osv_fix}` confirmed security fix (`blocks_osv_fix == true`) vs. `{ov.intermediary_blocked_version_lag}` `version_lag_upgrade` on a low-Scorecard repo (`blocks_osv_fix == false`).",
        f"- **`upstream_no_newer_fix`:** `{ov.upstream_unfixed}` / `{ov.total_paths}` (`{ov.upstream_unfixed_pct:.1f}%`) — either `no_osv_fixed_version_recorded` in OSV or `already_at_latest_release` on npm/PyPI.",
        f"- **Outside Direct Root Control (`intermediary_blocked` + `upstream_no_newer_fix`):** `{ov.outside_root_control}` / `{ov.total_paths}` (`{ov.outside_root_control_pct:.1f}%`).",
        "",
        "## 2a. Classification Breakdown by Risk Signal Type",
        "",
        "| Risk Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for sig_key, sig_label in (
        ("confirmed_osv_exposure", "`confirmed_osv_exposure`"),
        ("scorecard_practice_weakness", "`scorecard_practice_weakness`"),
    ):
        st = dataset.signal_stats.get(sig_key)
        if st is None:
            continue
        lines.append(
            f"| {sig_label} | {st.total_paths} "
            f"| {st.root_actionable} ({st.root_actionable_pct:.1f}%) "
            f"| {st.intermediary_blocked} ({st.intermediary_blocked_pct:.1f}%) ({st.intermediary_blocked_cross_repo} / {st.intermediary_blocked_intra_monorepo}) "
            f"| {st.intermediary_blocked_osv_fix} / {st.intermediary_blocked_version_lag} "
            f"| {st.upstream_unfixed} ({st.upstream_unfixed_pct:.1f}%) "
            f"| {st.outside_root_control} ({st.outside_root_control_pct:.1f}%) |"
        )

    lines.extend(
        [
            "",
            "## 2b. Classification Breakdown by Ecosystem",
            "",
            "| Scope | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
            f"| **Overall** | {ov.total_paths} | {ov.root_actionable} ({ov.root_actionable_pct:.1f}%) | {ov.intermediary_blocked} ({ov.intermediary_blocked_pct:.1f}%) ({ov.intermediary_blocked_cross_repo} / {ov.intermediary_blocked_intra_monorepo}) | {ov.intermediary_blocked_osv_fix} / {ov.intermediary_blocked_version_lag} | {ov.upstream_unfixed} ({ov.upstream_unfixed_pct:.1f}%) | {ov.outside_root_control} ({ov.outside_root_control_pct:.1f}%) |",
        ]
    )

    for eco in ("npm", "pypi"):
        st = dataset.ecosystem_stats.get(eco)
        if st is None:
            continue
        lines.append(
            f"| `{eco}` | {st.total_paths} | {st.root_actionable} ({st.root_actionable_pct:.1f}%) "
            f"| {st.intermediary_blocked} ({st.intermediary_blocked_pct:.1f}%) ({st.intermediary_blocked_cross_repo} / {st.intermediary_blocked_intra_monorepo}) "
            f"| {st.intermediary_blocked_osv_fix} / {st.intermediary_blocked_version_lag} "
            f"| {st.upstream_unfixed} ({st.upstream_unfixed_pct:.1f}%) "
            f"| {st.outside_root_control} ({st.outside_root_control_pct:.1f}%) |"
        )

    lines.extend(
        [
            "",
            "## 3. Root Project Summary",
            "",
            "| Ecosystem | Root Project | Scorecard | Runtime Deps | OSV Deps | Scorecard <5.0 Deps | Incomplete Obs. | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_no_newer_fix` |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in dataset.roots:
        sc_str = f"{r.scorecard_score:.1f}" if r.scorecard_score is not None else "N/A"
        lines.append(
            f"| `{r.ecosystem}` | `{r.name}@{r.version}` | {sc_str} | {r.total_runtime_deps} "
            f"| {r.confirmed_osv_deps} | {r.scorecard_weak_deps} | {r.incomplete_observation_deps} "
            f"| {r.stats.total_paths} | {r.stats.root_actionable} | {r.stats.intermediary_blocked} | {r.stats.upstream_unfixed} |"
        )

    lines.extend(
        [
            "",
            "## 4. Gatekeeper Intermediaries",
            "",
            "### 4a. All `intermediary_blocked` Gatekeepers (Including Intra-Monorepo Pins)",
            "",
        ]
    )
    if dataset.gatekeepers:
        lines.extend(
            [
                "| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |",
                "| ---: | --- | --- | ---: | --- | ---: | ---: | --- |",
            ]
        )
        for idx, gk in enumerate(dataset.gatekeepers[:15], start=1):
            sc_str = f"{gk.scorecard_score:.1f}" if gk.scorecard_score is not None else "N/A"
            scope_str = "monorepo-pin" if gk.intra_monorepo_only else "cross-repo"
            constraints_str = "; ".join(gk.blocking_constraints[:3])
            if len(gk.blocking_constraints) > 3:
                constraints_str += f" (+{len(gk.blocking_constraints) - 3} more)"
            lines.append(
                f"| {idx} | `{gk.ecosystem}` | `{gk.name}@{gk.version}` | {sc_str} | `{scope_str}` "
                f"| {gk.blocked_root_count} | {gk.blocked_path_count} ({gk.osv_fix_blocked_paths} / {gk.version_lag_blocked_paths}) | `{constraints_str}` |"
            )
    else:
        lines.append("No intermediary-blocked paths were observed in this sample.")

    lines.extend(
        [
            "",
            "### 4b. Cross-Repo Gatekeepers Only (`intra_monorepo_pin == false`)",
            "",
        ]
    )
    if dataset.cross_repo_gatekeepers:
        lines.extend(
            [
                "| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |",
                "| ---: | --- | --- | ---: | ---: | ---: | --- |",
            ]
        )
        for idx, gk in enumerate(dataset.cross_repo_gatekeepers[:15], start=1):
            sc_str = f"{gk.scorecard_score:.1f}" if gk.scorecard_score is not None else "N/A"
            constraints_str = "; ".join(gk.blocking_constraints[:3])
            if len(gk.blocking_constraints) > 3:
                constraints_str += f" (+{len(gk.blocking_constraints) - 3} more)"
            lines.append(
                f"| {idx} | `{gk.ecosystem}` | `{gk.name}@{gk.version}` | {sc_str} "
                f"| {gk.blocked_root_count} | {gk.blocked_path_count} ({gk.osv_fix_blocked_paths} / {gk.version_lag_blocked_paths}) | `{constraints_str}` |"
            )
    else:
        lines.append("No cross-repo intermediary-blocked paths were observed in this sample.")

    lines.extend(
        [
            "",
            "## 5. Top-5 Budgeted Community Interventions (Greedy Overlap-Aware Coverage)",
            "",
        ]
    )
    if dataset.top_interventions:
        total_pairs = dataset.top_interventions[0].total_risk_pairs
        lines.extend(
            [
                f"Universe: `{total_pairs}` distinct `(root, leaf)` observed risk pairs across all `{len(dataset.roots)}` roots (overlap-deduplicated; excludes `intra_monorepo_pin == true` gatekeeper edges).",
                "",
                "| Step (k) | Target Repo | Role (Gatekeeper / Shared Leaf) | New Risk Pairs Covered | Cumulative Coverage % | Distinct Roots Helped |",
                "| ---: | --- | --- | ---: | ---: | ---: |",
            ]
        )
        for step in dataset.top_interventions:
            lines.append(
                f"| {step.step} | `{step.target_repo}` | {step.role} | {step.new_pairs_covered} "
                f"| {step.cumulative_coverage_pct:.1f}% ({step.cumulative_pairs_covered}/{step.total_risk_pairs}) | {step.distinct_roots_helped} |"
            )
    else:
        lines.append("No cross-repo intervention candidates were observed in this sample.")

    lines.extend(
        [
            "",
            "## 6. Representative Risk Paths",
            "",
        ]
    )
    for bucket, label in (
        ("intermediary_blocked", "intermediary_blocked"),
        ("root_actionable", "root_actionable"),
        ("upstream_unfixed", "upstream_no_newer_fix"),
    ):
        sample_paths = [p for p in dataset.risk_paths if p.bucket == bucket][:5]
        total_in_bucket = sum(1 for p in dataset.risk_paths if p.bucket == bucket)
        lines.append(f"### `{label}` (showing {len(sample_paths)} of {total_in_bucket})")
        lines.append("")
        if not sample_paths:
            lines.append("- None observed in this run.")
            lines.append("")
            continue
        for p in sample_paths:
            target = p.target_version or "none"
            blocker_note = ""
            if p.blocking_intermediaries:
                bi = p.blocking_intermediaries[0]
                blocker_note = f" — blocked by `{bi.name}@{bi.version}` constraint `{bi.constraint}`"
            lines.append(
                f"- `[{p.ecosystem}]` `{p.path_display}` (signal: `{p.risk_signal}`, target: `{target}`, reason: `{p.target_reason}`{blocker_note})"
            )
        lines.append("")

    lines.extend(
        [
            "## 7. Reproducibility & GUAC v1.1.0 Export",
            "",
            "- Every root's production runtime dependency graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`).",
            "- Live OSV advisories (`guac_bundle/osv/*.osv.json`) and OpenSSF Scorecard snapshots (`guac_bundle/scorecard/*.scorecard.json`) are bundled alongside `guac/blocker_paths.graphql` for ingestion into GUAC v1.1.0.",
            "",
        ]
    )

    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path


def print_terminal_summary(dataset: PilotDataset, console: Console | None = None) -> None:
    con = console or Console()
    ov = dataset.overall_stats

    sig_table = Table(title="BEAR v2 — Breakdown by Risk Signal Type", show_lines=True)
    sig_table.add_column("Risk Signal", style="bold cyan")
    sig_table.add_column("Paths (n)", justify="right")
    sig_table.add_column("root_actionable", justify="right", style="green")
    sig_table.add_column("intermediary_blocked (Cross/Mono)", justify="right", style="yellow")
    sig_table.add_column("OSV-Fix / Version-Lag", justify="right")
    sig_table.add_column("upstream_no_newer_fix", justify="right", style="red")
    sig_table.add_column("Outside Root Control", justify="right", style="magenta")

    for sig in ("confirmed_osv_exposure", "scorecard_practice_weakness"):
        st = dataset.signal_stats.get(sig)
        if st is not None:
            sig_table.add_row(
                sig,
                str(st.total_paths),
                f"{st.root_actionable} ({st.root_actionable_pct:.1f}%)",
                f"{st.intermediary_blocked} ({st.intermediary_blocked_pct:.1f}%) [{st.intermediary_blocked_cross_repo}/{st.intermediary_blocked_intra_monorepo}]",
                f"{st.intermediary_blocked_osv_fix} / {st.intermediary_blocked_version_lag}",
                f"{st.upstream_unfixed} ({st.upstream_unfixed_pct:.1f}%)",
                f"{st.outside_root_control} ({st.outside_root_control_pct:.1f}%)",
            )
    con.print(sig_table)
    con.print(
        f"[dim]Excluded incomplete_observation pairs: {len(dataset.incomplete_observations)} "
        f"({len({o.leaf_purl for o in dataset.incomplete_observations})} unique packages)[/dim]"
    )

    summary_table = Table(title="BEAR v2 — Breakdown by Ecosystem", show_lines=True)
    summary_table.add_column("Scope", style="bold cyan")
    summary_table.add_column("Paths (n)", justify="right")
    summary_table.add_column("root_actionable", justify="right", style="green")
    summary_table.add_column("intermediary_blocked (Cross/Mono)", justify="right", style="yellow")
    summary_table.add_column("OSV-Fix / Version-Lag", justify="right")
    summary_table.add_column("upstream_no_newer_fix", justify="right", style="red")
    summary_table.add_column("Outside Root Control", justify="right", style="magenta")

    summary_table.add_row(
        "Overall",
        str(ov.total_paths),
        f"{ov.root_actionable} ({ov.root_actionable_pct:.1f}%)",
        f"{ov.intermediary_blocked} ({ov.intermediary_blocked_pct:.1f}%) [{ov.intermediary_blocked_cross_repo}/{ov.intermediary_blocked_intra_monorepo}]",
        f"{ov.intermediary_blocked_osv_fix} / {ov.intermediary_blocked_version_lag}",
        f"{ov.upstream_unfixed} ({ov.upstream_unfixed_pct:.1f}%)",
        f"{ov.outside_root_control} ({ov.outside_root_control_pct:.1f}%)",
    )
    for eco in ("npm", "pypi"):
        st = dataset.ecosystem_stats.get(eco)
        if st is not None:
            summary_table.add_row(
                eco,
                str(st.total_paths),
                f"{st.root_actionable} ({st.root_actionable_pct:.1f}%)",
                f"{st.intermediary_blocked} ({st.intermediary_blocked_pct:.1f}%) [{st.intermediary_blocked_cross_repo}/{st.intermediary_blocked_intra_monorepo}]",
                f"{st.intermediary_blocked_osv_fix} / {st.intermediary_blocked_version_lag}",
                f"{st.upstream_unfixed} ({st.upstream_unfixed_pct:.1f}%)",
                f"{st.outside_root_control} ({st.outside_root_control_pct:.1f}%)",
            )
    con.print(summary_table)

    gk_table = Table(title="Top 5 Cross-Repo Gatekeeper Intermediaries (intra_monorepo_pin == false)", show_lines=True)
    gk_table.add_column("Rank", justify="right")
    gk_table.add_column("Ecosystem")
    gk_table.add_column("Intermediary", style="bold")
    gk_table.add_column("Scorecard", justify="right")
    gk_table.add_column("Roots", justify="right")
    gk_table.add_column("Paths (OSV/Lag)", justify="right")
    gk_table.add_column("Blocking Constraint(s)")

    if dataset.cross_repo_gatekeepers:
        for idx, gk in enumerate(dataset.cross_repo_gatekeepers[:5], start=1):
            sc_str = f"{gk.scorecard_score:.1f}" if gk.scorecard_score is not None else "N/A"
            gk_table.add_row(
                str(idx),
                gk.ecosystem,
                f"{gk.name}@{gk.version}",
                sc_str,
                str(gk.blocked_root_count),
                f"{gk.blocked_path_count} ({gk.osv_fix_blocked_paths}/{gk.version_lag_blocked_paths})",
                "; ".join(gk.blocking_constraints[:2]),
            )
    else:
        gk_table.add_row("-", "-", "None observed", "-", "0", "0 (0/0)", "-")
    con.print(gk_table)

    int_table = Table(title="Top-5 Budgeted Community Interventions (Greedy Overlap-Aware)", show_lines=True)
    int_table.add_column("Step (k)", justify="right")
    int_table.add_column("Target Repo", style="bold")
    int_table.add_column("Role")
    int_table.add_column("New Pairs", justify="right")
    int_table.add_column("Cumulative Coverage", justify="right", style="green")
    int_table.add_column("Distinct Roots", justify="right")

    if dataset.top_interventions:
        for step in dataset.top_interventions:
            int_table.add_row(
                str(step.step),
                step.target_repo,
                step.role,
                str(step.new_pairs_covered),
                f"{step.cumulative_coverage_pct:.1f}% ({step.cumulative_pairs_covered}/{step.total_risk_pairs})",
                str(step.distinct_roots_helped),
            )
    else:
        int_table.add_row("-", "None observed", "-", "0", "0.0%", "0")
    con.print(int_table)
