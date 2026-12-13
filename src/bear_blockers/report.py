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
        "leaf_scorecard",
        "leaf_advisory_ids",
        "risk_reasons",
        "target_version",
        "target_reason",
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
                    "leaf_scorecard": "" if rp.leaf_scorecard is None else f"{rp.leaf_scorecard:.1f}",
                    "leaf_advisory_ids": "; ".join(rp.leaf_advisory_ids),
                    "risk_reasons": "; ".join(rp.risk_reasons),
                    "target_version": rp.target_version or "",
                    "target_reason": rp.target_reason,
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


def write_markdown_report(dataset: PilotDataset, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ov = dataset.overall_stats

    lines: list[str] = [
        "# OpenSSF BEAR Pilot Report: Inherited Upgrade Blockers",
        "",
        f"Generated: `{dataset.generated_at}`  ",
        f"Scorecard Weak-Dependency Threshold: `< {dataset.scorecard_threshold:.1f}` (or any OSV advisory)  ",
        f"Roots Analyzed: `{len(dataset.roots)}` ({sum(1 for r in dataset.roots if r.ecosystem == 'npm')} npm, {sum(1 for r in dataset.roots if r.ecosystem == 'pypi')} PyPI) — **production runtime dependencies only**.",
        "",
        "## 1. Executive Summary & Fair-Reporting Split",
        "",
        f"- **Total inherited risk paths analyzed:** `{ov.total_paths}`",
        f"- **`root_actionable`:** `{ov.root_actionable}` (`{ov.root_actionable_pct:.1f}%`) — fix/newer release exists upstream and no intermediate constraint blocks upgrading.",
        f"- **`intermediary_blocked`:** `{ov.intermediary_blocked}` (`{ov.intermediary_blocked_pct:.1f}%`) — fix/newer release exists upstream, but an intermediate dependency's version constraint blocks the upgrade.",
        f"  - By blocker scope: `{ov.intermediary_blocked_cross_repo}` cross-repo vs. `{ov.intermediary_blocked_intra_monorepo}` intra-monorepo pin (`intra_monorepo_pin == true`).",
        f"  - By fix urgency: `{ov.intermediary_blocked_osv_fix}` blocking an active OSV fix (`blocks_osv_fix == true`) vs. `{ov.intermediary_blocked_version_lag}` version-lag on a low-Scorecard repo (`blocks_osv_fix == false`).",
        f"- **`upstream_unfixed`:** `{ov.upstream_unfixed}` (`{ov.upstream_unfixed_pct:.1f}%`) — no fixed version exists in OSV or the weak dependency is already at its latest published release.",
        f"- **Outside Root Maintainer Control (`intermediary_blocked` + `upstream_unfixed`):** `{ov.outside_root_control}` / `{ov.total_paths}` (`{ov.outside_root_control_pct:.1f}%`).",
        "",
        "## 2. Classification Breakdown by Ecosystem",
        "",
        "| Scope | Total Paths | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked OSV-Fix / Version-Lag | `upstream_unfixed` | Outside Root Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| **Overall** | {ov.total_paths} | {ov.root_actionable} ({ov.root_actionable_pct:.1f}%) | {ov.intermediary_blocked} ({ov.intermediary_blocked_pct:.1f}%) ({ov.intermediary_blocked_cross_repo} / {ov.intermediary_blocked_intra_monorepo}) | {ov.intermediary_blocked_osv_fix} / {ov.intermediary_blocked_version_lag} | {ov.upstream_unfixed} ({ov.upstream_unfixed_pct:.1f}%) | {ov.outside_root_control} ({ov.outside_root_control_pct:.1f}%) |",
    ]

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
            "| Ecosystem | Root Project | Scorecard | Runtime Deps | Weak/Vuln Deps | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_unfixed` |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in dataset.roots:
        sc_str = f"{r.scorecard_score:.1f}" if r.scorecard_score is not None else "N/A"
        lines.append(
            f"| `{r.ecosystem}` | `{r.name}@{r.version}` | {sc_str} | {r.total_runtime_deps} "
            f"| {r.weak_or_vulnerable_deps} | {r.stats.total_paths} "
            f"| {r.stats.root_actionable} | {r.stats.intermediary_blocked} | {r.stats.upstream_unfixed} |"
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
                "| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (OSV-Fix / Version-Lag) | Exact Blocking Constraint(s) |",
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
                "| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (OSV-Fix / Version-Lag) | Exact Blocking Constraint(s) |",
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
            "## 5. Representative Risk Paths",
            "",
        ]
    )
    for bucket in ("intermediary_blocked", "root_actionable", "upstream_unfixed"):
        sample_paths = [p for p in dataset.risk_paths if p.bucket == bucket][:5]
        lines.append(f"### `{bucket}` (showing {len(sample_paths)} of {sum(1 for p in dataset.risk_paths if p.bucket == bucket)})")
        lines.append("")
        if not sample_paths:
            lines.append("- None observed in this run.")
            lines.append("")
            continue
        for p in sample_paths:
            reason = ", ".join(p.risk_reasons)
            target = p.target_version or "none"
            blocker_note = ""
            if p.blocking_intermediaries:
                bi = p.blocking_intermediaries[0]
                blocker_note = f" — blocked by `{bi.name}@{bi.version}` constraint `{bi.constraint}`"
            lines.append(
                f"- `[{p.ecosystem}]` `{p.path_display}` (risk: `{reason}`, target: `{target}`, reason: `{p.target_reason}`{blocker_note})"
            )
        lines.append("")

    lines.extend(
        [
            "## 6. Reproducibility & GUAC v1.1.0 Export",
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

    summary_table = Table(title="BEAR Upgrade Blockers — Live Pilot Summary", show_lines=True)
    summary_table.add_column("Scope", style="bold cyan")
    summary_table.add_column("Total Paths", justify="right")
    summary_table.add_column("root_actionable", justify="right", style="green")
    summary_table.add_column("intermediary_blocked (Cross/Mono)", justify="right", style="yellow")
    summary_table.add_column("OSV-Fix / Lag", justify="right")
    summary_table.add_column("upstream_unfixed", justify="right", style="red")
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
