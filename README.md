# bear-upgrade-blockers

OpenSSF BEAR LFX Winter 2027 research pilot (`ossf/wg-bear`) measuring **who controls the fix along inherited dependency risk paths** across npm and PyPI production runtime dependency graphs.

## Research Question

Existing inherited-risk studies measure *whether* high-Scorecard projects depend on weak or vulnerable packages, but not **who controls remediation along the path**. `bear-upgrade-blockers` classifies every inherited risk path (Scorecard `< 5.0` or active OSV advisory, production runtime dependencies only) into three actionable buckets:

1. **`root_actionable`**: A patched/newer release exists upstream and no intermediate version constraint blocks upgrading to it.
2. **`intermediary_blocked`**: A patched/newer release exists upstream, but an intermediate dependency's version constraint blocks the upgrade. Each blocked edge is further tagged with:
   - `intra_monorepo_pin`: `true` if the intermediary and target leaf share the same canonical GitHub repository, separating monorepo self-pins from cross-repo gatekeepers.
   - `blocks_osv_fix`: `true` if the blocked upgrade fixes an active OSV advisory, `false` if it represents version lag on a low-Scorecard package.
3. **`upstream_unfixed`**: No fixed version exists in OSV (`fixed` event absent), or the weak dependency is already on its latest published release.

## Quick Start

```bash
uv venv .venv
source .venv/bin/activate
uv pip install -e ".[dev]"

bear-blockers doctor
pytest -v
bear-blockers run --sample samples/projects.yaml --out outputs/pilot_run
```

## Outputs (`outputs/pilot_run/`)

- `dataset.json` — Full structured pilot dataset (roots, enrichments, paths, stats, gatekeepers).
- `risk_paths.csv` — Per-path classification with `intra_monorepo_pin`, `blocks_osv_fix`, and exact blocking constraints.
- `gatekeeper_intermediaries.csv` — All intermediary blockers ranked by downstream impact.
- `cross_repo_gatekeepers.csv` — Cross-repo gatekeepers only (`intra_monorepo_pin == false`).
- `report.md` — Summary report with fair-reporting split, ecosystem breakdown, and dual gatekeeper tables.
- `guac_bundle/` & `guac/blocker_paths.graphql` — Deterministically sorted CycloneDX 1.6 SBOMs, OSV advisories, Scorecard snapshots, and GUAC v1.1.0 GraphQL queries.
