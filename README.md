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

## v2 Live Pilot Findings & Cross-Dataset Validation

![Cross-Dataset Independent Validation (36 Distinct Projects · 1,843 Risk Paths)](docs/images/cross_dataset_validation.svg)

![OpenSSF BEAR v2 Pilot: Risk Signal Separation & Control Split](docs/images/v2_signal_and_control_split.svg)

![Top-5 Budgeted Community Interventions & Verification Status](docs/images/v2_top5_interventions_and_tests.svg)

See [docs/validation_summary.md](docs/validation_summary.md) for the full 3-cohort comparison across **36 distinct projects** (`samples/projects.yaml`, `samples/validation_independent.yaml`, and `samples/validation_osv_historical.yaml`).

## Outputs (`outputs/pilot_run/`)

- `dataset.json` — Full structured pilot dataset (roots, enrichments, paths, signal stats, incomplete observations, gatekeepers, top-5 greedy interventions).
- `risk_paths.csv` — Per-path classification with `risk_signal`, `upgrade_type`, `intra_monorepo_pin`, `blocks_osv_fix`, and exact blocking constraints.
- `gatekeeper_intermediaries.csv` — All intermediary blockers ranked by downstream impact.
- `cross_repo_gatekeepers.csv` — Cross-repo gatekeepers only (`intra_monorepo_pin == false`).
- `top_interventions.csv` — Overlap-aware Top-5 greedy community interventions over distinct `(root, leaf)` risk pairs.
- `report.md` — Summary report separating `confirmed_osv_exposure` vs. `scorecard_practice_weakness`, reporting `incomplete_observation` outside risk percentages, dual gatekeeper tables, and Top-5 interventions.
- `guac_bundle/` & `guac/blocker_paths.graphql` — Deterministically sorted CycloneDX 1.6 SBOMs, OSV advisories, Scorecard snapshots, and GUAC v1.1.0 GraphQL queries.
- `outputs/baseline_v1/` — Preserved baseline v1 snapshot matching `ossf/wg-bear#96`.
