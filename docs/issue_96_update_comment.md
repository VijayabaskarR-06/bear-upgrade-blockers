### v2 Methodological Refinement: Risk Signal Separation & Greedy Intervention Coverage

Following up on the baseline pilot above (preserved verbatim in [`outputs/baseline_v1/`](https://github.com/VijayabaskarR-06/bear-upgrade-blockers/tree/main/outputs/baseline_v1)), I applied a v2 refinement in [`bear-upgrade-blockers`](https://github.com/VijayabaskarR-06/bear-upgrade-blockers) to avoid overstating remediation claims and to keep coverage gaps explicit: (1) every path is now separated into **`confirmed_osv_exposure`** (active OSV advisory on the resolved version) vs. **`scorecard_practice_weakness`** (0 OSV advisories, Scorecard `< 5.0`), while **`incomplete_observation`** (`175` root-to-dependency pairs across `139` unique packages: `16` unmapped repo URLs and `159` missing Scorecard results) is reported separately and excluded from risk percentages; (2) blocked upgrades without an explicit OSV `fixed` event are labeled **`version_lag_upgrade`** (`blocks_osv_fix = false`) rather than security patches, and unfixed/latest leaves are labeled **`upstream_no_newer_fix`**; and (3) I added an overlap-aware **Top-5 greedy intervention coverage** table over all `241` distinct `(root, leaf)` risk pairs (excluding intra-monorepo gatekeeper pins). All **31 unit tests** pass and the updated v2 report is at [`outputs/pilot_run/report.md`](https://github.com/VijayabaskarR-06/bear-upgrade-blockers/blob/main/outputs/pilot_run/report.md).

#### Table 1 — v2 Breakdown by Risk Signal Type (`175` `incomplete_observation` pairs excluded from denominator)

| Risk Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `confirmed_osv_exposure` | 0 | 0 (0.0%) | 0 (0.0%) (0 / 0) | 0 / 0 | 0 (0.0%) | 0 (0.0%) |
| `scorecard_practice_weakness` | 703 | 17 (2.4%) | 101 (14.4%) (28 / 73) | 0 / 101 | 585 (83.2%) | 686 (97.6%) |

#### Table 2 — Top-5 Budgeted Community Interventions (Greedy Overlap-Aware Coverage over `241` Distinct `(root, leaf)` Risk Pairs)

| Step (k) | Target Repo | Role (Gatekeeper / Shared Leaf) | New Risk Pairs Covered | Cumulative Coverage % | Distinct Roots Helped |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | `xtuc/webassemblyjs` | Shared Leaf | 15 | 6.2% (15/241) | 1 |
| 2 | `benjaminp/six` | Shared Leaf | 5 | 8.3% (20/241) | 5 |
| 3 | `python-jsonschema/jsonschema-specifications` | Shared Leaf | 5 | 10.4% (25/241) | 5 |
| 4 | `python-hyper/h11` | Shared Leaf | 4 | 12.0% (29/241) | 4 |
| 5 | `ajv-validator/ajv` | Gatekeeper + Shared Leaf | 4 | 13.7% (33/241) | 3 |
