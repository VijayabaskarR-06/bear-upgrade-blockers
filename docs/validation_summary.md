# Cross-Dataset Independent Validation Summary

To verify that our findings are not an artifact of the initial 16-project pilot or cached replay, we ran **`bear-upgrade-blockers`** end-to-end on **two completely independent live cohorts** using fresh SQLite caches (`.cache/validation_independent.sqlite` and `.cache/validation_osv.sqlite`), bringing total validation coverage to **36 distinct open-source projects** (46 root evaluations, **1,843 observed runtime risk paths**).

## 1. Three-Cohort Comparison

| Cohort | Sample File | Roots (npm / PyPI) | Unique Runtime Pkgs | Observed Risk Paths | `confirmed_osv_exposure` Paths | `scorecard_practice_weakness` Paths | `incomplete_observation` Excluded | Outside Root Control (Overall) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1. Pilot (Latest)** | `samples/projects.yaml` | 16 (8 / 8) | 585 | 703 | 0 | 703 | 175 pairs (139 pkgs) | **97.6%** (686/703) |
| **2. Independent Disjoint (Latest)** | `samples/validation_independent.yaml` | 20 (10 / 10) | 585 | 540 | **6** | 534 | 80 pairs (61 pkgs) | **98.0%** (529/540) |
| **3. Historical OSV Cohort (2023–24)** | `samples/validation_osv_historical.yaml` | 10 (5 / 5) | 407 | 600 | **11** | 589 | 66 pairs (54 pkgs) | **94.8%** (569/600) |

## 2. Key Empirical Finding: `confirmed_osv_exposure` vs. `scorecard_practice_weakness`

Testing on live cohorts with active OSV vulnerabilities confirms why separating evidence types is essential for fair reporting:

| Cohort & Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Cohort 2 — `confirmed_osv_exposure`** | 6 | 3 (50.0%) | 3 (50.0%) (3 / 0) | 0 (0.0%) | **50.0%** (3/6) |
| **Cohort 2 — `scorecard_practice_weakness`** | 534 | 8 (1.5%) | 182 (34.1%) (182 / 0) | 344 (64.4%) | **98.5%** (526/534) |
| **Cohort 3 — `confirmed_osv_exposure`** | 11 | 7 (63.6%) | 3 (27.3%) (3 / 0) | 1 (9.1%) | **36.4%** (4/11) |
| **Cohort 3 — `scorecard_practice_weakness`** | 589 | 24 (4.1%) | 130 (22.1%) (55 / 75) | 435 (73.9%) | **95.9%** (565/589) |

- **Scorecard practice-weakness paths** consistently fall **95.9%–98.5% outside direct root control** across all three cohorts (replicated across 36 distinct projects).
- **Confirmed OSV exposures** are far more actionable at the root (**50.0%–63.6% `root_actionable`**), yet **27.3%–50.0%** are still blocked by **cross-repo gatekeepers holding back confirmed security fixes (`blocks_osv_fix = true`)**.

## 3. Verified Live Cross-Repo Gatekeepers Blocking Confirmed OSV Security Fixes

| Cohort | Root Project | Blocking Intermediary (Scorecard) | Target Leaf | Blocking Constraint | Confirmed Fix Needed |
| --- | --- | --- | --- | --- | --- |
| Independent (Latest) | `cheerio@1.2.0` (8.4) | `css-select@5.2.2` (6.6) | `css-what@6.2.2` | `^6.1.0` | `8.1.0` |
| Independent (Latest) | `cheerio@1.2.0` (8.4) | `cheerio-select@2.1.0` (5.3) | `css-what@6.2.2` | `^6.1.0` | `8.1.0` |
| Independent (Latest) | `mocha@12.0.3` (6.2) | `glob@13.0.7` (5.8) | `minimatch@10.2.6` | `^10.2.2` | `11.0.8` |
| Historical OSV | `express@4.18.2` (8.9) | `body-parser@1.20.1` (7.9) | `qs@6.11.0` | `6.11.0` | `6.16.1` |
| Historical OSV | `express@4.18.2` (8.9) | `serve-static@1.15.0` (7.1) | `send@0.18.0` | `0.18.0` | `0.19.0` |
| Historical OSV | `eslint@8.56.0` (6.6) | `rimraf@3.0.2` (4.9) | `glob@7.2.3` | `^7.1.3` | `14.0.6` |

## 4. Real-World OSV Edge Cases Caught & Fixed During Live Validation

1. **Ignoring `GIT` commit SHAs in OSV fixed events (`enrich.py`):** Live `PYSEC-2024-75` on `twisted@22.10.0` contained both an `ECOSYSTEM` fixed version and a `GIT` commit SHA (`046a164f...`). `_extract_fixed_versions` now strictly filters to `ECOSYSTEM` and `SEMVER` range types.
2. **Alias-linked OSV advisory deduplication (`analyze.py`):** OSV frequently returns both a `GHSA-*` and `PYSEC-*` record for the same CVE. `resolve_target_version` now merges `fixed_versions` across alias equivalence classes before evaluating `no_osv_fixed_version_recorded`.
3. **Regression coverage:** Both fixes are locked in by dedicated tests in `tests/` (**33 passed, 0 failed**).

## 5. Full Artifacts

- **Pilot (16 latest roots):** `outputs/pilot_run/report.md`
- **Independent Disjoint Validation (20 latest roots):** `outputs/validation_independent/report.md`
- **Historical OSV Exposure Cohort (10 older roots):** `outputs/validation_osv_historical/report.md`
