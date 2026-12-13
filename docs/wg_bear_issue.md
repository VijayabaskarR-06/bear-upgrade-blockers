### Motivation

Existing `ossf/wg-bear` pilots (`#44`, `#60`, `#77`, `#94`, `#95`) establish *whether* high-Scorecard projects inherit weak or vulnerable dependencies. To inform **Fair Reporting (Open Design Question #5)** alongside **Q2 (hidden dependency risk)** and **Q3 (shared weak points)**, we also need to measure **who actually controls the fix** along each inherited dependency path.

I built a reproducible Python 3.11+ pilot ([`bear-upgrade-blockers`](https://github.com/VijayabaskarR-06/bear-upgrade-blockers)) that resolves **production runtime dependencies only** (explicitly excluding npm `devDependencies` and PyPI `extra ==` dev/test markers), cross-verifies every edge constraint against native npm/PyPI manifests, enriches all packages with live OSV + OpenSSF Scorecard + latest-release metadata, and classifies every inherited risk path (Scorecard `< 5.0` or active OSV advisory) into three buckets:

1. **`root_actionable`**: A patched or newer non-prerelease version exists upstream and no intermediate dependency constraint blocks upgrading.
2. **`intermediary_blocked`**: A patched or newer release exists upstream, but an intermediate dependency's version range (`^`, `~`, `<`, exact pin) blocks the root from receiving it. Each blocked edge is further tagged with:
   - `intra_monorepo_pin`: `true` when intermediary and leaf share the exact same canonical GitHub repo (separating monorepo self-pins from cross-repo gatekeepers).
   - `blocks_osv_fix`: `true` when blocking an active OSV fix, `false` when blocking version lag on a low-Scorecard repo.
3. **`upstream_unfixed`**: No `fixed` event exists in OSV, or the weak dependency is already on its latest published version.

---

### Live Pilot Summary (16 High-Scorecard Roots: 8 npm, 8 PyPI; 585 Unique Runtime Packages)

Roots analyzed:
- **npm (8, Scorecard 6.2–8.9):** `express@5.3.0`, `fastify@5.12.9`, `axios@1.22.0`, `webpack@5.113.0`, `yargs@18.2.1`, `vite@8.4.2`, `eslint@10.17.0`, `next@16.5.1`
- **PyPI (8, Scorecard 6.3–7.7):** `apache-airflow@3.4.1`, `streamlit@1.68.0`, `boto3@1.44.23`, `prefect@3.9.8`, `celery@5.7.0`, `scrapy@2.20.0`, `jupyterlab@4.6.7`, `dbt-core@1.12.8`

| Scope | Total Paths | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked OSV-Fix / Version-Lag | `upstream_unfixed` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall** | **703** | **17 (2.4%)** | **101 (14.4%) (28 / 73)** | **0 / 101** | **585 (83.2%)** | **686 (97.6%)** |
| `npm` | 432 | 10 (2.3%) | 96 (22.2%) (23 / 73) | 0 / 96 | 326 (75.5%) | 422 (97.7%) |
| `pypi` | 271 | 7 (2.6%) | 5 (1.8%) (5 / 0) | 0 / 5 | 259 (95.6%) | 264 (97.4%) |

---

### Top 5 Cross-Repo Gatekeepers (`intra_monorepo_pin == false`)

| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (OSV-Fix / Version-Lag) | Exact Blocking Constraint(s) | `blocks_osv_fix` |
| ---: | --- | --- | ---: | ---: | ---: | --- | --- |
| 1 | `pypi` | `dbt-common@1.39.0` | N/A | 1 (`dbt-core@1.12.8`) | 4 (0 / 4) | `agate: <1.10,>=1.7.0 (needs 1.14.2); deepdiff: <9.0,>=7.0 (needs 9.3.0)` | `false` |
| 2 | `npm` | `cliui@9.0.1` | 5.1 | 1 (`yargs@18.2.1`) | 2 (0 / 2) | `string-width: ^7.2.0 (needs 9.0.0); wrap-ansi: ^9.0.0 (needs 10.0.2)` | `false` |
| 3 | `npm` | `string-width@7.2.0` | 3.8 | 1 (`yargs@18.2.1`) | 2 (0 / 2) | `emoji-regex: ^10.3.0 (needs 11.0.0)` | `false` |
| 4 | `npm` | `wrap-ansi@9.0.2` | 3.8 | 1 (`yargs@18.2.1`) | 2 (0 / 2) | `ansi-styles: ^6.2.1 (needs 7.0.0); string-width: ^7.0.0 (needs 9.0.0)` | `false` |
| 5 | `npm` | `find-up@5.0.0` | 3.6 | 1 (`eslint@10.17.0`) | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0); path-exists: ^4.0.0 (needs 5.0.0)` | `false` |

---

### Design Takeaways for `ossf/wg-bear`

1. **Fair Reporting (Open Design Question #5):** Across both ecosystems, **97.6% (686 / 703)** of inherited risk paths are outside the root maintainer's direct control (`14.4%` intermediary-blocked + `83.2%` upstream-unfixed; only `2.4%` are `root_actionable`). Reporting inherited risk without this control split risks misattributing upstream or intermediary bottlenecks to well-maintained root projects.
2. **Separating Intra-Monorepo Pins Protects Q3 Gatekeeper Rankings:** **73 of the 96 npm `intermediary_blocked` paths (76%)** were `@webassemblyjs/*` monorepo self-pins (`1.13.2` exact pins within `xtuc/webassemblyjs`). Filtering `intra_monorepo_pin == false` prevents monorepo release practices from drowning out true cross-repo gatekeepers (28 paths across npm and PyPI).
3. **GUAC v1.1.0 Reproducibility:** Every root's verified runtime graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`) bundled with Scorecard/OSV snapshots and `guac/blocker_paths.graphql` so the exact same paths can be queried in GUAC v1.1.0.

---

### Reproducibility & Artifacts

- **Repository:** https://github.com/VijayabaskarR-06/bear-upgrade-blockers
- **Full Pilot Report:** https://github.com/VijayabaskarR-06/bear-upgrade-blockers/blob/main/outputs/pilot_run/report.md
- **Cross-Repo Gatekeepers CSV:** https://github.com/VijayabaskarR-06/bear-upgrade-blockers/blob/main/outputs/pilot_run/cross_repo_gatekeepers.csv
- **GUAC v1.1.0 Bundle & GraphQL:** https://github.com/VijayabaskarR-06/bear-upgrade-blockers/tree/main/outputs/pilot_run/guac_bundle
