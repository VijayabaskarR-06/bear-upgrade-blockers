# OpenSSF BEAR Pilot Report (v2): Inherited Upgrade Blockers & Signal Separation

Generated: `2026-12-14T08:42:46.117825+00:00`  
Scorecard Practice-Weakness Threshold: `< 5.0`  
Roots Analyzed: `16` (8 npm, 8 PyPI) — **production runtime dependencies only**.

## 1. Executive Summary & Evidence-Type Separation

- **Observed risk paths analyzed (`confirmed_osv_exposure` + `scorecard_practice_weakness`):** `703`
  - **`confirmed_osv_exposure`** (active OSV advisory on resolved version): `0` paths
  - **`scorecard_practice_weakness`** (0 OSV advisories, Scorecard `< 5.0`): `703` paths
- **`incomplete_observation` (excluded from risk percentages):** `175` root-to-dependency pairs across `139` unique packages (`16` unmapped repository URL, `159` missing Scorecard result).
- **`root_actionable`:** `17` / `703` (`2.4%`) — a newer/fixed version exists upstream and no intermediate constraint blocks upgrading.
- **`intermediary_blocked`:** `101` / `703` (`14.4%`) — a newer/fixed release exists upstream, but an intermediate dependency constraint blocks the upgrade.
  - By blocker scope: `28` cross-repo vs. `73` intra-monorepo pin (`intra_monorepo_pin == true`).
  - By upgrade evidence: `0` confirmed security fix (`blocks_osv_fix == true`) vs. `101` `version_lag_upgrade` on a low-Scorecard repo (`blocks_osv_fix == false`).
- **`upstream_no_newer_fix`:** `585` / `703` (`83.2%`) — either `no_osv_fixed_version_recorded` in OSV or `already_at_latest_release` on npm/PyPI.
- **Outside Direct Root Control (`intermediary_blocked` + `upstream_no_newer_fix`):** `686` / `703` (`97.6%`).

## 2a. Classification Breakdown by Risk Signal Type

| Risk Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `confirmed_osv_exposure` | 0 | 0 (0.0%) | 0 (0.0%) (0 / 0) | 0 / 0 | 0 (0.0%) | 0 (0.0%) |
| `scorecard_practice_weakness` | 703 | 17 (2.4%) | 101 (14.4%) (28 / 73) | 0 / 101 | 585 (83.2%) | 686 (97.6%) |

## 2b. Classification Breakdown by Ecosystem

| Scope | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall** | 703 | 17 (2.4%) | 101 (14.4%) (28 / 73) | 0 / 101 | 585 (83.2%) | 686 (97.6%) |
| `npm` | 432 | 10 (2.3%) | 96 (22.2%) (23 / 73) | 0 / 96 | 326 (75.5%) | 422 (97.7%) |
| `pypi` | 271 | 7 (2.6%) | 5 (1.8%) (5 / 0) | 0 / 5 | 259 (95.6%) | 264 (97.4%) |

## 3. Root Project Summary

| Ecosystem | Root Project | Scorecard | Runtime Deps | OSV Deps | Scorecard <5.0 Deps | Incomplete Obs. | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_no_newer_fix` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `npm` | `express@5.3.0` | 8.9 | 67 | 0 | 20 | 19 | 123 | 0 | 0 | 123 |
| `npm` | `fastify@5.12.9` | 8.4 | 47 | 0 | 17 | 11 | 46 | 1 | 1 | 44 |
| `npm` | `axios@1.22.0` | 7.4 | 28 | 0 | 13 | 11 | 21 | 1 | 2 | 18 |
| `npm` | `webpack@5.113.0` | 7.3 | 61 | 0 | 38 | 7 | 161 | 1 | 76 | 84 |
| `npm` | `yargs@18.2.1` | 7.2 | 13 | 0 | 10 | 0 | 22 | 1 | 6 | 15 |
| `npm` | `vite@8.4.2` | 6.8 | 12 | 0 | 4 | 5 | 4 | 0 | 0 | 4 |
| `npm` | `eslint@10.17.0` | 6.6 | 75 | 0 | 39 | 25 | 52 | 5 | 11 | 36 |
| `npm` | `next@16.5.1` | 6.2 | 11 | 0 | 3 | 2 | 3 | 1 | 0 | 2 |
| `pypi` | `apache-airflow@3.4.1` | 7.7 | 115 | 0 | 26 | 24 | 84 | 2 | 0 | 82 |
| `pypi` | `streamlit@1.68.0` | 7.4 | 33 | 0 | 2 | 8 | 2 | 0 | 0 | 2 |
| `pypi` | `boto3@1.44.23` | 7.4 | 6 | 0 | 1 | 0 | 2 | 0 | 0 | 2 |
| `pypi` | `prefect@3.9.8` | 7.2 | 98 | 0 | 27 | 24 | 38 | 0 | 0 | 38 |
| `pypi` | `celery@5.7.0` | 7.1 | 14 | 0 | 4 | 3 | 4 | 0 | 0 | 4 |
| `pypi` | `scrapy@2.20.0` | 7.1 | 47 | 0 | 3 | 8 | 3 | 0 | 0 | 3 |
| `pypi` | `jupyterlab@4.6.7` | 7.0 | 79 | 0 | 20 | 13 | 94 | 0 | 0 | 94 |
| `pypi` | `dbt-core@1.12.8` | 6.3 | 56 | 0 | 14 | 15 | 44 | 5 | 5 | 34 |

## 4. Gatekeeper Intermediaries

### 4a. All `intermediary_blocked` Gatekeepers (Including Intra-Monorepo Pins)

| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | --- | ---: | ---: | --- |
| 1 | `npm` | `@webassemblyjs/ast@1.14.1` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/helper-numbers: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade)` |
| 2 | `npm` | `@webassemblyjs/helper-numbers@1.13.2` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/floating-point-hex-parser: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version_lag_upgrade)` |
| 3 | `npm` | `@webassemblyjs/wasm-parser@1.14.1` | 1.7 | `monorepo-pin` | 1 | 15 (0 / 15) | `@webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version_lag_upgrade) (+2 more)` |
| 4 | `npm` | `@webassemblyjs/wasm-gen@1.14.1` | 1.7 | `monorepo-pin` | 1 | 12 (0 / 12) | `@webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/leb128: 1.13.2 (needs 1.14.1, version_lag_upgrade) (+1 more)` |
| 5 | `pypi` | `dbt-common@1.39.0` | N/A | `cross-repo` | 1 | 4 (0 / 4) | `agate: <1.10,>=1.7.0 (needs 1.14.2, version_lag_upgrade); deepdiff: <9.0,>=7.0 (needs 9.3.0, version_lag_upgrade)` |
| 6 | `npm` | `cliui@9.0.1` | 5.1 | `cross-repo` | 1 | 2 (0 / 2) | `string-width: ^7.2.0 (needs 9.0.0, version_lag_upgrade); wrap-ansi: ^9.0.0 (needs 10.0.2, version_lag_upgrade)` |
| 7 | `npm` | `string-width@7.2.0` | 3.8 | `cross-repo` | 1 | 2 (0 / 2) | `emoji-regex: ^10.3.0 (needs 11.0.0, version_lag_upgrade)` |
| 8 | `npm` | `wrap-ansi@9.0.2` | 3.8 | `cross-repo` | 1 | 2 (0 / 2) | `ansi-styles: ^6.2.1 (needs 7.0.0, version_lag_upgrade); string-width: ^7.0.0 (needs 9.0.0, version_lag_upgrade)` |
| 9 | `npm` | `find-up@5.0.0` | 3.6 | `cross-repo` | 1 | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0, version_lag_upgrade); path-exists: ^4.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 10 | `npm` | `pino@10.4.0` | 6.6 | `cross-repo` | 1 | 1 (0 / 1) | `safe-stable-stringify: ^2.3.1 (needs 3.0.1, version_lag_upgrade)` |
| 11 | `npm` | `jest-worker@27.5.1` | 5.8 | `cross-repo` | 1 | 1 (0 / 1) | `supports-color: ^8.0.0 (needs 11.0.0, version_lag_upgrade)` |
| 12 | `npm` | `which@2.0.2` | 5.5 | `cross-repo` | 1 | 1 (0 / 1) | `isexe: ^2.0.0 (needs 4.0.0, version_lag_upgrade)` |
| 13 | `npm` | `ajv@6.15.0` | 4.8 | `cross-repo` | 1 | 1 (0 / 1) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version_lag_upgrade)` |
| 14 | `npm` | `form-data@4.0.7` | 4.2 | `cross-repo` | 1 | 1 (0 / 1) | `asynckit: ^0.4.0 (needs 0.5.0, version_lag_upgrade)` |
| 15 | `npm` | `https-proxy-agent@5.0.1` | 3.9 | `cross-repo` | 1 | 1 (0 / 1) | `agent-base: 6 (needs 9.0.0, version_lag_upgrade)` |

### 4b. Cross-Repo Gatekeepers Only (`intra_monorepo_pin == false`)

| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | `pypi` | `dbt-common@1.39.0` | N/A | 1 | 4 (0 / 4) | `agate: <1.10,>=1.7.0 (needs 1.14.2, version_lag_upgrade); deepdiff: <9.0,>=7.0 (needs 9.3.0, version_lag_upgrade)` |
| 2 | `npm` | `cliui@9.0.1` | 5.1 | 1 | 2 (0 / 2) | `string-width: ^7.2.0 (needs 9.0.0, version_lag_upgrade); wrap-ansi: ^9.0.0 (needs 10.0.2, version_lag_upgrade)` |
| 3 | `npm` | `string-width@7.2.0` | 3.8 | 1 | 2 (0 / 2) | `emoji-regex: ^10.3.0 (needs 11.0.0, version_lag_upgrade)` |
| 4 | `npm` | `wrap-ansi@9.0.2` | 3.8 | 1 | 2 (0 / 2) | `ansi-styles: ^6.2.1 (needs 7.0.0, version_lag_upgrade); string-width: ^7.0.0 (needs 9.0.0, version_lag_upgrade)` |
| 5 | `npm` | `find-up@5.0.0` | 3.6 | 1 | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0, version_lag_upgrade); path-exists: ^4.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 6 | `npm` | `pino@10.4.0` | 6.6 | 1 | 1 (0 / 1) | `safe-stable-stringify: ^2.3.1 (needs 3.0.1, version_lag_upgrade)` |
| 7 | `npm` | `jest-worker@27.5.1` | 5.8 | 1 | 1 (0 / 1) | `supports-color: ^8.0.0 (needs 11.0.0, version_lag_upgrade)` |
| 8 | `npm` | `which@2.0.2` | 5.5 | 1 | 1 (0 / 1) | `isexe: ^2.0.0 (needs 4.0.0, version_lag_upgrade)` |
| 9 | `npm` | `ajv@6.15.0` | 4.8 | 1 | 1 (0 / 1) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version_lag_upgrade)` |
| 10 | `npm` | `form-data@4.0.7` | 4.2 | 1 | 1 (0 / 1) | `asynckit: ^0.4.0 (needs 0.5.0, version_lag_upgrade)` |
| 11 | `npm` | `https-proxy-agent@5.0.1` | 3.9 | 1 | 1 (0 / 1) | `agent-base: 6 (needs 9.0.0, version_lag_upgrade)` |
| 12 | `npm` | `p-limit@3.1.0` | 3.9 | 1 | 1 (0 / 1) | `yocto-queue: ^0.1.0 (needs 1.2.2, version_lag_upgrade)` |
| 13 | `npm` | `supports-color@8.1.1` | 3.7 | 1 | 1 (0 / 1) | `has-flag: ^4.0.0 (needs 5.0.1, version_lag_upgrade)` |
| 14 | `npm` | `cross-spawn@7.1.2` | 3.6 | 1 | 1 (0 / 1) | `path-key: ^3.1.0 (needs 4.0.0, version_lag_upgrade)` |
| 15 | `npm` | `locate-path@6.0.0` | 3.6 | 1 | 1 (0 / 1) | `p-locate: ^5.0.0 (needs 7.0.0, version_lag_upgrade)` |

## 5. Top-5 Budgeted Community Interventions (Greedy Overlap-Aware Coverage)

Universe: `241` distinct `(root, leaf)` observed risk pairs across all `16` roots (overlap-deduplicated; excludes `intra_monorepo_pin == true` gatekeeper edges).

| Step (k) | Target Repo | Role (Gatekeeper / Shared Leaf) | New Risk Pairs Covered | Cumulative Coverage % | Distinct Roots Helped |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | `xtuc/webassemblyjs` | Shared Leaf | 15 | 6.2% (15/241) | 1 |
| 2 | `benjaminp/six` | Shared Leaf | 5 | 8.3% (20/241) | 5 |
| 3 | `python-jsonschema/jsonschema-specifications` | Shared Leaf | 5 | 10.4% (25/241) | 5 |
| 4 | `python-hyper/h11` | Shared Leaf | 4 | 12.0% (29/241) | 4 |
| 5 | `ajv-validator/ajv` | Gatekeeper + Shared Leaf | 4 | 13.7% (33/241) | 3 |

## 6. Representative Risk Paths

### `intermediary_blocked` (showing 5 of 101)

- `[npm]` `fastify@5.12.9 -> pino@10.4.0 -> safe-stable-stringify@2.5.0` (signal: `scorecard_practice_weakness`, target: `3.0.1`, reason: `version_lag_upgrade` — blocked by `pino@10.4.0` constraint `^2.3.1`)
- `[npm]` `axios@1.22.0 -> form-data@4.0.7 -> asynckit@0.4.0` (signal: `scorecard_practice_weakness`, target: `0.5.0`, reason: `version_lag_upgrade` — blocked by `form-data@4.0.7` constraint `^0.4.0`)
- `[npm]` `axios@1.22.0 -> https-proxy-agent@5.0.1 -> agent-base@6.0.2` (signal: `scorecard_practice_weakness`, target: `9.0.0`, reason: `version_lag_upgrade` — blocked by `https-proxy-agent@5.0.1` constraint `6`)
- `[npm]` `webpack@5.113.0 -> @webassemblyjs/ast@1.14.1 -> @webassemblyjs/helper-numbers@1.13.2` (signal: `scorecard_practice_weakness`, target: `1.14.1`, reason: `version_lag_upgrade` — blocked by `@webassemblyjs/ast@1.14.1` constraint `1.13.2`)
- `[npm]` `webpack@5.113.0 -> @webassemblyjs/ast@1.14.1 -> @webassemblyjs/helper-wasm-bytecode@1.13.2` (signal: `scorecard_practice_weakness`, target: `1.14.1`, reason: `version_lag_upgrade` — blocked by `@webassemblyjs/ast@1.14.1` constraint `1.13.2`)

### `root_actionable` (showing 5 of 17)

- `[npm]` `fastify@5.12.9 -> light-my-request@6.8.4 -> set-cookie-parser@4.0.0` (signal: `scorecard_practice_weakness`, target: `4.1.0`, reason: `version_lag_upgrade`)
- `[npm]` `axios@1.22.0 -> https-proxy-agent@5.0.1` (signal: `scorecard_practice_weakness`, target: `9.1.0`, reason: `version_lag_upgrade`)
- `[npm]` `webpack@5.113.0 -> browserslist@4.29.6 -> caniuse-lite@1.0.30001832` (signal: `scorecard_practice_weakness`, target: `1.0.30001833`, reason: `version_lag_upgrade`)
- `[npm]` `yargs@18.2.1 -> string-width@8.3.0` (signal: `scorecard_practice_weakness`, target: `9.0.0`, reason: `version_lag_upgrade`)
- `[npm]` `eslint@10.17.0 -> ajv@6.15.0` (signal: `scorecard_practice_weakness`, target: `8.20.0`, reason: `version_lag_upgrade`)

### `upstream_no_newer_fix` (showing 5 of 585)

- `[npm]` `express@5.3.0 -> cookie-signature@1.2.2` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@5.3.0 -> debug@4.4.3` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@5.3.0 -> depd@2.0.0` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@5.3.0 -> escape-html@1.0.3` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@5.3.0 -> merge-descriptors@2.0.0` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)

## 7. Reproducibility & GUAC v1.1.0 Export

- Every root's production runtime dependency graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`).
- Live OSV advisories (`guac_bundle/osv/*.osv.json`) and OpenSSF Scorecard snapshots (`guac_bundle/scorecard/*.scorecard.json`) are bundled alongside `guac/blocker_paths.graphql` for ingestion into GUAC v1.1.0.
