# OpenSSF BEAR Pilot Report (v2): Inherited Upgrade Blockers & Signal Separation

Generated: `2026-12-16T07:14:15.935968+00:00`  
Scorecard Practice-Weakness Threshold: `< 5.0`  
Roots Analyzed: `10` (5 npm, 5 PyPI) — **production runtime dependencies only**.

## 1. Executive Summary & Evidence-Type Separation

- **Observed risk paths analyzed (`confirmed_osv_exposure` + `scorecard_practice_weakness`):** `600`
  - **`confirmed_osv_exposure`** (active OSV advisory on resolved version): `11` paths
  - **`scorecard_practice_weakness`** (0 OSV advisories, Scorecard `< 5.0`): `589` paths
- **`incomplete_observation` (excluded from risk percentages):** `66` root-to-dependency pairs across `54` unique packages (`4` unmapped repository URL, `62` missing Scorecard result).
- **`root_actionable`:** `31` / `600` (`5.2%`) — a newer/fixed version exists upstream and no intermediate constraint blocks upgrading.
- **`intermediary_blocked`:** `133` / `600` (`22.2%`) — a newer/fixed release exists upstream, but an intermediate dependency constraint blocks the upgrade.
  - By blocker scope: `58` cross-repo vs. `75` intra-monorepo pin (`intra_monorepo_pin == true`).
  - By upgrade evidence: `3` confirmed security fix (`blocks_osv_fix == true`) vs. `130` `version_lag_upgrade` on a low-Scorecard repo (`blocks_osv_fix == false`).
- **`upstream_no_newer_fix`:** `436` / `600` (`72.7%`) — either `no_osv_fixed_version_recorded` in OSV or `already_at_latest_release` on npm/PyPI.
- **Outside Direct Root Control (`intermediary_blocked` + `upstream_no_newer_fix`):** `569` / `600` (`94.8%`).

## 2a. Classification Breakdown by Risk Signal Type

| Risk Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `confirmed_osv_exposure` | 11 | 7 (63.6%) | 3 (27.3%) (3 / 0) | 3 / 0 | 1 (9.1%) | 4 (36.4%) |
| `scorecard_practice_weakness` | 589 | 24 (4.1%) | 130 (22.1%) (55 / 75) | 0 / 130 | 435 (73.9%) | 565 (95.9%) |

## 2b. Classification Breakdown by Ecosystem

| Scope | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall** | 600 | 31 (5.2%) | 133 (22.2%) (58 / 75) | 3 / 130 | 436 (72.7%) | 569 (94.8%) |
| `npm` | 503 | 31 (6.2%) | 133 (26.4%) (58 / 75) | 3 / 130 | 339 (67.4%) | 472 (93.8%) |
| `pypi` | 97 | 0 (0.0%) | 0 (0.0%) (0 / 0) | 0 / 0 | 97 (100.0%) | 97 (100.0%) |

## 3. Root Project Summary

| Ecosystem | Root Project | Scorecard | Runtime Deps | OSV Deps | Scorecard <5.0 Deps | Incomplete Obs. | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_no_newer_fix` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `npm` | `express@4.18.2` | 8.9 | 70 | 6 | 22 | 16 | 141 | 10 | 8 | 123 |
| `npm` | `axios@1.6.0` | 7.4 | 25 | 0 | 11 | 11 | 18 | 1 | 1 | 16 |
| `npm` | `webpack@5.89.0` | 7.3 | 81 | 0 | 53 | 7 | 168 | 3 | 80 | 85 |
| `npm` | `eslint@8.56.0` | 6.6 | 98 | 1 | 80 | 4 | 117 | 15 | 40 | 62 |
| `npm` | `fastify@4.25.0` | 8.4 | 57 | 1 | 27 | 8 | 59 | 2 | 4 | 53 |
| `pypi` | `requests@2.31.0` | 7.7 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pypi` | `flask@2.3.2` | 7.1 | 6 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| `pypi` | `celery@5.3.4` | 7.1 | 13 | 0 | 2 | 3 | 2 | 0 | 0 | 2 |
| `pypi` | `scrapy@2.11.0` | 7.1 | 34 | 1 | 3 | 3 | 4 | 0 | 0 | 4 |
| `pypi` | `jupyterlab@4.0.10` | 7.0 | 75 | 0 | 17 | 11 | 91 | 0 | 0 | 91 |

## 4. Gatekeeper Intermediaries

### 4a. All `intermediary_blocked` Gatekeepers (Including Intra-Monorepo Pins)

| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | --- | ---: | ---: | --- |
| 1 | `npm` | `ajv@6.15.0` | 4.8 | `cross-repo` | 2 | 3 (0 / 3) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version_lag_upgrade)` |
| 2 | `npm` | `body-parser@1.20.1` | 7.9 | `cross-repo` | 1 | 2 (1 / 1) | `debug: 2.6.9 (needs 4.4.3, version_lag_upgrade); qs: 6.11.0 (needs 6.16.1, confirmed_security_fix)` |
| 3 | `npm` | `serve-static@1.15.0` | 7.1 | `cross-repo` | 1 | 1 (1 / 0) | `send: 0.18.0 (needs 0.19.0, confirmed_security_fix)` |
| 4 | `npm` | `rimraf@3.0.2` | 4.9 | `cross-repo` | 1 | 1 (1 / 0) | `glob: ^7.1.3 (needs 14.0.6, confirmed_security_fix)` |
| 5 | `npm` | `@webassemblyjs/ast@1.14.1` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/helper-numbers: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade)` |
| 6 | `npm` | `@webassemblyjs/helper-numbers@1.13.2` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/floating-point-hex-parser: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version_lag_upgrade)` |
| 7 | `npm` | `@webassemblyjs/wasm-parser@1.14.1` | 1.7 | `monorepo-pin` | 1 | 15 (0 / 15) | `@webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version_lag_upgrade) (+2 more)` |
| 8 | `npm` | `@webassemblyjs/wasm-gen@1.14.1` | 1.7 | `monorepo-pin` | 1 | 12 (0 / 12) | `@webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version_lag_upgrade); @webassemblyjs/leb128: 1.13.2 (needs 1.14.1, version_lag_upgrade) (+1 more)` |
| 9 | `npm` | `@eslint/eslintrc@2.1.4` | 5.2 | `cross-repo` | 1 | 5 (0 / 5) | `ajv: ^6.12.4 (needs 8.20.0, version_lag_upgrade); globals: ^13.19.0 (needs 17.15.0, version_lag_upgrade); ignore: ^5.2.0 (needs 7.0.18, version_lag_upgrade) (+2 more)` |
| 10 | `npm` | `brace-expansion@1.1.22` | 7.1 | `cross-repo` | 1 | 4 (0 / 4) | `concat-map: 0.0.1 (needs 0.0.2, version_lag_upgrade)` |
| 11 | `npm` | `send@0.18.0` | 6.7 | `cross-repo` | 1 | 4 (0 / 4) | `debug: 2.6.9 (needs 4.4.3, version_lag_upgrade); mime: 1.6.0 (needs 4.1.2, version_lag_upgrade)` |
| 12 | `npm` | `espree@9.6.1` | 6.4 | `cross-repo` | 1 | 2 (0 / 2) | `eslint-visitor-keys: ^3.4.1 (needs 5.0.1, version_lag_upgrade)` |
| 13 | `npm` | `schema-utils@3.3.0` | 5.7 | `cross-repo` | 1 | 2 (0 / 2) | `ajv-keywords: ^3.5.2 (needs 5.1.0, version_lag_upgrade); ajv: ^6.12.5 (needs 8.20.0, version_lag_upgrade)` |
| 14 | `npm` | `globals@13.24.0` | 4.2 | `cross-repo` | 1 | 2 (0 / 2) | `type-fest: ^0.20.2 (needs 6.0.3, version_lag_upgrade)` |
| 15 | `npm` | `chalk@4.1.2` | 4.1 | `cross-repo` | 1 | 2 (0 / 2) | `ansi-styles: ^4.1.0 (needs 7.0.0, version_lag_upgrade); supports-color: ^7.1.0 (needs 11.0.0, version_lag_upgrade)` |

### 4b. Cross-Repo Gatekeepers Only (`intra_monorepo_pin == false`)

| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | `npm` | `ajv@6.15.0` | 4.8 | 2 | 3 (0 / 3) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version_lag_upgrade)` |
| 2 | `npm` | `body-parser@1.20.1` | 7.9 | 1 | 2 (1 / 1) | `debug: 2.6.9 (needs 4.4.3, version_lag_upgrade); qs: 6.11.0 (needs 6.16.1, confirmed_security_fix)` |
| 3 | `npm` | `serve-static@1.15.0` | 7.1 | 1 | 1 (1 / 0) | `send: 0.18.0 (needs 0.19.0, confirmed_security_fix)` |
| 4 | `npm` | `rimraf@3.0.2` | 4.9 | 1 | 1 (1 / 0) | `glob: ^7.1.3 (needs 14.0.6, confirmed_security_fix)` |
| 5 | `npm` | `@eslint/eslintrc@2.1.4` | 5.2 | 1 | 5 (0 / 5) | `ajv: ^6.12.4 (needs 8.20.0, version_lag_upgrade); globals: ^13.19.0 (needs 17.15.0, version_lag_upgrade); ignore: ^5.2.0 (needs 7.0.18, version_lag_upgrade) (+2 more)` |
| 6 | `npm` | `brace-expansion@1.1.22` | 7.1 | 1 | 4 (0 / 4) | `concat-map: 0.0.1 (needs 0.0.2, version_lag_upgrade)` |
| 7 | `npm` | `send@0.18.0` | 6.7 | 1 | 4 (0 / 4) | `debug: 2.6.9 (needs 4.4.3, version_lag_upgrade); mime: 1.6.0 (needs 4.1.2, version_lag_upgrade)` |
| 8 | `npm` | `espree@9.6.1` | 6.4 | 1 | 2 (0 / 2) | `eslint-visitor-keys: ^3.4.1 (needs 5.0.1, version_lag_upgrade)` |
| 9 | `npm` | `schema-utils@3.3.0` | 5.7 | 1 | 2 (0 / 2) | `ajv-keywords: ^3.5.2 (needs 5.1.0, version_lag_upgrade); ajv: ^6.12.5 (needs 8.20.0, version_lag_upgrade)` |
| 10 | `npm` | `globals@13.24.0` | 4.2 | 1 | 2 (0 / 2) | `type-fest: ^0.20.2 (needs 6.0.3, version_lag_upgrade)` |
| 11 | `npm` | `chalk@4.1.2` | 4.1 | 1 | 2 (0 / 2) | `ansi-styles: ^4.1.0 (needs 7.0.0, version_lag_upgrade); supports-color: ^7.1.0 (needs 11.0.0, version_lag_upgrade)` |
| 12 | `npm` | `import-fresh@3.3.1` | 3.8 | 1 | 2 (0 / 2) | `parent-module: ^1.0.0 (needs 3.2.0, version_lag_upgrade); resolve-from: ^4.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 13 | `npm` | `find-up@5.0.0` | 3.6 | 1 | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0, version_lag_upgrade); path-exists: ^4.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 14 | `npm` | `light-my-request@5.14.0` | 8.2 | 1 | 1 (0 / 1) | `set-cookie-parser: ^2.4.1 (needs 4.1.0, version_lag_upgrade)` |
| 15 | `npm` | `@fastify/ajv-compiler@3.6.0` | 7.8 | 1 | 1 (0 / 1) | `ajv-formats: ^2.1.1 (needs 3.0.1, version_lag_upgrade)` |

## 5. Top-5 Budgeted Community Interventions (Greedy Overlap-Aware Coverage)

Universe: `224` distinct `(root, leaf)` observed risk pairs across all `10` roots (overlap-deduplicated; excludes `intra_monorepo_pin == true` gatekeeper edges).

| Step (k) | Target Repo | Role (Gatekeeper / Shared Leaf) | New Risk Pairs Covered | Cumulative Coverage % | Distinct Roots Helped |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | `xtuc/webassemblyjs` | Shared Leaf | 15 | 6.7% (15/224) | 1 |
| 2 | `ajv-validator/ajv` | Gatekeeper + Shared Leaf | 6 | 9.4% (21/224) | 3 |
| 3 | `chalk/supports-color` | Gatekeeper + Shared Leaf | 4 | 11.2% (25/224) | 2 |
| 4 | `eslint/eslintrc` | Gatekeeper | 4 | 12.9% (29/224) | 1 |
| 5 | `epoberezkin/fast-deep-equal` | Shared Leaf | 3 | 14.3% (32/224) | 3 |

## 6. Representative Risk Paths

### `intermediary_blocked` (showing 5 of 133)

- `[npm]` `express@4.18.2 -> body-parser@1.20.1 -> debug@2.6.9` (signal: `scorecard_practice_weakness`, target: `4.4.3`, reason: `version_lag_upgrade` — blocked by `body-parser@1.20.1` constraint `2.6.9`)
- `[npm]` `express@4.18.2 -> body-parser@1.20.1 -> qs@6.11.0` (signal: `confirmed_osv_exposure`, target: `6.16.1`, reason: `osv_fixed_version_recorded` — blocked by `body-parser@1.20.1` constraint `6.11.0`)
- `[npm]` `express@4.18.2 -> finalhandler@1.2.0 -> debug@2.6.9` (signal: `scorecard_practice_weakness`, target: `4.4.3`, reason: `version_lag_upgrade` — blocked by `finalhandler@1.2.0` constraint `2.6.9`)
- `[npm]` `express@4.18.2 -> send@0.18.0 -> debug@2.6.9` (signal: `scorecard_practice_weakness`, target: `4.4.3`, reason: `version_lag_upgrade` — blocked by `send@0.18.0` constraint `2.6.9`)
- `[npm]` `express@4.18.2 -> send@0.18.0 -> mime@1.6.0` (signal: `scorecard_practice_weakness`, target: `4.1.2`, reason: `version_lag_upgrade` — blocked by `send@0.18.0` constraint `1.6.0`)

### `root_actionable` (showing 5 of 31)

- `[npm]` `express@4.18.2 -> array-flatten@1.1.1` (signal: `scorecard_practice_weakness`, target: `3.0.0`, reason: `version_lag_upgrade`)
- `[npm]` `express@4.18.2 -> body-parser@1.20.1` (signal: `confirmed_osv_exposure`, target: `1.20.9`, reason: `osv_fixed_version_recorded`)
- `[npm]` `express@4.18.2 -> cookie-signature@1.0.6` (signal: `scorecard_practice_weakness`, target: `1.2.2`, reason: `version_lag_upgrade`)
- `[npm]` `express@4.18.2 -> cookie@0.5.0` (signal: `confirmed_osv_exposure`, target: `0.7.0`, reason: `osv_fixed_version_recorded`)
- `[npm]` `express@4.18.2 -> debug@2.6.9` (signal: `scorecard_practice_weakness`, target: `4.4.3`, reason: `version_lag_upgrade`)

### `upstream_no_newer_fix` (showing 5 of 436)

- `[npm]` `express@4.18.2 -> depd@2.0.0` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@4.18.2 -> escape-html@1.0.3` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@4.18.2 -> safe-buffer@5.2.1` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@4.18.2 -> setprototypeof@1.2.0` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `express@4.18.2 -> utils-merge@1.0.1` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)

## 7. Reproducibility & GUAC v1.1.0 Export

- Every root's production runtime dependency graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`).
- Live OSV advisories (`guac_bundle/osv/*.osv.json`) and OpenSSF Scorecard snapshots (`guac_bundle/scorecard/*.scorecard.json`) are bundled alongside `guac/blocker_paths.graphql` for ingestion into GUAC v1.1.0.
