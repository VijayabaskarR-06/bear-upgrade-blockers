# OpenSSF BEAR Pilot Report: Inherited Upgrade Blockers

Generated: `2026-12-13T10:04:53.862307+00:00`  
Scorecard Weak-Dependency Threshold: `< 5.0` (or any OSV advisory)  
Roots Analyzed: `16` (8 npm, 8 PyPI) — **production runtime dependencies only**.

## 1. Executive Summary & Fair-Reporting Split

- **Total inherited risk paths analyzed:** `703`
- **`root_actionable`:** `17` (`2.4%`) — fix/newer release exists upstream and no intermediate constraint blocks upgrading.
- **`intermediary_blocked`:** `101` (`14.4%`) — fix/newer release exists upstream, but an intermediate dependency's version constraint blocks the upgrade.
  - By blocker scope: `28` cross-repo vs. `73` intra-monorepo pin (`intra_monorepo_pin == true`).
  - By fix urgency: `0` blocking an active OSV fix (`blocks_osv_fix == true`) vs. `101` version-lag on a low-Scorecard repo (`blocks_osv_fix == false`).
- **`upstream_unfixed`:** `585` (`83.2%`) — no fixed version exists in OSV or the weak dependency is already at its latest published release.
- **Outside Root Maintainer Control (`intermediary_blocked` + `upstream_unfixed`):** `686` / `703` (`97.6%`).

## 2. Classification Breakdown by Ecosystem

| Scope | Total Paths | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked OSV-Fix / Version-Lag | `upstream_unfixed` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall** | 703 | 17 (2.4%) | 101 (14.4%) (28 / 73) | 0 / 101 | 585 (83.2%) | 686 (97.6%) |
| `npm` | 432 | 10 (2.3%) | 96 (22.2%) (23 / 73) | 0 / 96 | 326 (75.5%) | 422 (97.7%) |
| `pypi` | 271 | 7 (2.6%) | 5 (1.8%) (5 / 0) | 0 / 5 | 259 (95.6%) | 264 (97.4%) |

## 3. Root Project Summary

| Ecosystem | Root Project | Scorecard | Runtime Deps | Weak/Vuln Deps | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_unfixed` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `npm` | `express@5.3.0` | 8.9 | 67 | 20 | 123 | 0 | 0 | 123 |
| `npm` | `fastify@5.12.9` | 8.4 | 47 | 17 | 46 | 1 | 1 | 44 |
| `npm` | `axios@1.22.0` | 7.4 | 28 | 13 | 21 | 1 | 2 | 18 |
| `npm` | `webpack@5.113.0` | 7.3 | 61 | 38 | 161 | 1 | 76 | 84 |
| `npm` | `yargs@18.2.1` | 7.2 | 13 | 10 | 22 | 1 | 6 | 15 |
| `npm` | `vite@8.4.2` | 6.8 | 12 | 4 | 4 | 0 | 0 | 4 |
| `npm` | `eslint@10.17.0` | 6.6 | 75 | 39 | 52 | 5 | 11 | 36 |
| `npm` | `next@16.5.1` | 6.2 | 11 | 3 | 3 | 1 | 0 | 2 |
| `pypi` | `apache-airflow@3.4.1` | 7.7 | 115 | 26 | 84 | 2 | 0 | 82 |
| `pypi` | `streamlit@1.68.0` | 7.4 | 33 | 2 | 2 | 0 | 0 | 2 |
| `pypi` | `boto3@1.44.23` | 7.4 | 6 | 1 | 2 | 0 | 0 | 2 |
| `pypi` | `prefect@3.9.8` | 7.2 | 98 | 27 | 38 | 0 | 0 | 38 |
| `pypi` | `celery@5.7.0` | 7.1 | 14 | 4 | 4 | 0 | 0 | 4 |
| `pypi` | `scrapy@2.20.0` | 7.1 | 47 | 3 | 3 | 0 | 0 | 3 |
| `pypi` | `jupyterlab@4.6.7` | 7.0 | 79 | 20 | 94 | 0 | 0 | 94 |
| `pypi` | `dbt-core@1.12.8` | 6.3 | 56 | 14 | 44 | 5 | 5 | 34 |

## 4. Gatekeeper Intermediaries

### 4a. All `intermediary_blocked` Gatekeepers (Including Intra-Monorepo Pins)

| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (OSV-Fix / Version-Lag) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | --- | ---: | ---: | --- |
| 1 | `npm` | `@webassemblyjs/ast@1.14.1` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/helper-numbers: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version-lag)` |
| 2 | `npm` | `@webassemblyjs/helper-numbers@1.13.2` | 1.7 | `monorepo-pin` | 1 | 22 (0 / 22) | `@webassemblyjs/floating-point-hex-parser: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version-lag)` |
| 3 | `npm` | `@webassemblyjs/wasm-parser@1.14.1` | 1.7 | `monorepo-pin` | 1 | 15 (0 / 15) | `@webassemblyjs/helper-api-error: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version-lag) (+2 more)` |
| 4 | `npm` | `@webassemblyjs/wasm-gen@1.14.1` | 1.7 | `monorepo-pin` | 1 | 12 (0 / 12) | `@webassemblyjs/helper-wasm-bytecode: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/ieee754: 1.13.2 (needs 1.14.1, version-lag); @webassemblyjs/leb128: 1.13.2 (needs 1.14.1, version-lag) (+1 more)` |
| 5 | `pypi` | `dbt-common@1.39.0` | N/A | `cross-repo` | 1 | 4 (0 / 4) | `agate: <1.10,>=1.7.0 (needs 1.14.2, version-lag); deepdiff: <9.0,>=7.0 (needs 9.3.0, version-lag)` |
| 6 | `npm` | `cliui@9.0.1` | 5.1 | `cross-repo` | 1 | 2 (0 / 2) | `string-width: ^7.2.0 (needs 9.0.0, version-lag); wrap-ansi: ^9.0.0 (needs 10.0.2, version-lag)` |
| 7 | `npm` | `string-width@7.2.0` | 3.8 | `cross-repo` | 1 | 2 (0 / 2) | `emoji-regex: ^10.3.0 (needs 11.0.0, version-lag)` |
| 8 | `npm` | `wrap-ansi@9.0.2` | 3.8 | `cross-repo` | 1 | 2 (0 / 2) | `ansi-styles: ^6.2.1 (needs 7.0.0, version-lag); string-width: ^7.0.0 (needs 9.0.0, version-lag)` |
| 9 | `npm` | `find-up@5.0.0` | 3.6 | `cross-repo` | 1 | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0, version-lag); path-exists: ^4.0.0 (needs 5.0.0, version-lag)` |
| 10 | `npm` | `pino@10.4.0` | 6.6 | `cross-repo` | 1 | 1 (0 / 1) | `safe-stable-stringify: ^2.3.1 (needs 3.0.1, version-lag)` |
| 11 | `npm` | `jest-worker@27.5.1` | 5.8 | `cross-repo` | 1 | 1 (0 / 1) | `supports-color: ^8.0.0 (needs 11.0.0, version-lag)` |
| 12 | `npm` | `which@2.0.2` | 5.5 | `cross-repo` | 1 | 1 (0 / 1) | `isexe: ^2.0.0 (needs 4.0.0, version-lag)` |
| 13 | `npm` | `ajv@6.15.0` | 4.8 | `cross-repo` | 1 | 1 (0 / 1) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version-lag)` |
| 14 | `npm` | `form-data@4.0.7` | 4.2 | `cross-repo` | 1 | 1 (0 / 1) | `asynckit: ^0.4.0 (needs 0.5.0, version-lag)` |
| 15 | `npm` | `https-proxy-agent@5.0.1` | 3.9 | `cross-repo` | 1 | 1 (0 / 1) | `agent-base: 6 (needs 9.0.0, version-lag)` |

### 4b. Cross-Repo Gatekeepers Only (`intra_monorepo_pin == false`)

| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (OSV-Fix / Version-Lag) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | `pypi` | `dbt-common@1.39.0` | N/A | 1 | 4 (0 / 4) | `agate: <1.10,>=1.7.0 (needs 1.14.2, version-lag); deepdiff: <9.0,>=7.0 (needs 9.3.0, version-lag)` |
| 2 | `npm` | `cliui@9.0.1` | 5.1 | 1 | 2 (0 / 2) | `string-width: ^7.2.0 (needs 9.0.0, version-lag); wrap-ansi: ^9.0.0 (needs 10.0.2, version-lag)` |
| 3 | `npm` | `string-width@7.2.0` | 3.8 | 1 | 2 (0 / 2) | `emoji-regex: ^10.3.0 (needs 11.0.0, version-lag)` |
| 4 | `npm` | `wrap-ansi@9.0.2` | 3.8 | 1 | 2 (0 / 2) | `ansi-styles: ^6.2.1 (needs 7.0.0, version-lag); string-width: ^7.0.0 (needs 9.0.0, version-lag)` |
| 5 | `npm` | `find-up@5.0.0` | 3.6 | 1 | 2 (0 / 2) | `locate-path: ^6.0.0 (needs 8.0.0, version-lag); path-exists: ^4.0.0 (needs 5.0.0, version-lag)` |
| 6 | `npm` | `pino@10.4.0` | 6.6 | 1 | 1 (0 / 1) | `safe-stable-stringify: ^2.3.1 (needs 3.0.1, version-lag)` |
| 7 | `npm` | `jest-worker@27.5.1` | 5.8 | 1 | 1 (0 / 1) | `supports-color: ^8.0.0 (needs 11.0.0, version-lag)` |
| 8 | `npm` | `which@2.0.2` | 5.5 | 1 | 1 (0 / 1) | `isexe: ^2.0.0 (needs 4.0.0, version-lag)` |
| 9 | `npm` | `ajv@6.15.0` | 4.8 | 1 | 1 (0 / 1) | `json-schema-traverse: ^0.4.1 (needs 1.0.0, version-lag)` |
| 10 | `npm` | `form-data@4.0.7` | 4.2 | 1 | 1 (0 / 1) | `asynckit: ^0.4.0 (needs 0.5.0, version-lag)` |
| 11 | `npm` | `https-proxy-agent@5.0.1` | 3.9 | 1 | 1 (0 / 1) | `agent-base: 6 (needs 9.0.0, version-lag)` |
| 12 | `npm` | `p-limit@3.1.0` | 3.9 | 1 | 1 (0 / 1) | `yocto-queue: ^0.1.0 (needs 1.2.2, version-lag)` |
| 13 | `npm` | `supports-color@8.1.1` | 3.7 | 1 | 1 (0 / 1) | `has-flag: ^4.0.0 (needs 5.0.1, version-lag)` |
| 14 | `npm` | `cross-spawn@7.1.2` | 3.6 | 1 | 1 (0 / 1) | `path-key: ^3.1.0 (needs 4.0.0, version-lag)` |
| 15 | `npm` | `locate-path@6.0.0` | 3.6 | 1 | 1 (0 / 1) | `p-locate: ^5.0.0 (needs 7.0.0, version-lag)` |

## 5. Representative Risk Paths

### `intermediary_blocked` (showing 5 of 101)

- `[npm]` `fastify@5.12.9 -> pino@10.4.0 -> safe-stable-stringify@2.5.0` (risk: `low_scorecard`, target: `3.0.1`, reason: `latest_release` — blocked by `pino@10.4.0` constraint `^2.3.1`)
- `[npm]` `axios@1.22.0 -> form-data@4.0.7 -> asynckit@0.4.0` (risk: `low_scorecard`, target: `0.5.0`, reason: `latest_release` — blocked by `form-data@4.0.7` constraint `^0.4.0`)
- `[npm]` `axios@1.22.0 -> https-proxy-agent@5.0.1 -> agent-base@6.0.2` (risk: `low_scorecard`, target: `9.0.0`, reason: `latest_release` — blocked by `https-proxy-agent@5.0.1` constraint `6`)
- `[npm]` `webpack@5.113.0 -> @webassemblyjs/ast@1.14.1 -> @webassemblyjs/helper-numbers@1.13.2` (risk: `low_scorecard`, target: `1.14.1`, reason: `latest_release` — blocked by `@webassemblyjs/ast@1.14.1` constraint `1.13.2`)
- `[npm]` `webpack@5.113.0 -> @webassemblyjs/ast@1.14.1 -> @webassemblyjs/helper-wasm-bytecode@1.13.2` (risk: `low_scorecard`, target: `1.14.1`, reason: `latest_release` — blocked by `@webassemblyjs/ast@1.14.1` constraint `1.13.2`)

### `root_actionable` (showing 5 of 17)

- `[npm]` `fastify@5.12.9 -> light-my-request@6.8.4 -> set-cookie-parser@4.0.0` (risk: `low_scorecard`, target: `4.1.0`, reason: `latest_release`)
- `[npm]` `axios@1.22.0 -> https-proxy-agent@5.0.1` (risk: `low_scorecard`, target: `9.1.0`, reason: `latest_release`)
- `[npm]` `webpack@5.113.0 -> browserslist@4.29.6 -> caniuse-lite@1.0.30001832` (risk: `low_scorecard`, target: `1.0.30001833`, reason: `latest_release`)
- `[npm]` `yargs@18.2.1 -> string-width@8.3.0` (risk: `low_scorecard`, target: `9.0.0`, reason: `latest_release`)
- `[npm]` `eslint@10.17.0 -> ajv@6.15.0` (risk: `low_scorecard`, target: `8.20.0`, reason: `latest_release`)

### `upstream_unfixed` (showing 5 of 585)

- `[npm]` `express@5.3.0 -> cookie-signature@1.2.2` (risk: `low_scorecard`, target: `none`, reason: `already_latest`)
- `[npm]` `express@5.3.0 -> debug@4.4.3` (risk: `low_scorecard`, target: `none`, reason: `already_latest`)
- `[npm]` `express@5.3.0 -> depd@2.0.0` (risk: `low_scorecard`, target: `none`, reason: `already_latest`)
- `[npm]` `express@5.3.0 -> escape-html@1.0.3` (risk: `low_scorecard`, target: `none`, reason: `already_latest`)
- `[npm]` `express@5.3.0 -> merge-descriptors@2.0.0` (risk: `low_scorecard`, target: `none`, reason: `already_latest`)

## 6. Reproducibility & GUAC v1.1.0 Export

- Every root's production runtime dependency graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`).
- Live OSV advisories (`guac_bundle/osv/*.osv.json`) and OpenSSF Scorecard snapshots (`guac_bundle/scorecard/*.scorecard.json`) are bundled alongside `guac/blocker_paths.graphql` for ingestion into GUAC v1.1.0.
