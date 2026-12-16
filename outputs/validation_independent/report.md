# OpenSSF BEAR Pilot Report (v2): Inherited Upgrade Blockers & Signal Separation

Generated: `2026-12-16T07:14:19.129446+00:00`  
Scorecard Practice-Weakness Threshold: `< 5.0`  
Roots Analyzed: `20` (10 npm, 10 PyPI) — **production runtime dependencies only**.

## 1. Executive Summary & Evidence-Type Separation

- **Observed risk paths analyzed (`confirmed_osv_exposure` + `scorecard_practice_weakness`):** `540`
  - **`confirmed_osv_exposure`** (active OSV advisory on resolved version): `6` paths
  - **`scorecard_practice_weakness`** (0 OSV advisories, Scorecard `< 5.0`): `534` paths
- **`incomplete_observation` (excluded from risk percentages):** `80` root-to-dependency pairs across `61` unique packages (`7` unmapped repository URL, `73` missing Scorecard result).
- **`root_actionable`:** `11` / `540` (`2.0%`) — a newer/fixed version exists upstream and no intermediate constraint blocks upgrading.
- **`intermediary_blocked`:** `185` / `540` (`34.3%`) — a newer/fixed release exists upstream, but an intermediate dependency constraint blocks the upgrade.
  - By blocker scope: `185` cross-repo vs. `0` intra-monorepo pin (`intra_monorepo_pin == true`).
  - By upgrade evidence: `3` confirmed security fix (`blocks_osv_fix == true`) vs. `182` `version_lag_upgrade` on a low-Scorecard repo (`blocks_osv_fix == false`).
- **`upstream_no_newer_fix`:** `344` / `540` (`63.7%`) — either `no_osv_fixed_version_recorded` in OSV or `already_at_latest_release` on npm/PyPI.
- **Outside Direct Root Control (`intermediary_blocked` + `upstream_no_newer_fix`):** `529` / `540` (`98.0%`).

## 2a. Classification Breakdown by Risk Signal Type

| Risk Signal | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `confirmed_osv_exposure` | 6 | 3 (50.0%) | 3 (50.0%) (3 / 0) | 3 / 0 | 0 (0.0%) | 3 (50.0%) |
| `scorecard_practice_weakness` | 534 | 8 (1.5%) | 182 (34.1%) (182 / 0) | 0 / 182 | 344 (64.4%) | 526 (98.5%) |

## 2b. Classification Breakdown by Ecosystem

| Scope | Paths (n) | `root_actionable` | `intermediary_blocked` (Cross-Repo / Monorepo) | Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | `upstream_no_newer_fix` | Outside Root Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall** | 540 | 11 (2.0%) | 185 (34.3%) (185 / 0) | 3 / 182 | 344 (63.7%) | 529 (98.0%) |
| `npm` | 505 | 11 (2.2%) | 185 (36.6%) (185 / 0) | 3 / 182 | 309 (61.2%) | 494 (97.8%) |
| `pypi` | 35 | 0 (0.0%) | 0 (0.0%) (0 / 0) | 0 / 0 | 35 (100.0%) | 35 (100.0%) |

## 3. Root Project Summary

| Ecosystem | Root Project | Scorecard | Runtime Deps | OSV Deps | Scorecard <5.0 Deps | Incomplete Obs. | Risk Paths | `root_actionable` | `intermediary_blocked` | `upstream_no_newer_fix` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `npm` | `cheerio@1.2.0` | 8.4 | 22 | 1 | 2 | 1 | 5 | 0 | 2 | 3 |
| `npm` | `koa@3.3.0` | 7.7 | 35 | 0 | 14 | 1 | 18 | 0 | 2 | 16 |
| `npm` | `postcss@8.5.35` | 7.6 | 3 | 0 | 2 | 0 | 2 | 0 | 0 | 2 |
| `npm` | `stylelint@18.2.0` | 7.5 | 29 | 0 | 10 | 1 | 11 | 1 | 1 | 9 |
| `npm` | `semantic-release@26.0.2` | 7.2 | 277 | 0 | 180 | 24 | 389 | 1 | 167 | 221 |
| `npm` | `@babel/core@7.26.0` | 6.9 | 38 | 0 | 13 | 5 | 45 | 1 | 11 | 33 |
| `npm` | `socket.io@4.8.4` | 6.7 | 20 | 0 | 3 | 0 | 7 | 0 | 0 | 7 |
| `npm` | `sharp@0.35.6` | 6.7 | 3 | 0 | 1 | 1 | 1 | 0 | 0 | 1 |
| `npm` | `sequelize@6.37.8` | 6.6 | 20 | 1 | 8 | 0 | 9 | 4 | 0 | 5 |
| `npm` | `mocha@12.0.3` | 6.2 | 24 | 2 | 14 | 0 | 18 | 4 | 2 | 12 |
| `pypi` | `ansible-core@2.22.1` | 7.1 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `pypi` | `flask@3.1.3` | 7.1 | 6 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| `pypi` | `pydantic@2.14.4` | 6.8 | 4 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| `pypi` | `ray@2.61.0` | 6.3 | 16 | 0 | 1 | 3 | 1 | 0 | 0 | 1 |
| `pypi` | `kubernetes@37.0.3` | 6.2 | 26 | 0 | 4 | 3 | 4 | 0 | 0 | 4 |
| `pypi` | `transformers@5.27.1` | 6.2 | 32 | 0 | 4 | 10 | 6 | 0 | 0 | 6 |
| `pypi` | `datasets@5.2.0` | 6.2 | 23 | 0 | 3 | 4 | 3 | 0 | 0 | 3 |
| `pypi` | `sphinx@9.2.0` | 5.8 | 21 | 0 | 8 | 3 | 8 | 0 | 0 | 8 |
| `pypi` | `google-cloud-storage@3.18.1` | 5.8 | 20 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| `pypi` | `mlflow@3.18.1` | 5.4 | 88 | 0 | 9 | 18 | 13 | 0 | 0 | 13 |

## 4. Gatekeeper Intermediaries

### 4a. All `intermediary_blocked` Gatekeepers (Including Intra-Monorepo Pins)

| Rank | Ecosystem | Intermediary | Scorecard | Scope | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | --- | ---: | ---: | --- |
| 1 | `npm` | `@babel/code-frame@7.29.17` | 6.9 | `cross-repo` | 2 | 12 (0 / 12) | `js-tokens: ^4.0.0 (needs 10.0.3, version_lag_upgrade)` |
| 2 | `npm` | `cosmiconfig@10.0.1` | 4.5 | `cross-repo` | 2 | 2 (0 / 2) | `env-paths: ^2.2.1 (needs 4.0.0, version_lag_upgrade)` |
| 3 | `npm` | `css-select@5.2.2` | 6.6 | `cross-repo` | 1 | 1 (1 / 0) | `css-what: ^6.1.0 (needs 8.1.0, confirmed_security_fix)` |
| 4 | `npm` | `glob@13.0.7` | 5.8 | `cross-repo` | 1 | 1 (1 / 0) | `minimatch: ^10.2.2 (needs 11.0.8, confirmed_security_fix)` |
| 5 | `npm` | `cheerio-select@2.1.0` | 5.3 | `cross-repo` | 1 | 1 (1 / 0) | `css-what: ^6.1.0 (needs 8.1.0, confirmed_security_fix)` |
| 6 | `npm` | `execa@8.0.1` | 4.3 | `cross-repo` | 1 | 12 (0 / 12) | `cross-spawn: ^7.0.3 (needs 8.0.0, version_lag_upgrade); human-signals: ^5.0.0 (needs 8.0.1, version_lag_upgrade); is-stream: ^3.0.0 (needs 4.0.1, version_lag_upgrade) (+3 more)` |
| 7 | `npm` | `string-width@4.2.3` | 3.8 | `cross-repo` | 1 | 12 (0 / 12) | `emoji-regex: ^8.0.0 (needs 11.0.0, version_lag_upgrade); is-fullwidth-code-point: ^3.0.0 (needs 5.1.0, version_lag_upgrade); strip-ansi: ^6.0.1 (needs 7.2.0, version_lag_upgrade)` |
| 8 | `npm` | `readable-stream@2.3.8` | 5.3 | `cross-repo` | 1 | 8 (0 / 8) | `safe-buffer: ~5.1.1 (needs 5.2.1, version_lag_upgrade); string_decoder: ~1.1.1 (needs 1.4.0, version_lag_upgrade)` |
| 9 | `npm` | `aggregate-error@5.1.0` | 4.0 | `cross-repo` | 1 | 6 (0 / 6) | `clean-stack: ^5.2.0 (needs 7.0.0, version_lag_upgrade); indent-string: ^5.0.0 (needs 6.0.0, version_lag_upgrade)` |
| 10 | `npm` | `strip-ansi@6.0.1` | 3.6 | `cross-repo` | 1 | 6 (0 / 6) | `ansi-regex: ^5.0.1 (needs 6.6.0, version_lag_upgrade)` |
| 11 | `npm` | `validate-npm-package-license@3.0.4` | 2.9 | `cross-repo` | 1 | 6 (0 / 6) | `spdx-correct: ^3.0.0 (needs 4.0.0, version_lag_upgrade); spdx-expression-parse: ^3.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 12 | `npm` | `node-emoji@2.2.0` | 3.4 | `cross-repo` | 1 | 4 (0 / 4) | `@sindresorhus/is: ^4.6.0 (needs 8.1.0, version_lag_upgrade); char-regex: ^1.0.2 (needs 2.0.2, version_lag_upgrade); emojilib: ^2.4.0 (needs 4.0.3, version_lag_upgrade) (+1 more)` |
| 13 | `npm` | `string_decoder@1.1.1` | 3.4 | `cross-repo` | 1 | 4 (0 / 4) | `safe-buffer: ~5.1.0 (needs 5.2.1, version_lag_upgrade)` |
| 14 | `npm` | `which@2.0.2` | 5.5 | `cross-repo` | 1 | 3 (0 / 3) | `isexe: ^2.0.0 (needs 4.0.0, version_lag_upgrade)` |
| 15 | `npm` | `cliui@7.0.4` | 5.1 | `cross-repo` | 1 | 3 (0 / 3) | `string-width: ^4.2.0 (needs 9.0.0, version_lag_upgrade); strip-ansi: ^6.0.0 (needs 7.2.0, version_lag_upgrade); wrap-ansi: ^7.0.0 (needs 10.0.2, version_lag_upgrade)` |

### 4b. Cross-Repo Gatekeepers Only (`intra_monorepo_pin == false`)

| Rank | Ecosystem | Intermediary | Scorecard | Roots Blocked | Paths Blocked (`confirmed_security_fix` / `version_lag_upgrade`) | Exact Blocking Constraint(s) |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | `npm` | `@babel/code-frame@7.29.17` | 6.9 | 2 | 12 (0 / 12) | `js-tokens: ^4.0.0 (needs 10.0.3, version_lag_upgrade)` |
| 2 | `npm` | `cosmiconfig@10.0.1` | 4.5 | 2 | 2 (0 / 2) | `env-paths: ^2.2.1 (needs 4.0.0, version_lag_upgrade)` |
| 3 | `npm` | `css-select@5.2.2` | 6.6 | 1 | 1 (1 / 0) | `css-what: ^6.1.0 (needs 8.1.0, confirmed_security_fix)` |
| 4 | `npm` | `glob@13.0.7` | 5.8 | 1 | 1 (1 / 0) | `minimatch: ^10.2.2 (needs 11.0.8, confirmed_security_fix)` |
| 5 | `npm` | `cheerio-select@2.1.0` | 5.3 | 1 | 1 (1 / 0) | `css-what: ^6.1.0 (needs 8.1.0, confirmed_security_fix)` |
| 6 | `npm` | `execa@8.0.1` | 4.3 | 1 | 12 (0 / 12) | `cross-spawn: ^7.0.3 (needs 8.0.0, version_lag_upgrade); human-signals: ^5.0.0 (needs 8.0.1, version_lag_upgrade); is-stream: ^3.0.0 (needs 4.0.1, version_lag_upgrade) (+3 more)` |
| 7 | `npm` | `string-width@4.2.3` | 3.8 | 1 | 12 (0 / 12) | `emoji-regex: ^8.0.0 (needs 11.0.0, version_lag_upgrade); is-fullwidth-code-point: ^3.0.0 (needs 5.1.0, version_lag_upgrade); strip-ansi: ^6.0.1 (needs 7.2.0, version_lag_upgrade)` |
| 8 | `npm` | `readable-stream@2.3.8` | 5.3 | 1 | 8 (0 / 8) | `safe-buffer: ~5.1.1 (needs 5.2.1, version_lag_upgrade); string_decoder: ~1.1.1 (needs 1.4.0, version_lag_upgrade)` |
| 9 | `npm` | `aggregate-error@5.1.0` | 4.0 | 1 | 6 (0 / 6) | `clean-stack: ^5.2.0 (needs 7.0.0, version_lag_upgrade); indent-string: ^5.0.0 (needs 6.0.0, version_lag_upgrade)` |
| 10 | `npm` | `strip-ansi@6.0.1` | 3.6 | 1 | 6 (0 / 6) | `ansi-regex: ^5.0.1 (needs 6.6.0, version_lag_upgrade)` |
| 11 | `npm` | `validate-npm-package-license@3.0.4` | 2.9 | 1 | 6 (0 / 6) | `spdx-correct: ^3.0.0 (needs 4.0.0, version_lag_upgrade); spdx-expression-parse: ^3.0.0 (needs 5.0.0, version_lag_upgrade)` |
| 12 | `npm` | `node-emoji@2.2.0` | 3.4 | 1 | 4 (0 / 4) | `@sindresorhus/is: ^4.6.0 (needs 8.1.0, version_lag_upgrade); char-regex: ^1.0.2 (needs 2.0.2, version_lag_upgrade); emojilib: ^2.4.0 (needs 4.0.3, version_lag_upgrade) (+1 more)` |
| 13 | `npm` | `string_decoder@1.1.1` | 3.4 | 1 | 4 (0 / 4) | `safe-buffer: ~5.1.0 (needs 5.2.1, version_lag_upgrade)` |
| 14 | `npm` | `which@2.0.2` | 5.5 | 1 | 3 (0 / 3) | `isexe: ^2.0.0 (needs 4.0.0, version_lag_upgrade)` |
| 15 | `npm` | `cliui@7.0.4` | 5.1 | 1 | 3 (0 / 3) | `string-width: ^4.2.0 (needs 9.0.0, version_lag_upgrade); strip-ansi: ^6.0.0 (needs 7.2.0, version_lag_upgrade); wrap-ansi: ^7.0.0 (needs 10.0.2, version_lag_upgrade)` |

## 5. Top-5 Budgeted Community Interventions (Greedy Overlap-Aware Coverage)

Universe: `280` distinct `(root, leaf)` observed risk pairs across all `20` roots (overlap-deduplicated; excludes `intra_monorepo_pin == true` gatekeeper edges).

| Step (k) | Target Repo | Role (Gatekeeper / Shared Leaf) | New Risk Pairs Covered | Cumulative Coverage % | Distinct Roots Helped |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | `sindresorhus/execa` | Gatekeeper + Shared Leaf | 10 | 3.6% (10/280) | 1 |
| 2 | `chalk/chalk` | Gatekeeper + Shared Leaf | 8 | 6.4% (18/280) | 1 |
| 3 | `sindresorhus/string-width` | Gatekeeper + Shared Leaf | 7 | 8.9% (25/280) | 1 |
| 4 | `alexeyraspopov/picocolors` | Shared Leaf | 5 | 10.7% (30/280) | 5 |
| 5 | `debug-js/debug` | Shared Leaf | 5 | 12.5% (35/280) | 5 |

## 6. Representative Risk Paths

### `intermediary_blocked` (showing 5 of 185)

- `[npm]` `cheerio@1.2.0 -> cheerio-select@2.1.0 -> css-what@6.2.2` (signal: `confirmed_osv_exposure`, target: `8.1.0`, reason: `osv_fixed_version_recorded` — blocked by `cheerio-select@2.1.0` constraint `^6.1.0`)
- `[npm]` `cheerio@1.2.0 -> cheerio-select@2.1.0 -> css-select@5.2.2 -> css-what@6.2.2` (signal: `confirmed_osv_exposure`, target: `8.1.0`, reason: `osv_fixed_version_recorded` — blocked by `css-select@5.2.2` constraint `^6.1.0`)
- `[npm]` `koa@3.3.0 -> http-assert@1.5.0 -> deep-equal@1.0.1` (signal: `scorecard_practice_weakness`, target: `2.2.3`, reason: `version_lag_upgrade` — blocked by `http-assert@1.5.0` constraint `~1.0.1`)
- `[npm]` `koa@3.3.0 -> http-assert@1.5.0 -> http-errors@1.8.1 -> depd@1.1.2` (signal: `scorecard_practice_weakness`, target: `2.0.0`, reason: `version_lag_upgrade` — blocked by `http-errors@1.8.1` constraint `~1.1.2`)
- `[npm]` `stylelint@18.2.0 -> cosmiconfig@10.0.1 -> env-paths@2.2.1` (signal: `scorecard_practice_weakness`, target: `4.0.0`, reason: `version_lag_upgrade` — blocked by `cosmiconfig@10.0.1` constraint `^2.2.1`)

### `root_actionable` (showing 5 of 11)

- `[npm]` `stylelint@18.2.0 -> ignore@7.0.17` (signal: `scorecard_practice_weakness`, target: `7.0.18`, reason: `version_lag_upgrade`)
- `[npm]` `semantic-release@26.0.2 -> marked-terminal@7.3.1` (signal: `scorecard_practice_weakness`, target: `8.0.2`, reason: `version_lag_upgrade`)
- `[npm]` `@babel/core@7.26.0 -> @babel/helper-compilation-targets@7.29.17 -> browserslist@4.29.6 -> caniuse-lite@1.0.30001833` (signal: `scorecard_practice_weakness`, target: `1.0.30001834`, reason: `version_lag_upgrade`)
- `[npm]` `sequelize@6.37.8 -> inflection@1.13.4` (signal: `scorecard_practice_weakness`, target: `3.0.2`, reason: `version_lag_upgrade`)
- `[npm]` `sequelize@6.37.8 -> moment-timezone@0.5.48` (signal: `scorecard_practice_weakness`, target: `0.6.6`, reason: `version_lag_upgrade`)

### `upstream_no_newer_fix` (showing 5 of 344)

- `[npm]` `cheerio@1.2.0 -> encoding-sniffer@0.2.1 -> whatwg-encoding@3.1.1` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `cheerio@1.2.0 -> encoding-sniffer@0.2.1 -> iconv-lite@0.6.3 -> safer-buffer@2.1.2` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `cheerio@1.2.0 -> encoding-sniffer@0.2.1 -> whatwg-encoding@3.1.1 -> iconv-lite@0.6.3 -> safer-buffer@2.1.2` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `koa@3.3.0 -> cookies@0.9.2` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)
- `[npm]` `koa@3.3.0 -> delegates@1.0.0` (signal: `scorecard_practice_weakness`, target: `none`, reason: `already_at_latest_release`)

## 7. Reproducibility & GUAC v1.1.0 Export

- Every root's production runtime dependency graph is exported as a deterministically sorted CycloneDX 1.6 JSON SBOM (`guac_bundle/sboms/*.cdx.json`).
- Live OSV advisories (`guac_bundle/osv/*.osv.json`) and OpenSSF Scorecard snapshots (`guac_bundle/scorecard/*.scorecard.json`) are bundled alongside `guac/blocker_paths.graphql` for ingestion into GUAC v1.1.0.
