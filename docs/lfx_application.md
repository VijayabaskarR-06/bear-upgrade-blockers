# LFX Mentorship Winter 2027 Application — OpenSSF BEAR

**Project:** Measuring Inherited Supply Chain Risk Across Open Source Ecosystems (`ossf/wg-bear`)  
**Mentors:** Ejiro Oghenekome and Sal Kimmich  
**Repository:** https://github.com/VijayabaskarR-06/bear-upgrade-blockers  
**`ossf/wg-bear` Issue:** https://github.com/ossf/wg-bear/issues/96

---

## 1. Cover Letter

Dear Ejiro and Sal,

I am applying for the OpenSSF BEAR LFX Mentorship Winter 2027 project, *"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems."* I build data pipelines, API integrations, and developer tooling in Python and Go, and I actively contribute to open-source projects. OpenSSF BEAR's goal—giving maintainers and ecosystem stewards fair, empirical visibility into transitive supply-chain risk—directly matches the kind of reproducible security engineering I want to dedicate this mentorship to.

Rather than only reviewing the project brief, I studied the existing `ossf/wg-bear` pilot threads (`#44`, `#60`, `#77`, `#94`, `#95`) to see where I could add complementary empirical signal without duplicating prior work. Existing pilots show *whether* high-Scorecard projects inherit weak or vulnerable dependencies, so I built a reproducible, 29-test Python 3.11+ pilot—[`bear-upgrade-blockers`](https://github.com/VijayabaskarR-06/bear-upgrade-blockers) (shared in [ossf/wg-bear#96](https://github.com/ossf/wg-bear/issues/96))—to test an unexplored dimension directly relevant to Fair Reporting (Open Design Question #5): **who actually controls the fix** along each inherited production runtime path.

Using `deps.dev` cross-verified against native npm and PyPI manifests (strictly excluding `devDependencies` and dev/test extras), OSV batch queries, live Scorecard snapshots, and a fault-tolerant SQLite cache that never caches transient `429`/`5xx` errors, I ran the pipeline across 16 high-Scorecard roots (8 npm, 8 PyPI; 585 unique runtime packages) and classified 703 inherited risk paths:

- **97.6% (686 / 703)** of inherited risk paths were **outside the root maintainer's direct control** (`14.4%` intermediary-blocked + `83.2%` upstream-unfixed; only `2.4%` were `root_actionable`).
- Separating canonical GitHub repositories exposed that **73 of 96 npm blocked paths (76%) were intra-monorepo self-pins**, leaving **28 true cross-repo gatekeepers** (such as `dbt-common@1.39.0` blocking `dbt-core@1.12.8` from upgrading `agate` and `deepdiff`, or `cliui@9.0.1` blocking `yargs@18.2.1` on `string-width` and `wrap-ansi`).
- Every root's verified runtime graph exports as a deterministically sorted CycloneDX 1.6 SBOM bundled with Scorecard/OSV JSON and GraphQL queries for **GUAC v1.1.0**.

I would love to bring this engineering rigor to `ossf/wg-bear` and collaborate with you to scale the study across ecosystems and deliver a clean, reproducible public dataset and report.

Best regards,  
Vijayabaskar R

---

## 2. 12-Week Execution Plan

### Weeks 1–4 (Jan 2027) — Tooling, Prior-Work Review & Sampling Design
- Finalize the reproducible collection stack: Syft CycloneDX 1.6 SBOM generation (plus native lockfile/manifest verification for runtime-only graphs), OpenSSF Scorecard API with local CLI fallback for missing or stale repositories, OSV batch + advisory detail enrichment, and GUAC v1.1.0 ingestion.
- Synthesize methodology lessons from prior npm/PyPI studies and existing `ossf/wg-bear` pilots (`#44`, `#60`, `#77`, `#94`, `#95`).
- Lock in a stratified multi-ecosystem sample (banded by Criticality Score / dependent count) and agree on weak-dependency thresholds and fair-reporting metrics with Ejiro and Sal.

### By Week 6 (Feb 26, 2027) — Full Reproducible Data Collection
- Execute end-to-end collection across the full approved sample: production runtime-only CycloneDX 1.6 SBOMs, fresh Scorecard results, OSV advisories (with exact `fixed` events), and edge version-constraint metadata.
- Log all PURL-to-repository resolution gaps, archived/missing repos, and API fallback counts explicitly so coverage limits are transparent and auditable.

### By Week 8 (Mid-Mar 2027) — GUAC Ingestion & First Empirical Answers (Q1–Q3)
- Ingest all SBOM, Scorecard, and OSV artifacts into GUAC v1.1.0 and validate GraphQL traversal queries against the relational dataset.
- Deliver first empirical answers to **Q1** (most common failing Scorecard checks by ecosystem), **Q2** (hidden transitive risk inherited by high-scoring roots), and **Q3** (shared weak points and top cross-repo gatekeeper intermediaries, separated from intra-monorepo pins).

### Weeks 9–11 (Late Mar–Apr 2027) — Pattern Analysis & Public Dataset Release
- Run deep-dive sensitivity analyses: Scorecard threshold sensitivity, dependency-depth impact, and the fair-reporting control split (`root_actionable` vs. `intermediary_blocked` [OSV-fix vs. version-lag, cross-repo vs. monorepo] vs. `upstream_unfixed`).
- Clean, document, and publish the reproducible public dataset (JSON/CSV + GUAC bundle + schema documentation).

### Week 12 (Apr 30, 2027) — Final Report, User Guide & Community Presentation
- Finalize the written OpenSSF BEAR research report incorporating mentor and working-group feedback.
- Publish a step-by-step reproducibility user guide so anyone can re-run the pipeline and GUAC queries from scratch.
- Deliver the final community presentation to `ossf/wg-bear`.
