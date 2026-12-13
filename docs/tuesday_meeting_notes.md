# Tuesday Dec 15 `ossf/wg-bear` Meeting Cheat Sheet

## 30-Second Spoken Introduction

> "Hi everyone, I'm Vijayabaskar. I work in Python and Go on data pipelines and open-source tooling, and I'm applying for the Winter 2027 LFX mentorship on inherited supply-chain risk. To prepare, I read the existing BEAR pilots and built a small reproducible pilot across 16 high-Scorecard npm and PyPI projects looking at *who actually controls the fix* on each inherited risk path. Across 703 runtime paths, 97.6% were outside the root maintainer's direct control—either already at the latest version upstream or blocked by an intermediate package's version constraint, like `dbt-common` holding `dbt-core` back from newer releases of `agate` and `deepdiff`. I'd love to get your feedback on how this control split could help with fair reporting."

---

## 3 High-Signal Questions for Ejiro & Sal

1. **Ecosystem Priority Order:** For the full LFX study, which ecosystems should we prioritize first after npm and PyPI (e.g., Go, Maven, Cargo, RubyGems), and do you prefer equal sample sizes per ecosystem or weighting by ecosystem size?
2. **Fair Reporting Fit:** Does breaking inherited risk into `root_actionable` vs. `intermediary_blocked` (separating cross-repo gatekeepers from intra-monorepo pins) vs. `upstream_unfixed` align with how you envision Fair Reporting (Open Design Question #5), or are there other attribution dimensions you'd like tracked?
3. **Scorecard Coverage & Freshness:** When a transitive dependency's repository is missing from the Scorecard public API or has a stale scan date, should we run the Scorecard CLI locally as a fallback for all missing repos, or only above a certain dependent-count / criticality threshold?

---

## Plain-English Q&A Prep

- **`root_actionable`:** A safer or newer version of the weak dependency already exists, and no middle package's version range stops the root project from upgrading to it directly.
- **`intermediary_blocked`:** A newer or patched version exists upstream, but a middle dependency has a strict version rule (like `^7.2.0` or `<1.10`) that blocks the root project from pulling in that upgrade.
- **`intra_monorepo_pin`:** Both the blocking package and the target package live in the exact same GitHub repository (like `@webassemblyjs/*` packages pinning each other to `1.13.2`), so we filter those out to see real cross-repo gatekeepers.
- **`CycloneDX 1.6`:** A standard, machine-readable SBOM JSON format listing every production runtime package and who depends on whom, exported in deterministic sorted order so runs are reproducible.
- **`GUAC` (Graph for Understanding Artifact Composition):** An open-source supply-chain graph database that ingests our CycloneDX SBOMs, Scorecard results, and OSV advisories so anyone can query inherited risk paths via GraphQL.
