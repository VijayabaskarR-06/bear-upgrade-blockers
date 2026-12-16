from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from packaging.version import InvalidVersion, Version

from bear_blockers.cache import CachedHttpClient
from bear_blockers.graph import NPM_REGISTRY, PYPI_API
from bear_blockers.models import (
    DependencyNode,
    Ecosystem,
    OsvAdvisory,
    PackageEnrichment,
    ScorecardResult,
)
from bear_blockers.semver import (
    SemVer,
    compare_versions,
    is_prerelease,
    normalize_package_name,
)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
SCORECARD_API = "https://api.securityscorecards.dev/projects/github.com"

_OSV_ECOSYSTEM_MAP = {"npm": "npm", "pypi": "PyPI"}


@dataclass
class EnrichmentBundle:
    enrichments: dict[str, PackageEnrichment] = field(default_factory=dict)
    raw_osv: dict[str, dict[str, Any]] = field(default_factory=dict)
    raw_scorecard: dict[str, dict[str, Any]] = field(default_factory=dict)


def _extract_fixed_versions(
    vuln_data: dict[str, Any],
    ecosystem: Ecosystem,
    package_name: str,
) -> list[str]:
    target_eco = _OSV_ECOSYSTEM_MAP[ecosystem].lower()
    norm_pkg = normalize_package_name(ecosystem, package_name)
    fixed: set[str] = set()

    for affected in vuln_data.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        aff_eco = str(pkg.get("ecosystem", "")).lower()
        aff_name = str(pkg.get("name", ""))
        if aff_eco and aff_eco != target_eco:
            continue
        if aff_name and normalize_package_name(ecosystem, aff_name) != norm_pkg:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            rng_type = str(rng.get("type", "")).upper()
            if rng_type and rng_type not in ("ECOSYSTEM", "SEMVER"):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str):
                    fixed_ver = ev["fixed"].strip()
                    if fixed_ver:
                        fixed.add(fixed_ver)

    return sorted(fixed, key=lambda v: _version_sort_key(ecosystem, v))


def _version_sort_key(ecosystem: Ecosystem, version: str) -> tuple[int, Any]:
    if ecosystem == "npm":
        sv = SemVer.parse(version)
        if sv is not None:
            return (0, (sv.major, sv.minor, sv.patch, 0 if sv.is_prerelease else 1, version))
    else:
        try:
            return (0, Version(version))
        except InvalidVersion:
            pass
    return (1, version)


def _extract_severity(vuln_data: dict[str, Any]) -> str | None:
    db_spec = vuln_data.get("database_specific")
    if isinstance(db_spec, dict) and isinstance(db_spec.get("severity"), str):
        return db_spec["severity"]
    severities = vuln_data.get("severity")
    if isinstance(severities, list) and severities:
        first = severities[0]
        if isinstance(first, dict) and isinstance(first.get("score"), str):
            return first["score"]
    return None


def fetch_osv_advisories(
    http: CachedHttpClient,
    nodes: list[DependencyNode],
    batch_size: int = 100,
) -> tuple[dict[str, list[OsvAdvisory]], dict[str, dict[str, Any]]]:
    """Batch query OSV by exact PURL and fetch full advisory JSON for each hit."""
    purl_to_node = {n.purl: n for n in nodes}
    ordered_purls = sorted(purl_to_node.keys())
    purl_to_vuln_ids: dict[str, list[str]] = {p: [] for p in ordered_purls}
    all_vuln_ids: set[str] = set()

    for i in range(0, len(ordered_purls), batch_size):
        chunk = ordered_purls[i : i + batch_size]
        payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
        res = http.post_json(OSV_QUERYBATCH_URL, payload)
        if res.status_code != 200 or not isinstance(res.data, dict):
            continue
        results = res.data.get("results") or []
        for purl, entry in zip(chunk, results):
            if not isinstance(entry, dict):
                continue
            for v in entry.get("vulns") or []:
                vid = v.get("id") if isinstance(v, dict) else None
                if isinstance(vid, str) and vid:
                    purl_to_vuln_ids[purl].append(vid)
                    all_vuln_ids.add(vid)

    raw_osv: dict[str, dict[str, Any]] = {}
    for vid in sorted(all_vuln_ids):
        res = http.get_json(f"{OSV_VULN_URL}/{quote(vid, safe='')}")
        if res.status_code == 200 and isinstance(res.data, dict):
            raw_osv[vid] = res.data

    purl_to_advisories: dict[str, list[OsvAdvisory]] = {}
    for purl, vids in purl_to_vuln_ids.items():
        node = purl_to_node[purl]
        advs: list[OsvAdvisory] = []
        for vid in sorted(set(vids)):
            raw = raw_osv.get(vid)
            if raw is None:
                advs.append(OsvAdvisory(id=vid))
                continue
            fixed = _extract_fixed_versions(raw, node.ecosystem, node.name)
            advs.append(
                OsvAdvisory(
                    id=vid,
                    summary=str(raw.get("summary") or ""),
                    aliases=[str(a) for a in (raw.get("aliases") or []) if isinstance(a, str)],
                    severity=_extract_severity(raw),
                    fixed_versions=fixed,
                )
            )
        purl_to_advisories[purl] = advs

    return purl_to_advisories, raw_osv


def fetch_scorecard(
    http: CachedHttpClient,
    github_repo: str,
) -> tuple[ScorecardResult | None, dict[str, Any] | None]:
    parts = github_repo.strip("/").split("/")
    if len(parts) != 2:
        return None, None
    owner, repo = parts
    url = f"{SCORECARD_API}/{quote(owner, safe='')}/{quote(repo, safe='')}"
    res = http.get_json(url)
    if res.status_code != 200 or not isinstance(res.data, dict):
        return None, None

    score_val = res.data.get("score")
    if score_val is None:
        return None, None
    checks: dict[str, int] = {}
    for chk in res.data.get("checks") or []:
        if isinstance(chk, dict) and isinstance(chk.get("name"), str):
            chk_score = chk.get("score")
            if isinstance(chk_score, (int, float)):
                checks[chk["name"]] = int(chk_score)

    sc = ScorecardResult(
        repo=f"github.com/{owner}/{repo}",
        score=float(score_val),
        date=str(res.data.get("date") or ""),
        checks=checks,
    )
    return sc, res.data


def fetch_latest_stable_version(
    http: CachedHttpClient,
    ecosystem: Ecosystem,
    name: str,
) -> str | None:
    if ecosystem == "npm":
        encoded = quote(name, safe="")
        res = http.get_json(f"{NPM_REGISTRY}/{encoded}")
        if res.status_code != 200 or not isinstance(res.data, dict):
            return None
        dist_tags = res.data.get("dist-tags") or {}
        latest_tag = dist_tags.get("latest")
        if isinstance(latest_tag, str) and not is_prerelease("npm", latest_tag):
            return latest_tag
        versions = res.data.get("versions") or {}
        stable = [v for v in versions.keys() if isinstance(v, str) and not is_prerelease("npm", v)]
        if not stable:
            return latest_tag if isinstance(latest_tag, str) else None
        best = stable[0]
        for v in stable[1:]:
            if compare_versions("npm", v, best) > 0:
                best = v
        return best

    encoded = quote(name, safe="")
    res = http.get_json(f"{PYPI_API}/{encoded}/json")
    if res.status_code != 200 or not isinstance(res.data, dict):
        return None
    releases = res.data.get("releases") or {}
    stable_pypi: list[tuple[Version, str]] = []
    for ver_str, files in releases.items():
        if not isinstance(ver_str, str) or not isinstance(files, list) or not files:
            continue
        if all(isinstance(f, dict) and f.get("yanked") for f in files):
            continue
        try:
            parsed = Version(ver_str)
        except InvalidVersion:
            continue
        if parsed.is_prerelease or parsed.is_devrelease:
            continue
        stable_pypi.append((parsed, ver_str))

    if stable_pypi:
        stable_pypi.sort(key=lambda pair: pair[0])
        return stable_pypi[-1][1]

    info = res.data.get("info") or {}
    fallback = info.get("version")
    return str(fallback) if isinstance(fallback, str) else None


def enrich_nodes(
    http: CachedHttpClient,
    nodes: dict[str, DependencyNode],
    scorecard_threshold: float = 5.0,
) -> EnrichmentBundle:
    bundle = EnrichmentBundle()
    node_list = list(nodes.values())

    purl_advisories, raw_osv = fetch_osv_advisories(http, node_list)
    bundle.raw_osv.update(raw_osv)

    repo_scorecards: dict[str, ScorecardResult | None] = {}
    unique_repos = sorted({n.github_repo for n in node_list if n.github_repo})
    for gh_repo in unique_repos:
        key = gh_repo.lower()
        if key in repo_scorecards:
            continue
        sc, raw_sc = fetch_scorecard(http, gh_repo)
        repo_scorecards[key] = sc
        if raw_sc is not None:
            bundle.raw_scorecard[gh_repo] = raw_sc

    latest_cache: dict[tuple[Ecosystem, str], str | None] = {}

    for purl in sorted(nodes.keys()):
        node = nodes[purl]
        advs = purl_advisories.get(purl, [])
        sc = repo_scorecards.get(node.github_repo.lower()) if node.github_repo else None
        is_weak = sc is not None and sc.score < scorecard_threshold
        is_vuln = len(advs) > 0

        latest_ver: str | None = None
        if is_weak or is_vuln:
            pkg_key = (node.ecosystem, normalize_package_name(node.ecosystem, node.name))
            if pkg_key not in latest_cache:
                latest_cache[pkg_key] = fetch_latest_stable_version(http, node.ecosystem, node.name)
            latest_ver = latest_cache[pkg_key]

        bundle.enrichments[purl] = PackageEnrichment(
            purl=purl,
            ecosystem=node.ecosystem,
            name=node.name,
            version=node.version,
            github_repo=node.github_repo,
            scorecard=sc,
            advisories=advs,
            latest_version=latest_ver,
            is_weak=is_weak,
            is_vulnerable=is_vuln,
        )

    return bundle
