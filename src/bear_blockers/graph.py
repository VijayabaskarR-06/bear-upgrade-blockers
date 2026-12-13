from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from packaging.requirements import InvalidRequirement, Requirement

from bear_blockers.cache import CachedHttpClient
from bear_blockers.models import (
    DependencyEdge,
    DependencyGraph,
    DependencyNode,
    Ecosystem,
    SampleProject,
)
from bear_blockers.semver import make_purl, normalize_package_name

DEPS_DEV_API = "https://api.deps.dev/v3"
NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_API = "https://pypi.org/pypi"

_GITHUB_URL_RE = re.compile(
    r"(?:https?://|git\+https?://|git://|ssh://git@|git@)github\.com[:/](?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_GITHUB_SHORTHAND_RE = re.compile(
    r"^(?:github:)?(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)$"
)


def extract_github_repo(url_or_repo: str | None) -> str | None:
    if not url_or_repo or not isinstance(url_or_repo, str):
        return None
    text = url_or_repo.strip()
    m = _GITHUB_URL_RE.search(text)
    if m:
        owner = m.group("owner")
        repo = m.group("repo")
        if repo.endswith(".git"):
            repo = repo[:-4]
        return f"{owner}/{repo}"
    if text.startswith("github:"):
        m2 = _GITHUB_SHORTHAND_RE.match(text)
        if m2:
            repo = m2.group("repo")
            if repo.endswith(".git"):
                repo = repo[:-4]
            return f"{m2.group('owner')}/{repo}"
    return None


def parse_npm_runtime_dependencies(manifest: dict[str, Any]) -> dict[str, str]:
    """Extract production runtime dependencies only, excluding devDependencies."""
    deps = manifest.get("dependencies")
    if not isinstance(deps, dict):
        return {}
    return {str(name): str(spec) for name, spec in deps.items() if isinstance(spec, str)}


def parse_pypi_runtime_dependencies(info: dict[str, Any]) -> dict[str, str]:
    """Extract production runtime dependencies from requires_dist, excluding extra-gated deps."""
    requires_dist = info.get("requires_dist")
    if not isinstance(requires_dist, list):
        return {}
    result: dict[str, str] = {}
    for raw_req in requires_dist:
        if not isinstance(raw_req, str):
            continue
        try:
            req = Requirement(raw_req)
        except InvalidRequirement:
            continue
        if req.marker is not None:
            marker_text = str(req.marker)
            if "extra" in marker_text and not req.marker.evaluate({"extra": ""}):
                continue
        norm_name = normalize_package_name("pypi", req.name)
        spec_str = str(req.specifier) if req.specifier else ""
        if norm_name in result and result[norm_name] and spec_str:
            result[norm_name] = f"{result[norm_name]},{spec_str}"
        else:
            result[norm_name] = spec_str
    return result


def _extract_npm_repo_url(manifest: dict[str, Any]) -> tuple[str | None, str | None]:
    repo_field = manifest.get("repository")
    candidates: list[str] = []
    if isinstance(repo_field, str):
        candidates.append(repo_field)
    elif isinstance(repo_field, dict) and isinstance(repo_field.get("url"), str):
        candidates.append(repo_field["url"])
    if isinstance(manifest.get("homepage"), str):
        candidates.append(manifest["homepage"])
    bugs = manifest.get("bugs")
    if isinstance(bugs, dict) and isinstance(bugs.get("url"), str):
        candidates.append(bugs["url"])

    for cand in candidates:
        gh = extract_github_repo(cand)
        if gh:
            return f"https://github.com/{gh}", gh
    return (candidates[0] if candidates else None), None


def _extract_pypi_repo_url(info: dict[str, Any]) -> tuple[str | None, str | None]:
    candidates: list[str] = []
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        priority_keys = ("Source", "Source Code", "Repository", "GitHub", "Code", "Homepage")
        for key in priority_keys:
            for k, v in project_urls.items():
                if k.lower() == key.lower() and isinstance(v, str):
                    candidates.append(v)
        for v in project_urls.values():
            if isinstance(v, str) and v not in candidates:
                candidates.append(v)
    if isinstance(info.get("home_page"), str):
        candidates.append(info["home_page"])

    for cand in candidates:
        gh = extract_github_repo(cand)
        if gh:
            return f"https://github.com/{gh}", gh
    return (candidates[0] if candidates else None), None


def fetch_native_package_metadata(
    http: CachedHttpClient,
    ecosystem: Ecosystem,
    name: str,
    version: str,
) -> tuple[dict[str, str] | None, str | None, str | None]:
    """Return (runtime_deps_or_none, repo_url, github_repo) from the native registry."""
    if ecosystem == "npm":
        if name.startswith("@"):
            encoded = quote(name, safe="")
            res = http.get_json(f"{NPM_REGISTRY}/{encoded}")
            if res.status_code == 200 and isinstance(res.data, dict):
                versions_map = res.data.get("versions") or {}
                manifest = versions_map.get(version)
                if isinstance(manifest, dict):
                    deps = parse_npm_runtime_dependencies(manifest)
                    repo_url, gh = _extract_npm_repo_url(manifest)
                    if not gh:
                        repo_url, gh = _extract_npm_repo_url(res.data)
                    return deps, repo_url, gh
            return None, None, None

        encoded_name = quote(name, safe="")
        encoded_ver = quote(version, safe="")
        res = http.get_json(f"{NPM_REGISTRY}/{encoded_name}/{encoded_ver}")
        if res.status_code == 200 and isinstance(res.data, dict):
            deps = parse_npm_runtime_dependencies(res.data)
            repo_url, gh = _extract_npm_repo_url(res.data)
            return deps, repo_url, gh
        return None, None, None

    encoded_name = quote(name, safe="")
    encoded_ver = quote(version, safe="")
    res = http.get_json(f"{PYPI_API}/{encoded_name}/{encoded_ver}/json")
    if res.status_code == 200 and isinstance(res.data, dict):
        info = res.data.get("info")
        if isinstance(info, dict):
            deps = parse_pypi_runtime_dependencies(info)
            repo_url, gh = _extract_pypi_repo_url(info)
            return deps, repo_url, gh
    return None, None, None


def fetch_deps_dev_source_repo(
    http: CachedHttpClient,
    ecosystem: Ecosystem,
    name: str,
    version: str,
) -> tuple[str | None, str | None]:
    encoded_name = quote(name, safe="")
    encoded_ver = quote(version, safe="")
    url = f"{DEPS_DEV_API}/systems/{ecosystem}/packages/{encoded_name}/versions/{encoded_ver}"
    res = http.get_json(url)
    if res.status_code != 200 or not isinstance(res.data, dict):
        return None, None
    links = res.data.get("links") or []
    for link in links:
        if isinstance(link, dict) and link.get("label") == "SOURCE_REPO":
            link_url = link.get("url")
            gh = extract_github_repo(link_url)
            if gh:
                return f"https://github.com/{gh}", gh
    for link in links:
        if isinstance(link, dict):
            gh = extract_github_repo(link.get("url"))
            if gh:
                return f"https://github.com/{gh}", gh
    return None, None


def collect_dependency_graph(
    http: CachedHttpClient,
    project: SampleProject,
) -> DependencyGraph:
    encoded_name = quote(project.name, safe="")
    encoded_ver = quote(project.version, safe="")
    url = (
        f"{DEPS_DEV_API}/systems/{project.ecosystem}"
        f"/packages/{encoded_name}/versions/{encoded_ver}:dependencies"
    )
    res = http.get_json(url)
    if res.status_code != 200 or not isinstance(res.data, dict):
        raise RuntimeError(
            f"Failed to fetch deps.dev graph for {project.ecosystem}:{project.name}@{project.version} "
            f"(HTTP {res.status_code})"
        )

    raw_nodes: list[dict[str, Any]] = res.data.get("nodes") or []
    raw_edges: list[dict[str, Any]] = res.data.get("edges") or []

    idx_to_purl: dict[int, str] = {}
    nodes: dict[str, DependencyNode] = {}
    root_purl = make_purl(project.ecosystem, project.name, project.version)

    for idx, rn in enumerate(raw_nodes):
        vk = rn.get("versionKey") or {}
        name = str(vk.get("name", ""))
        version = str(vk.get("version", ""))
        if not name or not version:
            continue
        purl = make_purl(project.ecosystem, name, version)
        relation_raw = str(rn.get("relation", "INDIRECT")).upper()
        relation: Literal["SELF", "DIRECT", "INDIRECT"]
        if relation_raw == "SELF":
            relation = "SELF"
            root_purl = purl
        elif relation_raw == "DIRECT":
            relation = "DIRECT"
        else:
            relation = "INDIRECT"
        idx_to_purl[idx] = purl
        if purl not in nodes:
            nodes[purl] = DependencyNode(
                ecosystem=project.ecosystem,
                name=name,
                version=version,
                purl=purl,
                relation=relation,
            )

    if root_purl not in nodes:
        nodes[root_purl] = DependencyNode(
            ecosystem=project.ecosystem,
            name=project.name,
            version=project.version,
            purl=root_purl,
            relation="SELF",
        )

    if project.repo:
        nodes[root_purl].github_repo = project.repo
        nodes[root_purl].repo_url = f"https://github.com/{project.repo}"

    # Group raw deps.dev edges by source node to cross-verify against native manifests.
    raw_adj: dict[str, list[tuple[str, str]]] = {}
    for re_edge in raw_edges:
        src = idx_to_purl.get(re_edge.get("fromNode"))
        dst = idx_to_purl.get(re_edge.get("toNode"))
        if not src or not dst or src == dst:
            continue
        req = str(re_edge.get("requirement") or "")
        raw_adj.setdefault(src, []).append((dst, req))

    verified_edges: list[DependencyEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    for purl, node in nodes.items():
        native_deps, repo_url, gh_repo = fetch_native_package_metadata(
            http, node.ecosystem, node.name, node.version
        )
        if gh_repo and not node.github_repo:
            node.github_repo = gh_repo
            node.repo_url = repo_url
        elif not node.github_repo:
            dd_url, dd_gh = fetch_deps_dev_source_repo(http, node.ecosystem, node.name, node.version)
            if dd_gh:
                node.github_repo = dd_gh
                node.repo_url = dd_url

        outgoing = raw_adj.get(purl, [])
        if not outgoing:
            continue

        norm_native: dict[str, str] | None = None
        if native_deps is not None:
            norm_native = {
                normalize_package_name(node.ecosystem, k): v for k, v in native_deps.items()
            }

        for dst_purl, deps_dev_req in outgoing:
            if (purl, dst_purl) in seen_edges:
                continue
            dst_node = nodes.get(dst_purl)
            if dst_node is None:
                continue
            norm_dst = normalize_package_name(node.ecosystem, dst_node.name)

            origin: Literal["native_registry", "deps_dev"]
            if norm_native is not None:
                if norm_dst not in norm_native:
                    # Excluded because it is not a production runtime dependency (e.g. devDependency or extra).
                    continue
                requirement = norm_native[norm_dst]
                origin = "native_registry"
            else:
                requirement = deps_dev_req
                origin = "deps_dev"

            seen_edges.add((purl, dst_purl))
            verified_edges.append(
                DependencyEdge(
                    source_purl=purl,
                    target_purl=dst_purl,
                    requirement=requirement,
                    source_origin=origin,
                )
            )

    # Prune any nodes/edges no longer reachable from root after dev/extra filtering.
    adj_map: dict[str, list[DependencyEdge]] = {}
    for edge in verified_edges:
        adj_map.setdefault(edge.source_purl, []).append(edge)

    reachable: set[str] = {root_purl}
    queue: deque[str] = deque([root_purl])
    while queue:
        cur = queue.popleft()
        for edge in adj_map.get(cur, []):
            if edge.target_purl not in reachable:
                reachable.add(edge.target_purl)
                queue.append(edge.target_purl)

    pruned_nodes = {p: nodes[p] for p in sorted(reachable) if p in nodes}
    pruned_edges = sorted(
        [e for e in verified_edges if e.source_purl in reachable and e.target_purl in reachable],
        key=lambda e: (e.source_purl, e.target_purl),
    )

    return DependencyGraph(
        root=project,
        root_purl=root_purl,
        nodes=pruned_nodes,
        edges=pruned_edges,
    )


def build_cyclonedx_1_6(graph: DependencyGraph) -> dict[str, Any]:
    """Build a deterministically sorted CycloneDX 1.6 JSON SBOM compatible with GUAC v1.1.0."""
    root_node = graph.nodes[graph.root_purl]

    def _component_dict(node: DependencyNode) -> dict[str, Any]:
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": node.purl,
            "name": node.name,
            "version": node.version,
            "purl": node.purl,
        }
        if node.repo_url:
            comp["externalReferences"] = [{"type": "vcs", "url": node.repo_url}]
        return comp

    components = [
        _component_dict(graph.nodes[purl])
        for purl in sorted(graph.nodes.keys())
        if purl != graph.root_purl
    ]

    deps_map: dict[str, set[str]] = {purl: set() for purl in graph.nodes.keys()}
    for edge in graph.edges:
        deps_map.setdefault(edge.source_purl, set()).add(edge.target_purl)

    dependencies = [
        {"ref": purl, "dependsOn": sorted(deps_map[purl])}
        for purl in sorted(deps_map.keys())
    ]

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "bear-upgrade-blockers",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": _component_dict(root_node),
        },
        "components": components,
        "dependencies": dependencies,
    }


def write_cyclonedx_1_6(graph: DependencyGraph, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sbom = build_cyclonedx_1_6(graph)
    output_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return output_path
