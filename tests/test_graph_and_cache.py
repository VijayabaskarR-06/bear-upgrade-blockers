from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from bear_blockers.cache import CachedHttpClient, SqliteCache
from bear_blockers.graph import (
    build_cyclonedx_1_6,
    collect_dependency_graph,
    parse_npm_runtime_dependencies,
    parse_pypi_runtime_dependencies,
)
from bear_blockers.models import (
    DependencyEdge,
    DependencyGraph,
    DependencyNode,
    SampleProject,
)


def test_exclude_npm_dev_dependencies() -> None:
    manifest = {
        "name": "demo-app",
        "version": "1.0.0",
        "dependencies": {"express": "^4.18.0", "lodash": "~4.17.21"},
        "devDependencies": {"jest": "^29.0.0", "eslint": "^8.57.0"},
    }
    runtime = parse_npm_runtime_dependencies(manifest)
    assert runtime == {"express": "^4.18.0", "lodash": "~4.17.21"}
    assert "jest" not in runtime
    assert "eslint" not in runtime


def test_exclude_pypi_dev_and_test_extras() -> None:
    info = {
        "requires_dist": [
            "requests>=2.31.0,<3.0",
            "typing-extensions>=4.8; python_version < '3.12'",
            "pytest>=8.0; extra == 'test'",
            "ruff>=0.4; extra == \"dev\"",
            "mypy>=1.10; (python_version >= '3.10') and extra == 'dev'",
            "sphinx>=7.0; extra == 'docs'",
        ]
    }
    runtime = parse_pypi_runtime_dependencies(info)
    assert "requests" in runtime
    assert "typing-extensions" in runtime
    assert "pytest" not in runtime
    assert "ruff" not in runtime
    assert "mypy" not in runtime
    assert "sphinx" not in runtime


@respx.mock
def test_graph_collector_prunes_dev_and_extra_subgraphs(tmp_path: Path) -> None:
    # deps.dev returns a runtime dep (prod-dep) and a dev dep (dev-only) with a transitive child.
    respx.get(
        "https://api.deps.dev/v3/systems/npm/packages/my-root/versions/1.0.0:dependencies"
    ).mock(
        return_value=httpx.Response(
            200,
            json={
                "nodes": [
                    {"versionKey": {"system": "NPM", "name": "my-root", "version": "1.0.0"}, "relation": "SELF"},
                    {"versionKey": {"system": "NPM", "name": "prod-dep", "version": "2.0.0"}, "relation": "DIRECT"},
                    {"versionKey": {"system": "NPM", "name": "dev-only", "version": "3.0.0"}, "relation": "DIRECT"},
                    {"versionKey": {"system": "NPM", "name": "dev-child", "version": "0.1.0"}, "relation": "INDIRECT"},
                ],
                "edges": [
                    {"fromNode": 0, "toNode": 1, "requirement": "^2.0.0"},
                    {"fromNode": 0, "toNode": 2, "requirement": "^3.0.0"},
                    {"fromNode": 2, "toNode": 3, "requirement": "^0.1.0"},
                ],
            },
        )
    )
    respx.get("https://registry.npmjs.org/my-root/1.0.0").mock(
        return_value=httpx.Response(
            200,
            json={
                "dependencies": {"prod-dep": "^2.0.0"},
                "devDependencies": {"dev-only": "^3.0.0"},
                "repository": {"url": "https://github.com/org/my-root.git"},
            },
        )
    )
    respx.get("https://registry.npmjs.org/prod-dep/2.0.0").mock(
        return_value=httpx.Response(
            200,
            json={"dependencies": {}, "repository": {"url": "https://github.com/org/prod-dep"}},
        )
    )
    respx.get("https://registry.npmjs.org/dev-only/3.0.0").mock(
        return_value=httpx.Response(200, json={"dependencies": {"dev-child": "^0.1.0"}})
    )
    respx.get("https://registry.npmjs.org/dev-child/0.1.0").mock(
        return_value=httpx.Response(200, json={"dependencies": {}})
    )
    respx.get(url__startswith="https://api.deps.dev/v3/systems/npm/packages/").mock(
        return_value=httpx.Response(404)
    )

    cache = SqliteCache(tmp_path / "cache.sqlite")
    http = CachedHttpClient(cache=cache, base_delay=0.0, max_retries=1)
    try:
        graph = collect_dependency_graph(
            http,
            SampleProject(name="my-root", ecosystem="npm", version="1.0.0"),
        )
    finally:
        http.close()
        cache.close()

    assert set(graph.nodes.keys()) == {"pkg:npm/my-root@1.0.0", "pkg:npm/prod-dep@2.0.0"}
    assert len(graph.edges) == 1
    assert graph.edges[0].target_purl == "pkg:npm/prod-dep@2.0.0"
    assert graph.edges[0].source_origin == "native_registry"


@respx.mock
def test_sqlite_cache_never_caches_429_or_503_and_retries(tmp_path: Path) -> None:
    url_flaky = "https://example.test/flaky"
    route_flaky = respx.get(url_flaky).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0"}),
            httpx.Response(503),
            httpx.Response(200, json={"ok": True}),
        ]
    )

    url_always_503 = "https://example.test/down"
    route_down = respx.get(url_always_503).mock(return_value=httpx.Response(503))

    url_not_found = "https://example.test/missing"
    route_404 = respx.get(url_not_found).mock(return_value=httpx.Response(404))

    cache = SqliteCache(tmp_path / "http.sqlite")
    http = CachedHttpClient(cache=cache, base_delay=0.0, max_retries=3)
    try:
        # 429 -> 503 -> 200 succeeds and caches only the 200.
        r1 = http.get_json(url_flaky)
        assert r1.status_code == 200
        assert r1.data == {"ok": True}
        assert r1.from_cache is False
        assert route_flaky.call_count == 3

        # Second call served directly from cache.
        r2 = http.get_json(url_flaky)
        assert r2.status_code == 200
        assert r2.from_cache is True
        assert route_flaky.call_count == 3

        # Always-503 retries and is NEVER cached.
        r_down = http.get_json(url_always_503)
        assert r_down.status_code == 503
        assert r_down.from_cache is False
        assert route_down.call_count == 4
        assert cache.get(f"GET:{url_always_503}") is None

        # Verified 404 IS cached.
        r_404 = http.get_json(url_not_found)
        assert r_404.status_code == 404
        assert r_404.from_cache is False
        r_404_cached = http.get_json(url_not_found)
        assert r_404_cached.status_code == 404
        assert r_404_cached.from_cache is True
        assert route_404.call_count == 1

        # Explicit guard on SqliteCache.set rejecting transient codes.
        assert cache.set("GET:https://example.test/429", 429, {"err": "rate"}) is False
        assert cache.set("GET:https://example.test/503", 503, {"err": "down"}) is False
        assert cache.count() == 2
    finally:
        http.close()
        cache.close()


def test_cyclonedx_1_6_deterministic_sorting() -> None:
    root = SampleProject(name="root", ecosystem="npm", version="1.0.0")
    node_root = DependencyNode(ecosystem="npm", name="root", version="1.0.0", purl="pkg:npm/root@1.0.0", relation="SELF")
    node_z = DependencyNode(ecosystem="npm", name="zlib", version="1.0.0", purl="pkg:npm/zlib@1.0.0", relation="DIRECT")
    node_a = DependencyNode(ecosystem="npm", name="alpha", version="2.0.0", purl="pkg:npm/alpha@2.0.0", relation="DIRECT")
    node_m = DependencyNode(ecosystem="npm", name="mid", version="1.5.0", purl="pkg:npm/mid@1.5.0", relation="INDIRECT")

    g1 = DependencyGraph(
        root=root,
        root_purl=node_root.purl,
        nodes={node_z.purl: node_z, node_root.purl: node_root, node_m.purl: node_m, node_a.purl: node_a},
        edges=[
            DependencyEdge(source_purl=node_root.purl, target_purl=node_z.purl, requirement="^1.0.0"),
            DependencyEdge(source_purl=node_root.purl, target_purl=node_a.purl, requirement="^2.0.0"),
            DependencyEdge(source_purl=node_z.purl, target_purl=node_m.purl, requirement="^1.0.0"),
        ],
    )
    g2 = DependencyGraph(
        root=root,
        root_purl=node_root.purl,
        nodes={node_a.purl: node_a, node_m.purl: node_m, node_root.purl: node_root, node_z.purl: node_z},
        edges=[
            DependencyEdge(source_purl=node_z.purl, target_purl=node_m.purl, requirement="^1.0.0"),
            DependencyEdge(source_purl=node_root.purl, target_purl=node_a.purl, requirement="^2.0.0"),
            DependencyEdge(source_purl=node_root.purl, target_purl=node_z.purl, requirement="^1.0.0"),
        ],
    )

    sbom1 = build_cyclonedx_1_6(g1)
    sbom2 = build_cyclonedx_1_6(g2)

    assert sbom1["bomFormat"] == "CycloneDX"
    assert sbom1["specVersion"] == "1.6"
    assert json.dumps(sbom1, indent=2) == json.dumps(sbom2, indent=2)
    assert [c["purl"] for c in sbom1["components"]] == [
        "pkg:npm/alpha@2.0.0",
        "pkg:npm/mid@1.5.0",
        "pkg:npm/zlib@1.0.0",
    ]
    assert [d["ref"] for d in sbom1["dependencies"]] == [
        "pkg:npm/alpha@2.0.0",
        "pkg:npm/mid@1.5.0",
        "pkg:npm/root@1.0.0",
        "pkg:npm/zlib@1.0.0",
    ]
    root_dep_entry = next(d for d in sbom1["dependencies"] if d["ref"] == "pkg:npm/root@1.0.0")
    assert root_dep_entry["dependsOn"] == ["pkg:npm/alpha@2.0.0", "pkg:npm/zlib@1.0.0"]
