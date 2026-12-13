from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from bear_blockers.enrich import EnrichmentBundle
from bear_blockers.graph import write_cyclonedx_1_6
from bear_blockers.models import DependencyGraph

GUAC_BLOCKER_PATHS_GRAPHQL = """# GUAC v1.1.0 GraphQL query for traversing inherited risk paths
# Ingest guac_bundle/sboms/*.cdx.json, guac_bundle/scorecard/*.json, and guac_bundle/osv/*.json
# via `guacone collect files <guac_bundle_dir>`.

query InheritedRiskPaths(
  $rootType: String!
  $rootNamespace: String
  $rootName: String!
  $rootVersion: String!
) {
  packages(
    pkgSpec: {
      type: $rootType
      namespace: $rootNamespace
      name: $rootName
      version: $rootVersion
    }
  ) {
    type
    namespaces {
      name
      names {
        name
        versions {
          version
          id
        }
      }
    }
  }

  IsDependency(
    isDependencySpec: {
      package: {
        type: $rootType
        namespace: $rootNamespace
        name: $rootName
        version: $rootVersion
      }
    }
  ) {
    id
    versionRange
    dependencyType
    package {
      type
      namespaces {
        name
        names {
          name
          versions {
            version
          }
        }
      }
    }
    dependencyPackage {
      type
      namespaces {
        name
        names {
          name
          versions {
            version
          }
        }
      }
    }
  }
}

query LeafSecuritySignals($purlType: String!, $pkgName: String!, $pkgVersion: String!) {
  CertifyVuln(
    certifyVulnSpec: {
      package: {
        type: $purlType
        name: $pkgName
        version: $pkgVersion
      }
    }
  ) {
    vulnerability {
      type
      vulnerabilityIDs {
        vulnerabilityID
      }
    }
    metadata {
      dbUri
      scannerUri
      timeScanned
    }
  }

  CertifyScorecard(certifyScorecardSpec: {}) {
    source {
      type
      namespaces {
        name
        names {
          name
        }
      }
    }
    scorecard {
      aggregateScore
      timeScanned
      checks {
        check
        score
      }
    }
  }
}
"""


def _safe_filename(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_")


def export_guac_bundle(
    graphs: list[DependencyGraph],
    bundle: EnrichmentBundle,
    out_dir: Path,
    repo_guac_dir: Path | None = None,
) -> Path:
    guac_dir = out_dir / "guac_bundle"
    sboms_dir = guac_dir / "sboms"
    scorecard_dir = guac_dir / "scorecard"
    osv_dir = guac_dir / "osv"

    for d in (sboms_dir, scorecard_dir, osv_dir):
        d.mkdir(parents=True, exist_ok=True)

    for graph in graphs:
        fname = f"{graph.root.ecosystem}_{_safe_filename(graph.root.name)}_{_safe_filename(graph.root.version)}.cdx.json"
        write_cyclonedx_1_6(graph, sboms_dir / fname)

    for repo, raw_sc in sorted(bundle.raw_scorecard.items()):
        fname = f"{_safe_filename(repo)}.scorecard.json"
        (scorecard_dir / fname).write_text(
            json.dumps(raw_sc, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    for vuln_id, raw_osv in sorted(bundle.raw_osv.items()):
        fname = f"{_safe_filename(vuln_id)}.osv.json"
        (osv_dir / fname).write_text(
            json.dumps(raw_osv, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    manifest: dict[str, Any] = {
        "guac_compatible_version": "v1.1.0",
        "sbom_format": "cyclonedx-json@1.6",
        "sbom_count": len(graphs),
        "scorecard_count": len(bundle.raw_scorecard),
        "osv_count": len(bundle.raw_osv),
        "graphql_query": "blocker_paths.graphql",
    }
    (guac_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (guac_dir / "blocker_paths.graphql").write_text(
        GUAC_BLOCKER_PATHS_GRAPHQL, encoding="utf-8"
    )

    if repo_guac_dir is not None:
        repo_guac_dir.mkdir(parents=True, exist_ok=True)
        (repo_guac_dir / "blocker_paths.graphql").write_text(
            GUAC_BLOCKER_PATHS_GRAPHQL, encoding="utf-8"
        )

    return guac_dir
