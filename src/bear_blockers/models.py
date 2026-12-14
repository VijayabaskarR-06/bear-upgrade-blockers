from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Ecosystem = Literal["npm", "pypi"]
BlockerBucket = Literal["root_actionable", "intermediary_blocked", "upstream_unfixed"]
RiskSignal = Literal[
    "confirmed_osv_exposure",
    "scorecard_practice_weakness",
    "incomplete_observation",
]
UpgradeType = Literal["confirmed_security_fix", "version_lag_upgrade", "none"]


class SampleProject(BaseModel):
    name: str
    ecosystem: Ecosystem
    version: str
    repo: str | None = None


class DependencyNode(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    purl: str
    relation: Literal["SELF", "DIRECT", "INDIRECT"] = "INDIRECT"
    repo_url: str | None = None
    github_repo: str | None = None


class DependencyEdge(BaseModel):
    source_purl: str
    target_purl: str
    requirement: str = ""
    source_origin: Literal["native_registry", "deps_dev"] = "deps_dev"


class DependencyGraph(BaseModel):
    root: SampleProject
    root_purl: str
    nodes: dict[str, DependencyNode] = Field(default_factory=dict)
    edges: list[DependencyEdge] = Field(default_factory=list)


class OsvAdvisory(BaseModel):
    id: str
    summary: str = ""
    aliases: list[str] = Field(default_factory=list)
    severity: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)


class ScorecardResult(BaseModel):
    repo: str
    score: float
    date: str
    checks: dict[str, int] = Field(default_factory=dict)


class PackageEnrichment(BaseModel):
    purl: str
    ecosystem: Ecosystem
    name: str
    version: str
    github_repo: str | None = None
    scorecard: ScorecardResult | None = None
    advisories: list[OsvAdvisory] = Field(default_factory=list)
    latest_version: str | None = None
    is_weak: bool = False
    is_vulnerable: bool = False


class BlockingIntermediary(BaseModel):
    purl: str
    name: str
    version: str
    target_purl: str
    target_name: str
    constraint: str
    target_version: str
    scorecard_score: float | None = None
    intermediary_repo: str | None = None
    target_repo: str | None = None
    intra_monorepo_pin: bool = False
    blocks_osv_fix: bool = False


class RiskPath(BaseModel):
    root_name: str
    root_version: str
    root_purl: str
    ecosystem: Ecosystem
    path_purls: list[str]
    path_display: str
    path_constraints: list[str]
    depth: int
    leaf_purl: str
    leaf_name: str
    leaf_version: str
    leaf_repo: str | None = None
    leaf_scorecard: float | None = None
    leaf_advisory_ids: list[str] = Field(default_factory=list)
    risk_signal: RiskSignal = "scorecard_practice_weakness"
    risk_reasons: list[str] = Field(default_factory=list)
    target_version: str | None = None
    target_reason: str
    upgrade_type: UpgradeType = "none"
    bucket: BlockerBucket
    intra_monorepo_pin: bool = False
    blocks_osv_fix: bool = False
    blocking_intermediaries: list[BlockingIntermediary] = Field(default_factory=list)


class IncompleteObservation(BaseModel):
    root_name: str
    root_version: str
    root_purl: str
    ecosystem: Ecosystem
    leaf_purl: str
    leaf_name: str
    leaf_version: str
    leaf_repo: str | None = None
    reason: Literal["unmapped_repository", "missing_scorecard"]


class InterventionStep(BaseModel):
    step: int
    target_repo: str
    role: str
    new_pairs_covered: int
    cumulative_pairs_covered: int
    total_risk_pairs: int
    cumulative_coverage_pct: float
    distinct_roots_helped: int
    roots_helped: list[str] = Field(default_factory=list)


class GatekeeperIntermediary(BaseModel):
    ecosystem: Ecosystem
    purl: str
    name: str
    version: str
    github_repo: str | None = None
    scorecard_score: float | None = None
    blocked_roots: list[str] = Field(default_factory=list)
    blocked_root_count: int = 0
    blocked_path_count: int = 0
    osv_fix_blocked_paths: int = 0
    version_lag_blocked_paths: int = 0
    intra_monorepo_only: bool = False
    blocked_leaves: list[str] = Field(default_factory=list)
    blocking_constraints: list[str] = Field(default_factory=list)


class BucketStats(BaseModel):
    total_paths: int = 0
    root_actionable: int = 0
    intermediary_blocked: int = 0
    intermediary_blocked_osv_fix: int = 0
    intermediary_blocked_version_lag: int = 0
    intermediary_blocked_cross_repo: int = 0
    intermediary_blocked_intra_monorepo: int = 0
    upstream_unfixed: int = 0
    root_actionable_pct: float = 0.0
    intermediary_blocked_pct: float = 0.0
    upstream_unfixed_pct: float = 0.0
    outside_root_control: int = 0
    outside_root_control_pct: float = 0.0


class RootProjectSummary(BaseModel):
    name: str
    ecosystem: Ecosystem
    version: str
    purl: str
    github_repo: str | None = None
    scorecard_score: float | None = None
    total_runtime_deps: int = 0
    weak_or_vulnerable_deps: int = 0
    confirmed_osv_deps: int = 0
    scorecard_weak_deps: int = 0
    incomplete_observation_deps: int = 0
    stats: BucketStats = Field(default_factory=BucketStats)


class PilotDataset(BaseModel):
    generated_at: str
    scorecard_threshold: float = 5.0
    roots: list[RootProjectSummary] = Field(default_factory=list)
    overall_stats: BucketStats = Field(default_factory=BucketStats)
    ecosystem_stats: dict[str, BucketStats] = Field(default_factory=dict)
    signal_stats: dict[str, BucketStats] = Field(default_factory=dict)
    incomplete_observations: list[IncompleteObservation] = Field(default_factory=list)
    gatekeepers: list[GatekeeperIntermediary] = Field(default_factory=list)
    cross_repo_gatekeepers: list[GatekeeperIntermediary] = Field(default_factory=list)
    top_interventions: list[InterventionStep] = Field(default_factory=list)
    risk_paths: list[RiskPath] = Field(default_factory=list)
    enrichments: dict[str, PackageEnrichment] = Field(default_factory=dict)
