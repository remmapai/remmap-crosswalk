"""Normalized data models with explicit provenance for remmap-crosswalk."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

VerificationStatus = Literal["verified", "stale_id", "unverified"]


@dataclass(frozen=True)
class FrameworkInfo:
    id: str
    name: str
    version: str
    url: str
    license: str
    source: str
    checked_at: str
    item_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FrameworkItem:
    framework_id: str
    item_id: str
    name: str
    kind: str  # tactic | technique | subtechnique | mitigation | risk | layer | control
    url: str
    upstream_version: str
    source: str
    checked_at: str
    parent_id: str | None = None
    tactics: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["tactics"] = list(self.tactics)
        return d


@dataclass(frozen=True)
class MappingRow:
    source_framework: str
    source_id: str
    source_name: str
    target_framework: str
    target_id: str
    target_name: str
    source: str
    upstream_version: str
    checked_at: str
    verification_status: VerificationStatus
    upstream_confidence: str = "unknown"
    tier: str | None = None
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScannerRuleBinding:
    scanner: str
    rule_id: str
    rule_name: str
    category: str
    cwe: str | None
    atlas_ids: tuple[str, ...]
    owasp_asi_ids: tuple[str, ...]
    owasp_llm_ids: tuple[str, ...]
    owasp_mcp_ids: tuple[str, ...]
    source: str
    upstream_version: str
    checked_at: str
    verification_status: VerificationStatus

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["atlas_ids"] = list(self.atlas_ids)
        d["owasp_asi_ids"] = list(self.owasp_asi_ids)
        d["owasp_llm_ids"] = list(self.owasp_llm_ids)
        d["owasp_mcp_ids"] = list(self.owasp_mcp_ids)
        return d


@dataclass(frozen=True)
class AdvisoryTag:
    advisory_id: str
    title: str
    severity: str
    category: str
    published_at: str
    source_url: str
    atlas_ids: tuple[str, ...]
    owasp_asi_ids: tuple[str, ...]
    owasp_llm_ids: tuple[str, ...]
    owasp_mcp_ids: tuple[str, ...]
    matched_rules: tuple[str, ...]
    source: str
    upstream_version: str
    checked_at: str
    verification_status: VerificationStatus

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["atlas_ids"] = list(self.atlas_ids)
        d["owasp_asi_ids"] = list(self.owasp_asi_ids)
        d["owasp_llm_ids"] = list(self.owasp_llm_ids)
        d["owasp_mcp_ids"] = list(self.owasp_mcp_ids)
        d["matched_rules"] = list(self.matched_rules)
        return d


@dataclass(frozen=True)
class DriftFinding:
    finding_type: str  # stale_id | version_mismatch | unchecked_framework | unreviewed_mappings
    source_framework: str
    target_framework: str
    cited_id: str
    cited_in: tuple[str, ...]
    upstream_version: str
    cited_version: str
    detail: str
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["cited_in"] = list(self.cited_in)
        return d


@dataclass
class DriftReport:
    schema: str
    generated_at: str
    atlas_upstream_version: str
    atlas_registry_version: str
    owasp_crosswalk_version: str
    total_mappings_checked: int
    atlas_unique_cited_ids: int
    atlas_verified_ids: int
    atlas_stale_ids: list[str] = field(default_factory=list)
    atlas_stale_mapping_rows: int = 0
    scanner_stale_ids: list[str] = field(default_factory=list)
    unreviewed_mapping_rows: int = 0
    reviewed_mapping_rows: int = 0
    framework_freshness: dict[str, Any] = field(default_factory=dict)
    findings: list[DriftFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generated_at": self.generated_at,
            "atlas_upstream_version": self.atlas_upstream_version,
            "atlas_registry_version": self.atlas_registry_version,
            "owasp_crosswalk_version": self.owasp_crosswalk_version,
            "total_mappings_checked": self.total_mappings_checked,
            "atlas_unique_cited_ids": self.atlas_unique_cited_ids,
            "atlas_verified_ids": self.atlas_verified_ids,
            "atlas_stale_ids": list(self.atlas_stale_ids),
            "atlas_stale_id_count": len(self.atlas_stale_ids),
            "atlas_stale_mapping_rows": self.atlas_stale_mapping_rows,
            "scanner_stale_ids": list(self.scanner_stale_ids),
            "unreviewed_mapping_rows": self.unreviewed_mapping_rows,
            "reviewed_mapping_rows": self.reviewed_mapping_rows,
            "framework_freshness": self.framework_freshness,
            "findings": [f.to_dict() for f in self.findings],
        }
