"""Deterministic rule-based advisory tagger for RemMap threat-feed records.

Design principle:
- Deterministic keyword, category, and CWE rules produce verification_status = "verified"
  ONLY when every emitted ATLAS ID exists in the synced upstream ATLAS release.
- Any fallback / heuristic suggestion that lacks a deterministic rule match is
  strictly marked verification_status = "unverified".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .models import AdvisoryTag


@dataclass(frozen=True)
class TagRule:
    rule_id: str
    categories: frozenset[str]
    pattern: re.Pattern[str] | None
    atlas_ids: tuple[str, ...]
    asi_ids: tuple[str, ...]
    llm_ids: tuple[str, ...]
    mcp_ids: tuple[str, ...]


DETERMINISTIC_RULES: tuple[TagRule, ...] = (
    TagRule(
        rule_id="DET-TOOL-POISON",
        categories=frozenset({"tool_poisoning"}),
        pattern=re.compile(r"(?i)\b(?:tool\s+poison|poisoned\s+tool|shadow(?:ing)?\s+tool|hidden\s+instruction)\b"),
        atlas_ids=("AML.T0110", "AML.T0011.002"),
        asi_ids=("ASI02",),
        llm_ids=("LLM01",),
        mcp_ids=("MCP03",),
    ),
    TagRule(
        rule_id="DET-PROMPT-INJ",
        categories=frozenset({"prompt_injection"}),
        pattern=re.compile(r"(?i)\b(?:prompt\s+injection|indirect\s+injection|jailbreak|system\s+prompt)\b"),
        atlas_ids=("AML.T0051",),
        asi_ids=("ASI01",),
        llm_ids=("LLM01",),
        mcp_ids=("MCP06",),
    ),
    TagRule(
        rule_id="DET-AGENT-RCE",
        categories=frozenset({"agent_rce"}),
        pattern=re.compile(r"(?i)\b(?:command\s+injection|remote\s+code\s+execution|\brce\b|arbitrary\s+(?:code|command)\s+execution|shell\s+injection|os\s+command)\b"),
        atlas_ids=("AML.T0050", "AML.T0053"),
        asi_ids=("ASI02", "ASI05"),
        llm_ids=("LLM05", "LLM06"),
        mcp_ids=("MCP05",),
    ),
    TagRule(
        rule_id="DET-MCP-AUTH",
        categories=frozenset(),
        pattern=re.compile(r"(?i)\b(?:mcp|model\s+context\s+protocol)\b.*\b(?:auth|unauthenticated|authorization|bypass|oauth|token|csrf|cors)\b|\b(?:auth|unauthenticated|authorization|bypass|oauth|token)\b.*\b(?:mcp|model\s+context\s+protocol)\b"),
        atlas_ids=("AML.T0040", "AML.T0091"),
        asi_ids=("ASI03",),
        llm_ids=("LLM06",),
        mcp_ids=("MCP07",),
    ),
    TagRule(
        rule_id="DET-AUTH-GENERAL",
        categories=frozenset({"auth_session"}),
        pattern=re.compile(r"(?i)\b(?:authentication\s+bypass|incorrect\s+authorization|improper\s+authentication|missing\s+authentication|privilege\s+escalation|broken\s+access|session\s+hijack|oauth|jwt|cwe-306|cwe-287|cwe-863)\b"),
        atlas_ids=("AML.T0091", "AML.T0106"),
        asi_ids=("ASI03",),
        llm_ids=("LLM06",),
        mcp_ids=("MCP07",),
    ),
    TagRule(
        rule_id="DET-SSRF",
        categories=frozenset({"ssrf_network"}),
        pattern=re.compile(r"(?i)\b(?:ssrf|server[- ]side\s+request\s+forgery|dns\s+rebinding|metadata\s+api|cwe-918)\b"),
        atlas_ids=("AML.T0006.001", "AML.T0093"),
        asi_ids=("ASI02",),
        llm_ids=("LLM06",),
        mcp_ids=("MCP02",),
    ),
    TagRule(
        rule_id="DET-CRED-EXFIL",
        categories=frozenset({"data_exposure"}),
        pattern=re.compile(r"(?i)\b(?:secret|credential|api\s*key|token\s+leak|exfiltrat|path\s+traversal|arbitrary\s+file\s+read|information\s+disclosure|cwe-200|cwe-22|cwe-798)\b"),
        atlas_ids=("AML.T0083", "AML.T0086"),
        asi_ids=("ASI03",),
        llm_ids=("LLM02",),
        mcp_ids=("MCP01", "MCP10"),
    ),
    TagRule(
        rule_id="DET-SUPPLY-CHAIN",
        categories=frozenset(),
        pattern=re.compile(r"(?i)\b(?:supply\s+chain|typosquat|dependency\s+confusion|malicious\s+package|rug\s+pull|compromised\s+package)\b"),
        atlas_ids=("AML.T0010.005", "AML.T0010"),
        asi_ids=("ASI04",),
        llm_ids=("LLM03",),
        mcp_ids=("MCP04",),
    ),
    TagRule(
        rule_id="DET-DOS",
        categories=frozenset({"denial_of_service"}),
        pattern=re.compile(r"(?i)\b(?:denial\s+of\s+service|\bdos\b|resource\s+exhaustion|infinite\s+loop|unbounded\s+consumption|cwe-400)\b"),
        atlas_ids=("AML.T0029", "AML.T0034.002"),
        asi_ids=("ASI08",),
        llm_ids=("LLM10",),
        mcp_ids=(),
    ),
    TagRule(
        rule_id="DET-MCP-GENERAL",
        categories=frozenset({"mcp_security"}),
        pattern=None,
        atlas_ids=("AML.T0053",),
        asi_ids=("ASI02",),
        llm_ids=("LLM06",),
        mcp_ids=("MCP02",),
    ),
    TagRule(
        rule_id="DET-AGENT-GENERAL",
        categories=frozenset({"ai_agent_security"}),
        pattern=None,
        atlas_ids=("AML.T0053", "AML.T0080"),
        asi_ids=("ASI01", "ASI02"),
        llm_ids=("LLM06",),
        mcp_ids=(),
    ),
)


def tag_advisory(
    advisory: dict[str, Any],
    *,
    valid_atlas_ids: set[str],
    atlas_version: str,
    checked_at: str,
) -> AdvisoryTag:
    """Tag a single RemMap threat-feed advisory deterministically."""
    adv_id = str(advisory.get("id") or "unknown")
    title = str(advisory.get("title") or "")
    summary = str(advisory.get("summary") or "")
    category = str(advisory.get("category") or "unknown")
    severity = str(advisory.get("severity") or "unknown")
    published_at = str(advisory.get("published_at") or "")
    source_url = str(advisory.get("source_url") or "")
    text = f"{title}\n{summary}"

    atlas_ids: list[str] = []
    asi_ids: list[str] = []
    llm_ids: list[str] = []
    mcp_ids: list[str] = []
    matched_rules: list[str] = []

    def add_unique(target: list[str], vals: tuple[str, ...]) -> None:
        for v in vals:
            if v not in target:
                target.append(v)

    for rule in DETERMINISTIC_RULES:
        cat_match = bool(rule.categories and category in rule.categories)
        pat_match = bool(rule.pattern and rule.pattern.search(text))
        if cat_match or pat_match:
            matched_rules.append(rule.rule_id)
            add_unique(atlas_ids, rule.atlas_ids)
            add_unique(asi_ids, rule.asi_ids)
            add_unique(llm_ids, rule.llm_ids)
            add_unique(mcp_ids, rule.mcp_ids)

    if matched_rules:
        status = "verified" if all(aid in valid_atlas_ids for aid in atlas_ids) else "stale_id"
        source = "remmap:deterministic-tagger"
    else:
        matched_rules.append("HEURISTIC-FALLBACK")
        if "AML.T0040" in valid_atlas_ids:
            atlas_ids.append("AML.T0040")
        status = "unverified"
        source = "remmap:heuristic-fallback"

    return AdvisoryTag(
        advisory_id=adv_id,
        title=title,
        severity=severity,
        category=category,
        published_at=published_at,
        source_url=source_url,
        atlas_ids=tuple(atlas_ids),
        owasp_asi_ids=tuple(asi_ids),
        owasp_llm_ids=tuple(llm_ids),
        owasp_mcp_ids=tuple(mcp_ids),
        matched_rules=tuple(matched_rules),
        source=source,
        upstream_version=atlas_version,
        checked_at=checked_at,
        verification_status=status,
    )


def tag_advisories(
    advisories: list[dict[str, Any]],
    *,
    valid_atlas_ids: set[str],
    atlas_version: str,
    checked_at: str,
) -> list[AdvisoryTag]:
    return [
        tag_advisory(
            adv,
            valid_atlas_ids=valid_atlas_ids,
            atlas_version=atlas_version,
            checked_at=checked_at,
        )
        for adv in advisories
    ]
