"""OWASP MCP Top 10 identifier references (IDs and short factual labels only).

Respecting the ambiguous CC BY-NC-SA / ShareAlike wording on the upstream OWASP MCP
Top 10 project page, this module contains ONLY identifiers, short factual reference
labels, and links to https://owasp.org/projects/mcp-top-10 — no copied upstream prose.
"""

from __future__ import annotations

from .models import FrameworkInfo, FrameworkItem

OWASP_MCP_URL = "https://owasp.org/projects/mcp-top-10"
OWASP_MCP_VERSION = "beta-2026"

# Short identifier references only (no upstream descriptions copied).
OWASP_MCP_REFERENCES: tuple[tuple[str, str], ...] = (
    ("MCP01", "Token Mismanagement & Secret Exposure"),
    ("MCP02", "Privilege Escalation via Scope Creep"),
    ("MCP03", "Tool Poisoning"),
    ("MCP04", "Software Supply Chain Attacks & Dependency Tampering"),
    ("MCP05", "Command Injection & Execution"),
    ("MCP06", "Prompt Injection via Contextual Payloads"),
    ("MCP07", "Insufficient Authentication & Authorization"),
    ("MCP08", "Lack of Audit & Telemetry"),
    ("MCP09", "Shadow MCP Servers"),
    ("MCP10", "Context Injection & Over-Sharing"),
)


def get_owasp_mcp_framework(checked_at: str) -> tuple[FrameworkInfo, list[FrameworkItem]]:
    info = FrameworkInfo(
        id="owasp-mcp-top10",
        name="OWASP MCP Top 10 (ID References Only)",
        version=OWASP_MCP_VERSION,
        url=OWASP_MCP_URL,
        license="CC BY-NC-SA 4.0 (referenced by ID only; no prose copied)",
        source=OWASP_MCP_URL,
        checked_at=checked_at,
        item_count=len(OWASP_MCP_REFERENCES),
    )
    items = [
        FrameworkItem(
            framework_id="owasp-mcp-top10",
            item_id=mcp_id,
            name=short_label,
            kind="risk",
            url=OWASP_MCP_URL,
            upstream_version=OWASP_MCP_VERSION,
            source=OWASP_MCP_URL,
            checked_at=checked_at,
        )
        for mcp_id, short_label in OWASP_MCP_REFERENCES
    ]
    return info, items
