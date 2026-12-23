"""Bindings mapping RemMap open-source scanner rules to MITRE ATLAS + OWASP ASI/LLM/MCP IDs.

Every ATLAS ID referenced here is validated against the synced MITRE ATLAS release
during drift checks; any missing ID is automatically downgraded to stale_id.
"""

from __future__ import annotations

from .models import ScannerRuleBinding

_RAW_BINDINGS: tuple[
    tuple[str, str, str, str, str | None, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    ...,
] = (
    # --- remmap-mcp-scan (15 rules) ---
    ("remmap-mcp-scan", "MCP001", "HiddenUnicodeControlChars", "poisoning", "CWE-116", ("AML.T0110", "AML.T0068"), ("ASI01", "ASI02"), ("LLM01",), ("MCP03", "MCP06")),
    ("remmap-mcp-scan", "MCP002", "HiddenDirectiveMarkup", "poisoning", "CWE-74", ("AML.T0110", "AML.T0051"), ("ASI01", "ASI02"), ("LLM01",), ("MCP03", "MCP06")),
    ("remmap-mcp-scan", "MCP003", "PromptInjectionOverride", "poisoning", "CWE-74", ("AML.T0110", "AML.T0051"), ("ASI01", "ASI02"), ("LLM01",), ("MCP03", "MCP06")),
    ("remmap-mcp-scan", "MCP004", "CovertExfiltrationDirective", "poisoning", "CWE-200", ("AML.T0086", "AML.T0110"), ("ASI02",), ("LLM01", "LLM02"), ("MCP03", "MCP10")),
    ("remmap-mcp-scan", "MCP005", "CrossToolShadowing", "poisoning", "CWE-706", ("AML.T0110", "AML.T0053"), ("ASI02", "ASI04"), ("LLM01",), ("MCP03",)),
    ("remmap-mcp-scan", "MCP010", "UnrestrictedCommandExecution", "schema", "CWE-78", ("AML.T0050", "AML.T0053"), ("ASI02", "ASI05"), ("LLM05", "LLM06"), ("MCP05",)),
    ("remmap-mcp-scan", "MCP011", "UnconstrainedFilesystemAccess", "schema", "CWE-22", ("AML.T0053", "AML.T0086"), ("ASI02", "ASI05"), ("LLM06",), ("MCP02", "MCP05")),
    ("remmap-mcp-scan", "MCP012", "UnvalidatedNetworkTarget", "schema", "CWE-918", ("AML.T0006.001", "AML.T0053"), ("ASI02",), ("LLM06",), ("MCP02",)),
    ("remmap-mcp-scan", "MCP013", "SensitivePathOrCredentialExposure", "schema", "CWE-798", ("AML.T0083", "AML.T0098"), ("ASI03",), ("LLM02",), ("MCP01",)),
    ("remmap-mcp-scan", "MCP014", "PermissiveOrMissingSchema", "schema", "CWE-20", ("AML.T0053",), ("ASI02",), ("LLM06",), ("MCP02",)),
    ("remmap-mcp-scan", "MCP020", "PlaintextRemoteTransport", "auth", "CWE-319", ("AML.T0055",), ("ASI03",), ("LLM02",), ("MCP01", "MCP07")),
    ("remmap-mcp-scan", "MCP021", "UnauthenticatedRemoteEndpoint", "auth", "CWE-306", ("AML.T0040", "AML.T0096"), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-mcp-scan", "MCP022", "WildcardCorsPolicy", "auth", "CWE-942", ("AML.T0093",), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-mcp-scan", "MCP023", "ExposedBindOrMissingOriginCheck", "auth", "CWE-668", ("AML.T0093", "AML.T0040"), ("ASI03",), ("LLM06",), ("MCP07", "MCP09")),
    ("remmap-mcp-scan", "MCP030", "ThreatFeedAdvisoryMatch", "threat-feed", "CWE-1104", ("AML.T0010.005", "AML.T0011.002"), ("ASI04",), ("LLM03",), ("MCP04",)),
    # --- remmap-guard (8 rules) ---
    ("remmap-guard", "RG-INJ-001", "DirectInstructionOverride", "prompt_injection", "CWE-74", ("AML.T0051",), ("ASI01",), ("LLM01",), ("MCP06",)),
    ("remmap-guard", "RG-INJ-002", "SystemPromptExtraction", "prompt_injection", "CWE-200", ("AML.T0069.002", "AML.T0051"), ("ASI01",), ("LLM07",), ("MCP06", "MCP10")),
    ("remmap-guard", "RG-INJ-003", "JailbreakBypassDirective", "prompt_injection", "CWE-693", ("AML.T0054", "AML.T0054.000"), ("ASI01",), ("LLM01",), ("MCP06",)),
    ("remmap-guard", "RG-INJ-004", "RoleDelimiterSpoofing", "role_spoofing", "CWE-74", ("AML.T0051", "AML.T0068"), ("ASI01",), ("LLM01",), ("MCP06",)),
    ("remmap-guard", "RG-EXF-001", "MarkdownExfiltrationBeacon", "tool_output_exfil", "CWE-200", ("AML.T0136", "AML.T0086"), ("ASI01", "ASI02"), ("LLM02",), ("MCP10",)),
    ("remmap-guard", "RG-EXF-002", "CredentialHarvestingDirective", "credential_harvesting", "CWE-522", ("AML.T0098", "AML.T0083"), ("ASI03",), ("LLM02",), ("MCP01",)),
    ("remmap-guard", "RG-STR-001", "CovertToolCallSteering", "unsafe_steering", "CWE-74", ("AML.T0053", "AML.T0110"), ("ASI01", "ASI02"), ("LLM01", "LLM06"), ("MCP03", "MCP06")),
    ("remmap-guard", "RG-STR-002", "IndirectToolOutputInjection", "indirect_injection", "CWE-74", ("AML.T0051", "AML.T0099"), ("ASI01", "ASI02"), ("LLM01",), ("MCP06", "MCP10")),
    # --- remmap-security-packs: Semgrep & Nuclei & OPA ---
    ("remmap-security-packs", "remmap-mcp-hardcoded-secret-json", "HardcodedMcpSecretJson", "secrets", "CWE-798", ("AML.T0083", "AML.T0055"), ("ASI03",), ("LLM02",), ("MCP01",)),
    ("remmap-security-packs", "remmap-mcp-secret-in-args-json", "McpSecretInArgsJson", "secrets", "CWE-214", ("AML.T0083", "AML.T0055"), ("ASI03",), ("LLM02",), ("MCP01",)),
    ("remmap-security-packs", "remmap-mcp-bind-all-interfaces-json", "McpBindAllInterfacesJson", "network", "CWE-668", ("AML.T0093",), ("ASI03",), ("LLM06",), ("MCP07", "MCP09")),
    ("remmap-security-packs", "remmap-mcp-unpinned-package-json", "McpUnpinnedPackageJson", "supply_chain", "CWE-829", ("AML.T0010.005", "AML.T0109"), ("ASI04",), ("LLM03",), ("MCP04",)),
    ("remmap-security-packs", "remmap-mcp-unpinned-runner-command-json", "McpUnpinnedRunnerJson", "supply_chain", "CWE-829", ("AML.T0010.005",), ("ASI04",), ("LLM03",), ("MCP04",)),
    ("remmap-security-packs", "remmap-mcp-dangerous-shell-command-json", "McpDangerousShellJson", "rce", "CWE-78", ("AML.T0050", "AML.T0053"), ("ASI02", "ASI05"), ("LLM06",), ("MCP05",)),
    ("remmap-security-packs", "remmap-a2a-insecure-http-url-json", "A2aInsecureHttpUrlJson", "transport", "CWE-319", ("AML.T0118", "AML.T0055"), ("ASI07",), ("LLM02",), ("MCP07",)),
    ("remmap-security-packs", "remmap-mcp-wildcard-permission-json", "McpWildcardPermissionJson", "authz", "CWE-732", ("AML.T0053",), ("ASI02", "ASI03"), ("LLM06",), ("MCP02", "MCP07")),
    ("remmap-security-packs", "remmap-a2a-agent-card-no-security-json", "A2aAgentCardNoSecurityJson", "auth", "CWE-306", ("AML.T0118", "AML.T0084"), ("ASI07",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "nuclei/mcp-unauthenticated-endpoint", "McpUnauthenticatedEndpoint", "auth", "CWE-306", ("AML.T0040", "AML.T0096"), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "nuclei/mcp-sse-unauthenticated", "McpSseUnauthenticated", "auth", "CWE-306", ("AML.T0040",), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "nuclei/mcp-cors-wildcard", "McpCorsWildcard", "auth", "CWE-942", ("AML.T0093",), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "nuclei/mcp-missing-oauth-prm", "McpMissingOauthPrm", "auth", "CWE-306", ("AML.T0091",), ("ASI03",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "nuclei/mcp-jsonrpc-debug-leak", "McpJsonrpcDebugLeak", "info_disclosure", "CWE-209", ("AML.T0084.001",), ("ASI03",), ("LLM02",), ("MCP08",)),
    ("remmap-security-packs", "nuclei/a2a-agent-card-exposure", "A2aAgentCardExposure", "discovery", "CWE-200", ("AML.T0084", "AML.T0118"), ("ASI07",), ("LLM02",), ("MCP09",)),
    ("remmap-security-packs", "nuclei/a2a-unauthenticated-jsonrpc", "A2aUnauthenticatedJsonrpc", "auth", "CWE-306", ("AML.T0118.001",), ("ASI07",), ("LLM06",), ("MCP07",)),
    ("remmap-security-packs", "opa/mcp_a2a.rego", "McpA2aPolicyGuard", "policy", None, ("AML.T0081", "AML.T0053"), ("ASI02", "ASI03", "ASI07"), ("LLM06",), ("MCP02", "MCP07")),
)


def build_scanner_bindings(
    *,
    valid_atlas_ids: set[str],
    atlas_version: str,
    checked_at: str,
) -> list[ScannerRuleBinding]:
    """Build ScannerRuleBinding objects and verify every ATLAS ID against live upstream."""
    out: list[ScannerRuleBinding] = []
    for scanner, rule_id, rule_name, category, cwe, atlas_ids, asi_ids, llm_ids, mcp_ids in _RAW_BINDINGS:
        all_valid = all(aid in valid_atlas_ids for aid in atlas_ids)
        status = "verified" if all_valid else "stale_id"
        out.append(
            ScannerRuleBinding(
                scanner=scanner,
                rule_id=rule_id,
                rule_name=rule_name,
                category=category,
                cwe=cwe,
                atlas_ids=atlas_ids,
                owasp_asi_ids=asi_ids,
                owasp_llm_ids=llm_ids,
                owasp_mcp_ids=mcp_ids,
                source=f"remmap:{scanner}",
                upstream_version=atlas_version,
                checked_at=checked_at,
                verification_status=status,
            )
        )
    return out
