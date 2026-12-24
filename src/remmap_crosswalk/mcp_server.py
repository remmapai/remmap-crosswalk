"""Read-only JSON-RPC 2.0 stdio MCP server for remmap-crosswalk.

Exposes 4 tools:
- lookup_id
- map_between
- drift_since
- advisories_for_technique
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .store import CrosswalkStore

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "lookup_id",
        "description": (
            "Look up an AI/agent security framework identifier (MITRE ATLAS, OWASP LLM/ASI/MCP, "
            "CSA MAESTRO, NIST, or RemMap scanner rule) with provenance and staleness status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "description": "Framework or rule ID, e.g. AML.T0110, ASI02, MCP03, LLM01, MCP001.",
                }
            },
            "required": ["id"],
        },
    },
    {
        "name": "map_between",
        "description": (
            "Map an AI/agent security identifier to corresponding controls in another framework "
            "(or across all mapped frameworks) plus executable RemMap scanner bridges."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_id": {
                    "type": "string",
                    "description": "Source identifier to map from (e.g. LLM01, ASI02, AML.T0051, MCP03).",
                },
                "target_framework": {
                    "type": "string",
                    "description": "Optional target framework filter (e.g. mitre-atlas, maestro, nist-ai-rmf).",
                },
                "verified_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, return only mappings with verification_status == 'verified'.",
                },
            },
            "required": ["source_id"],
        },
    },
    {
        "name": "drift_since",
        "description": (
            "Return the empirical cross-framework drift audit report, including stale MITRE ATLAS "
            "IDs, upstream version deltas, and unreviewed mapping counts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_version": {
                    "type": "string",
                    "description": "Optional baseline ATLAS version to compare against (e.g. 2026.10).",
                }
            },
        },
    },
    {
        "name": "advisories_for_technique",
        "description": (
            "List RemMap public threat-feed advisories deterministically tagged with a MITRE ATLAS "
            "or OWASP LLM/ASI/MCP identifier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "technique_id": {
                    "type": "string",
                    "description": "Technique or risk ID (e.g. AML.T0050, AML.T0110, ASI02, MCP07).",
                },
                "verified_only": {
                    "type": "boolean",
                    "default": True,
                    "description": "If true (default), return only deterministically verified advisory tags.",
                },
                "limit": {
                    "type": "integer",
                    "default": 25,
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Maximum number of advisories to return.",
                },
            },
            "required": ["technique_id"],
        },
    },
    {
        "name": "check_regulatory_citations",
        "description": "Deterministically verify EU AI Act, DORA, NIST AI RMF 1.0, and NIST SP 800-53 / FedRAMP citations in the crosswalk against bundled official catalogs, plus framework freshness and Regulation (EU) 2026/1744 timeline metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework": {
                    "type": "string",
                    "description": "Optional framework filter (e.g. eu-ai-act, dora, nist-ai-rmf-1.0, fedramp).",
                }
            },
        },
    },
    {
        "name": "lookup_regulatory_citation",
        "description": "Look up an official EU AI Act, DORA, NIST AI RMF 1.0, or NIST SP 800-53 article/control ID, official title, known renumbering notes, and active timeline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework": {
                    "type": "string",
                    "description": "Regulatory catalog (eu-ai-act, dora, nist-ai-rmf-1.0, or nist-sp-800-53-r5).",
                },
                "citation_id": {
                    "type": "string",
                    "description": "Article or control identifier (e.g. Art. 29, Art. 72, GV-1.6, AC-3).",
                },
            },
            "required": ["framework", "citation_id"],
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_request(store: CrosswalkStore, msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-crosswalk", "version": __version__},
            },
        )
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _jsonrpc_result(req_id, {})
    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "lookup_id":
            if "id" not in args:
                return _jsonrpc_error(req_id, -32602, "Missing required argument: id")
            payload = store.lookup_id(str(args["id"]))
        elif name == "map_between":
            if "source_id" not in args:
                return _jsonrpc_error(req_id, -32602, "Missing required argument: source_id")
            payload = store.map_between(
                str(args["source_id"]),
                target_framework=str(args["target_framework"]) if args.get("target_framework") else None,
                verified_only=bool(args.get("verified_only", False)),
            )
        elif name == "drift_since":
            payload = store.drift_since(
                since_version=str(args["since_version"]) if args.get("since_version") else None
            )
        elif name == "advisories_for_technique":
            if "technique_id" not in args:
                return _jsonrpc_error(req_id, -32602, "Missing required argument: technique_id")
            payload = store.advisories_for_technique(
                str(args["technique_id"]),
                verified_only=bool(args.get("verified_only", True)),
                limit=int(args.get("limit", 25)),
            )
        elif name == "check_regulatory_citations":
            payload = store.audit_citations(
                framework=str(args["framework"]) if args.get("framework") else None
            )
        elif name == "lookup_regulatory_citation":
            if "framework" not in args or "citation_id" not in args:
                return _jsonrpc_error(req_id, -32602, "Missing required arguments: framework and citation_id")
            payload = store.lookup_citation(str(args["framework"]), str(args["citation_id"]))
        else:
            return _jsonrpc_error(req_id, -32601, f"Unknown tool: {name}")
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": False,
            },
        )
    if req_id is None:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    derived_dir: Path,
    *,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
) -> int:
    store = CrosswalkStore.from_dir(derived_dir)
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        resp = handle_request(store, msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
