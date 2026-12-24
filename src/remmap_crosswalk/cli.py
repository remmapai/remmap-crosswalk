"""Command-line interface for remmap-crosswalk."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .citations import render_citations_markdown
from .mcp_server import serve_stdio
from .stix_export import build_stix_bundle
from .store import CrosswalkStore
from .sync import build_from_snapshots, fetch_upstream_snapshots


BUNDLED_DERIVED_DIR = Path(__file__).resolve().parent / "_data"


def _default_data_root() -> Path:
    return Path.cwd() / "data"


def resolve_derived_dir(explicit):
    """Pick the derived-data directory.

    Order: explicit --derived-dir; ./data/derived when it holds a built
    crosswalk (repository checkout); otherwise the verified snapshot bundled
    with the installed package, so commands work from any directory.
    """
    if explicit is not None:
        return explicit
    cwd_derived = _default_data_root() / "derived"
    if (cwd_derived / "crosswalk.json").is_file():
        return cwd_derived
    if (BUNDLED_DERIVED_DIR / "crosswalk.json").is_file():
        return BUNDLED_DERIVED_DIR
    return cwd_derived


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-crosswalk",
        description="Living, verified AI & agent security framework crosswalk, drift detector, and MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="Fetch upstream releases (or use --offline) and build derived datasets.")
    p_sync.add_argument("--raw-dir", type=Path, default=None, help="Directory for cached raw upstream snapshots.")
    p_sync.add_argument("--derived-dir", type=Path, default=None, help="Directory for CC BY-SA derived outputs.")
    p_sync.add_argument("--offline", action="store_true", help="Build from existing snapshots in --raw-dir without network.")
    p_sync.add_argument("--atlas-tag", default=None, help="Pin a specific mitre-atlas/atlas-data release tag (e.g. v2026.12).")

    p_drift = sub.add_parser("drift", help="Print the empirical drift report (JSON or Markdown).")
    p_drift.add_argument("--derived-dir", type=Path, default=None, help="Directory containing derived drift-report.json.")
    p_drift.add_argument("--format", choices=["json", "markdown"], default="json")
    p_drift.add_argument("--fail-on-stale", action="store_true", help="Exit with code 2 if stale ATLAS IDs exist.")

    p_lookup = sub.add_parser("lookup", help="Look up any framework or scanner rule ID.")
    p_lookup.add_argument("id", help="Identifier to look up (e.g. AML.T0110, ASI02, MCP03).")
    p_lookup.add_argument("--derived-dir", type=Path, default=None)

    p_map = sub.add_parser("map", help="Map an identifier to another framework.")
    p_map.add_argument("source_id", help="Source identifier (e.g. LLM01, ASI02, AML.T0051).")
    p_map.add_argument("--to", dest="target_framework", default=None, help="Target framework filter (e.g. mitre-atlas).")
    p_map.add_argument("--verified-only", action="store_true")
    p_map.add_argument("--derived-dir", type=Path, default=None)

    p_adv = sub.add_parser("advisories", help="List tagged RemMap advisories for a technique/risk ID.")
    p_adv.add_argument("technique_id", help="Technique or risk ID (e.g. AML.T0050, MCP07).")
    p_adv.add_argument("--include-unverified", action="store_true")
    p_adv.add_argument("--limit", type=int, default=25)
    p_adv.add_argument("--derived-dir", type=Path, default=None)

    p_stix = sub.add_parser("export-stix", help="Export STIX 2.1 bundle from derived crosswalk.json.")
    p_stix.add_argument("--derived-dir", type=Path, default=None)
    p_stix.add_argument("--output", type=Path, default=None, help="Write STIX JSON to file instead of stdout.")

    p_cit = sub.add_parser(
        "citations",
        aliases=["check-citations"],
        help="Verify regulatory citations (EU AI Act, DORA, NIST AI RMF, NIST 800-53) against bundled official catalogs.",
    )
    p_cit.add_argument("--derived-dir", type=Path, default=None)
    p_cit.add_argument("--format", choices=["json", "markdown"], default="json")
    p_cit.add_argument("--framework", default=None, help="Filter audit to one regulatory framework (e.g. eu-ai-act, dora, nist-ai-rmf-1.0, fedramp).")
    p_cit.add_argument("--fail-on-mismatch", action="store_true", help="Exit with code 2 if any regulatory citation mismatch or missing ID exists.")
    p_cit.add_argument("--lookup", nargs=2, metavar=("FRAMEWORK", "ID"), default=None, help="Look up a single official citation (e.g. --lookup eu-ai-act 'Art. 29').")

    p_mcp = sub.add_parser("mcp-server", help="Run read-only JSON-RPC 2.0 MCP server over stdio.")
    p_mcp.add_argument("--derived-dir", type=Path, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    default_root = _default_data_root()
    explicit_derived = getattr(args, "derived_dir", None)
    if args.command == "sync":
        # sync writes into the working directory unless told otherwise
        derived_dir = explicit_derived or (default_root / "derived")
    else:
        derived_dir = resolve_derived_dir(explicit_derived)

    try:
        return _dispatch(args, default_root, derived_dir)
    except FileNotFoundError as exc:
        print(f"remmap-crosswalk: {exc}", file=sys.stderr)
        if args.command == "sync":
            print(
                "remmap-crosswalk: --offline needs cached snapshots in the raw directory; "
                "run 'remmap-crosswalk sync' without --offline from a checkout.",
                file=sys.stderr,
            )
        else:
            print(
                "remmap-crosswalk: run 'remmap-crosswalk sync' first, or pass --derived-dir pointing at a built data/derived directory.",
                file=sys.stderr,
            )
        return 1
    except json.JSONDecodeError as exc:
        print(f"remmap-crosswalk: derived data in {derived_dir} is not valid JSON: {exc}", file=sys.stderr)
        return 1


def _dispatch(args, default_root, derived_dir):
    if args.command == "sync":
        raw_dir = args.raw_dir or (default_root / "raw")
        if not args.offline:
            fetch_upstream_snapshots(raw_dir, atlas_tag=args.atlas_tag)
        crosswalk, drift = build_from_snapshots(raw_dir, derived_dir)
        print(
            json.dumps(
                {
                    "status": "ok",
                    "derived_dir": str(derived_dir),
                    "summary": crosswalk["summary"],
                    "atlas_upstream_version": drift["atlas_upstream_version"],
                    "atlas_stale_ids": drift["atlas_stale_ids"],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "drift":
        if args.format == "markdown":
            md_path = derived_dir / "drift-report.md"
            print(md_path.read_text(encoding="utf-8"))
        else:
            dr_path = derived_dir / "drift-report.json"
            data = json.loads(dr_path.read_text(encoding="utf-8"))
            print(json.dumps(data, indent=2))
        dr_data = json.loads((derived_dir / "drift-report.json").read_text(encoding="utf-8"))
        if args.fail_on_stale and (dr_data.get("atlas_stale_ids") or dr_data.get("scanner_stale_ids")):
            return 2
        return 0

    if args.command == "lookup":
        store = CrosswalkStore.from_dir(derived_dir)
        print(json.dumps(store.lookup_id(args.id), indent=2))
        return 0

    if args.command == "map":
        store = CrosswalkStore.from_dir(derived_dir)
        print(
            json.dumps(
                store.map_between(
                    args.source_id,
                    target_framework=args.target_framework,
                    verified_only=args.verified_only,
                ),
                indent=2,
            )
        )
        return 0

    if args.command == "advisories":
        store = CrosswalkStore.from_dir(derived_dir)
        print(
            json.dumps(
                store.advisories_for_technique(
                    args.technique_id,
                    verified_only=not args.include_unverified,
                    limit=args.limit,
                ),
                indent=2,
            )
        )
        return 0

    if args.command == "export-stix":
        store = CrosswalkStore.from_dir(derived_dir)
        bundle = build_stix_bundle(store.crosswalk)
        payload = json.dumps(bundle, indent=2) + "\n"
        if args.output:
            args.output.write_text(payload, encoding="utf-8")
        else:
            sys.stdout.write(payload)
        return 0

    if args.command in ("citations", "check-citations"):
        store = CrosswalkStore.from_dir(derived_dir)
        if args.lookup:
            fw, cid = args.lookup
            res = store.lookup_citation(fw, cid)
            print(json.dumps(res, indent=2))
            return 0 if res.get("found") else 2
        report = store.audit_citations(framework=args.framework)
        if args.format == "markdown":
            print(render_citations_markdown(report))
        else:
            print(json.dumps(report, indent=2))
        summary = report.get("summary") or {}
        if args.fail_on_mismatch and (summary.get("mismatch_rows", 0) > 0 or summary.get("missing_id_rows", 0) > 0):
            return 2
        return 0

    if args.command == "mcp-server":
        return serve_stdio(derived_dir)

    return 1
