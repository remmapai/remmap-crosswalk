"""Zero-dependency stdlib parsers for MITRE ATLAS v6 YAML, OWASP Crosswalk JS/JSON, and RemMap threats."""

from __future__ import annotations

import json
import re
from typing import Any

from .models import FrameworkItem

_SCALAR_UNQUOTE_RE = re.compile(r"""^['"](.*)['"]$""")
_SUBTECH_RE = re.compile(r"^(AML\.T[0-9]+)\.[0-9]+$")


def _unquote(val: str) -> str:
    s = val.strip()
    m = _SCALAR_UNQUOTE_RE.match(s)
    if m:
        return m.group(1)
    return s


def parse_atlas_manifest(yaml_text: str) -> list[dict[str, str]]:
    """Parse mitre-atlas/atlas-data dist/manifest.yaml into release entries."""
    releases: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for raw_line in yaml_text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        m_rel = re.match(r"^- release:\s*(.+)$", line)
        if m_rel:
            if cur:
                releases.append(cur)
            cur = {"release": _unquote(m_rel.group(1))}
            continue
        if cur is None:
            continue
        m_date = re.match(r"^\s+release-date:\s*(.+)$", line)
        if m_date:
            cur["release_date"] = _unquote(m_date.group(1))
            continue
        m_path = re.match(r"^\s+path:\s*(.+)$", line)
        if m_path and "path" not in cur:
            cur["path"] = _unquote(m_path.group(1))
            continue
        m_fmt = re.match(r"^\s+- format-version:\s*(.+)$", line)
        if m_fmt and "format_version" not in cur:
            cur["format_version"] = _unquote(m_fmt.group(1))
            continue
    if cur:
        releases.append(cur)
    return releases


def parse_atlas_v6_yaml(
    yaml_text: str,
    *,
    source_url: str,
    checked_at: str,
) -> tuple[str, list[FrameworkItem]]:
    """Parse MITRE ATLAS format-version 6.x YAML using stdlib only.

    Extracts version, tactics, techniques, sub-techniques, and mitigations.
    """
    version = "unknown"
    items: list[FrameworkItem] = []

    section: str | None = None
    cur_id: str | None = None
    cur_fields: dict[str, Any] = {}
    in_tactics_list = False

    kind_map = {
        "tactics": "tactic",
        "techniques": "technique",
        "mitigations": "mitigation",
    }
    url_prefix_map = {
        "tactic": "https://atlas.mitre.org/tactics/",
        "technique": "https://atlas.mitre.org/techniques/",
        "subtechnique": "https://atlas.mitre.org/techniques/",
        "mitigation": "https://atlas.mitre.org/mitigations/",
    }

    def flush() -> None:
        nonlocal cur_id, cur_fields, in_tactics_list
        if not cur_id or section not in kind_map:
            cur_id = None
            cur_fields = {}
            in_tactics_list = False
            return
        base_kind = kind_map[section]
        parent_id = cur_fields.get("subtechnique-of")
        if base_kind == "technique" and not parent_id:
            m_sub = _SUBTECH_RE.match(cur_id)
            if m_sub:
                parent_id = m_sub.group(1)
        kind = "subtechnique" if (base_kind == "technique" and parent_id) else base_kind
        name = str(cur_fields.get("name") or cur_id)
        tactics_tuple = tuple(cur_fields.get("tactics", ()))
        items.append(
            FrameworkItem(
                framework_id="mitre-atlas",
                item_id=cur_id,
                name=name,
                kind=kind,
                url=f"{url_prefix_map[kind]}{cur_id}",
                upstream_version=version,
                source=source_url,
                checked_at=checked_at,
                parent_id=parent_id,
                tactics=tactics_tuple,
            )
        )
        cur_id = None
        cur_fields = {}
        in_tactics_list = False

    for raw_line in yaml_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue

        if not raw_line.startswith(" "):
            flush()
            section = raw_line.split(":", 1)[0].strip()
            continue

        if section == "collection":
            m_ver = re.match(r"^  version:\s*(.+)$", raw_line)
            if m_ver:
                version = _unquote(m_ver.group(1))
            continue

        if section not in kind_map:
            continue

        m_item = re.match(r"^  (AML\.[A-Z]+[0-9]+(?:\.[0-9]+)?):\s*$", raw_line)
        if m_item:
            flush()
            cur_id = m_item.group(1)
            cur_fields = {}
            in_tactics_list = False
            continue

        if cur_id is None:
            continue

        m_field = re.match(r"^    ([a-zA-Z0-9_-]+):(?:\s*(.*))?$", raw_line)
        if m_field:
            fkey = m_field.group(1)
            fval = (m_field.group(2) or "").strip()
            in_tactics_list = fkey == "tactics" and fval == ""
            if fkey == "name" and fval:
                cur_fields["name"] = _unquote(fval)
            elif fkey == "subtechnique-of" and fval:
                cur_fields["subtechnique-of"] = _unquote(fval)
            elif fkey == "tactics":
                cur_fields.setdefault("tactics", [])
                if fval.startswith("[") and fval.endswith("]"):
                    inner = fval[1:-1].strip()
                    if inner:
                        cur_fields["tactics"].extend(_unquote(x) for x in inner.split(","))
            continue

        if in_tactics_list:
            m_list = re.match(r"^    -\s+(.+)$|^      -\s+(.+)$", raw_line)
            if m_list:
                val = _unquote(m_list.group(1) or m_list.group(2))
                cur_fields.setdefault("tactics", []).append(val)

    flush()
    if version != "unknown":
        items = [
            FrameworkItem(
                framework_id=it.framework_id,
                item_id=it.item_id,
                name=it.name,
                kind=it.kind,
                url=it.url,
                upstream_version=version,
                source=it.source,
                checked_at=it.checked_at,
                parent_id=it.parent_id,
                tactics=it.tactics,
            )
            for it in items
        ]
    return version, items


def parse_js_window_array(js_text: str, var_name: str) -> list[dict[str, Any]]:
    """Extract a JSON array assigned to window.<var_name> = [...]."""
    pattern = re.compile(rf"window\.{re.escape(var_name)}\s*=\s*(\[.*\])\s*;?\s*$", re.S)
    m = pattern.search(js_text)
    if not m:
        raise ValueError(f"Could not find window.{var_name} JSON array in JS payload")
    parsed = json.loads(m.group(1))
    if not isinstance(parsed, list):
        raise ValueError(f"Expected list for window.{var_name}")
    return parsed


def parse_owasp_crosswalk_data(js_text: str) -> list[dict[str, Any]]:
    return parse_js_window_array(js_text, "CROSSWALK_DATA")


def parse_owasp_frameworks_registry(js_text: str) -> list[dict[str, Any]]:
    return parse_js_window_array(js_text, "CROSSWALK_FRAMEWORKS")


def parse_owasp_stats(json_text: str) -> dict[str, Any]:
    data = json.loads(json_text)
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object for OWASP stats.json")
    return data


def parse_remmap_threats(json_text: str) -> dict[str, Any]:
    data = json.loads(json_text)
    if not isinstance(data, dict) or "advisories" not in data:
        raise ValueError("Expected RemMap threats JSON object with 'advisories' list")
    return data
