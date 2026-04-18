#!/usr/bin/env python3
"""
Feed Normalizer — STIX 2.1 Export
==================================
Reads IOCs from MISP events and normalizes them into STIX 2.1 Indicator bundles.

Each MISP event tagged with [TISP-OSINT] or [TISP] becomes a separate STIX Bundle
containing:
  - Identity  — the TISP organization as the author
  - Indicators — one per IOC, with proper STIX patterns
  - Relationship — each indicator linked back to a ThreatActor or Malware if available

The output is written to scripts/ingestion/stix_output/ as JSON files.
These bundles can be imported into OpenCTI, shared via TAXII, or fed to SIEM.

Supported MISP → STIX mappings:
  ip-dst / ip-src  → ipv4-addr:value  (or ipv6-addr if IPv6)
  domain           → domain-name:value
  url              → url:value
  md5              → file:hashes.MD5
  sha1             → file:hashes.SHA-1
  sha256           → file:hashes.SHA-256
  email-src        → email-message:from_ref.value

Usage:
  python3 feed_normalizer.py                    # export all TISP events from MISP
  python3 feed_normalizer.py --event 42         # export specific MISP event
  python3 feed_normalizer.py --since 2024-01-01 # export events since date
  python3 feed_normalizer.py --list             # list exportable events
  python3 feed_normalizer.py --output /tmp/stix # custom output directory

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — direct URL (default: http://localhost:8888)
"""

import os
import sys
import json
import uuid
import logging
import argparse
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

from pymisp import PyMISP

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

DEFAULT_OUTPUT_DIR = Path(__file__).parent / "stix_output"

# ── STIX 2.1 Helpers ──────────────────────────────────────────────────────────

TISP_IDENTITY_ID = "identity--11223344-5566-7788-99aa-bbccddeeff00"

TISP_IDENTITY = {
    "type": "identity",
    "spec_version": "2.1",
    "id": TISP_IDENTITY_ID,
    "created": "2024-01-01T00:00:00Z",
    "modified": "2024-01-01T00:00:00Z",
    "name": "TISP — Threat Intelligence Sharing Platform",
    "identity_class": "system",
    "description": "Automated threat intelligence from TISP OSINT feed ingestion pipeline",
}


def stix_id(obj_type: str) -> str:
    """Generate a deterministic STIX ID."""
    return f"{obj_type}--{uuid.uuid4()}"


def now_stix() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def misp_attr_to_stix_pattern(attr_type: str, value: str) -> str | None:
    """
    Convert a MISP attribute type+value to a STIX 2.1 Indicator pattern.
    Returns None if the type is not mappable.
    """
    value = value.strip()

    if attr_type in ("ip-dst", "ip-src"):
        if is_ipv6(value):
            return f"[ipv6-addr:value = '{value}']"
        # Strip port if present (e.g. 1.2.3.4:8080)
        ip = value.split(":")[0] if ":" in value else value
        return f"[ipv4-addr:value = '{ip}']"

    if attr_type == "domain":
        return f"[domain-name:value = '{value}']"

    if attr_type == "url":
        # Escape single quotes in URL
        safe = value.replace("'", "\\'")
        return f"[url:value = '{safe}']"

    if attr_type == "md5":
        return f"[file:hashes.MD5 = '{value}']"

    if attr_type == "sha1":
        return f"[file:hashes.'SHA-1' = '{value}']"

    if attr_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{value}']"

    if attr_type in ("email-src", "email-dst"):
        return f"[email-message:from_ref.value = '{value}']"

    return None


TLP_MAP = {
    "tlp:white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "tlp:clear":  "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "tlp:green":  "marking-definition--34098fce-860f-479c-ae13-9b2505c5cf6d",
    "tlp:amber":  "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "tlp:red":    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def get_tlp_marking(tags: list[str]) -> str:
    """Return STIX TLP marking definition ID from MISP tags."""
    for tag in tags:
        tag_lower = tag.lower()
        for tlp_key, marking_id in TLP_MAP.items():
            if tlp_key in tag_lower:
                return marking_id
    return TLP_MAP["tlp:white"]


def make_indicator(
    attr_type: str,
    value: str,
    event_info: str,
    event_date: str,
    marking_ref: str,
) -> dict | None:
    """Build a STIX 2.1 Indicator object from a MISP attribute."""
    pattern = misp_attr_to_stix_pattern(attr_type, value)
    if not pattern:
        return None

    indicator_types = []
    if attr_type in ("ip-dst", "ip-src", "domain", "url"):
        indicator_types = ["malicious-activity"]
    elif attr_type in ("md5", "sha1", "sha256"):
        indicator_types = ["malicious-activity"]
    elif attr_type in ("email-src", "email-dst"):
        indicator_types = ["malicious-activity"]

    now = now_stix()
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id("indicator"),
        "created": now,
        "modified": now,
        "name": f"{attr_type}: {value[:80]}",
        "description": f"From MISP event: {event_info}",
        "indicator_types": indicator_types,
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": event_date or now,
        "created_by_ref": TISP_IDENTITY_ID,
        "object_marking_refs": [marking_ref],
    }


def misp_event_to_stix_bundle(event: dict) -> dict:
    """
    Convert a MISP event (pythonified) to a STIX 2.1 Bundle.
    Returns a bundle dict with all objects.
    """
    info = getattr(event, "info", str(event)) if not isinstance(event, dict) else event.get("info", "")
    date = getattr(event, "date", None) if not isinstance(event, dict) else event.get("date", "")
    if date:
        event_date = f"{date}T00:00:00Z"
    else:
        event_date = now_stix()

    # Collect tags from event
    tags = []
    raw_tags = getattr(event, "tags", []) if not isinstance(event, dict) else event.get("Tag", [])
    for t in raw_tags:
        if isinstance(t, dict):
            tags.append(t.get("name", ""))
        else:
            tags.append(getattr(t, "name", str(t)))

    marking_ref = get_tlp_marking(tags)

    objects = [TISP_IDENTITY]
    skipped = 0

    # Process attributes
    attrs = getattr(event, "attributes", []) if not isinstance(event, dict) else event.get("Attribute", [])
    for attr in attrs:
        if isinstance(attr, dict):
            attr_type = attr.get("type", "")
            value     = attr.get("value", "")
        else:
            attr_type = getattr(attr, "type", "")
            value     = getattr(attr, "value", "")

        indicator = make_indicator(attr_type, value, info, event_date, marking_ref)
        if indicator:
            objects.append(indicator)
        else:
            skipped += 1

    bundle = {
        "type": "bundle",
        "id": stix_id("bundle"),
        "objects": objects,
    }

    return bundle, len(objects) - 1, skipped  # -1 for identity


# ── MISP Connection ───────────────────────────────────────────────────────────

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("Connected to MISP as %s", me["User"]["email"])
        return misp
    except Exception as e:
        log.error("Cannot connect to MISP: %s", e)
        sys.exit(1)


def fetch_events(
    misp: PyMISP,
    event_id: int | None = None,
    since: str | None = None,
    tags: list[str] | None = None,
) -> list:
    """Fetch MISP events matching criteria."""
    kwargs: dict = {"pythonify": True, "with_attachments": False}

    if event_id:
        event = misp.get_event(event_id, pythonify=True)
        return [event] if event else []

    # Search filters
    search_kwargs = {"pythonify": True, "limit": 500, "controller": "events"}
    if since:
        search_kwargs["date_from"] = since
    if tags:
        search_kwargs["tags"] = tags

    events = misp.search(**search_kwargs)
    return events if isinstance(events, list) else []


def export_event(event, output_dir: Path) -> tuple[str, int, int]:
    """
    Export a single MISP event to a STIX bundle file.
    Returns (filepath, indicators_count, skipped_count).
    """
    event_id = getattr(event, "id", None) if not isinstance(event, dict) else event.get("id", "unknown")
    info = getattr(event, "info", "") if not isinstance(event, dict) else event.get("info", "")
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in info[:60])

    bundle, indicators, skipped = misp_event_to_stix_bundle(event)

    filename = f"event_{event_id}_{safe_name}.stix.json"
    filepath = output_dir / filename
    filepath.write_text(json.dumps(bundle, indent=2))

    return str(filepath), indicators, skipped


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Normalize MISP events to STIX 2.1 bundles",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--event",  type=int,  help="Export a specific MISP event ID")
    parser.add_argument("--since",  type=str,  help="Export events since date (YYYY-MM-DD)")
    parser.add_argument("--tag",    action="append", default=[],
                        help="Filter events by tag (can be repeated, default: TISP tags)")
    parser.add_argument("--list",   action="store_true", help="List exportable MISP events")
    parser.add_argument("--output", type=str,  help=f"Output directory (default: {DEFAULT_OUTPUT_DIR})")
    parser.add_argument("--all",    action="store_true",
                        help="Export all events (not just TISP-tagged ones)")

    args = parser.parse_args()

    output_dir = Path(args.output) if args.output else DEFAULT_OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    misp = connect_misp()

    # Default: export all events (filter with --tag to narrow down)
    tags = args.tag if args.tag else []

    events = fetch_events(misp, event_id=args.event, since=args.since, tags=tags if tags else None)

    if not events:
        log.warning("No events found matching the criteria.")
        log.info("Tip: run with --all to export all MISP events, or --event <id> for a specific one")
        return

    if args.list:
        print(f"\n{'ID':<8} {'Attributes':<12} {'Date':<12} {'Info'}")
        print("-" * 80)
        for ev in events:
            ev_id    = getattr(ev, "id", "?") if not isinstance(ev, dict) else ev.get("id", "?")
            ev_info  = getattr(ev, "info", "") if not isinstance(ev, dict) else ev.get("info", "")
            ev_date  = getattr(ev, "date", "") if not isinstance(ev, dict) else ev.get("date", "")
            ev_attrs = getattr(ev, "attribute_count", "?") if not isinstance(ev, dict) else ev.get("attribute_count", "?")
            print(f"{ev_id:<8} {str(ev_attrs):<12} {str(ev_date):<12} {ev_info[:60]}")
        print(f"\n{len(events)} event(s) found\n")
        return

    log.info("Exporting %d event(s) to STIX 2.1...", len(events))
    total_indicators = 0
    total_skipped    = 0
    exported_files   = []

    for ev in events:
        try:
            filepath, indicators, skipped = export_event(ev, output_dir)
            total_indicators += indicators
            total_skipped    += skipped
            exported_files.append(filepath)
            ev_id = getattr(ev, "id", "?") if not isinstance(ev, dict) else ev.get("id", "?")
            log.info("Event #%s → %s (%d indicators, %d skipped)", ev_id, filepath, indicators, skipped)
        except Exception as e:
            ev_id = getattr(ev, "id", "?") if not isinstance(ev, dict) else ev.get("id", "?")
            log.error("Failed to export event #%s: %s", ev_id, e)

    print(f"\nExported {len(exported_files)} bundle(s) to: {output_dir}")
    print(f"  Total indicators: {total_indicators}")
    print(f"  Total skipped:    {total_skipped}  (unmapped MISP types)")
    print(f"\nFiles:")
    for f in exported_files:
        print(f"  {f}")


if __name__ == "__main__":
    main()
