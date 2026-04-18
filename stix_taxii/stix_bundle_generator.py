#!/usr/bin/env python3
"""
STIX 2.1 Bundle Generator
=========================
Converts MISP events into rich STIX 2.1 bundles ready for TAXII publication.

Unlike feed_normalizer.py (which produces Indicator-only bundles for export),
this generator produces full intelligence bundles containing:

  SDO Types produced:
    - identity        — TISP platform + submitting organization
    - indicator       — IOC patterns (IP, domain, URL, hash, email)
    - malware         — Malware family objects from MISP tags/galaxies
    - threat-actor    — Threat actor objects from MISP galaxies
    - attack-pattern  — MITRE ATT&CK techniques from MISP tags
    - campaign        — Campaign objects from MISP event clusters
    - report          — One per MISP event, wrapping all objects
    - relationship    — Links: indicator→malware, indicator→threat-actor, etc.

  Marking Definitions:
    - TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED
    - All objects carry object_marking_refs per event TLP tag

Output:
  bundles saved to stix_taxii/bundles/<collection>/<timestamp>_event_<id>.stix.json

Usage:
  python3 stix_taxii/stix_bundle_generator.py                    # all events
  python3 stix_taxii/stix_bundle_generator.py --event 42         # one event
  python3 stix_taxii/stix_bundle_generator.py --since 2026-01-01 # date filter
  python3 stix_taxii/stix_bundle_generator.py --collection iocs  # target collection
  python3 stix_taxii/stix_bundle_generator.py --list             # list events
  python3 stix_taxii/stix_bundle_generator.py --dry-run          # validate only

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — MISP URL (default: http://localhost:8888)
"""

import os
import sys
import json
import uuid
import logging
import argparse
import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from pymisp import PyMISP
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stix_taxii.stix_validator import validate_bundle

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

BUNDLES_DIR = Path(__file__).parent / "bundles"

# Valid TAXII collection names (from master_reference_report.md §5.2)
COLLECTIONS = {"iocs", "malware", "yara-rules", "campaigns", "reports"}

# ── STIX 2.1 Constants ────────────────────────────────────────────────────────

TISP_IDENTITY_ID = "identity--f47ac10b-58cc-4372-a567-0e02b2c3d479"

TISP_IDENTITY = {
    "type": "identity",
    "spec_version": "2.1",
    "id": TISP_IDENTITY_ID,
    "created": "2024-01-01T00:00:00.000Z",
    "modified": "2024-01-01T00:00:00.000Z",
    "name": "TISP — Threat Intelligence Sharing Platform",
    "identity_class": "system",
    "description": "Threat Intelligence Sharing Platform — automated CTI bundle generator",
}

# Official STIX 2.1 TLP marking definition IDs
TLP_DEFINITIONS = {
    "tlp:clear":        "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "tlp:white":        "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "tlp:green":        "marking-definition--34098fce-860f-479c-ae13-9b2505c5cf6d",
    "tlp:amber":        "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "tlp:amber+strict": "marking-definition--939a9414-2ddd-4d32-a254-47e72b74516c",
    "tlp:red":          "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

# MISP attribute type → STIX pattern builder
ATTR_TYPE_MAP = {
    "ip-dst":    lambda v: _ip_pattern(v),
    "ip-src":    lambda v: _ip_pattern(v),
    "domain":    lambda v: f"[domain-name:value = '{v.lower().rstrip('.')}']",
    "hostname":  lambda v: f"[domain-name:value = '{v.lower().rstrip('.')}']",
    "url":       lambda v: f"[url:value = '{v.replace(chr(39), chr(92)+chr(39))}']",
    "md5":       lambda v: f"[file:hashes.MD5 = '{v.lower()}']",
    "sha1":      lambda v: f"[file:hashes.'SHA-1' = '{v.lower()}']",
    "sha256":    lambda v: f"[file:hashes.'SHA-256' = '{v.lower()}']",
    "sha512":    lambda v: f"[file:hashes.'SHA-512' = '{v.lower()}']",
    "email-src": lambda v: f"[email-addr:value = '{v.lower()}']",
    "email-dst": lambda v: f"[email-addr:value = '{v.lower()}']",
    "filename":  lambda v: f"[file:name = '{v}']",
    "regkey":    lambda v: f"[windows-registry-key:key = '{v}']",
    "mutex":     lambda v: f"[mutex:name = '{v}']",
}

# MISP tag patterns → STIX SDO types
THREAT_ACTOR_TAGS = re.compile(
    r"misp-galaxy:threat-actor=\"(.+?)\"", re.IGNORECASE
)
MALWARE_TAGS = re.compile(
    r"misp-galaxy:(?:malware|ransomware|rat|backdoor|trojan)=\"(.+?)\"",
    re.IGNORECASE,
)
ATTACK_PATTERN_TAGS = re.compile(
    r"mitre-attack:(?:attack-pattern|technique)=\"(.+?)\"(?:\s*\|\s*(.+?))?\"?",
    re.IGNORECASE,
)
CAMPAIGN_TAGS = re.compile(
    r"misp-galaxy:campaign=\"(.+?)\"", re.IGNORECASE
)

# ── Helper Functions ──────────────────────────────────────────────────────────

def _new_id(obj_type: str) -> str:
    return f"{obj_type}--{uuid.uuid4()}"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _is_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def _ip_pattern(value: str) -> str:
    # Strip port suffix (e.g. 1.2.3.4:8080 → 1.2.3.4)
    ip = value.split(":")[0] if not _is_ipv6(value) and ":" in value else value
    addr_type = "ipv6-addr" if _is_ipv6(ip) else "ipv4-addr"
    return f"[{addr_type}:value = '{ip}']"


def _get_tlp(tags: list[str]) -> str:
    """Return STIX TLP marking definition ID from list of MISP tag names."""
    for tag in tags:
        t = tag.lower()
        for key, mid in TLP_DEFINITIONS.items():
            if key in t:
                return mid
    return TLP_DEFINITIONS["tlp:white"]  # default: unrestricted


def _extract_tags(raw_tags) -> list[str]:
    """Normalize MISP tag objects/dicts to plain strings."""
    names = []
    for t in raw_tags:
        if isinstance(t, dict):
            names.append(t.get("name", ""))
        else:
            names.append(getattr(t, "name", str(t)))
    return [n for n in names if n]


def _attr_val(attr) -> tuple[str, str]:
    """Return (type, value) from a MISP attribute (dict or object)."""
    if isinstance(attr, dict):
        return attr.get("type", ""), attr.get("value", "")
    return getattr(attr, "type", ""), getattr(attr, "value", "")


def _event_field(event, field: str, default=""):
    if isinstance(event, dict):
        return event.get(field, default)
    return getattr(event, field, default)


# ── STIX Object Builders ──────────────────────────────────────────────────────

def build_indicator(attr_type: str, value: str, event_info: str,
                    valid_from: str, marking_ref: str,
                    extra_types: list[str] | None = None) -> dict | None:
    """Build a STIX 2.1 Indicator from a MISP attribute. Returns None if unmappable."""
    builder = ATTR_TYPE_MAP.get(attr_type)
    if not builder:
        return None

    try:
        pattern = builder(value.strip())
    except Exception:
        return None

    now = _now()
    indicator_types = extra_types or ["malicious-activity"]

    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _new_id("indicator"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": f"{attr_type}: {value[:80]}",
        "description": f"IOC from MISP event: {event_info}",
        "indicator_types": indicator_types,
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": valid_from,
        "object_marking_refs": [marking_ref],
    }


def build_malware(name: str, marking_ref: str) -> dict:
    """Build a STIX 2.1 Malware SDO."""
    now = _now()
    return {
        "type": "malware",
        "spec_version": "2.1",
        "id": _new_id("malware"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": name,
        "malware_types": ["trojan"],       # generic; MISP tags don't always specify
        "is_family": True,
        "object_marking_refs": [marking_ref],
    }


def build_threat_actor(name: str, marking_ref: str) -> dict:
    """Build a STIX 2.1 ThreatActor SDO."""
    now = _now()
    return {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": _new_id("threat-actor"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": name,
        "threat_actor_types": ["criminal"],
        "object_marking_refs": [marking_ref],
    }


def build_attack_pattern(name: str, technique_id: str | None,
                          marking_ref: str) -> dict:
    """Build a STIX 2.1 AttackPattern SDO."""
    now = _now()
    obj: dict = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": _new_id("attack-pattern"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": name,
        "object_marking_refs": [marking_ref],
    }
    if technique_id:
        obj["external_references"] = [
            {
                "source_name": "mitre-attack",
                "external_id": technique_id,
                "url": f"https://attack.mitre.org/techniques/{technique_id}/",
            }
        ]
    return obj


def build_campaign(name: str, marking_ref: str) -> dict:
    """Build a STIX 2.1 Campaign SDO."""
    now = _now()
    return {
        "type": "campaign",
        "spec_version": "2.1",
        "id": _new_id("campaign"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": name,
        "object_marking_refs": [marking_ref],
    }


def build_relationship(source_id: str, rel_type: str,
                        target_id: str, marking_ref: str) -> dict:
    """Build a STIX 2.1 Relationship SRO."""
    now = _now()
    return {
        "type": "relationship",
        "spec_version": "2.1",
        "id": _new_id("relationship"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "relationship_type": rel_type,
        "source_ref": source_id,
        "target_ref": target_id,
        "object_marking_refs": [marking_ref],
    }


def build_report(event_id, event_info: str, event_date: str,
                 object_refs: list[str], marking_ref: str) -> dict:
    """Build a STIX 2.1 Report wrapping all objects in this bundle."""
    now = _now()
    return {
        "type": "report",
        "spec_version": "2.1",
        "id": _new_id("report"),
        "created": now,
        "modified": now,
        "created_by_ref": TISP_IDENTITY_ID,
        "name": f"MISP Event #{event_id}: {event_info}",
        "description": f"Threat intelligence report auto-generated from MISP event {event_id}",
        "published": event_date,
        "report_types": ["threat-report"],
        "object_refs": object_refs,
        "object_marking_refs": [marking_ref],
    }


# ── Core Bundle Generator ─────────────────────────────────────────────────────

class BundleGenerator:
    """Converts a MISP event into a full STIX 2.1 bundle."""

    def __init__(self, collection: str = "iocs"):
        self.collection = collection

    def from_misp_event(self, event) -> tuple[dict, dict]:
        """
        Build STIX 2.1 bundle from a MISP event.

        Returns:
            (bundle_dict, stats_dict)
        """
        event_id   = _event_field(event, "id", "?")
        event_info = _event_field(event, "info", "")
        event_date_raw = _event_field(event, "date", "")
        event_date = f"{event_date_raw}T00:00:00.000Z" if event_date_raw else _now()

        # Collect tags
        raw_tags = (
            _event_field(event, "Tag", [])
            if isinstance(event, dict)
            else getattr(event, "tags", [])
        )
        tags = _extract_tags(raw_tags)
        marking_ref = _get_tlp(tags)

        # --- Derive SDOs from tags ---
        malware_objs:       dict[str, dict] = {}   # name → SDO
        threat_actor_objs:  dict[str, dict] = {}
        attack_pattern_objs:dict[str, dict] = {}
        campaign_objs:      dict[str, dict] = {}

        for tag in tags:
            m = THREAT_ACTOR_TAGS.search(tag)
            if m:
                name = m.group(1)
                if name not in threat_actor_objs:
                    threat_actor_objs[name] = build_threat_actor(name, marking_ref)

            m = MALWARE_TAGS.search(tag)
            if m:
                name = m.group(1)
                if name not in malware_objs:
                    malware_objs[name] = build_malware(name, marking_ref)

            m = ATTACK_PATTERN_TAGS.search(tag)
            if m:
                name = m.group(1)
                tech_id = m.group(2) if m.lastindex >= 2 else None
                if name not in attack_pattern_objs:
                    attack_pattern_objs[name] = build_attack_pattern(
                        name, tech_id, marking_ref
                    )

            m = CAMPAIGN_TAGS.search(tag)
            if m:
                name = m.group(1)
                if name not in campaign_objs:
                    campaign_objs[name] = build_campaign(name, marking_ref)

        # --- Build Indicators from attributes ---
        attrs = (
            _event_field(event, "Attribute", [])
            if isinstance(event, dict)
            else getattr(event, "attributes", [])
        )

        indicators: list[dict] = []
        skipped = 0

        for attr in attrs:
            attr_type, value = _attr_val(attr)
            if not attr_type or not value:
                continue

            # Determine indicator_types from context
            # Valid STIX 2.1 indicator-type-ov: malicious-activity, anomalous-activity,
            # anonymization, benign, compromised, attribution, unknown
            indicator_types = ["malicious-activity"]

            obj = build_indicator(
                attr_type, value, event_info,
                event_date, marking_ref, indicator_types,
            )
            if obj:
                indicators.append(obj)
            else:
                skipped += 1

        # --- Build Relationships ---
        relationships: list[dict] = []

        # indicator → malware (indicates)
        for ind in indicators:
            for mal in malware_objs.values():
                relationships.append(
                    build_relationship(ind["id"], "indicates", mal["id"], marking_ref)
                )

        # indicator → threat-actor (indicates)
        for ind in indicators:
            for ta in threat_actor_objs.values():
                relationships.append(
                    build_relationship(ind["id"], "indicates", ta["id"], marking_ref)
                )

        # malware → attack-pattern (uses)
        for mal in malware_objs.values():
            for ap in attack_pattern_objs.values():
                relationships.append(
                    build_relationship(mal["id"], "uses", ap["id"], marking_ref)
                )

        # campaign → threat-actor (attributed-to)
        for camp in campaign_objs.values():
            for ta in threat_actor_objs.values():
                relationships.append(
                    build_relationship(camp["id"], "attributed-to", ta["id"], marking_ref)
                )

        # --- Assemble all non-report objects ---
        content_objects: list[dict] = (
            list(malware_objs.values())
            + list(threat_actor_objs.values())
            + list(attack_pattern_objs.values())
            + list(campaign_objs.values())
            + indicators
            + relationships
        )

        # object_refs for Report (exclude report itself, include identity)
        object_refs = [TISP_IDENTITY_ID] + [o["id"] for o in content_objects]

        report = build_report(
            event_id, event_info, event_date, object_refs, marking_ref
        )

        # --- Final bundle ---
        all_objects = [TISP_IDENTITY] + content_objects + [report]

        bundle = {
            "type": "bundle",
            "id": _new_id("bundle"),
            "objects": all_objects,
        }

        stats = {
            "event_id":      event_id,
            "indicators":    len(indicators),
            "malware":       len(malware_objs),
            "threat_actors": len(threat_actor_objs),
            "attack_patterns": len(attack_pattern_objs),
            "campaigns":     len(campaign_objs),
            "relationships": len(relationships),
            "total_objects": len(all_objects),
            "skipped_attrs": skipped,
            "tlp":           next(
                (k for k, v in TLP_DEFINITIONS.items() if v == marking_ref),
                "tlp:white",
            ),
            "collection":    self._pick_collection(
                len(malware_objs), len(campaign_objs), event_info
            ),
        }
        return bundle, stats

    def _pick_collection(self, malware_count: int, campaign_count: int,
                          event_info: str) -> str:
        """Determine TAXII collection based on event content."""
        if self.collection != "iocs":
            return self.collection
        info_lower = event_info.lower()
        if "yara" in info_lower:
            return "yara-rules"
        if campaign_count > 0:
            return "campaigns"
        if malware_count > 0:
            return "malware"
        return "iocs"


# ── File I/O ──────────────────────────────────────────────────────────────────

def save_bundle(bundle: dict, stats: dict, output_dir: Path) -> Path:
    """Write STIX bundle to disk. Returns the output path."""
    collection = stats["collection"]
    coll_dir = output_dir / collection
    coll_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"{ts}_event_{stats['event_id']}.stix.json"
    filepath = coll_dir / filename
    filepath.write_text(json.dumps(bundle, indent=2))
    return filepath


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


def fetch_events(misp: PyMISP, event_id: int | None = None,
                 since: str | None = None) -> list:
    if event_id:
        ev = misp.get_event(event_id, pythonify=True)
        return [ev] if ev else []

    kwargs: dict = {"pythonify": True, "limit": 500, "controller": "events"}
    if since:
        kwargs["date_from"] = since
    events = misp.search(**kwargs)
    return events if isinstance(events, list) else []


# ── CLI ───────────────────────────────────────────────────────────────────────

def _print_summary_table(all_stats: list[dict]) -> None:
    table = Table(
        title="STIX Bundle Generation Summary",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Event ID",   style="cyan",    no_wrap=True)
    table.add_column("Indicators", style="green",   justify="right")
    table.add_column("Malware",    style="yellow",  justify="right")
    table.add_column("Actors",     style="magenta", justify="right")
    table.add_column("Campaigns",  style="blue",    justify="right")
    table.add_column("Relations",  style="white",   justify="right")
    table.add_column("TLP",        style="red")
    table.add_column("Collection", style="cyan")
    table.add_column("Total Objs", justify="right")

    for s in all_stats:
        table.add_row(
            str(s["event_id"]),
            str(s["indicators"]),
            str(s["malware"]),
            str(s["threat_actors"]),
            str(s["campaigns"]),
            str(s["relationships"]),
            s["tlp"].upper(),
            s["collection"],
            str(s["total_objects"]),
        )

    console.print(table)


def main():
    parser = argparse.ArgumentParser(
        description="Generate STIX 2.1 bundles from MISP events for TAXII publication",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--event",      type=int, help="Generate bundle for a specific MISP event ID")
    parser.add_argument("--since",      type=str, help="Filter events from date (YYYY-MM-DD)")
    parser.add_argument("--collection", type=str, default="iocs",
                        choices=sorted(COLLECTIONS),
                        help="Target TAXII collection (default: iocs, auto-detected if not set)")
    parser.add_argument("--output",     type=str, help=f"Output directory (default: {BUNDLES_DIR})")
    parser.add_argument("--list",       action="store_true", help="List MISP events without generating")
    parser.add_argument("--dry-run",    action="store_true",
                        help="Generate bundles but do not write to disk (validate only)")

    args = parser.parse_args()

    output_dir = Path(args.output) if args.output else BUNDLES_DIR
    generator  = BundleGenerator(collection=args.collection)

    misp   = connect_misp()
    events = fetch_events(misp, event_id=args.event, since=args.since)

    if not events:
        log.warning("No events found. Use --event <id> or --since <date>.")
        return

    # -- List mode ---
    if args.list:
        table = Table(title="MISP Events", box=box.SIMPLE_HEAD)
        table.add_column("ID",         style="cyan")
        table.add_column("Date",       style="white")
        table.add_column("Attributes", justify="right")
        table.add_column("Info")
        for ev in events:
            ev_id   = str(_event_field(ev, "id", "?"))
            ev_date = str(_event_field(ev, "date", ""))
            ev_info = _event_field(ev, "info", "")
            ev_attr = str(_event_field(ev, "attribute_count", "?"))
            table.add_row(ev_id, ev_date, ev_attr, ev_info[:70])
        console.print(table)
        console.print(f"[bold]{len(events)}[/bold] event(s) found")
        return

    # -- Generate mode ---
    console.print(Panel(
        f"Generating STIX 2.1 bundles for [bold]{len(events)}[/bold] event(s)\n"
        f"Collection: [cyan]{args.collection}[/cyan]  |  "
        f"Dry-run: [yellow]{'yes' if args.dry_run else 'no'}[/yellow]",
        title="STIX Bundle Generator",
        border_style="blue",
    ))

    all_stats:   list[dict] = []
    saved_files: list[Path] = []
    errors = 0

    for ev in events:
        ev_id = _event_field(ev, "id", "?")
        try:
            bundle, stats = generator.from_misp_event(ev)

            # Validate before saving
            vresult = validate_bundle(bundle, run_schema=False)
            if not vresult.valid:
                for err in vresult.errors:
                    log.error("Event #%s validation error: %s", ev_id, err)
                errors += 1
                continue
            if vresult.warnings:
                for warn in vresult.warnings:
                    log.warning("Event #%s validation warning: %s", ev_id, warn)

            all_stats.append(stats)

            if not args.dry_run:
                filepath = save_bundle(bundle, stats, output_dir)
                saved_files.append(filepath)
                log.info("Event #%s → %s  (%d objects)", ev_id, filepath.name, stats["total_objects"])
            else:
                log.info("Event #%s → [dry-run] %d objects, %d indicators",
                         ev_id, stats["total_objects"], stats["indicators"])
        except Exception as e:
            log.error("Event #%s failed: %s", ev_id, e)
            errors += 1

    if all_stats:
        _print_summary_table(all_stats)

    # Final summary
    total_indicators = sum(s["indicators"]    for s in all_stats)
    total_objects    = sum(s["total_objects"] for s in all_stats)

    console.print(f"\n[bold green]Done.[/bold green]  "
                  f"{len(all_stats)} bundle(s)  |  "
                  f"{total_indicators} indicators  |  "
                  f"{total_objects} total STIX objects"
                  + (f"  |  [red]{errors} error(s)[/red]" if errors else ""))

    if saved_files and not args.dry_run:
        console.print(f"\nBundles saved to: [cyan]{output_dir}[/cyan]")
        for f in saved_files:
            console.print(f"  {f.relative_to(output_dir.parent)}")


if __name__ == "__main__":
    main()
