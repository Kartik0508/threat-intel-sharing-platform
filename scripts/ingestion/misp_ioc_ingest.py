#!/usr/bin/env python3
"""
MISP IOC Ingestion Script
=========================
Bulk-imports Indicators of Compromise into MISP via PyMISP.

Supported IOC types:
  - ip-dst    : IPv4/IPv6 destination addresses
  - domain    : Domain names
  - url       : Full URLs
  - md5       : MD5 file hashes
  - sha1      : SHA1 file hashes
  - sha256    : SHA256 file hashes
  - email-src : Source email addresses

Usage:
  python3 misp_ioc_ingest.py --file iocs.txt --type ip-dst
  python3 misp_ioc_ingest.py --file iocs.csv --type auto
  python3 misp_ioc_ingest.py --ioc 1.2.3.4 --type ip-dst
  python3 misp_ioc_ingest.py --demo   (creates a sample event with test IOCs)

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — admin API key
  MISP_DIRECT_URL     — direct URL (default: http://localhost:8888)
"""

import os
import re
import sys
import argparse
import logging
from datetime import datetime
from pathlib import Path

# Load .env from project root
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

from pymisp import PyMISP, MISPEvent, MISPAttribute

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

# IOC type auto-detection patterns
IOC_PATTERNS = {
    "md5":       re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1":      re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256":    re.compile(r"^[a-fA-F0-9]{64}$"),
    "ip-dst":    re.compile(r"^\d{1,3}(\.\d{1,3}){3}$"),
    "url":       re.compile(r"^https?://"),
    "email-src": re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    "domain":    re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$"),
}

# TLP tag mapping
TLP_TAGS = {
    "white":  "tlp:white",
    "clear":  "tlp:clear",
    "green":  "tlp:green",
    "amber":  "tlp:amber",
    "red":    "tlp:red",
}


def connect_misp() -> PyMISP:
    """Connect to MISP and verify credentials."""
    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me = misp.get_user("me")
        log.info("Connected to MISP as %s (%s)", me["User"]["email"], me["Organisation"]["name"])
        return misp
    except Exception as e:
        log.error("Cannot connect to MISP at %s: %s", MISP_URL, e)
        sys.exit(1)


def detect_ioc_type(value: str) -> str:
    """Auto-detect IOC type from value."""
    value = value.strip()
    for ioc_type, pattern in IOC_PATTERNS.items():
        if pattern.match(value):
            return ioc_type
    return "other"


def load_iocs_from_file(filepath: str) -> list[str]:
    """Load IOCs from a plain text or CSV file (one per line)."""
    path = Path(filepath)
    if not path.exists():
        log.error("File not found: %s", filepath)
        sys.exit(1)

    iocs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Handle CSV: take first column
            ioc = line.split(",")[0].strip()
            if ioc:
                iocs.append(ioc)

    log.info("Loaded %d IOCs from %s", len(iocs), filepath)
    return iocs


def create_misp_event(
    misp: PyMISP,
    title: str,
    iocs: list[str],
    ioc_type: str,
    tlp: str = "green",
    org_id: int | None = None,
    threat_level: int = 2,
    analysis: int = 1,
) -> dict:
    """
    Create a MISP event and add IOC attributes.

    threat_level: 1=High, 2=Medium, 3=Low, 4=Undefined
    analysis:     0=Initial, 1=Ongoing, 2=Completed
    """
    event = MISPEvent()
    event.info          = title
    event.threat_level_id = threat_level
    event.analysis      = analysis
    event.distribution  = 1  # This community only

    if org_id:
        event.orgc_id = org_id

    # Create event
    result = misp.add_event(event, pythonify=True)
    if isinstance(result, dict) and result.get("errors"):
        log.error("Failed to create event: %s", result["errors"])
        return {}

    event_id = result.id
    log.info("Created MISP event #%s: %s", event_id, title)

    # Add TLP tag
    tlp_tag = TLP_TAGS.get(tlp.lower(), "tlp:green")
    misp.tag(result, tlp_tag)

    # Add IOC attributes
    added = 0
    skipped = 0
    for value in iocs:
        value = value.strip()
        if not value:
            continue

        attr_type = detect_ioc_type(value) if ioc_type == "auto" else ioc_type

        if attr_type == "other":
            log.warning("Skipping unrecognized IOC: %s", value)
            skipped += 1
            continue

        attr = MISPAttribute()
        attr.type     = attr_type
        attr.value    = value
        attr.to_ids   = True
        attr.category = _get_category(attr_type)

        res = misp.add_attribute(event_id, attr, pythonify=True)
        if hasattr(res, "id"):
            added += 1
        else:
            log.warning("Failed to add attribute %s: %s", value, res)
            skipped += 1

    log.info("Event #%s — added: %d, skipped: %d", event_id, added, skipped)
    return {"event_id": event_id, "added": added, "skipped": skipped}


def _get_category(ioc_type: str) -> str:
    """Map IOC type to MISP category."""
    mapping = {
        "ip-dst":    "Network activity",
        "ip-src":    "Network activity",
        "domain":    "Network activity",
        "url":       "Network activity",
        "md5":       "Payload delivery",
        "sha1":      "Payload delivery",
        "sha256":    "Payload delivery",
        "email-src": "Payload delivery",
        "email-dst": "Payload delivery",
    }
    return mapping.get(ioc_type, "External analysis")


def run_demo(misp: PyMISP) -> None:
    """Create a demo event with sample IOCs for each type."""
    log.info("Running demo — creating sample MISP event...")

    sample_iocs = [
        ("ip-dst",    "185.220.101.45"),
        ("ip-dst",    "45.142.212.100"),
        ("domain",    "malicious-c2.example.com"),
        ("domain",    "phishing-site.example.net"),
        ("url",       "http://evil.example.com/payload.exe"),
        ("md5",       "d41d8cd98f00b204e9800998ecf8427e"),
        ("sha256",    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("email-src", "attacker@malicious.example.com"),
    ]

    event = MISPEvent()
    event.info            = f"[TISP-DEMO] Sample IOC Event — {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    event.threat_level_id = 2
    event.analysis        = 1
    event.distribution    = 1

    result = misp.add_event(event, pythonify=True)
    if isinstance(result, dict) and result.get("errors"):
        log.error("Failed to create demo event: %s", result["errors"])
        return

    misp.tag(result, "tlp:green")
    misp.tag(result, "tisp:demo")

    for ioc_type, value in sample_iocs:
        attr = MISPAttribute()
        attr.type     = ioc_type
        attr.value    = value
        attr.to_ids   = True
        attr.category = _get_category(ioc_type)
        misp.add_attribute(result.id, attr)

    log.info("Demo event created: #%s — %s", result.id, result.info)
    log.info("View at: http://localhost:8888/events/view/%s", result.id)


def main():
    parser = argparse.ArgumentParser(
        description="Bulk-ingest IOCs into MISP",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file",  help="Path to IOC file (one per line)")
    group.add_argument("--ioc",   help="Single IOC value to ingest")
    group.add_argument("--demo",  action="store_true", help="Create a demo event with sample IOCs")

    parser.add_argument("--type",
        default="auto",
        choices=["auto", "ip-dst", "ip-src", "domain", "url", "md5", "sha1", "sha256", "email-src"],
        help="IOC type (default: auto-detect)",
    )
    parser.add_argument("--title",        default="", help="Event title (default: auto-generated)")
    parser.add_argument("--tlp",          default="green", choices=["white", "clear", "green", "amber", "red"])
    parser.add_argument("--threat-level", default=2, type=int, choices=[1, 2, 3, 4],
                        help="1=High 2=Medium 3=Low 4=Undefined (default: 2)")

    args = parser.parse_args()

    misp = connect_misp()

    if args.demo:
        run_demo(misp)
        return

    if args.file:
        iocs = load_iocs_from_file(args.file)
    else:
        iocs = [args.ioc]

    title = args.title or f"[TISP] IOC Ingest — {datetime.now().strftime('%Y-%m-%d %H:%M')} ({len(iocs)} indicators)"

    result = create_misp_event(
        misp,
        title=title,
        iocs=iocs,
        ioc_type=args.type,
        tlp=args.tlp,
        threat_level=args.threat_level,
    )

    if result:
        print(f"\nEvent #{result['event_id']} created")
        print(f"  Added:   {result['added']}")
        print(f"  Skipped: {result['skipped']}")
        print(f"  View at: http://localhost:8888/events/view/{result['event_id']}")


if __name__ == "__main__":
    main()
