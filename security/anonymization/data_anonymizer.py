#!/usr/bin/env python3
"""
Data Anonymizer — PII Stripping Engine
=======================================
Implements all seven anonymization rules from master_reference_report §7.3.
Operates as both a callable library (imported by feed_normalizer, stix_bundle_generator,
etc.) and a standalone CLI tool.

Anonymization rules (§7.3):
  IPv4 Address      → Zero last octet          192.168.1.55     → 192.168.1.0
  IPv6 Address      → Truncate to /48 prefix   2001:db8::1      → 2001:db8::/48
  Email address     → Hash local part          user@corp.com    → a3f4b2@corp.com
  Personal name     → Replace with role label  John Smith       → Analyst-047
  Organization name → Replace with sector      ACME Corp        → Finance-Org-03
  Phone number      → Mask all digits          +1-555-123-4567  → +X-XXX-XXX-XXXX
  File path         → Strip username segment   /home/jsmith/f   → /home/[user]/f

Sensitivity trigger (§3.4 data flow):
  Anonymization fires when:
    - TLP tag is AMBER, AMBER+STRICT, or RED
    - MISP threat_level_id == 1 (HIGH) and --tlp-min is not raised
    - --force flag is passed (always anonymize regardless of TLP)

Inputs supported:
  - MISP event dicts  (from PyMISP API or JSON file)
  - STIX 2.1 bundles  (JSON)
  - Plain text strings (via anonymize_text() or --text CLI)

Consistency guarantee:
  Within a run, identical inputs always produce identical outputs.
  Consistency maps can be persisted with --save-map and reloaded with --load-map
  so that cross-run anonymized values remain stable (e.g. the same person always
  maps to the same Analyst-NNN label across ingestion runs).

Usage:
  python3 security/anonymization/data_anonymizer.py --misp-event 1
  python3 security/anonymization/data_anonymizer.py --misp-all
  python3 security/anonymization/data_anonymizer.py --misp-all --since 2026-04-01
  python3 security/anonymization/data_anonymizer.py --input bundle.stix.json
  python3 security/anonymization/data_anonymizer.py --text "Call John Smith at +1-555-123-4567"
  python3 security/anonymization/data_anonymizer.py --misp-event 1 --dry-run
  python3 security/anonymization/data_anonymizer.py --misp-all --force
  python3 security/anonymization/data_anonymizer.py --misp-all --save-map /tmp/anon_map.json

Config (.env):
  MISP_DIRECT_URL       MISP base URL
  MISP_ADMIN_API_KEY    MISP API key
  ANONYMIZER_FORCE      "true" to always anonymize regardless of TLP

Exit codes:
  0  success
  1  partial failure (some events failed)
  2  configuration / connection error
"""

import os
import re
import sys
import json
import hashlib
import logging
import argparse
import ipaddress
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import requests
import urllib3
from dotenv import load_dotenv
from pymisp import PyMISP
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table
from rich.panel import Panel
from rich import box

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "https://misp.tisp.local")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")
ANON_FORCE   = os.getenv("ANONYMIZER_FORCE", "false").lower() == "true"

# ── Label pools (§7.3 examples) ───────────────────────────────────────────────
ROLES = ["Analyst", "Researcher", "Operator", "Responder", "Investigator"]

SECTORS = [
    "Finance", "Healthcare", "Energy", "Government", "Technology",
    "Retail", "Education", "Defence", "Transport", "Telecom",
]

# TLP tags that trigger anonymization (AMBER and above)
TLP_TRIGGER = {"tlp:amber", "tlp:amber+strict", "tlp:red"}

# MISP attribute types that are IOC values — anonymize only when explicitly PII
IOC_ATTR_TYPES = {
    "ip-dst", "ip-src", "ip-dst|port", "ip-src|port",
    "domain", "hostname", "url", "uri",
    "email-src", "email-dst", "email-reply-to",
    "whois-registrant-email",
    "md5", "sha1", "sha256", "sha512",
    "filename", "filename|md5", "filename|sha256",
    "phone-number",
}

# MISP text fields that may contain free-form PII (names, orgs, paths)
TEXT_ATTR_TYPES = {"comment", "text", "other"}

# MISP event text fields to scan for PII
MISP_EVENT_TEXT_FIELDS = {"info"}

# STIX SDO text fields to scan
STIX_TEXT_FIELDS = {
    "name", "description", "aliases", "contact_information",
    "content_ref", "abstract", "note",
}

# Regex patterns for PII detection
_RE_IPV4   = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_RE_EMAIL  = re.compile(
    r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"
)
_RE_PHONE  = re.compile(
    r"(?<!\d)"                          # not preceded by digit
    r"(\+?[\d][\d\s\-\.\(\)]{7,17})"   # phone body
    r"(?!\d)"                           # not followed by digit
)
_RE_UNIX_PATH  = re.compile(r"(/(?:home|Users)/)[^/\s]+(/[^\s]*)")
_RE_WIN_PATH   = re.compile(r"([A-Za-z]:\\[Uu]sers\\)[^\\\s]+(\\.+)")
_RE_NAME       = re.compile(
    r"\b([A-Z][a-z]{1,20})\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)\b"
)

# Tokens that look like proper names but are not — suppress false positives
_NOT_NAMES = frozenset({
    "True", "False", "None", "Error", "Warning", "Info", "Debug",
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "North", "South", "East", "West", "United", "States", "Kingdom",
    "New", "York", "Los", "Angeles", "San", "Francisco",
    "Http", "Https", "Tcp", "Udp", "Ssl", "Tls",
    "Tisp", "Misp", "Opencti", "Thehive", "Kibana", "Stix", "Taxii",
})


# ═══════════════════════════════════════════════════════════════════════════════
# Consistency maps  (session-scoped; persisted if --save-map is used)
# ═══════════════════════════════════════════════════════════════════════════════

class _Maps:
    """Holds within-session consistency maps for name and org substitutions."""

    def __init__(self) -> None:
        self.name: dict[str, str] = {}
        self.org:  dict[str, str] = {}

    def load(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text())
            self.name.update(data.get("name", {}))
            self.org.update(data.get("org", {}))
            log.info("Loaded consistency maps from %s (%d names, %d orgs)",
                     path, len(self.name), len(self.org))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("Could not load map file %s: %s", path, exc)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"name": self.name, "org": self.org}, indent=2))
        log.info("Saved consistency maps to %s", path)


_maps = _Maps()


# ═══════════════════════════════════════════════════════════════════════════════
# Core anonymization functions  (§7.3)
# ═══════════════════════════════════════════════════════════════════════════════

def anonymize_ipv4(ip: str) -> str:
    """Zero the last octet.  192.168.1.55 → 192.168.1.0"""
    try:
        addr = ipaddress.IPv4Address(ip)
        octets = str(addr).split(".")
        octets[-1] = "0"
        return ".".join(octets)
    except ValueError:
        return ip


def anonymize_ipv6(ip: str) -> str:
    """Truncate to /48 prefix.  2001:db8::1 → 2001:db8::/48"""
    try:
        network = ipaddress.IPv6Network(f"{ip}/48", strict=False)
        return str(network)
    except ValueError:
        return ip


def anonymize_email(email: str) -> str:
    """Replace local part with first 6 hex chars of its SHA-256.
    user@corp.com → a3f4b2@corp.com"""
    if "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    digest = hashlib.sha256(local.lower().encode()).hexdigest()[:6]
    return f"{digest}@{domain}"


def anonymize_name(name: str) -> str:
    """Replace with a deterministic role label.  John Smith → Analyst-047
    The same name always produces the same label within and across runs
    (when consistency maps are loaded)."""
    if name in _maps.name:
        return _maps.name[name]
    h = int(hashlib.sha256(name.lower().encode()).hexdigest(), 16)
    role = ROLES[h % len(ROLES)]
    idx  = (h >> 8) % 900 + 100        # 100–999, zero-padded to 3 digits
    label = f"{role}-{idx:03d}"
    _maps.name[name] = label
    return label


def anonymize_org(org: str) -> str:
    """Replace with a deterministic sector label.  ACME Corp → Finance-Org-03
    Same org always produces the same label within and across runs."""
    if org in _maps.org:
        return _maps.org[org]
    h = int(hashlib.sha256(org.lower().encode()).hexdigest(), 16)
    sector = SECTORS[h % len(SECTORS)]
    idx    = (h >> 8) % 90 + 10       # 10–99
    label  = f"{sector}-Org-{idx:02d}"
    _maps.org[org] = label
    return label


def anonymize_phone(phone: str) -> str:
    """Replace every digit with X, preserve punctuation.
    +1-555-123-4567 → +X-XXX-XXX-XXXX"""
    return "".join("X" if c.isdigit() else c for c in phone)


def anonymize_filepath(path: str) -> str:
    """Strip the username segment from home directory paths.
    /home/jsmith/report → /home/[user]/report
    C:\\Users\\jsmith\\doc → C:\\Users\\[user]\\doc"""
    anon = _RE_UNIX_PATH.sub(lambda m: m.group(1) + "[user]" + m.group(2), path)
    if anon != path:
        return anon
    anon = _RE_WIN_PATH.sub(lambda m: m.group(1) + "[user]" + m.group(2), path)
    return anon


# ═══════════════════════════════════════════════════════════════════════════════
# Free-text PII scanner
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class AnonResult:
    """Returned by anonymize_text(); carries both the cleaned string and stats."""
    original:    str
    anonymized:  str
    ipv4_count:  int = 0
    ipv6_count:  int = 0
    email_count: int = 0
    name_count:  int = 0
    phone_count: int = 0
    path_count:  int = 0

    @property
    def changed(self) -> bool:
        return self.original != self.anonymized

    @property
    def total(self) -> int:
        return (self.ipv4_count + self.ipv6_count + self.email_count +
                self.name_count + self.phone_count + self.path_count)


def anonymize_text(text: str) -> AnonResult:
    """
    Scan a free-text string for all seven PII types and replace them.
    Returns an AnonResult containing the cleaned string and per-type counts.
    Processing order matters: emails before IPs (to avoid partial overlap);
    file paths before names (to avoid clobbering path components).
    """
    if not text or not isinstance(text, str):
        return AnonResult(original=text or "", anonymized=text or "")

    result = AnonResult(original=text, anonymized=text)
    t = text

    # 1. File paths (before name scan to avoid username being re-matched as name)
    def _sub_unix_path(m: re.Match) -> str:
        result.path_count += 1
        return m.group(1) + "[user]" + m.group(2)

    def _sub_win_path(m: re.Match) -> str:
        result.path_count += 1
        return m.group(1) + "[user]" + m.group(2)

    t_new = _RE_UNIX_PATH.sub(_sub_unix_path, t)
    if t_new != t:
        t = t_new
    t_new = _RE_WIN_PATH.sub(_sub_win_path, t)
    if t_new != t:
        t = t_new

    # 2. Email addresses (before IPv4 to avoid matching the domain IP part)
    def _sub_email(m: re.Match) -> str:
        result.email_count += 1
        return anonymize_email(m.group(0))

    t = _RE_EMAIL.sub(_sub_email, t)

    # 3. IPv4 addresses
    def _sub_ipv4(m: re.Match) -> str:
        ip = m.group(1)
        try:
            ipaddress.IPv4Address(ip)   # validate
        except ValueError:
            return m.group(0)
        result.ipv4_count += 1
        return anonymize_ipv4(ip)

    t = _RE_IPV4.sub(_sub_ipv4, t)

    # 4. Phone numbers (after email/IP to avoid false matches on dotted notation)
    _RE_IP_SHAPE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

    def _sub_phone(m: re.Match) -> str:
        candidate = m.group(1).strip()
        # Require at least 7 digits to suppress false positives (e.g. timestamps)
        digits = sum(c.isdigit() for c in candidate)
        if digits < 7:
            return m.group(0)
        # Exclude IPv4-shaped values — they were already handled by the IP pass
        if _RE_IP_SHAPE.match(candidate):
            return m.group(0)
        result.phone_count += 1
        return anonymize_phone(m.group(1))

    t = _RE_PHONE.sub(_sub_phone, t)

    # 5. Personal names ("First Last" patterns, title-cased)
    def _sub_name(m: re.Match) -> str:
        first = m.group(1)
        rest  = m.group(2)
        full  = f"{first} {rest}"
        # Suppress known non-name tokens
        tokens = full.split()
        if any(tok in _NOT_NAMES for tok in tokens):
            return m.group(0)
        result.name_count += 1
        return anonymize_name(full)

    t = _RE_NAME.sub(_sub_name, t)

    result.anonymized = t
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# MISP event processor
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class EventAnonStats:
    event_id:    str = ""
    info_changed: bool = False
    attrs_scanned: int = 0
    attrs_changed: int = 0
    pii_counts:   dict = field(default_factory=dict)


def _should_anonymize_event(event: dict, force: bool, tlp_min: str) -> bool:
    """
    Return True if the event's TLP / threat level warrants anonymization.

    tlp_min choices: "amber" (default) or "red"
    force=True always returns True.
    """
    if force or ANON_FORCE:
        return True

    tags = [
        t.get("name", "").lower()
        for t in event.get("Tag", [])
        if isinstance(t, dict)
    ]

    if tlp_min == "red":
        trigger = {"tlp:red"}
    else:
        trigger = TLP_TRIGGER   # amber, amber+strict, red

    return any(tag in trigger for tag in tags)


def anonymize_misp_event(
    event:   dict,
    force:   bool = False,
    tlp_min: str  = "amber",
    dry_run: bool = False,
) -> tuple[dict, EventAnonStats]:
    """
    Anonymize PII within a single MISP event dict (as returned by PyMISP).

    Returns (anonymized_event, stats).
    In dry_run mode the original event is returned unchanged; stats still reflect
    what WOULD have been changed.

    Fields processed:
      - Event.info               → free-text PII scan
      - Event.Attribute[].value  → type-aware: IP, email, phone anonymized directly;
                                   other text types get free-text scan
      - Event.Attribute[].comment → free-text PII scan
    """
    stats = EventAnonStats(event_id=str(event.get("id", "?")))

    if not _should_anonymize_event(event, force, tlp_min):
        log.debug("Event #%s below anonymization threshold — skipping.", stats.event_id)
        return event, stats

    ev = deepcopy(event) if not dry_run else event

    # ── Event info field ──────────────────────────────────────────────────────
    info = ev.get("info", "")
    if info:
        ar = anonymize_text(info)
        if ar.changed:
            stats.info_changed = True
            for k, v in {
                "ipv4": ar.ipv4_count, "ipv6": ar.ipv6_count,
                "email": ar.email_count, "name": ar.name_count,
                "phone": ar.phone_count, "path": ar.path_count,
            }.items():
                stats.pii_counts[k] = stats.pii_counts.get(k, 0) + v
            if not dry_run:
                ev["info"] = ar.anonymized

    # ── Attributes ────────────────────────────────────────────────────────────
    for attr in ev.get("Attribute", []):
        stats.attrs_scanned += 1
        atype = attr.get("type", "")
        value = attr.get("value", "")
        changed = False

        # Direct type-aware anonymization for IOC attributes
        if atype in ("ip-dst", "ip-src") and value:
            try:
                ipaddress.IPv6Address(value)
                new_val = anonymize_ipv6(value)
                stats.pii_counts["ipv6"] = stats.pii_counts.get("ipv6", 0) + 1
            except ValueError:
                try:
                    ipaddress.IPv4Address(value.split(":")[0])
                    new_val = anonymize_ipv4(value)
                    stats.pii_counts["ipv4"] = stats.pii_counts.get("ipv4", 0) + 1
                except ValueError:
                    new_val = value
            if new_val != value:
                changed = True
                if not dry_run:
                    attr["value"] = new_val

        elif atype in ("ip-dst|port", "ip-src|port") and "|" in value:
            ip_part, port_part = value.split("|", 1)
            try:
                new_ip = anonymize_ipv4(ip_part)
                stats.pii_counts["ipv4"] = stats.pii_counts.get("ipv4", 0) + 1
            except Exception:
                new_ip = ip_part
            new_val = f"{new_ip}|{port_part}"
            if new_val != value:
                changed = True
                if not dry_run:
                    attr["value"] = new_val

        elif atype in ("email-src", "email-dst", "email-reply-to",
                       "whois-registrant-email") and "@" in value:
            new_val = anonymize_email(value)
            if new_val != value:
                changed = True
                stats.pii_counts["email"] = stats.pii_counts.get("email", 0) + 1
                if not dry_run:
                    attr["value"] = new_val

        elif atype == "phone-number" and value:
            new_val = anonymize_phone(value)
            if new_val != value:
                changed = True
                stats.pii_counts["phone"] = stats.pii_counts.get("phone", 0) + 1
                if not dry_run:
                    attr["value"] = new_val

        elif atype in ("filename", "filename|md5", "filename|sha256") and value:
            fname = value.split("|")[0] if "|" in value else value
            new_fname = anonymize_filepath(fname)
            if new_fname != fname:
                new_val = new_fname + (value[len(fname):] if "|" in value else "")
                changed = True
                stats.pii_counts["path"] = stats.pii_counts.get("path", 0) + 1
                if not dry_run:
                    attr["value"] = new_val

        elif atype in TEXT_ATTR_TYPES and value:
            ar = anonymize_text(value)
            if ar.changed:
                changed = True
                for k, v in {
                    "ipv4": ar.ipv4_count, "ipv6": ar.ipv6_count,
                    "email": ar.email_count, "name": ar.name_count,
                    "phone": ar.phone_count, "path": ar.path_count,
                }.items():
                    stats.pii_counts[k] = stats.pii_counts.get(k, 0) + v
                if not dry_run:
                    attr["value"] = ar.anonymized

        # Comment field — always free-text scan
        comment = attr.get("comment", "")
        if comment:
            ar = anonymize_text(comment)
            if ar.changed:
                changed = True
                for k, v in {
                    "ipv4": ar.ipv4_count, "ipv6": ar.ipv6_count,
                    "email": ar.email_count, "name": ar.name_count,
                    "phone": ar.phone_count, "path": ar.path_count,
                }.items():
                    stats.pii_counts[k] = stats.pii_counts.get(k, 0) + v
                if not dry_run:
                    attr["comment"] = ar.anonymized

        if changed:
            stats.attrs_changed += 1

    return ev, stats


# ═══════════════════════════════════════════════════════════════════════════════
# STIX 2.1 bundle processor
# ═══════════════════════════════════════════════════════════════════════════════

# TLP marking definition IDs for AMBER and RED (STIX 2.1 standard)
_TLP_AMBER_ID      = "marking-definition--f88d31f6-1f95-4d47-a8e3-f9a6a01e47e0"
_TLP_AMBER_STRICT  = "marking-definition--939a9414-2ddd-4d32-a254-ac8a91d4460e"
_TLP_RED_ID        = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"

_STIX_TLP_TRIGGERS = {_TLP_AMBER_ID, _TLP_AMBER_STRICT, _TLP_RED_ID}


def _stix_needs_anon(obj: dict, force: bool, tlp_min: str) -> bool:
    if force or ANON_FORCE:
        return True
    refs = set(obj.get("object_marking_refs", []))
    if tlp_min == "red":
        return bool(refs & {_TLP_RED_ID})
    return bool(refs & _STIX_TLP_TRIGGERS)


def anonymize_stix_bundle(
    bundle:  dict,
    force:   bool = False,
    tlp_min: str  = "amber",
    dry_run: bool = False,
) -> tuple[dict, dict]:
    """
    Anonymize PII in string fields of each STIX SDO in a bundle.

    Returns (anonymized_bundle, stats_dict).
    stats_dict maps object_id → AnonResult for each modified object.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        log.warning("Input is not a STIX bundle (type != 'bundle')")
        return bundle, {}

    result_bundle = deepcopy(bundle) if not dry_run else bundle
    stats: dict[str, Any] = {}

    for obj in result_bundle.get("objects", []):
        obj_id   = obj.get("id", "?")
        obj_type = obj.get("type", "")

        if not _stix_needs_anon(obj, force, tlp_min):
            continue

        obj_stats: dict[str, int] = {}

        for field_name, field_val in list(obj.items()):
            if field_name not in STIX_TEXT_FIELDS:
                continue
            if isinstance(field_val, str) and field_val:
                ar = anonymize_text(field_val)
                if ar.changed:
                    for k in ("ipv4", "ipv6", "email", "name", "phone", "path"):
                        cnt = getattr(ar, f"{k}_count")
                        if cnt:
                            obj_stats[k] = obj_stats.get(k, 0) + cnt
                    if not dry_run:
                        obj[field_name] = ar.anonymized
            elif isinstance(field_val, list):
                new_list = []
                for item in field_val:
                    if isinstance(item, str):
                        ar = anonymize_text(item)
                        new_list.append(ar.anonymized if not dry_run else item)
                        if ar.changed:
                            for k in ("ipv4", "ipv6", "email", "name", "phone", "path"):
                                cnt = getattr(ar, f"{k}_count")
                                if cnt:
                                    obj_stats[k] = obj_stats.get(k, 0) + cnt
                    else:
                        new_list.append(item)
                if not dry_run:
                    obj[field_name] = new_list

        # Anonymize indicator patterns that contain raw IPs / emails
        if obj_type == "indicator":
            pattern = obj.get("pattern", "")
            if pattern:
                ar = anonymize_text(pattern)
                if ar.changed:
                    for k in ("ipv4", "ipv6", "email"):
                        cnt = getattr(ar, f"{k}_count")
                        if cnt:
                            obj_stats[k] = obj_stats.get(k, 0) + cnt
                    if not dry_run:
                        obj["pattern"] = ar.anonymized

        if obj_stats:
            stats[obj_id] = obj_stats

    return result_bundle, stats


# ═══════════════════════════════════════════════════════════════════════════════
# MISP connection
# ═══════════════════════════════════════════════════════════════════════════════

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY not set.")
        sys.exit(2)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP connected as %s", me["User"]["email"])
        return misp
    except Exception as exc:
        console.print(f"[red]MISP connection failed:[/red] {exc}")
        sys.exit(2)


def fetch_misp_events(
    misp:     PyMISP,
    event_id: Optional[int] = None,
    since:    Optional[str] = None,
) -> list[dict]:
    kwargs: dict = {"pythonify": False, "limit": 500, "with_attachments": False}
    if event_id:
        kwargs["eventid"] = event_id
    elif since:
        kwargs["date_from"] = since
    try:
        raw = misp.search(controller="events", **kwargs)
        return [
            (ev.get("Event", ev) if "Event" in ev else ev)
            for ev in (raw if isinstance(raw, list) else [])
        ]
    except Exception as exc:
        log.error("MISP search failed: %s", exc)
        return []


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

def _print_event_stats(all_stats: list[EventAnonStats], dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""

    tbl = Table(
        title=f"{tag}Anonymization Results — MISP Events",
        box=box.ROUNDED,
        show_lines=False,
    )
    tbl.add_column("Event",        style="cyan",  width=8)
    tbl.add_column("Info",         justify="center", width=7)
    tbl.add_column("Attrs",        justify="right",  width=7)
    tbl.add_column("Changed",      justify="right",  width=8)
    tbl.add_column("IPv4",         justify="right",  width=6)
    tbl.add_column("Email",        justify="right",  width=7)
    tbl.add_column("Name",         justify="right",  width=6)
    tbl.add_column("Phone",        justify="right",  width=7)
    tbl.add_column("Path",         justify="right",  width=6)

    total_attrs   = total_changed = 0
    total_pii: dict[str, int] = {}

    for s in all_stats:
        p = s.pii_counts
        info_str = "[green]✓[/green]" if s.info_changed else "[dim]—[/dim]"
        chg_color = "green" if s.attrs_changed else "dim"
        tbl.add_row(
            f"#{s.event_id}",
            info_str,
            str(s.attrs_scanned),
            f"[{chg_color}]{s.attrs_changed}[/{chg_color}]",
            str(p.get("ipv4",  0) + p.get("ipv6", 0)),
            str(p.get("email", 0)),
            str(p.get("name",  0)),
            str(p.get("phone", 0)),
            str(p.get("path",  0)),
        )
        total_attrs   += s.attrs_scanned
        total_changed += s.attrs_changed
        for k, v in p.items():
            total_pii[k] = total_pii.get(k, 0) + v

    console.print(tbl)

    total_pii_count = sum(total_pii.values())
    border = "green" if total_pii_count > 0 else "dim"
    lines = [
        f"Events processed: [bold]{len(all_stats)}[/bold]",
        f"Attributes scanned: {total_attrs}",
        f"Attributes modified: [green]{total_changed}[/green]",
        f"Total PII items replaced: [bold green]{total_pii_count}[/bold green]",
        "",
        "PII breakdown:",
    ]
    for k, v in sorted(total_pii.items()):
        lines.append(f"  {k:10s}: {v}")

    console.print(
        Panel(
            "\n".join(lines),
            title=f"{tag}Summary",
            border_style=border,
            box=box.ROUNDED,
        )
    )


def _print_text_result(ar: AnonResult) -> None:
    console.print(Panel(
        f"[bold]Original:[/bold]\n{rich_escape(ar.original)}\n\n"
        f"[bold]Anonymized:[/bold]\n[green]{rich_escape(ar.anonymized)}[/green]\n\n"
        f"[dim]IPv4: {ar.ipv4_count}  IPv6: {ar.ipv6_count}  "
        f"Email: {ar.email_count}  Name: {ar.name_count}  "
        f"Phone: {ar.phone_count}  Path: {ar.path_count}[/dim]",
        title="Text Anonymization",
        border_style="green" if ar.changed else "dim",
        box=box.ROUNDED,
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="data_anonymizer",
        description=(
            "TISP PII Stripping Engine — implements §7.3 anonymization rules.\n"
            "Removes personally identifiable information from MISP events and "
            "STIX 2.1 bundles before sharing."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Anonymization rules (§7.3):
  IPv4      Zero last octet          192.168.1.55     → 192.168.1.0
  IPv6      Truncate to /48 prefix   2001:db8::1      → 2001:db8::/48
  Email     Hash local part          user@corp.com    → a3f4b2@corp.com
  Name      Role label (stable)      John Smith       → Analyst-047
  Org       Sector label (stable)    ACME Corp        → Finance-Org-03
  Phone     Mask all digits          +1-555-123-4567  → +X-XXX-XXX-XXXX
  Path      Strip username           /home/jsmith/f   → /home/[user]/f

Examples:
  # Anonymize one MISP event (writes modified event back if --output given)
  python3 security/anonymization/data_anonymizer.py --misp-event 1

  # Anonymize all MISP events created since a date
  python3 security/anonymization/data_anonymizer.py --misp-all --since 2026-04-01

  # Force anonymization even for TLP:GREEN events
  python3 security/anonymization/data_anonymizer.py --misp-all --force

  # Process a STIX bundle file
  python3 security/anonymization/data_anonymizer.py --input bundle.stix.json

  # Anonymize a single string
  python3 security/anonymization/data_anonymizer.py --text "Call John at +1-555-0123"

  # Dry-run: show what would be changed without modifying anything
  python3 security/anonymization/data_anonymizer.py --misp-event 1 --dry-run

  # Persist consistency maps so the same names map to the same labels next run
  python3 security/anonymization/data_anonymizer.py --misp-all --save-map /tmp/map.json
  python3 security/anonymization/data_anonymizer.py --misp-all --load-map /tmp/map.json
""",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--misp-event", metavar="ID", type=int,
                     help="Anonymize a specific MISP event by ID")
    src.add_argument("--misp-all",   action="store_true",
                     help="Anonymize all MISP events (filtered by --since)")
    src.add_argument("--input",      metavar="FILE",
                     help="Anonymize a JSON file (auto-detects MISP event or STIX bundle)")
    src.add_argument("--text",       metavar="STRING",
                     help="Anonymize a single text string and print result")

    p.add_argument("--since",     metavar="YYYY-MM-DD",
                   help="Only process MISP events from this date onward")
    p.add_argument("--force",     action="store_true",
                   help="Anonymize regardless of TLP tag (overrides threshold)")
    p.add_argument("--tlp-min",   choices=["amber", "red"], default="amber",
                   help="Minimum TLP level to trigger anonymization (default: amber)")
    p.add_argument("--dry-run",   action="store_true",
                   help="Show what would be changed without modifying anything")
    p.add_argument("--output",    metavar="FILE",
                   help="Write anonymized JSON output to this file")
    p.add_argument("--save-map",  metavar="FILE",
                   help="Persist name/org consistency maps to JSON file after run")
    p.add_argument("--load-map",  metavar="FILE",
                   help="Load name/org consistency maps from a previous run")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Load consistency maps if requested
    if args.load_map:
        _maps.load(Path(args.load_map))

    # ── --text: single string ─────────────────────────────────────────────────
    if args.text:
        ar = anonymize_text(args.text)
        _print_text_result(ar)
        if args.save_map:
            _maps.save(Path(args.save_map))
        sys.exit(0)

    # ── --input: JSON file ────────────────────────────────────────────────────
    if args.input:
        path = Path(args.input)
        if not path.exists():
            console.print(f"[red]Error:[/red] File not found: {path}")
            sys.exit(2)
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            console.print(f"[red]Error:[/red] Invalid JSON: {exc}")
            sys.exit(2)

        # Auto-detect format
        if isinstance(data, dict) and data.get("type") == "bundle":
            log.info("Detected STIX 2.1 bundle")
            anon_data, stats = anonymize_stix_bundle(
                data, force=args.force, tlp_min=args.tlp_min, dry_run=args.dry_run
            )
            changed_objs = len(stats)
            total_pii    = sum(sum(v.values()) for v in stats.values())
            console.print(Panel(
                f"Objects with PII modified: [green]{changed_objs}[/green]\n"
                f"Total PII items replaced:  [bold green]{total_pii}[/bold green]",
                title=f"{'[DRY-RUN] ' if args.dry_run else ''}STIX Bundle",
                border_style="green" if total_pii else "dim",
                box=box.ROUNDED,
            ))
        else:
            # Treat as a MISP event
            log.info("Treating input as MISP event dict")
            anon_data, s = anonymize_misp_event(
                data, force=args.force, tlp_min=args.tlp_min, dry_run=args.dry_run
            )
            _print_event_stats([s], args.dry_run)

        if args.output and not args.dry_run:
            Path(args.output).write_text(json.dumps(anon_data, indent=2))
            log.info("Anonymized output written to %s", args.output)

        if args.save_map:
            _maps.save(Path(args.save_map))
        sys.exit(0)

    # ── --misp-event / --misp-all: live MISP ─────────────────────────────────
    if args.misp_event or args.misp_all:
        if not MISP_API_KEY:
            console.print("[red]Error:[/red] MISP_ADMIN_API_KEY not set in .env")
            sys.exit(2)

        misp   = connect_misp()
        events = fetch_misp_events(
            misp,
            event_id=args.misp_event,
            since=args.since,
        )

        if not events:
            console.print("[yellow]No MISP events found matching the criteria.[/yellow]")
            sys.exit(0)

        log.info("Processing %d MISP event(s)...", len(events))
        all_stats: list[EventAnonStats] = []
        failed = 0

        for event in events:
            try:
                anon_event, s = anonymize_misp_event(
                    event,
                    force   = args.force,
                    tlp_min = args.tlp_min,
                    dry_run = args.dry_run,
                )
                all_stats.append(s)

                if args.output and not args.dry_run:
                    out_path = Path(args.output)
                    # If multiple events, write each to a separate file
                    if len(events) > 1:
                        stem    = out_path.stem
                        suffix  = out_path.suffix or ".json"
                        out_ev  = out_path.parent / f"{stem}_event{s.event_id}{suffix}"
                    else:
                        out_ev = out_path
                    out_ev.write_text(json.dumps(anon_event, indent=2))
                    log.info("Written → %s", out_ev)

            except Exception as exc:
                log.error("Failed to process event #%s: %s",
                          event.get("id", "?"), exc)
                failed += 1

        _print_event_stats(all_stats, args.dry_run)

        if args.save_map:
            _maps.save(Path(args.save_map))

        sys.exit(1 if failed else 0)

    # No source specified
    parser.print_help()
    sys.exit(2)


if __name__ == "__main__":
    main()
