#!/usr/bin/env python3
"""
TheHive ↔ MISP Connector
========================
Bidirectional synchronisation between MISP events and TheHive cases.

Direction 1 — MISP → TheHive (primary):
  1. Poll MISP for new/updated events since last run
  2. Filter by threat level, TLP, and/or tag
  3. Create one TheHive case per qualifying MISP event
  4. Add all IOC attributes as TheHive observables (concurrent, capped)
  5. Tag the MISP event with  tisp:case-created  on success
  6. Dedup — state file records every synced event/case pair

Direction 2 — TheHive → MISP (--bidirectional):
  7. For each tracked case, check its current status in TheHive
  8. If status is Resolved / TruePositive → tag MISP event tisp:case-resolved
  9. If status is FalsePositive          → tag MISP event tisp:false-positive

Severity mapping  (MISP threat_level_id → TheHive severity):
  1 High        →  3 (High)
  2 Medium      →  2 (Medium)
  3 Low         →  1 (Low)
  4 Undefined   →  1 (Low)

TLP mapping:
  tlp:red         → 3
  tlp:amber+strict→ 2
  tlp:amber       → 2
  tlp:green       → 1
  tlp:white/clear → 0

Exit codes:
  0  success
  1  partial failure (some events failed, some succeeded)
  2  configuration / connection error

Usage:
  python3 integrations/thehive_misp_connector.py                   # all new events
  python3 integrations/thehive_misp_connector.py --since 2026-01-01
  python3 integrations/thehive_misp_connector.py --event 42
  python3 integrations/thehive_misp_connector.py --tag-filter tlp:red
  python3 integrations/thehive_misp_connector.py --min-threat-level 2
  python3 integrations/thehive_misp_connector.py --dry-run
  python3 integrations/thehive_misp_connector.py --bidirectional
  python3 integrations/thehive_misp_connector.py --reset-state

Config (.env):
  MISP_DIRECT_URL         MISP base URL
  MISP_ADMIN_API_KEY      MISP API key
  THEHIVE_URL             TheHive base URL
  THEHIVE_ADMIN_EMAIL     TheHive login email
  THEHIVE_ADMIN_PASSWORD  TheHive login password
"""

import os
import sys
import json
import logging
import argparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from collections import defaultdict

import requests
import urllib3
from dotenv import load_dotenv
from pymisp import PyMISP
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL        = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY    = os.getenv("MISP_ADMIN_API_KEY", "")
THEHIVE_URL     = os.getenv("THEHIVE_URL", "https://thehive.tisp.local")
THEHIVE_EMAIL   = os.getenv("THEHIVE_ADMIN_EMAIL", "admin@tisp.local")
THEHIVE_PASS    = os.getenv("THEHIVE_ADMIN_PASSWORD", "")

STATE_FILE      = Path(__file__).parent / ".connector_state.json"

# Defaults
DEFAULT_MAX_OBSERVABLES = 200
DEFAULT_MAX_WORKERS     = 10

# ── Type maps ─────────────────────────────────────────────────────────────────

# MISP threat_level_id → TheHive severity (1=Low, 2=Medium, 3=High, 4=Critical)
THREAT_LEVEL_TO_SEVERITY: dict[int, int] = {
    1: 3,   # MISP High   → TheHive High
    2: 2,   # MISP Medium → TheHive Medium
    3: 1,   # MISP Low    → TheHive Low
    4: 1,   # MISP Undefined → TheHive Low
}

# MISP TLP tag → TheHive TLP integer
TLP_TAG_TO_INT: dict[str, int] = {
    "tlp:red":          3,
    "tlp:amber+strict": 2,
    "tlp:amber":        2,
    "tlp:green":        1,
    "tlp:white":        0,
    "tlp:clear":        0,
}

# MISP attribute type → TheHive observable dataType
MISP_TO_OBS_TYPE: dict[str, str] = {
    "ip-dst":       "ip",
    "ip-src":       "ip",
    "ip-dst|port":  "ip",
    "ip-src|port":  "ip",
    "domain":       "domain",
    "hostname":     "fqdn",
    "url":          "url",
    "uri":          "url",
    "md5":          "hash",
    "sha1":         "hash",
    "sha256":       "hash",
    "sha512":       "hash",
    "ssdeep":       "hash",
    "email-src":    "mail",
    "email-dst":    "mail",
    "email-reply-to": "mail",
    "filename":     "filename",
    "filename|md5": "filename",
    "filename|sha256": "filename",
    "regkey":       "registry",
    "regkey|value": "registry",
    "user-agent":   "user-agent",
    "mutex":        "other",
    "AS":           "autonomous-system",
    "whois-registrant-email": "mail",
}

# MISP attribute types we support converting to observables
SUPPORTED_ATTR_TYPES = set(MISP_TO_OBS_TYPE.keys())

# TheHive case statuses that indicate closure
RESOLVED_STATUSES   = {"Resolved", "TruePositive"}
FP_STATUSES         = {"FalsePositive"}
CLOSED_STATUSES     = RESOLVED_STATUSES | FP_STATUSES | {"Duplicate"}


# ═══════════════════════════════════════════════════════════════════════════════
# State management
# ═══════════════════════════════════════════════════════════════════════════════

def _load_state() -> dict:
    """
    Returns:
      {
        "synced_events": {
          "<misp_event_id>": {
            "case_id":    "~12345",
            "case_title": "...",
            "synced_at":  "2026-04-16T...",
            "status":     "New"
          }
        },
        "last_sync": "2026-04-16T..."
      }
    """
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            log.warning("State file corrupted — starting fresh.")
    return {"synced_events": {}, "last_sync": None}


def _save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ═══════════════════════════════════════════════════════════════════════════════
# MISP helpers
# ═══════════════════════════════════════════════════════════════════════════════

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY is not set.")
        sys.exit(2)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP connected as %s", me["User"]["email"])
        return misp
    except Exception as exc:
        console.print(f"[red]MISP connection failed:[/red] {exc}")
        sys.exit(2)


def _extract_tags(ev) -> list[str]:
    """Return list of lowercase tag name strings from a MISP event."""
    raw = getattr(ev, "tags", []) if not isinstance(ev, dict) else ev.get("Tag", [])
    tags = []
    for t in raw:
        name = (getattr(t, "name", "") if not isinstance(t, dict) else t.get("name", ""))
        if name:
            tags.append(name.lower())
    return tags


def _extract_tlp(tags: list[str]) -> tuple[str, int]:
    """Return (tlp_string, tlp_int) from a list of tag names."""
    priority = [
        ("tlp:red", 3),
        ("tlp:amber+strict", 2),
        ("tlp:amber", 2),
        ("tlp:green", 1),
        ("tlp:white", 0),
        ("tlp:clear", 0),
    ]
    for name, val in priority:
        if any(name in t for t in tags):
            return name.replace("tlp:", ""), val
    return "white", 0


def fetch_misp_events(
    misp: PyMISP,
    since:            Optional[str],
    event_id:         Optional[int],
    tag_filter:       Optional[str],
    min_threat_level: int,
    already_synced:   set[str],
) -> list[dict]:
    """
    Fetch qualifying MISP events.
    Returns list of raw event dicts enriched with:
      ev_id, ev_uuid, ev_info, threat_level, tags, tlp_str, tlp_int, attributes
    """
    kwargs: dict = {"pythonify": True, "limit": 500, "with_attachments": False}

    if event_id:
        kwargs["eventid"] = event_id
    else:
        if since:
            kwargs["date_from"] = since
        if tag_filter:
            kwargs["tags"] = [tag_filter]

    raw = misp.search(controller="events", **kwargs)
    if not isinstance(raw, list):
        log.warning("MISP search returned unexpected type: %s", type(raw))
        return []

    results = []
    for ev in raw:
        ev_id   = str(getattr(ev, "id", "") if not isinstance(ev, dict) else ev.get("id", ""))
        ev_uuid = getattr(ev, "uuid", "") if not isinstance(ev, dict) else ev.get("uuid", "")
        ev_info = (getattr(ev, "info", "") if not isinstance(ev, dict) else ev.get("info", ""))
        ev_date = (getattr(ev, "date", "") if not isinstance(ev, dict) else ev.get("date", ""))
        threat_level = int(
            getattr(ev, "threat_level_id", 4) if not isinstance(ev, dict)
            else ev.get("threat_level_id", 4)
        )
        analysis = int(
            getattr(ev, "analysis", 0) if not isinstance(ev, dict)
            else ev.get("analysis", 0)
        )

        # Skip already synced
        if ev_id in already_synced:
            log.debug("Event #%s already synced — skipping", ev_id)
            continue

        # Apply min threat level filter (1=High, 2=Medium, 3=Low, 4=Undefined)
        # Lower number = higher severity
        if threat_level > min_threat_level:
            log.debug("Event #%s threat_level=%d > min=%d — skipping",
                      ev_id, threat_level, min_threat_level)
            continue

        tags    = _extract_tags(ev)
        tlp_str, tlp_int = _extract_tlp(tags)

        # Collect attributes
        attrs = getattr(ev, "attributes", []) if not isinstance(ev, dict) else ev.get("Attribute", [])
        observables = _extract_observables(attrs)

        results.append({
            "ev_id":        ev_id,
            "ev_uuid":      ev_uuid,
            "ev_info":      ev_info,
            "ev_date":      ev_date,
            "threat_level": threat_level,
            "analysis":     analysis,
            "tags":         tags,
            "tlp_str":      tlp_str,
            "tlp_int":      tlp_int,
            "observables":  observables,
        })

    return results


def _extract_observables(attrs) -> list[dict]:
    """Convert MISP attributes to TheHive observable dicts."""
    obs = []
    seen_values: set[str] = set()

    for attr in attrs:
        a_type  = getattr(attr, "type", "") if not isinstance(attr, dict) else attr.get("type", "")
        a_value = (getattr(attr, "value", "") if not isinstance(attr, dict) else attr.get("value", "")).strip()
        a_to_ids = bool(
            getattr(attr, "to_ids", False) if not isinstance(attr, dict) else attr.get("to_ids", False)
        )
        a_comment = (getattr(attr, "comment", "") if not isinstance(attr, dict) else attr.get("comment", ""))

        if a_type not in SUPPORTED_ATTR_TYPES or not a_value:
            continue

        # For compound types like filename|md5, split and use both parts
        base_type = a_type.split("|")[0]
        obs_type  = MISP_TO_OBS_TYPE.get(a_type) or MISP_TO_OBS_TYPE.get(base_type)
        if not obs_type:
            continue

        # Handle compound value (e.g. "malware.exe|d41d8cd9...")
        values_to_add = []
        if "|" in a_value and "|" in a_type:
            parts = a_value.split("|", 1)
            parts_types = a_type.split("|", 1)
            for part_val, part_type in zip(parts, parts_types):
                pt_obs = MISP_TO_OBS_TYPE.get(part_type)
                if pt_obs and part_val.strip():
                    values_to_add.append((part_val.strip(), pt_obs))
        else:
            values_to_add = [(a_value, obs_type)]

        for val, otype in values_to_add:
            key = f"{otype}:{val.lower()}"
            if key in seen_values:
                continue
            seen_values.add(key)
            obs.append({
                "dataType": otype,
                "data":     val,
                "ioc":      a_to_ids,
                "tlp":      1,   # default Green; overridden per-case below
                "tags":     ["misp", f"misp-type:{a_type}"],
                "message":  a_comment[:250] if a_comment else "",
            })

    return obs


# ═══════════════════════════════════════════════════════════════════════════════
# TheHive client
# ═══════════════════════════════════════════════════════════════════════════════

class TheHiveClient:
    """Session-based TheHive 5 REST client."""

    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.session  = requests.Session()
        self.session.verify = False
        self.session.headers.update({"Content-Type": "application/json"})
        self._ok = False
        self._login(email, password)

    def _login(self, email: str, password: str) -> None:
        try:
            r = self.session.post(
                f"{self.base_url}/api/login",
                json={"user": email, "password": password},
                timeout=15,
            )
            if r.status_code == 200:
                body = r.json()
                if "type" not in body or "Error" not in body.get("type", ""):
                    self._ok = True
                    log.info("TheHive connected as %s", email)
                    return
            log.warning("TheHive login failed (%d): %s", r.status_code, r.text[:120])
        except (requests.RequestException, json.JSONDecodeError) as exc:
            log.warning("TheHive connection error: %s", exc)

    @property
    def ok(self) -> bool:
        return self._ok

    # ── Case operations ────────────────────────────────────────────────────────

    def create_case(self, payload: dict) -> Optional[dict]:
        try:
            r = self.session.post(
                f"{self.base_url}/api/v1/case",
                json=payload,
                timeout=30,
            )
            if r.status_code in (200, 201):
                return r.json()
            log.error("Case creation failed (%d): %s", r.status_code, r.text[:200])
            return None
        except requests.RequestException as exc:
            log.error("Case creation error: %s", exc)
            return None

    def get_case(self, case_id: str) -> Optional[dict]:
        try:
            r = self.session.get(
                f"{self.base_url}/api/v1/case/{case_id}",
                timeout=15,
            )
            if r.status_code == 200:
                return r.json()
            return None
        except requests.RequestException:
            return None

    def add_observable(self, case_id: str, obs: dict) -> bool:
        try:
            r = self.session.post(
                f"{self.base_url}/api/v1/case/{case_id}/observable",
                json=obs,
                timeout=30,
            )
            return r.status_code in (200, 201)
        except requests.RequestException:
            return False

    def add_observables_bulk(
        self,
        case_id:     str,
        observables: list[dict],
        max_workers: int = DEFAULT_MAX_WORKERS,
    ) -> tuple[int, int]:
        """
        Submit observables concurrently.
        Returns (added, failed) counts.
        """
        if not observables:
            return 0, 0

        added = failed = 0
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(self.add_observable, case_id, obs): obs
                       for obs in observables}
            for future in as_completed(futures):
                if future.result():
                    added += 1
                else:
                    failed += 1
        return added, failed

    def add_case_tag(self, case_id: str, tag: str) -> bool:
        """Append a tag to an existing case."""
        try:
            case = self.get_case(case_id)
            if not case:
                return False
            existing_tags = case.get("tags", [])
            if tag in existing_tags:
                return True
            new_tags = existing_tags + [tag]
            r = self.session.patch(
                f"{self.base_url}/api/v1/case/{case_id}",
                json={"tags": new_tags},
                timeout=15,
            )
            return r.status_code in (200, 201)
        except requests.RequestException:
            return False


# ═══════════════════════════════════════════════════════════════════════════════
# Case builder
# ═══════════════════════════════════════════════════════════════════════════════

def build_case_payload(ev: dict) -> dict:
    """Build a TheHive case payload from a MISP event dict."""
    threat_level  = ev["threat_level_id_label"] = _threat_level_label(ev["threat_level"])
    severity      = THREAT_LEVEL_TO_SEVERITY.get(ev["threat_level"], 1)
    tlp_int       = ev["tlp_int"]

    # startDate: use event date if available, otherwise now
    if ev.get("ev_date"):
        try:
            raw_date = ev["ev_date"]
            # PyMISP may return a datetime.date object or an ISO string
            if hasattr(raw_date, "year"):
                dt = datetime(raw_date.year, raw_date.month, raw_date.day, tzinfo=timezone.utc)
            else:
                dt = datetime.strptime(str(raw_date), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            start_ms = int(dt.timestamp() * 1000)
        except (ValueError, AttributeError):
            start_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    else:
        start_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

    # Build tag list
    tags = [
        "tisp",
        "misp",
        f"misp:event_id={ev['ev_id']}",
        f"misp:threat_level={threat_level}",
        f"tlp:{ev['tlp_str']}",
        "automated",
    ]
    # Forward any galaxy/ATT&CK tags from MISP
    for t in ev.get("tags", []):
        if t.startswith("misp-galaxy:") or "attack" in t.lower():
            tags.append(t[:64])  # TheHive has a tag length limit

    obs_count = len(ev.get("observables", []))

    return {
        "title": f"[TISP] MISP #{ev['ev_id']}: {ev['ev_info'][:120]}",
        "description": (
            f"## MISP Event Sync\n\n"
            f"| Field | Value |\n"
            f"|---|---|\n"
            f"| **MISP Event ID** | #{ev['ev_id']} |\n"
            f"| **Event UUID** | `{ev['ev_uuid']}` |\n"
            f"| **Event Date** | {ev.get('ev_date', 'unknown')} |\n"
            f"| **Threat Level** | {threat_level} |\n"
            f"| **TLP** | {ev['tlp_str'].upper()} |\n"
            f"| **Analysis State** | {_analysis_label(ev.get('analysis', 0))} |\n"
            f"| **Observables** | {obs_count} |\n\n"
            f"*Auto-synced by TISP TheHive↔MISP Connector — "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}*"
        ),
        "severity":  severity,
        "startDate": start_ms,
        "tlp":       tlp_int,
        "pap":       tlp_int,
        "tags":      tags,
        "flag":      severity >= 3,   # flag high-severity cases
        "status":    "New",
    }


def _threat_level_label(level: int) -> str:
    return {1: "High", 2: "Medium", 3: "Low", 4: "Undefined"}.get(level, "Unknown")


def _analysis_label(analysis: int) -> str:
    return {0: "Initial", 1: "Ongoing", 2: "Completed"}.get(analysis, "Unknown")


# ═══════════════════════════════════════════════════════════════════════════════
# Sync results
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class SyncResult:
    events_fetched:  int = 0
    events_skipped:  int = 0
    cases_created:   int = 0
    cases_failed:    int = 0
    obs_added:       int = 0
    obs_failed:      int = 0
    misp_tagged:     int = 0
    # Bidirectional
    bi_checked:      int = 0
    bi_resolved:     int = 0
    bi_fp:           int = 0
    errors:          list[str] = field(default_factory=list)
    rows:            list[dict] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# Main sync logic
# ═══════════════════════════════════════════════════════════════════════════════

def run_misp_to_thehive(
    misp:             PyMISP,
    th:               TheHiveClient,
    state:            dict,
    since:            Optional[str],
    event_id:         Optional[int],
    tag_filter:       Optional[str],
    min_threat_level: int,
    max_observables:  int,
    max_workers:      int,
    dry_run:          bool,
) -> SyncResult:
    result = SyncResult()
    already_synced = set(state.get("synced_events", {}).keys())

    events = fetch_misp_events(
        misp, since, event_id, tag_filter,
        min_threat_level, already_synced,
    )
    result.events_fetched = len(events)

    if not events:
        log.info("No qualifying MISP events to sync.")
        return result

    log.info("Fetched %d qualifying MISP event(s) to sync.", len(events))

    for ev in events:
        ev_id = ev["ev_id"]

        if not ev["observables"]:
            log.info("Event #%s has no supported observables — skipping.", ev_id)
            result.events_skipped += 1
            continue

        case_payload = build_case_payload(ev)
        obs_list     = ev["observables"][:max_observables]

        # Apply per-case TLP to each observable
        for obs in obs_list:
            obs["tlp"] = ev["tlp_int"]

        log.info(
            "Event #%s '%s' → creating case (severity=%d, tlp=%s, obs=%d)",
            ev_id, ev["ev_info"][:50], case_payload["severity"],
            ev["tlp_str"], len(obs_list),
        )

        if dry_run:
            result.cases_created += 1
            result.obs_added     += len(obs_list)
            result.rows.append({
                "ev_id":    ev_id,
                "title":    case_payload["title"][:60],
                "severity": case_payload["severity"],
                "tlp":      ev["tlp_str"],
                "obs":      len(obs_list),
                "case_id":  "dry-run",
                "status":   "dry-run",
            })
            continue

        # ── Create case ───────────────────────────────────────────────────────
        case = th.create_case(case_payload)
        if not case:
            result.cases_failed += 1
            result.errors.append(f"Failed to create case for MISP event #{ev_id}")
            result.rows.append({
                "ev_id": ev_id,
                "title": case_payload["title"][:60],
                "severity": case_payload["severity"],
                "tlp": ev["tlp_str"],
                "obs": len(obs_list),
                "case_id": "—",
                "status": "failed",
            })
            continue

        case_id    = case.get("_id") or case.get("id", "")
        case_num   = case.get("number", "")
        result.cases_created += 1
        log.info("  Created case %s (case #%s)", case_id, case_num)

        # ── Add observables ───────────────────────────────────────────────────
        added, failed = th.add_observables_bulk(case_id, obs_list, max_workers)
        result.obs_added  += added
        result.obs_failed += failed
        log.info("  Observables: %d added, %d failed", added, failed)

        # ── Tag MISP event ────────────────────────────────────────────────────
        if ev.get("ev_uuid"):
            try:
                misp.tag(ev["ev_uuid"], "tisp:case-created")
                result.misp_tagged += 1
            except Exception as exc:
                log.debug("Could not tag MISP event #%s: %s", ev_id, exc)

        # ── Persist to state ──────────────────────────────────────────────────
        state.setdefault("synced_events", {})[ev_id] = {
            "case_id":    case_id,
            "case_number": case_num,
            "case_title": case_payload["title"],
            "synced_at":  datetime.now(timezone.utc).isoformat(),
            "status":     "New",
            "ev_uuid":    ev.get("ev_uuid", ""),
        }

        result.rows.append({
            "ev_id":    ev_id,
            "title":    case_payload["title"][:60],
            "severity": case_payload["severity"],
            "tlp":      ev["tlp_str"],
            "obs":      added,
            "case_id":  case_id,
            "status":   "created",
        })

    return result


def run_thehive_to_misp(
    misp:  PyMISP,
    th:    TheHiveClient,
    state: dict,
    dry_run: bool,
    result: SyncResult,
) -> None:
    """
    Check all tracked cases in TheHive.
    Update MISP tags if cases have been closed/resolved/FP'd.
    """
    synced = state.get("synced_events", {})
    if not synced:
        log.info("Bidirectional: no tracked cases to check.")
        return

    log.info("Bidirectional sync: checking %d tracked case(s)...", len(synced))

    for ev_id, record in synced.items():
        case_id  = record.get("case_id", "")
        ev_uuid  = record.get("ev_uuid", "")
        old_status = record.get("status", "New")

        if not case_id or case_id in ("dry-run", "—"):
            continue
        if old_status in CLOSED_STATUSES:
            continue  # already processed

        result.bi_checked += 1
        case = th.get_case(case_id)
        if not case:
            log.debug("Case %s not found in TheHive — may have been deleted.", case_id)
            continue

        new_status = case.get("status", "")
        if new_status == old_status:
            continue

        log.info("Case %s status changed: %s → %s", case_id, old_status, new_status)
        record["status"] = new_status

        if dry_run:
            if new_status in RESOLVED_STATUSES:
                result.bi_resolved += 1
            elif new_status in FP_STATUSES:
                result.bi_fp += 1
            continue

        if not ev_uuid:
            continue

        if new_status in RESOLVED_STATUSES:
            try:
                misp.tag(ev_uuid, "tisp:case-resolved")
                result.bi_resolved += 1
                log.info("  Tagged MISP event #%s as tisp:case-resolved", ev_id)
            except Exception as exc:
                log.debug("Could not tag MISP event #%s: %s", ev_id, exc)

        elif new_status in FP_STATUSES:
            try:
                misp.tag(ev_uuid, "tisp:false-positive")
                result.bi_fp += 1
                log.info("  Tagged MISP event #%s as tisp:false-positive", ev_id)
            except Exception as exc:
                log.debug("Could not tag MISP event #%s: %s", ev_id, exc)


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

_SEVERITY_LABEL = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
_SEVERITY_COLOR = {1: "dim", 2: "yellow", 3: "bold red", 4: "bold red"}


def _print_results(result: SyncResult, dry_run: bool, bidirectional: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""

    # ── Per-event table ────────────────────────────────────────────────────────
    if result.rows:
        tbl = Table(
            title=f"{tag}MISP → TheHive Sync",
            box=box.ROUNDED,
            show_lines=False,
        )
        tbl.add_column("MISP Event", style="cyan",    no_wrap=True, width=10)
        tbl.add_column("Title",      style="white",   width=50)
        tbl.add_column("Severity",   justify="center", width=10)
        tbl.add_column("TLP",        justify="center", width=8)
        tbl.add_column("Obs",        justify="right",  width=6)
        tbl.add_column("Case ID",    style="dim",     width=16)
        tbl.add_column("Status",     justify="center", width=10)

        for row in result.rows:
            sev_label = _SEVERITY_LABEL.get(row["severity"], "?")
            sev_color = _SEVERITY_COLOR.get(row["severity"], "white")
            status    = row["status"]
            status_str = (
                f"[bold green]{status}[/bold green]" if status == "created"  else
                f"[yellow]{status}[/yellow]"         if status == "dry-run"  else
                f"[red]{status}[/red]"
            )
            tbl.add_row(
                f"#{row['ev_id']}",
                row["title"],
                f"[{sev_color}]{sev_label}[/{sev_color}]",
                row["tlp"].upper(),
                str(row["obs"]),
                row["case_id"],
                status_str,
            )
        console.print(tbl)

    # ── Summary panel ──────────────────────────────────────────────────────────
    status_color = "green" if not result.errors else "red"

    lines = [
        f"Events fetched:     {result.events_fetched}",
        f"Events skipped:     {result.events_skipped}  (no supported observables)",
        f"Cases created:      [green]{result.cases_created}[/green]",
        f"Cases failed:       [red]{result.cases_failed}[/red]",
        f"Observables added:  {result.obs_added}",
        f"Observables failed: {result.obs_failed}",
        f"MISP events tagged: {result.misp_tagged}  (tisp:case-created)",
    ]

    if bidirectional:
        lines += [
            "",
            f"[bold]Bidirectional (TheHive → MISP):[/bold]",
            f"  Cases checked:    {result.bi_checked}",
            f"  Resolved → MISP:  {result.bi_resolved}  (tisp:case-resolved)",
            f"  FalsePositive:    {result.bi_fp}  (tisp:false-positive)",
        ]

    if result.errors:
        lines.append(f"\n[red]Errors ({len(result.errors)}):[/red]")
        for err in result.errors[:5]:
            lines.append(f"  • {err}")
        if len(result.errors) > 5:
            lines.append(f"  … and {len(result.errors) - 5} more")

    console.print(
        Panel(
            "\n".join(lines),
            title=f"{tag}Connector Summary",
            border_style=status_color,
            box=box.ROUNDED,
        )
    )


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="thehive_misp_connector",
        description="Sync MISP events → TheHive cases (bidirectional optional).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Sync all new events (threat level 1-3, any TLP)
  python3 integrations/thehive_misp_connector.py

  # Only events from the last 7 days
  python3 integrations/thehive_misp_connector.py --since 2026-04-09

  # Specific event only
  python3 integrations/thehive_misp_connector.py --event 42

  # Only high-severity events (threat_level_id=1)
  python3 integrations/thehive_misp_connector.py --min-threat-level 1

  # Only events tagged with a specific tag
  python3 integrations/thehive_misp_connector.py --tag-filter tlp:red

  # Dry-run: preview without writing
  python3 integrations/thehive_misp_connector.py --dry-run

  # Also sync TheHive case status back to MISP
  python3 integrations/thehive_misp_connector.py --bidirectional

  # Forget saved state and re-sync everything
  python3 integrations/thehive_misp_connector.py --reset-state --since 2026-01-01
""",
    )
    p.add_argument("--since",            metavar="YYYY-MM-DD",
                   help="Only process MISP events from this date onward")
    p.add_argument("--event",            metavar="ID", type=int,
                   help="Sync only this specific MISP event ID")
    p.add_argument("--tag-filter",       metavar="TAG",
                   help="Only process MISP events that have this tag")
    p.add_argument("--min-threat-level", metavar="1-4", type=int, default=3,
                   choices=[1, 2, 3, 4],
                   help="Minimum MISP threat level to sync (1=High…4=Undefined, default: 3=Low)")
    p.add_argument("--max-observables",  metavar="N", type=int,
                   default=DEFAULT_MAX_OBSERVABLES,
                   help=f"Max observables per case (default: {DEFAULT_MAX_OBSERVABLES})")
    p.add_argument("--workers",          metavar="N", type=int,
                   default=DEFAULT_MAX_WORKERS,
                   help=f"Concurrent observable submissions (default: {DEFAULT_MAX_WORKERS})")
    p.add_argument("--dry-run",          action="store_true",
                   help="Preview without creating cases or tagging MISP events")
    p.add_argument("--bidirectional",    action="store_true",
                   help="Also sync TheHive case status back to MISP")
    p.add_argument("--reset-state",      action="store_true",
                   help="Ignore saved state — re-sync all qualifying events")
    p.add_argument("--verbose", "-v",    action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── Validate config ────────────────────────────────────────────────────────
    if not MISP_API_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY not set in .env")
        sys.exit(2)
    if not args.dry_run and not THEHIVE_PASS:
        console.print("[red]Error:[/red] THEHIVE_ADMIN_PASSWORD not set in .env")
        sys.exit(2)

    # ── Connect services ───────────────────────────────────────────────────────
    misp = connect_misp()

    th: Optional[TheHiveClient] = None
    if not args.dry_run:
        th = TheHiveClient(THEHIVE_URL, THEHIVE_EMAIL, THEHIVE_PASS)
        if not th.ok:
            console.print("[red]TheHive connection failed — aborting.[/red]")
            sys.exit(2)

    # ── Load / reset state ─────────────────────────────────────────────────────
    state = _load_state()
    if args.reset_state:
        log.info("Resetting state — all qualifying events will be re-synced.")
        state["synced_events"] = {}

    sync_start = datetime.now(timezone.utc)

    # ── MISP → TheHive ─────────────────────────────────────────────────────────
    result = run_misp_to_thehive(
        misp             = misp,
        th               = th,      # type: ignore[arg-type]  (dry_run guards None)
        state            = state,
        since            = args.since,
        event_id         = args.event,
        tag_filter       = args.tag_filter,
        min_threat_level = args.min_threat_level,
        max_observables  = args.max_observables,
        max_workers      = args.workers,
        dry_run          = args.dry_run,
    )

    # ── TheHive → MISP (bidirectional) ─────────────────────────────────────────
    if args.bidirectional:
        if th or args.dry_run:
            run_thehive_to_misp(
                misp    = misp,
                th      = th,       # type: ignore[arg-type]
                state   = state,
                dry_run = args.dry_run,
                result  = result,
            )
        else:
            log.warning("Bidirectional requires TheHive connection — skipping.")

    # ── Persist state ──────────────────────────────────────────────────────────
    if not args.dry_run:
        state["last_sync"] = sync_start.isoformat()
        _save_state(state)
        log.info("State saved to %s", STATE_FILE)

    # ── Print results ──────────────────────────────────────────────────────────
    _print_results(result, args.dry_run, args.bidirectional)

    # ── Exit code ──────────────────────────────────────────────────────────────
    if result.cases_failed > 0 or result.errors:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
