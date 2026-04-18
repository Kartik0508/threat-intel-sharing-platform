#!/usr/bin/env python3
"""
MISP → Yeti Connector
======================
Pulls published MISP events and pushes their IOCs into Yeti as observables.

What it does:
  1. Authenticates with Yeti (JWT)
  2. Fetches MISP attributes for all published events
  3. Maps MISP attribute types → Yeti observable types
  4. Creates/updates Yeti observables with TLP + threat-level tags
  5. Creates a Yeti "Malware" entity per MISP event and links observables to it

Usage:
  python3 integrations/misp_yeti_connector.py              # sync all published
  python3 integrations/misp_yeti_connector.py --days 1     # last N days only
  python3 integrations/misp_yeti_connector.py --dry-run    # print without pushing

Config (.env):
  MISP_DIRECT_URL, MISP_ADMIN_API_KEY
  YETI_URL, YETI_ADMIN_USER, YETI_ADMIN_PASSWORD
"""

import os
import sys
import json
import logging
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
from pymisp import PyMISP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")
YETI_URL     = os.getenv("YETI_URL", "http://localhost:8000")
YETI_USER    = os.getenv("YETI_ADMIN_USER", "admin")
YETI_PASS    = os.getenv("YETI_ADMIN_PASSWORD", "Y3ti@Admin#2024!")

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

# ── MISP → Yeti type mapping ──────────────────────────────────────────────────
# Yeti v2 observable types: ip, domain, url, md5, sha1, sha256, sha512,
#                           email, hostname, path, iban, mac-address, asn,
#                           certificate, user-agent, cidr, guess

MISP_TO_YETI = {
    "ip-dst":         "ipv4",
    "ip-src":         "ipv4",
    "ip-dst|port":    "ipv4",
    "ip-src|port":    "ipv4",
    "domain":         "hostname",
    "domain|ip":      "hostname",
    "hostname":       "hostname",
    "url":            "url",
    "uri":            "url",
    "md5":            "md5",
    "sha1":           "sha1",
    "sha256":         "sha256",
    "sha512":         "sha256",   # Yeti has no sha512, use sha256 bucket
    "filename|md5":   "md5",
    "filename|sha1":  "sha1",
    "filename|sha256":"sha256",
    "email-src":      "email",
    "email-dst":      "email",
    "email":          "email",
    "mac-address":    "mac_address",
    "AS":             "asn",
    "mutex":          "mutex",
    "regkey":         "registry_key",
    "filename":       "generic",
    "user-agent":     "user_agent",
    "cidr":           "cidr",
}

# TLP colours → Yeti tags
TLP_TAGS = {
    "white":  "tlp:white",
    "green":  "tlp:green",
    "amber":  "tlp:amber",
    "red":    "tlp:red",
    "clear":  "tlp:white",
}

THREAT_TAGS = {
    "1": "threat:high",
    "2": "threat:medium",
    "3": "threat:low",
    "4": "threat:undefined",
    "high":      "threat:high",
    "medium":    "threat:medium",
    "low":       "threat:low",
    "undefined": "threat:undefined",
}


# ── Yeti API client ───────────────────────────────────────────────────────────

class YetiClient:
    def __init__(self, base_url: str, username: str, password: str):
        self.base = base_url.rstrip("/")
        self._token: Optional[str] = None
        self._login(username, password)

    def _login(self, username: str, password: str) -> None:
        r = requests.post(
            f"{self.base}/api/v2/auth/token",
            data={"username": username, "password": password},
            timeout=15,
            verify=False,
        )
        if r.status_code not in (200, 201):
            raise RuntimeError(f"Yeti auth failed: {r.status_code} {r.text[:200]}")
        self._token = r.json().get("access_token") or r.json().get("token")
        log.info("Yeti: authenticated as '%s'", username)

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json"}

    def add_observable(self, value: str, obs_type: str,
                       tags: list[str]) -> Optional[dict]:
        """Create or update a Yeti observable. Returns the observable dict."""
        payload = {
            "value": value,
            "type":  obs_type,
            "tags":  tags,
        }
        r = requests.post(
            f"{self.base}/api/v2/observables/",
            json=payload,
            headers=self._headers(),
            timeout=15,
            verify=False,
        )
        if r.status_code in (200, 201):
            return r.json()
        if r.status_code == 409:
            # Already exists — update tags
            obs_id = r.json().get("detail", {}).get("id") if isinstance(r.json().get("detail"), dict) else None
            if obs_id:
                r2 = requests.patch(
                    f"{self.base}/api/v2/observables/{obs_id}",
                    json={"tags": tags},
                    headers=self._headers(),
                    timeout=15,
                )
                return r2.json() if r2.ok else None
        log.debug("Observable %s (%s) skipped: %s %s", value, obs_type,
                  r.status_code, r.text[:80])
        return None

    def add_entity(self, name: str, entity_type: str,
                   description: str = "", tags: list[str] = None) -> Optional[dict]:
        """Create a Yeti entity (Malware, ThreatActor, etc.)."""
        payload = {
            "name":        name,
            "type":        entity_type,
            "description": description,
            "tags":        tags or [],
        }
        r = requests.post(
            f"{self.base}/api/v2/entities/",
            json=payload,
            headers=self._headers(),
            timeout=15,
            verify=False,
        )
        if r.status_code in (200, 201):
            return r.json()
        if r.status_code == 409:
            # Already exists — return existing
            existing = requests.get(
                f"{self.base}/api/v2/entities/",
                params={"name": name, "type": entity_type},
                headers=self._headers(),
                timeout=15,
            )
            entities = existing.json() if existing.ok else []
            if isinstance(entities, list) and entities:
                return entities[0]
            if isinstance(entities, dict) and entities.get("entities"):
                return entities["entities"][0]
        log.debug("Entity '%s' skipped: %s", name, r.status_code)
        return None

    def link_observable_to_entity(self, obs_id: str, entity_id: str,
                                   rel_type: str = "indicates") -> bool:
        """Create a relationship between an observable and an entity."""
        payload = {
            "source": {"id": obs_id,     "type": "observable"},
            "target": {"id": entity_id,  "type": "entity"},
            "type":   rel_type,
        }
        r = requests.post(
            f"{self.base}/api/v2/graph/add",
            json=payload,
            headers=self._headers(),
            timeout=15,
            verify=False,
        )
        return r.ok


# ── MISP helpers ──────────────────────────────────────────────────────────────

def get_misp_attributes(misp: PyMISP, days: Optional[int], tags: Optional[list] = None,
                        event_info: Optional[str] = None) -> list[dict]:
    """Return all attributes from published events, optionally filtered by age, tags, or event name."""
    search_kwargs = {"published": True, "to_ids": True, "pythonify": False}
    if days:
        since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
        search_kwargs["date_from"] = since

    log.info("Fetching MISP attributes (published=True, days=%s, tags=%s, event_info=%s)…",
             days or "all", tags or "all", event_info or "all")

    # Resolve event-level filters to event IDs first
    event_filter_kwargs = {"published": True, "pythonify": False}
    needs_event_filter = False
    if tags:
        event_filter_kwargs["tags"] = tags
        needs_event_filter = True
    if event_info:
        needs_event_filter = True  # filter applied locally below

    if needs_event_filter:
        # Fetch full events (with attributes) and filter locally
        events = misp.search(controller="events", **event_filter_kwargs)
        if not isinstance(events, list):
            events = []
        attrs = []
        matched_events = 0
        for e in events:
            ev = e.get("Event", {})
            if event_info and event_info.lower() not in ev.get("info", "").lower():
                continue
            matched_events += 1
            for attr in ev.get("Attribute", []):
                if attr.get("to_ids"):
                    # Attach event context so build_tags() works
                    attr.setdefault("Event", ev)
                    attrs.append(attr)
        log.info("  Found %d matching events → %d to_ids attributes", matched_events, len(attrs))
        return attrs

    result = misp.search(controller="attributes", **search_kwargs)

    if isinstance(result, dict):
        attrs = result.get("Attribute", [])
    elif isinstance(result, list):
        attrs = result
    else:
        attrs = []
    log.info("  Found %d attributes", len(attrs))
    return attrs


def extract_value(attr: dict) -> str:
    """Handle compound types like 'filename|sha256' — take the IOC part."""
    attr_type = attr.get("type", "")
    value     = attr.get("value", "")
    if "|" in attr_type and "|" in value:
        # e.g. type=filename|sha256, value=malware.exe|abc123
        parts = value.split("|")
        return parts[-1]   # take the hash/IP part
    return value


def build_tags(attr: dict, event_info: str) -> list[str]:
    tags = ["source:misp", f"misp:event:{event_info[:50]}"]

    # TLP from attribute tags
    for tag in attr.get("Tag", []):
        name = tag.get("name", "").lower()
        for tlp_key, tlp_tag in TLP_TAGS.items():
            if tlp_key in name:
                tags.append(tlp_tag)
                break

    # Threat level from event
    threat = str(attr.get("Event", {}).get("threat_level_id", ""))
    if threat in THREAT_TAGS:
        tags.append(THREAT_TAGS[threat])

    # MISP category
    category = attr.get("category", "")
    if category:
        tags.append(f"misp:category:{category.lower().replace(' ', '-')}")

    return list(set(tags))


# ── Main sync ─────────────────────────────────────────────────────────────────

def sync(days: Optional[int] = None, dry_run: bool = False, tags: Optional[list] = None,
         event_info: Optional[str] = None) -> None:
    # Connect
    misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
    yeti = None if dry_run else YetiClient(YETI_URL, YETI_USER, YETI_PASS)

    # Fetch attributes
    attributes = get_misp_attributes(misp, days, tags, event_info)

    pushed    = 0
    skipped   = 0
    entities  = {}  # event_id → yeti entity

    for attr in attributes:
        attr_type = attr.get("type", "")
        yeti_type = MISP_TO_YETI.get(attr_type)
        if not yeti_type:
            skipped += 1
            continue

        value     = extract_value(attr)
        if not value:
            skipped += 1
            continue

        event_id   = attr.get("event_id", "0")
        event_info = attr.get("Event", {}).get("info", f"event-{event_id}")
        tags       = build_tags(attr, event_info)

        if dry_run:
            log.info("[DRY] %s %s  tags=%s", yeti_type, value, tags)
            pushed += 1
            continue

        # Push observable
        obs = yeti.add_observable(value, yeti_type, tags)
        if not obs:
            skipped += 1
            continue
        pushed += 1

        # Create entity once per MISP event
        if event_id not in entities:
            entity = yeti.add_entity(
                name=event_info[:128],
                entity_type="malware",
                description=f"Imported from MISP event #{event_id}",
                tags=[f"source:misp", f"misp:event-id:{event_id}"],
            )
            entities[event_id] = entity

        # Link observable → entity
        entity = entities.get(event_id)
        if obs.get("id") and entity and entity.get("id"):
            yeti.link_observable_to_entity(obs["id"], entity["id"], "indicates")

    log.info("Sync complete — pushed: %d  skipped: %d  entities: %d",
             pushed, skipped, len(entities))


# ── CLI ───────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sync MISP IOCs → Yeti observables",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--days",    type=int, default=None,
                        help="Only sync attributes from events modified in the last N days")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print what would be pushed without calling Yeti API")
    parser.add_argument("--tags",       nargs="+", default=None,
                        help="Only sync events with these tags (e.g. --tags tisp:simulation)")
    parser.add_argument("--event-info", default=None,
                        help="Only sync events whose name contains this string (e.g. --event-info '[SIM]')")
    args = parser.parse_args()

    log.info("MISP → Yeti sync  (dry_run=%s, days=%s, tags=%s, event_info=%s)",
             args.dry_run, args.days, args.tags, args.event_info)
    try:
        sync(days=args.days, dry_run=args.dry_run, tags=args.tags, event_info=args.event_info)
    except RuntimeError as exc:
        log.error("%s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
