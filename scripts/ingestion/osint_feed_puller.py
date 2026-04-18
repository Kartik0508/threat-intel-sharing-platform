#!/usr/bin/env python3
"""
OSINT Feed Puller
=================
Pulls threat intelligence from public OSINT feeds and ingests into MISP.

Supported feeds:
  - Abuse.ch URLhaus       — recent malicious URLs
  - Abuse.ch Feodo Tracker — botnet C2 IPs
  - Abuse.ch ThreatFox     — multi-type IOCs (IPs, domains, hashes, URLs)
  - EmergingThreats        — compromised IP blocklist
  - AlienVault OTX         — multi-type IOCs (optional, requires free API key)

Usage:
  python3 osint_feed_puller.py                  # pull all enabled feeds
  python3 osint_feed_puller.py --feed urlhaus   # pull specific feed
  python3 osint_feed_puller.py --list           # list available feeds
  python3 osint_feed_puller.py --dry-run        # fetch but don't submit to MISP

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — direct URL (default: http://localhost:8888)
  OTX_API_KEY         — AlienVault OTX API key (optional)
  THREATFOX_API_KEY   — Abuse.ch ThreatFox API key (required if USE_THREATFOX_API=true)
  USE_THREATFOX_API   — true  → use REST API (richer data: malware family, confidence, tags)
                        false → use public CSV export (default, no key needed)
                        Register free API key at https://abuse.ch

State:
  State is stored in scripts/ingestion/.feed_state.json to avoid
  re-ingesting IOCs already seen in the last run.
"""

import os
import sys
import json
import csv
import logging
import argparse
import hashlib
import time
from datetime import datetime, timezone
from pathlib import Path
from io import StringIO
from typing import Iterator

import zipfile
import requests
import urllib3
from dotenv import load_dotenv
from pymisp import PyMISP, MISPEvent, MISPAttribute

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Load .env
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL            = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY        = os.getenv("MISP_ADMIN_API_KEY", "")
OTX_API_KEY         = os.getenv("OTX_API_KEY", "")
THREATFOX_API_KEY   = os.getenv("THREATFOX_API_KEY", "")
USE_THREATFOX_API   = os.getenv("USE_THREATFOX_API", "false").strip().lower() == "true"

STATE_FILE   = Path(__file__).parent / ".feed_state.json"
REQUEST_TIMEOUT = 30  # seconds

# ── Feed Definitions ──────────────────────────────────────────────────────────
FEEDS = {
    "urlhaus": {
        "name":        "Abuse.ch URLhaus",
        "url":         "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "description": "Recent malicious URLs from URLhaus",
        "tlp":         "white",
        "threat_level": 2,
        "enabled":     True,
    },
    "feodo": {
        "name":        "Abuse.ch Feodo Tracker",
        "url":         "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "description": "Botnet C2 IP blocklist from Feodo Tracker",
        "tlp":         "white",
        "threat_level": 1,
        "enabled":     True,
    },
    "threatfox": {
        "name":        "Abuse.ch ThreatFox",
        "url_csv":     "https://threatfox.abuse.ch/export/csv/recent/",
        "url_api":     "https://threatfox-api.abuse.ch/api/v1/",
        "description": "Recent IOCs from ThreatFox — uses API if THREATFOX_API_KEY is set, else CSV",
        "tlp":         "white",
        "threat_level": 2,
        "enabled":     True,
    },
    "emerging_threats": {
        "name":        "EmergingThreats Compromised IPs",
        "url":         "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "description": "Compromised/malicious IP blocklist from EmergingThreats",
        "tlp":         "white",
        "threat_level": 2,
        "enabled":     True,
    },
    "otx": {
        "name":        "AlienVault OTX",
        "url":         "https://otx.alienvault.com/api/v1/pulses/subscribed",
        "description": "Threat pulses from AlienVault OTX (requires API key)",
        "tlp":         "green",
        "threat_level": 2,
        "enabled":     bool(OTX_API_KEY),
    },
}

# ── State Management ──────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def get_seen_hashes(state: dict, feed_key: str) -> set:
    return set(state.get(feed_key, {}).get("seen_hashes", []))


def update_state(state: dict, feed_key: str, new_hashes: set, event_id: int | None) -> None:
    existing = get_seen_hashes(state, feed_key)
    # Keep last 50k hashes to avoid unbounded growth
    combined = list(existing | new_hashes)[-50000:]
    state[feed_key] = {
        "last_run":    datetime.now(timezone.utc).isoformat(),
        "last_event":  event_id,
        "seen_hashes": combined,
    }


def ioc_hash(value: str) -> str:
    return hashlib.md5(value.strip().lower().encode()).hexdigest()


# ── MISP Connection ───────────────────────────────────────────────────────────

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me = misp.get_user("me")
        log.info("Connected to MISP as %s", me["User"]["email"])
        return misp
    except Exception as e:
        log.error("Cannot connect to MISP: %s", e)
        sys.exit(1)


def create_feed_event(misp: PyMISP, feed: dict, ioc_count: int) -> MISPEvent:
    event = MISPEvent()
    event.info            = f"[TISP-OSINT] {feed['name']} — {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}"
    event.threat_level_id = feed["threat_level"]
    event.analysis        = 1   # Ongoing
    event.distribution    = 1   # This community only

    result = misp.add_event(event, pythonify=True)

    tlp_map = {"white": "tlp:white", "clear": "tlp:clear", "green": "tlp:green"}
    misp.tag(result, tlp_map.get(feed["tlp"], "tlp:white"))
    misp.tag(result, "osint:source-type=\"block-list\"")

    return result


def add_attributes(misp: PyMISP, event_id: int, iocs: list[tuple[str, str]],
                   chunk_size: int = 100) -> tuple[int, int]:
    """Add IOCs to a MISP event in chunks. Returns (added, skipped).

    Uses update_event per chunk (one HTTP request per chunk) instead of
    one request per IOC — reduces API calls by up to chunk_size times.
    Duplicate rejections are counted as skipped, not logged as errors.
    """
    category_map = {
        "ip-dst":    "Network activity",
        "domain":    "Network activity",
        "url":       "Network activity",
        "md5":       "Payload delivery",
        "sha1":      "Payload delivery",
        "sha256":    "Payload delivery",
        "email-src": "Payload delivery",
    }

    # Silence PyMISP's per-attribute duplicate rejection noise
    pymisp_logger = logging.getLogger("pymisp")
    original_level = pymisp_logger.level
    pymisp_logger.setLevel(logging.CRITICAL)

    added   = 0
    skipped = 0
    total   = len(iocs)

    def _progress(done: int) -> None:
        pct    = done * 100 // total
        bar    = "█" * (pct // 5) + "░" * (20 - pct // 5)
        print(f"\r  [{bar}] {pct:3d}%  {done:>{len(str(total))}}/{total}  "
              f"added={added}  skipped={skipped}",
              end="", flush=True)

    try:
        for chunk_start in range(0, total, chunk_size):
            chunk = iocs[chunk_start:chunk_start + chunk_size]

            # Build a minimal event shell with only the new attributes
            event = MISPEvent()
            event.id = event_id
            for ioc_type, value in chunk:
                a = event.add_attribute(
                    ioc_type,
                    value.strip(),
                    to_ids=True,
                    category=category_map.get(ioc_type, "External analysis"),
                )
                a.disable_correlation = False

            result = misp.update_event(event, pythonify=True)

            if hasattr(result, "attributes"):
                added += len(chunk)
            else:
                # update_event returned an error dict — fall back to one-by-one
                for ioc_type, value in chunk:
                    attr          = MISPAttribute()
                    attr.type     = ioc_type
                    attr.value    = value.strip()
                    attr.to_ids   = True
                    attr.category = category_map.get(ioc_type, "External analysis")
                    res = misp.add_attribute(event_id, attr, pythonify=True)
                    if hasattr(res, "id"):
                        added += 1
                    else:
                        skipped += 1

            _progress(min(chunk_start + chunk_size, total))

        print()  # newline after progress bar
    finally:
        pymisp_logger.setLevel(original_level)

    return added, skipped


# ── Feed Parsers ──────────────────────────────────────────────────────────────

def fetch(url: str, headers: dict | None = None, method: str = "GET",
          payload: dict | None = None, timeout: int = REQUEST_TIMEOUT) -> str | None:
    try:
        if method == "POST":
            r = requests.post(url, json=payload, headers=headers or {}, timeout=timeout)
        else:
            r = requests.get(url, headers=headers or {}, timeout=timeout)
        r.raise_for_status()
        return r.text
    except requests.RequestException as e:
        log.error("Fetch error for %s: %s", url, e)
        return None


def parse_urlhaus(raw: str, seen: set) -> Iterator[tuple[str, str, str]]:
    """Yields (ioc_type, value, hash) for new URLhaus entries."""
    reader = csv.reader(StringIO(raw))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if len(row) < 3:
            continue
        url = row[2].strip().strip('"')
        if not url.startswith("http"):
            continue
        h = ioc_hash(url)
        if h not in seen:
            yield "url", url, h


def parse_feodo(raw: str, seen: set) -> Iterator[tuple[str, str, str]]:
    """Yields (ioc_type, value, hash) for new Feodo IPs."""
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # CSV: first_seen,dst_ip,dst_port,c2_status,last_online,malware
        parts = line.split(",")
        ip = parts[1].strip().strip('"') if len(parts) > 1 else line
        if not ip or not ip[0].isdigit():
            continue
        h = ioc_hash(ip)
        if h not in seen:
            yield "ip-dst", ip, h


def parse_threatfox_csv(raw_csv: str, seen: set) -> Iterator[tuple[str, str, str]]:
    """
    Yields (ioc_type, value, hash) for new ThreatFox IOCs from CSV export.
    CSV columns: id,first_seen_utc,ioc_value,ioc_type,threat_type,fk_malware,...
    """
    ioc_type_map = {
        "ip:port":    "ip-dst",
        "domain":     "domain",
        "url":        "url",
        "md5_hash":   "md5",
        "sha256_hash":"sha256",
        "sha1_hash":  "sha1",
    }
    reader = csv.reader(StringIO(raw_csv))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if len(row) < 4:
            continue
        value    = row[2].strip().strip('"')
        raw_type = row[3].strip().strip('"')

        # ip:port → strip port
        if raw_type == "ip:port" and ":" in value:
            value = value.rsplit(":", 1)[0]

        misp_type = ioc_type_map.get(raw_type)
        if not misp_type or not value:
            continue

        h = ioc_hash(value)
        if h not in seen:
            yield misp_type, value, h


def parse_emerging_threats(raw: str, seen: set) -> Iterator[tuple[str, str, str]]:
    """Yields (ioc_type, value, hash) for new EmergingThreats IPs."""
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line[0].isdigit():
            h = ioc_hash(line)
            if h not in seen:
                yield "ip-dst", line, h


def parse_otx(data: dict, seen: set) -> Iterator[tuple[str, str, str]]:
    """Yields (ioc_type, value, hash) for new OTX indicators."""
    ioc_type_map = {
        "IPv4":    "ip-dst",
        "IPv6":    "ip-dst",
        "domain":  "domain",
        "URL":     "url",
        "FileHash-MD5":    "md5",
        "FileHash-SHA1":   "sha1",
        "FileHash-SHA256": "sha256",
    }
    for pulse in data.get("results", []):
        for indicator in pulse.get("indicators", []):
            raw_type = indicator.get("type", "")
            value    = indicator.get("indicator", "").strip()
            misp_type = ioc_type_map.get(raw_type)
            if not misp_type or not value:
                continue
            h = ioc_hash(value)
            if h not in seen:
                yield misp_type, value, h


# ── Feed Runners ──────────────────────────────────────────────────────────────

def pull_urlhaus(misp: PyMISP, feed: dict, state: dict, dry_run: bool,
                 global_seen: set) -> int:
    log.info("[URLhaus] Fetching...")
    raw = fetch(feed["url"])
    if not raw:
        return 0

    seen   = get_seen_hashes(state, "urlhaus") | global_seen
    parsed = list(parse_urlhaus(raw, seen))
    log.info("[URLhaus] %d new IOCs", len(parsed))
    if not parsed or dry_run:
        global_seen.update(h for _, _, h in parsed)
        return len(parsed)

    event          = create_feed_event(misp, feed, len(parsed))
    iocs           = [(t, v) for t, v, _ in parsed]
    added, skipped = add_attributes(misp, event.id, iocs)
    new_hashes     = {h for _, _, h in parsed}
    update_state(state, "urlhaus", new_hashes, event.id)
    global_seen.update(new_hashes)
    log.info("[URLhaus] Event #%s — %d added, %d skipped (duplicates)", event.id, added, skipped)
    return added


def pull_feodo(misp: PyMISP, feed: dict, state: dict, dry_run: bool,
               global_seen: set) -> int:
    log.info("[Feodo] Fetching...")
    raw = fetch(feed["url"])
    if not raw:
        return 0

    seen   = get_seen_hashes(state, "feodo") | global_seen
    parsed = list(parse_feodo(raw, seen))
    log.info("[Feodo] %d new IOCs", len(parsed))
    if not parsed or dry_run:
        global_seen.update(h for _, _, h in parsed)
        return len(parsed)

    event          = create_feed_event(misp, feed, len(parsed))
    iocs           = [(t, v) for t, v, _ in parsed]
    added, skipped = add_attributes(misp, event.id, iocs)
    new_hashes     = {h for _, _, h in parsed}
    update_state(state, "feodo", new_hashes, event.id)
    global_seen.update(new_hashes)
    log.info("[Feodo] Event #%s — %d added, %d skipped (duplicates)", event.id, added, skipped)
    return added


def _threatfox_via_api(feed: dict, seen: set) -> list[tuple[str, str, str]]:
    """Fetch ThreatFox IOCs via REST API (requires THREATFOX_API_KEY)."""
    log.info("[ThreatFox] Using API mode (key: %s****)", THREATFOX_API_KEY[:4])
    try:
        r = requests.post(
            feed["url_api"],
            json={"query": "get_iocs", "days": 1},
            headers={
                "Content-Type": "application/json",
                "API-KEY": THREATFOX_API_KEY,
            },
            timeout=REQUEST_TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
    except requests.RequestException as e:
        log.error("[ThreatFox] API fetch error: %s", e)
        return []
    except json.JSONDecodeError as e:
        log.error("[ThreatFox] API JSON parse error: %s", e)
        return []

    if data.get("query_status") != "ok":
        log.error("[ThreatFox] API error: %s", data.get("query_status"))
        return []

    ioc_type_map = {
        "ip:port":    "ip-dst",
        "domain":     "domain",
        "url":        "url",
        "md5_hash":   "md5",
        "sha256_hash":"sha256",
        "sha1_hash":  "sha1",
    }
    results = []
    for entry in data.get("data", []):
        raw_type = entry.get("ioc_type", "")
        value    = entry.get("ioc", "").strip()
        if not value:
            continue
        if raw_type == "ip:port" and ":" in value:
            value = value.rsplit(":", 1)[0]
        misp_type = ioc_type_map.get(raw_type)
        if not misp_type:
            continue
        h = ioc_hash(value)
        if h not in seen:
            results.append((misp_type, value, h))
    return results


def _threatfox_via_csv(feed: dict, seen: set) -> list[tuple[str, str, str]]:
    """Fetch ThreatFox IOCs via public CSV export (no API key needed)."""
    log.info("[ThreatFox] Using CSV mode (no API key)")
    try:
        r = requests.get(feed["url_csv"], timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
    except requests.RequestException as e:
        log.error("[ThreatFox] CSV fetch error: %s", e)
        return []

    # Handle both plain CSV and ZIP
    try:
        if "zip" in r.headers.get("Content-Type", "") or r.content[:2] == b"PK":
            import io
            zf = zipfile.ZipFile(io.BytesIO(r.content))
            csv_name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
            raw_csv  = zf.read(csv_name).decode("utf-8", errors="replace") if csv_name else ""
        else:
            raw_csv = r.content.decode("utf-8", errors="replace")
    except Exception as e:
        log.error("[ThreatFox] CSV parse error: %s", e)
        return []

    return list(parse_threatfox_csv(raw_csv, seen))


def pull_threatfox(misp: PyMISP, feed: dict, state: dict, dry_run: bool,
                   global_seen: set) -> int:
    """
    Pull ThreatFox IOCs.
    - Uses REST API if THREATFOX_API_KEY is set (richer data).
    - Falls back to public CSV export otherwise.
    """
    seen = get_seen_hashes(state, "threatfox") | global_seen

    if USE_THREATFOX_API:
        if not THREATFOX_API_KEY:
            log.error("[ThreatFox] USE_THREATFOX_API=true but THREATFOX_API_KEY is not set in .env")
            return 0
        parsed = _threatfox_via_api(feed, seen)
    else:
        parsed = _threatfox_via_csv(feed, seen)

    log.info("[ThreatFox] %d new IOCs", len(parsed))
    if not parsed or dry_run:
        global_seen.update(h for _, _, h in parsed)
        return len(parsed)

    event          = create_feed_event(misp, feed, len(parsed))
    iocs           = [(t, v) for t, v, _ in parsed]
    added, skipped = add_attributes(misp, event.id, iocs)
    new_hashes     = {h for _, _, h in parsed}
    update_state(state, "threatfox", new_hashes, event.id)
    global_seen.update(new_hashes)
    log.info("[ThreatFox] Event #%s — %d added, %d skipped (duplicates)", event.id, added, skipped)
    return added


def pull_emerging_threats(misp: PyMISP, feed: dict, state: dict, dry_run: bool,
                          global_seen: set) -> int:
    log.info("[EmergingThreats] Fetching...")
    raw = fetch(feed["url"])
    if not raw:
        return 0

    seen   = get_seen_hashes(state, "emerging_threats") | global_seen
    parsed = list(parse_emerging_threats(raw, seen))
    log.info("[EmergingThreats] %d new IOCs", len(parsed))
    if not parsed or dry_run:
        global_seen.update(h for _, _, h in parsed)
        return len(parsed)

    event          = create_feed_event(misp, feed, len(parsed))
    iocs           = [(t, v) for t, v, _ in parsed]
    added, skipped = add_attributes(misp, event.id, iocs)
    new_hashes     = {h for _, _, h in parsed}
    update_state(state, "emerging_threats", new_hashes, event.id)
    global_seen.update(new_hashes)
    log.info("[EmergingThreats] Event #%s — %d added, %d skipped (duplicates)", event.id, added, skipped)
    return added


def pull_otx(misp: PyMISP, feed: dict, state: dict, dry_run: bool,
             global_seen: set) -> int:
    if not OTX_API_KEY:
        log.warning("[OTX] OTX_API_KEY not set — skipping")
        return 0

    log.info("[OTX] Fetching...")
    raw = fetch(
        feed["url"] + "?limit=50&page=1",
        headers={"X-OTX-API-KEY": OTX_API_KEY},
    )
    if not raw:
        return 0

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        log.error("[OTX] JSON parse error: %s", e)
        return 0

    seen   = get_seen_hashes(state, "otx") | global_seen
    parsed = list(parse_otx(data, seen))
    log.info("[OTX] %d new IOCs", len(parsed))
    if not parsed or dry_run:
        global_seen.update(h for _, _, h in parsed)
        return len(parsed)

    event          = create_feed_event(misp, feed, len(parsed))
    iocs           = [(t, v) for t, v, _ in parsed]
    added, skipped = add_attributes(misp, event.id, iocs)
    new_hashes     = {h for _, _, h in parsed}
    update_state(state, "otx", new_hashes, event.id)
    global_seen.update(new_hashes)
    log.info("[OTX] Event #%s — %d added, %d skipped (duplicates)", event.id, added, skipped)
    return added


# ── Feed Dispatch ─────────────────────────────────────────────────────────────

PULLERS = {
    "urlhaus":          pull_urlhaus,
    "feodo":            pull_feodo,
    "threatfox":        pull_threatfox,
    "emerging_threats": pull_emerging_threats,
    "otx":              pull_otx,
}


def run_feed(key: str, misp: PyMISP, state: dict, dry_run: bool,
             global_seen: set) -> int:
    feed = FEEDS.get(key)
    if not feed:
        log.error("Unknown feed: %s", key)
        return 0
    if not feed["enabled"]:
        log.info("Feed '%s' is disabled — skipping", key)
        return 0
    try:
        return PULLERS[key](misp, feed, state, dry_run, global_seen)
    except Exception as e:
        log.error("Error pulling feed '%s': %s", key, e, exc_info=True)
        return 0


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Pull OSINT feeds and ingest into MISP",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--feed",
        choices=list(FEEDS.keys()),
        help="Pull a specific feed (default: all enabled feeds)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available feeds and their status",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and parse feeds but do not submit to MISP",
    )
    args = parser.parse_args()

    if args.list:
        print(f"\n{'Feed':<20} {'Name':<35} {'Status'}")
        print("-" * 75)
        for key, feed in FEEDS.items():
            if not feed["enabled"]:
                status = "✗ disabled (needs API key)"
            elif key == "threatfox":
                if USE_THREATFOX_API:
                    status = "✓ API mode (USE_THREATFOX_API=true)"
                else:
                    status = "✓ CSV mode (USE_THREATFOX_API=false)"
            else:
                status = "✓ enabled"
            print(f"{key:<20} {feed['name']:<35} {status}")
        print()
        return

    misp  = connect_misp()
    state = load_state()

    if args.dry_run:
        log.info("DRY RUN — IOCs will be fetched but NOT submitted to MISP")

    # Cross-feed dedup: IOC hashes seen in any feed this run are skipped by
    # subsequent feeds — prevents duplicate API calls and MISP rejections.
    global_seen: set = set()

    total = 0
    feeds_to_run = [args.feed] if args.feed else list(FEEDS.keys())

    for key in feeds_to_run:
        count = run_feed(key, misp, state, args.dry_run, global_seen)
        total += count
        time.sleep(1)  # be polite to external APIs

    if not args.dry_run:
        save_state(state)

    print(f"\n{'[DRY RUN] ' if args.dry_run else ''}Total IOCs processed: {total}")
    if not args.dry_run:
        print(f"State saved to: {STATE_FILE}")


if __name__ == "__main__":
    main()
