#!/usr/bin/env python3
"""
IOC Enricher
============
Enriches MISP IOCs with threat intelligence from external sources:
  - VirusTotal v3  (IPs, domains, URLs, file hashes)
  - AbuseIPDB v2   (IPs only)

For each un-enriched IOC the script:
  1. Queries VirusTotal and/or AbuseIPDB
  2. Writes a structured comment back to the MISP attribute
  3. Tags the attribute with the verdict  (tisp:vt-malicious, tisp:abuse-high …)
  4. Saves the raw result to .enrichment_state.json (skip on next run)

Rate limiting:
  VirusTotal free   — 4 requests / minute  → 16 s sleep between requests
  AbuseIPDB free    — 1 000 requests / day → no added delay

Usage:
  python3 analysis/ioc_enricher.py              # enrich all new IOCs
  python3 analysis/ioc_enricher.py --dry-run    # preview without API calls
  python3 analysis/ioc_enricher.py --limit 20   # process at most 20 IOCs
  python3 analysis/ioc_enricher.py --type ip    # only IPs  (ip/domain/url/hash)
  python3 analysis/ioc_enricher.py --force      # re-enrich already-enriched IOCs
  python3 analysis/ioc_enricher.py --no-misp-update   # skip writing back to MISP
  python3 analysis/ioc_enricher.py --since 2024-01-01 # only events from this date

Config (.env):
  VT_API_KEY          — VirusTotal API key  (optional; skip VT if absent)
  ABUSEIPDB_API_KEY   — AbuseIPDB API key   (optional; skip AbuseIPDB if absent)
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — MISP base URL
"""

import os
import sys
import json
import time
import base64
import logging
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from pymisp import PyMISP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
con = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL         = os.getenv("MISP_DIRECT_URL",  "http://localhost:8888")
MISP_API_KEY     = os.getenv("MISP_ADMIN_API_KEY", "")
VT_API_KEY       = os.getenv("VT_API_KEY", "")
ABUSEIPDB_KEY    = os.getenv("ABUSEIPDB_API_KEY", "")

VT_BASE          = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE   = "https://api.abuseipdb.com/api/v2"

# seconds between VT calls on free tier (4 req/min → 16 s is safe)
VT_RATE_DELAY    = 16

STATE_FILE       = Path(__file__).parent / ".enrichment_state.json"

# MISP attribute types this script handles
IP_TYPES         = {"ip-dst", "ip-src"}
DOMAIN_TYPES     = {"domain", "hostname"}
URL_TYPES        = {"url"}
HASH_TYPES       = {"md5", "sha1", "sha256"}
ALL_TYPES        = IP_TYPES | DOMAIN_TYPES | URL_TYPES | HASH_TYPES

# CLI --type argument → supported MISP types
TYPE_FILTER_MAP = {
    "ip":     IP_TYPES,
    "domain": DOMAIN_TYPES,
    "url":    URL_TYPES,
    "hash":   HASH_TYPES,
    "all":    ALL_TYPES,
}


# ── State ─────────────────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"enriched": {}}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2, default=str))


def already_enriched(state: dict, attr_uuid: str) -> bool:
    return attr_uuid in state.get("enriched", {})


def record_enrichment(
    state: dict,
    attr_uuid: str,
    value: str,
    attr_type: str,
    vt_result: Optional[dict],
    abuse_result: Optional[dict],
) -> None:
    state.setdefault("enriched", {})[attr_uuid] = {
        "enriched_at":  datetime.now(timezone.utc).isoformat(),
        "value":        value,
        "attr_type":    attr_type,
        "vt":           vt_result,
        "abuseipdb":    abuse_result,
    }


# ── MISP ──────────────────────────────────────────────────────────────────────

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP: connected as %s", me["User"]["email"])
        return misp
    except Exception as e:
        log.error("MISP connection failed: %s", e)
        sys.exit(1)


def fetch_iocs(
    misp: PyMISP,
    since: Optional[str],
    allowed_types: set[str],
) -> list[dict]:
    """
    Fetch IOC attributes from MISP events.
    Returns list of dicts with: uuid, event_id, attr_type, value
    """
    kwargs: dict = {"pythonify": True, "controller": "events", "limit": 1000}
    if since:
        kwargs["date_from"] = since

    events = misp.search(**kwargs)
    if not isinstance(events, list):
        return []

    iocs = []
    seen_uuids: set[str] = set()

    for ev in events:
        ev_id   = str(getattr(ev, "id", "") if not isinstance(ev, dict) else ev.get("id", ""))
        attrs   = getattr(ev, "attributes", []) if not isinstance(ev, dict) else ev.get("Attribute", [])

        for attr in attrs:
            a_type  = getattr(attr, "type", "") if not isinstance(attr, dict) else attr.get("type", "")
            a_value = (getattr(attr, "value", "") if not isinstance(attr, dict) else attr.get("value", "")).strip()
            a_uuid  = getattr(attr, "uuid", "") if not isinstance(attr, dict) else attr.get("uuid", "")

            if a_type not in allowed_types or not a_value or not a_uuid:
                continue
            if a_uuid in seen_uuids:
                continue
            seen_uuids.add(a_uuid)

            iocs.append({
                "uuid":      a_uuid,
                "event_id":  ev_id,
                "attr_type": a_type,
                "value":     a_value,
            })

    return iocs


def update_misp_attribute(
    misp: PyMISP,
    attr_uuid: str,
    comment: str,
    tags: list[str],
    dry_run: bool,
) -> bool:
    """
    Write enrichment comment and verdict tags back to a MISP attribute.
    Returns True on success.
    """
    if dry_run:
        return True
    try:
        attr = misp.get_attribute(attr_uuid, pythonify=True)
        if isinstance(attr, dict) and "errors" in attr:
            log.warning("MISP: attribute %s not found", attr_uuid)
            return False

        attr.comment = comment
        result = misp.update_attribute(attr)
        if isinstance(result, dict) and result.get("errors"):
            log.warning("MISP: failed to update %s: %s", attr_uuid, result.get("errors"))
            return False

        for tag in tags:
            misp.tag(attr, tag)

        return True
    except Exception as e:
        log.warning("MISP update error for %s: %s", attr_uuid, e)
        return False


# ── VirusTotal Client ─────────────────────────────────────────────────────────

class VirusTotalClient:
    """
    VirusTotal v3 API client with rate limiting.

    Free tier: 4 requests/minute.
    We sleep VT_RATE_DELAY seconds after every request that hits the API.
    """

    def __init__(self, api_key: str):
        self._key     = api_key
        self._session = requests.Session()
        self._session.headers.update({"x-apikey": api_key})
        self._last_call: float = 0.0

    def _rate_wait(self) -> None:
        elapsed = time.monotonic() - self._last_call
        if elapsed < VT_RATE_DELAY:
            wait = VT_RATE_DELAY - elapsed
            log.debug("VT rate limit: sleeping %.1f s", wait)
            time.sleep(wait)

    def _get(self, path: str) -> Optional[dict]:
        """
        GET {VT_BASE}/{path}.
        Returns parsed JSON on success, None on 404/error.
        Handles 429 with a single retry after a longer back-off.
        """
        self._rate_wait()
        url = f"{VT_BASE}/{path}"
        try:
            r = self._session.get(url, timeout=30)
            self._last_call = time.monotonic()

            if r.status_code == 200:
                return r.json()
            if r.status_code == 404:
                return None   # IOC not in VT database — not an error
            if r.status_code == 429:
                log.warning("VT: rate-limited — backing off 60 s")
                time.sleep(60)
                r2 = self._session.get(url, timeout=30)
                self._last_call = time.monotonic()
                if r2.status_code == 200:
                    return r2.json()
                log.warning("VT: still rate-limited after back-off (%d)", r2.status_code)
                return None
            log.warning("VT: unexpected %d for %s", r.status_code, path)
            return None
        except requests.RequestException as e:
            self._last_call = time.monotonic()
            log.warning("VT: request error: %s", e)
            return None

    @staticmethod
    def _parse_stats(data: dict) -> dict:
        """Extract last_analysis_stats from a VT response object."""
        stats = (
            data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
        )
        malicious  = stats.get("malicious",  0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless   = stats.get("harmless",   0)
        timeout    = stats.get("timeout",    0)
        total      = malicious + suspicious + undetected + harmless + timeout

        if total == 0:
            verdict = "unknown"
        elif malicious >= 3:
            verdict = "malicious"
        elif malicious >= 1 or suspicious >= 3:
            verdict = "suspicious"
        else:
            verdict = "clean"

        # Extra context fields (vary by resource type)
        attrs   = data.get("data", {}).get("attributes", {})
        country = attrs.get("country", "")
        asn     = attrs.get("asn", "")
        as_name = attrs.get("as_owner", "")
        network = attrs.get("network", "")

        return {
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "verdict":    verdict,
            "country":    country,
            "asn":        str(asn) if asn else "",
            "as_owner":   as_name,
            "network":    network,
        }

    def lookup_ip(self, ip: str) -> Optional[dict]:
        data = self._get(f"ip_addresses/{ip}")
        return self._parse_stats(data) if data else None

    def lookup_domain(self, domain: str) -> Optional[dict]:
        data = self._get(f"domains/{domain}")
        return self._parse_stats(data) if data else None

    def lookup_url(self, url: str) -> Optional[dict]:
        # VT URL ID = base64url encoding of the URL, without padding
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        data   = self._get(f"urls/{url_id}")
        return self._parse_stats(data) if data else None

    def lookup_hash(self, hash_value: str) -> Optional[dict]:
        data = self._get(f"files/{hash_value}")
        if not data:
            return None
        result = self._parse_stats(data)
        # Add file-specific fields
        attrs = data.get("data", {}).get("attributes", {})
        result["file_type"]  = attrs.get("type_description", "")
        result["file_names"] = attrs.get("names", [])[:3]
        return result

    def lookup(self, attr_type: str, value: str) -> Optional[dict]:
        """Dispatch to the right lookup by MISP attribute type."""
        if attr_type in IP_TYPES:
            return self.lookup_ip(value)
        if attr_type in DOMAIN_TYPES:
            return self.lookup_domain(value)
        if attr_type in URL_TYPES:
            return self.lookup_url(value)
        if attr_type in HASH_TYPES:
            return self.lookup_hash(value)
        return None


# ── AbuseIPDB Client ──────────────────────────────────────────────────────────

class AbuseIPDBClient:
    """AbuseIPDB v2 API client (IP addresses only)."""

    def __init__(self, api_key: str):
        self._session = requests.Session()
        self._session.headers.update({
            "Key":    api_key,
            "Accept": "application/json",
        })

    def check_ip(self, ip: str) -> Optional[dict]:
        """
        Check an IP against AbuseIPDB.
        Returns enrichment dict or None on error.
        """
        try:
            r = self._session.get(
                f"{ABUSEIPDB_BASE}/check",
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
                timeout=20,
            )
            if r.status_code == 200:
                d = r.json().get("data", {})
                score  = d.get("abuseConfidenceScore", 0)
                return {
                    "score":         score,
                    "total_reports": d.get("totalReports", 0),
                    "country":       d.get("countryCode", ""),
                    "isp":           d.get("isp", ""),
                    "domain":        d.get("domain", ""),
                    "is_tor":        d.get("isTor", False),
                    "verdict":       "high" if score >= 75 else ("medium" if score >= 25 else "low"),
                }
            if r.status_code == 429:
                log.warning("AbuseIPDB: daily limit reached")
            else:
                log.warning("AbuseIPDB: %d for %s", r.status_code, ip)
            return None
        except requests.RequestException as e:
            log.warning("AbuseIPDB: request error: %s", e)
            return None


# ── Comment & Tag Building ────────────────────────────────────────────────────

def build_comment(vt: Optional[dict], abuse: Optional[dict]) -> str:
    """Build a concise enrichment comment for the MISP attribute."""
    parts = [f"[TISP Enriched {datetime.now(timezone.utc).strftime('%Y-%m-%d')}]"]

    if vt:
        det = f"{vt['malicious']}/{vt['total']}" if vt["total"] else "0/?"
        parts.append(f"VT: {det} ({vt['verdict']})")
        if vt.get("country"):
            parts.append(f"Country: {vt['country']}")
        if vt.get("as_owner"):
            parts.append(f"ASN: {vt['as_owner']}")
        if vt.get("file_type"):
            parts.append(f"Type: {vt['file_type']}")

    if abuse:
        parts.append(
            f"AbuseIPDB: {abuse['score']}% ({abuse['total_reports']} reports"
            + (f", {abuse['country']}" if abuse["country"] else "")
            + (f", {abuse['isp']}" if abuse["isp"] else "")
            + (")" )
        )
        if abuse.get("is_tor"):
            parts.append("TOR-exit")

    return " | ".join(parts)


def build_tags(vt: Optional[dict], abuse: Optional[dict]) -> list[str]:
    """Build MISP verdict tags."""
    tags = []
    if vt:
        verdict = vt.get("verdict", "unknown")
        if verdict in ("malicious", "suspicious", "clean"):
            tags.append(f"tisp:vt-{verdict}")
        else:
            tags.append("tisp:vt-unknown")

    if abuse:
        tags.append(f"tisp:abuse-{abuse.get('verdict', 'low')}")
        if abuse.get("is_tor"):
            tags.append("tisp:tor-exit")

    return tags


# ── Display Helpers ───────────────────────────────────────────────────────────

VERDICT_STYLE = {
    "malicious":  "[bold red]malicious[/bold red]",
    "suspicious": "[yellow]suspicious[/yellow]",
    "clean":      "[green]clean[/green]",
    "unknown":    "[dim]unknown[/dim]",
}


def _trunc(s: str, n: int = 45) -> str:
    return s if len(s) <= n else s[:n - 1] + "…"


def print_results(results: list[dict], dry_run: bool) -> None:
    prefix = "[DRY RUN] " if dry_run else ""
    con.print(Panel(
        f"[bold yellow]{prefix}IOC Enrichment Results[/bold yellow]\n"
        "[dim]VirusTotal and AbuseIPDB threat intelligence[/dim]"
    ))

    if not results:
        con.print("  [dim]No IOCs to display.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("IOC Value",     width=46)
    tbl.add_column("Type",          width=8)
    tbl.add_column("VT Det.",       justify="right", width=9)
    tbl.add_column("VT Verdict",    width=12)
    tbl.add_column("Abuse%",        justify="right", width=7)
    tbl.add_column("Country",       width=7)
    tbl.add_column("ISP / Owner",   width=22)
    tbl.add_column("MISP",          width=6)

    for r in results:
        vt    = r.get("vt")
        abuse = r.get("abuseipdb")

        vt_det  = f"{vt['malicious']}/{vt['total']}" if vt and vt["total"] else "—"
        vt_verd = VERDICT_STYLE.get(vt["verdict"], vt["verdict"]) if vt else "[dim]—[/dim]"
        abus_s  = str(abuse["score"]) if abuse else "—"
        country = (vt or {}).get("country") or (abuse or {}).get("country") or "—"
        isp     = (vt or {}).get("as_owner") or (abuse or {}).get("isp") or "—"
        misp_ok = "[green]✓[/green]" if r.get("misp_updated") else "[dim]—[/dim]"
        status  = r.get("status", "")

        if status == "skipped":
            vt_det = vt_verd = abus_s = country = isp = "[dim]—[/dim]"
            misp_ok = "[dim]skip[/dim]"
        elif status == "no-key":
            vt_verd = "[dim]no key[/dim]"

        tbl.add_row(
            _trunc(r["value"]),
            r["attr_type"],
            vt_det,
            vt_verd,
            abus_s,
            country,
            _trunc(isp, 22),
            misp_ok,
        )

    con.print(tbl)


# ── Main Pipeline ─────────────────────────────────────────────────────────────

def run_enrichment(
    misp: PyMISP,
    vt_client: Optional[VirusTotalClient],
    abuse_client: Optional[AbuseIPDBClient],
    since: Optional[str],
    allowed_types: set[str],
    limit: int,
    force: bool,
    dry_run: bool,
    no_misp_update: bool,
) -> list[dict]:
    iocs  = fetch_iocs(misp, since, allowed_types)
    if not iocs:
        log.warning("No IOC attributes found in MISP matching the filter")
        return []

    log.info("Fetched %d IOC attribute(s) from MISP", len(iocs))

    state   = load_state()
    results = []
    calls   = 0

    for ioc in iocs:
        uuid      = ioc["uuid"]
        value     = ioc["value"]
        attr_type = ioc["attr_type"]

        # Skip already-enriched (unless --force)
        if not force and already_enriched(state, uuid):
            log.debug("Skip %s (already enriched)", value[:40])
            results.append({**ioc, "status": "skipped", "vt": None, "abuseipdb": None})
            continue

        # Respect --limit (only counts actual API calls)
        if calls >= limit:
            log.info("Reached --limit %d — stopping", limit)
            break

        if dry_run:
            results.append({**ioc, "status": "dry-run", "vt": None, "abuseipdb": None})
            calls += 1
            continue

        log.info("[%d/%d] Enriching %s (%s)…", calls + 1, min(limit, len(iocs)), value[:50], attr_type)

        # ── VirusTotal ────────────────────────────────────────────────────────
        vt_result: Optional[dict] = None
        if vt_client:
            vt_result = vt_client.lookup(attr_type, value)
            if vt_result:
                log.info("  VT: %d/%d — %s", vt_result["malicious"], vt_result["total"], vt_result["verdict"])
            else:
                log.info("  VT: not found in database")
        else:
            log.debug("  VT: no API key — skipping")

        # ── AbuseIPDB (IPs only) ──────────────────────────────────────────────
        abuse_result: Optional[dict] = None
        if abuse_client and attr_type in IP_TYPES:
            abuse_result = abuse_client.check_ip(value)
            if abuse_result:
                log.info(
                    "  AbuseIPDB: %d%% (%d reports, %s)",
                    abuse_result["score"], abuse_result["total_reports"], abuse_result["country"],
                )

        # ── MISP write-back ───────────────────────────────────────────────────
        misp_updated = False
        if not no_misp_update and (vt_result or abuse_result):
            comment = build_comment(vt_result, abuse_result)
            tags    = build_tags(vt_result, abuse_result)
            misp_updated = update_misp_attribute(misp, uuid, comment, tags, dry_run)
            if misp_updated:
                log.info("  MISP: attribute %s updated (tags: %s)", uuid[:8], ", ".join(tags))

        # ── State & result ────────────────────────────────────────────────────
        # Only persist when at least one API client was configured.
        # If no keys are set this run, skip caching so a future run with
        # real keys will still enrich these IOCs.
        if vt_client or abuse_client:
            record_enrichment(state, uuid, value, attr_type, vt_result, abuse_result)

        result_status = "enriched" if (vt_result or abuse_result) else "no-data"
        if not vt_client and not abuse_client:
            result_status = "no-key"

        results.append({
            **ioc,
            "status":       result_status,
            "vt":           vt_result,
            "abuseipdb":    abuse_result,
            "misp_updated": misp_updated,
        })
        calls += 1

    if not dry_run:
        save_state(state)
        log.info("State saved → %s", STATE_FILE)

    return results


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Enrich MISP IOCs with VirusTotal and AbuseIPDB",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--since",    metavar="YYYY-MM-DD",
                        help="Only analyse events from this date")
    parser.add_argument("--type",     choices=list(TYPE_FILTER_MAP.keys()), default="all",
                        help="IOC type to enrich (default: all)")
    parser.add_argument("--limit",    type=int, default=50,
                        help="Max number of IOCs to enrich per run (default: 50)")
    parser.add_argument("--dry-run",  action="store_true",
                        help="Show what would be enriched without calling any API")
    parser.add_argument("--force",    action="store_true",
                        help="Re-enrich IOCs already in the state file")
    parser.add_argument("--no-misp-update", action="store_true",
                        help="Do not write comments or tags back to MISP")
    parser.add_argument("--debug",    action="store_true",
                        help="Enable debug logging")
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    allowed_types = TYPE_FILTER_MAP[args.type]

    # ── API client setup ──────────────────────────────────────────────────────
    vt_client    = None
    abuse_client = None

    if args.dry_run:
        log.info("DRY RUN — no API calls will be made")
    else:
        if VT_API_KEY:
            vt_client = VirusTotalClient(VT_API_KEY)
            log.info("VirusTotal: API key loaded (free-tier rate limit: 4 req/min)")
        else:
            log.warning("VT_API_KEY not set — VirusTotal enrichment disabled")

        if ABUSEIPDB_KEY:
            abuse_client = AbuseIPDBClient(ABUSEIPDB_KEY)
            log.info("AbuseIPDB: API key loaded")
        else:
            log.warning("ABUSEIPDB_API_KEY not set — AbuseIPDB enrichment disabled")

        if not vt_client and not abuse_client:
            con.print(
                "[yellow]Warning: no API keys configured — IOCs will be fetched but not enriched.\n"
                "Set VT_API_KEY and/or ABUSEIPDB_API_KEY in .env[/yellow]"
            )

    misp = connect_misp()

    results = run_enrichment(
        misp           = misp,
        vt_client      = vt_client,
        abuse_client   = abuse_client,
        since          = args.since,
        allowed_types  = allowed_types,
        limit          = args.limit,
        force          = args.force,
        dry_run        = args.dry_run,
        no_misp_update = args.no_misp_update,
    )

    print_results(results, args.dry_run)

    # Summary line
    enriched = sum(1 for r in results if r.get("status") == "enriched")
    skipped  = sum(1 for r in results if r.get("status") == "skipped")
    no_data  = sum(1 for r in results if r.get("status") == "no-data")
    no_key   = sum(1 for r in results if r.get("status") == "no-key")
    dry      = sum(1 for r in results if r.get("status") == "dry-run")

    if args.dry_run:
        con.print(f"[bold]{dry} IOC(s) would be enriched[/bold]")
    elif no_key and not enriched and not no_data:
        con.print(
            f"[yellow]{no_key} IOC(s) processed — no enrichment (API keys not configured)[/yellow]\n"
            "[dim]Set VT_API_KEY and/or ABUSEIPDB_API_KEY in .env[/dim]"
        )
    else:
        con.print(
            f"[bold]Enriched: {enriched} | No data: {no_data} | "
            f"Skipped (cached): {skipped}[/bold]"
            + (f" | No key: {no_key}" if no_key else "")
        )


if __name__ == "__main__":
    main()
