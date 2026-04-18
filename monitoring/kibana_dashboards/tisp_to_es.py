#!/usr/bin/env python3
"""
TISP → Elasticsearch Data Pusher
==================================
Reads IOC data from MISP and enrichment/alert state files, then indexes
everything into dedicated Elasticsearch indices so Kibana can visualise it.

Indices written:
  tisp-iocs-YYYY.MM.dd       — one doc per unique IOC attribute with scores
  tisp-enrichment-YYYY.MM.dd — VT / AbuseIPDB results for enriched IOCs
  tisp-alerts-YYYY.MM.dd     — alert records from emerging_threat_alert.py

Usage:
  python3 monitoring/kibana_dashboards/tisp_to_es.py
  python3 monitoring/kibana_dashboards/tisp_to_es.py --since 2024-01-01
  python3 monitoring/kibana_dashboards/tisp_to_es.py --dry-run
  python3 monitoring/kibana_dashboards/tisp_to_es.py --force  # re-index already-seen IOCs

Config (.env):
  MISP_ADMIN_API_KEY  — MISP API key
  MISP_DIRECT_URL     — MISP URL
  ES_URL              — Elasticsearch URL (default: http://localhost:9200)
"""

import os
import sys
import json
import logging
import argparse
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

import requests
import urllib3
from pymisp import PyMISP
from rich.console import Console
from rich.panel import Panel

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
MISP_URL      = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY  = os.getenv("MISP_ADMIN_API_KEY", "")
ES_URL        = os.getenv("ES_URL", "http://localhost:9200")

ANALYSIS_DIR  = Path(__file__).resolve().parents[2] / "analysis"
ENRICHMENT_STATE = ANALYSIS_DIR / ".enrichment_state.json"
ALERT_STATE      = ANALYSIS_DIR / ".alert_state.json"

# IOC type → broad category (used for Kibana filtering)
IOC_CATEGORY = {
    "ip-dst": "ip", "ip-src": "ip",
    "domain": "domain", "hostname": "domain",
    "url": "url",
    "md5": "hash", "sha1": "hash", "sha256": "hash",
    "email-src": "email", "email-dst": "email",
}
ALL_TYPES = set(IOC_CATEGORY)

# Scoring (mirrors correlation_engine.py)
TLP_WEIGHT   = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
LEVEL_WEIGHT = {1: 3, 2: 2, 3: 1, 4: 0}


# ── Elasticsearch helpers ─────────────────────────────────────────────────────

def es_request(method: str, path: str, body: Optional[dict] = None) -> Optional[dict]:
    """Fire a request against Elasticsearch. Returns parsed JSON or None."""
    url = f"{ES_URL.rstrip('/')}/{path.lstrip('/')}"
    try:
        r = requests.request(method, url, json=body, timeout=30)
        if r.status_code in (200, 201):
            return r.json()
        log.warning("ES %s %s → %d: %s", method, path, r.status_code, r.text[:120])
        return None
    except requests.RequestException as e:
        log.error("ES request error: %s", e)
        return None


def es_bulk(index: str, docs: list[dict]) -> int:
    """
    Bulk-index a list of docs into `index` using ES _bulk API.
    Returns count of successfully indexed documents.
    """
    if not docs:
        return 0

    lines = []
    for doc in docs:
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps(doc, default=str))
    body = "\n".join(lines) + "\n"

    url = f"{ES_URL.rstrip('/')}/_bulk"
    try:
        r = requests.post(
            url,
            data=body,
            headers={"Content-Type": "application/x-ndjson"},
            timeout=60,
        )
        if r.status_code in (200, 201):
            result = r.json()
            errors  = result.get("errors", False)
            indexed = sum(
                1 for item in result.get("items", [])
                if item.get("index", {}).get("result") in ("created", "updated")
            )
            if errors:
                failed = [
                    item["index"]["error"]["reason"]
                    for item in result.get("items", [])
                    if "error" in item.get("index", {})
                ][:3]
                log.warning("ES bulk: %d errors — e.g. %s", len(failed), failed[0] if failed else "?")
            return indexed
        log.error("ES bulk → %d: %s", r.status_code, r.text[:120])
        return 0
    except requests.RequestException as e:
        log.error("ES bulk error: %s", e)
        return 0


def ensure_ioc_mapping(index_pattern: str) -> None:
    """
    Create an index template so new tisp-iocs-* indices get the right
    field types (keyword for filtering, integer for score ranges).
    """
    template = {
        "index_patterns": [f"{index_pattern}-*"],
        "template": {
            "mappings": {
                "properties": {
                    "@timestamp":   {"type": "date"},
                    "ioc_value":    {"type": "keyword"},
                    "attr_type":    {"type": "keyword"},
                    "ioc_category": {"type": "keyword"},
                    "event_id":     {"type": "keyword"},
                    "event_info":   {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}
                    },
                    "score":        {"type": "integer"},
                    "tlp":          {"type": "keyword"},
                    "threat_level": {"type": "integer"},
                    "source_count": {"type": "integer"},
                    "vt_malicious": {"type": "integer"},
                    "vt_total":     {"type": "integer"},
                    "vt_verdict":   {"type": "keyword"},
                    "abuse_score":  {"type": "integer"},
                    "country":      {"type": "keyword"},
                    "as_owner":     {"type": "keyword"},
                    "tags":         {"type": "keyword"},
                    "platform":     {"type": "keyword"},
                }
            }
        },
        "priority": 100,
    }
    result = es_request("PUT", f"_index_template/{index_pattern}-template", template)
    if result:
        log.info("ES: index template %s-template created", index_pattern)


def ensure_enrichment_mapping() -> None:
    template = {
        "index_patterns": ["tisp-enrichment-*"],
        "template": {
            "mappings": {
                "properties": {
                    "@timestamp":   {"type": "date"},
                    "ioc_value":    {"type": "keyword"},
                    "attr_type":    {"type": "keyword"},
                    "ioc_category": {"type": "keyword"},
                    "enriched_at":  {"type": "date"},
                    "vt_malicious": {"type": "integer"},
                    "vt_total":     {"type": "integer"},
                    "vt_verdict":   {"type": "keyword"},
                    "abuse_score":  {"type": "integer"},
                    "country":      {"type": "keyword"},
                    "is_tor":       {"type": "boolean"},
                    "platform":     {"type": "keyword"},
                }
            }
        },
        "priority": 100,
    }
    es_request("PUT", "_index_template/tisp-enrichment-template", template)
    log.info("ES: index template tisp-enrichment-template created")


def ensure_alert_mapping() -> None:
    template = {
        "index_patterns": ["tisp-alerts-*"],
        "template": {
            "mappings": {
                "properties": {
                    "@timestamp":  {"type": "date"},
                    "alerted_at":  {"type": "date"},
                    "alert_id":    {"type": "keyword"},
                    "fingerprint": {"type": "keyword"},
                    "cluster_size":{"type": "integer"},
                    "peak_score":  {"type": "integer"},
                    "platform":    {"type": "keyword"},
                }
            }
        },
        "priority": 100,
    }
    es_request("PUT", "_index_template/tisp-alerts-template", template)
    log.info("ES: index template tisp-alerts-template created")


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


def fetch_misp_iocs(misp: PyMISP, since: Optional[str]) -> list[dict]:
    """Fetch all IOC attributes from MISP events with event metadata."""
    kwargs: dict = {"pythonify": True, "controller": "events", "limit": 1000}
    if since:
        kwargs["date_from"] = since

    events = misp.search(**kwargs)
    if not isinstance(events, list):
        return []

    iocs = []
    for ev in events:
        ev_id    = str(getattr(ev, "id", "") if not isinstance(ev, dict) else ev.get("id", ""))
        ev_info  = getattr(ev, "info", "") if not isinstance(ev, dict) else ev.get("info", "")
        ev_level = int(getattr(ev, "threat_level_id", 4) if not isinstance(ev, dict) else ev.get("threat_level_id", 4))
        ev_ts    = getattr(ev, "timestamp", None) if not isinstance(ev, dict) else ev.get("timestamp")
        attrs    = getattr(ev, "attributes", []) if not isinstance(ev, dict) else ev.get("Attribute", [])
        raw_tags = getattr(ev, "tags", []) if not isinstance(ev, dict) else ev.get("Tag", [])

        tlp = "white"
        ev_tags = []
        for t in raw_tags:
            name = getattr(t, "name", t.get("name", "")) if isinstance(t, dict) else getattr(t, "name", str(t))
            ev_tags.append(name)
            if "tlp:red"   in name.lower(): tlp = "red"
            elif "tlp:amber" in name.lower(): tlp = "amber"
            elif "tlp:green" in name.lower(): tlp = "green"

        # Resolve event timestamp
        if ev_ts:
            try:
                ts = datetime.fromtimestamp(int(ev_ts), tz=timezone.utc).isoformat()
            except Exception:
                ts = datetime.now(timezone.utc).isoformat()
        else:
            ts = datetime.now(timezone.utc).isoformat()

        for attr in attrs:
            a_type  = getattr(attr, "type", "") if not isinstance(attr, dict) else attr.get("type", "")
            a_value = (getattr(attr, "value", "") if not isinstance(attr, dict) else attr.get("value", "")).strip()
            a_uuid  = getattr(attr, "uuid", "") if not isinstance(attr, dict) else attr.get("uuid", "")

            if a_type not in ALL_TYPES or not a_value:
                continue

            iocs.append({
                "uuid":         a_uuid,
                "event_id":     ev_id,
                "event_info":   ev_info[:100],
                "threat_level": ev_level,
                "tlp":          tlp,
                "attr_type":    a_type,
                "value":        a_value.lower(),
                "event_ts":     ts,
                "tags":         ev_tags,
            })
    return iocs


def compute_scores(iocs: list[dict]) -> dict[str, dict]:
    """
    Aggregate and score each unique IOC value across all events.
    Returns: value → {score, source_count, avg_level, max_tlp, ...}
    """
    grouped: dict[str, dict] = defaultdict(lambda: {
        "event_ids": set(), "event_infos": set(),
        "attr_type": "", "threat_levels": [], "tlp_weights": [], "tags": set(),
    })
    for r in iocs:
        g = grouped[r["value"]]
        g["event_ids"].add(r["event_id"])
        g["event_infos"].add(r["event_info"])
        g["attr_type"]     = r["attr_type"]
        g["threat_levels"].append(r["threat_level"])
        g["tlp_weights"].append(TLP_WEIGHT.get(r["tlp"], 0))
        g["tags"].update(r.get("tags", []))

    scored = {}
    for value, g in grouped.items():
        source_count   = len(g["event_ids"])
        avg_level      = sum(g["threat_levels"]) / len(g["threat_levels"])
        max_tlp_weight = max(g["tlp_weights"])

        score = min(
            (min(source_count, 10) * 5) +
            (LEVEL_WEIGHT.get(round(avg_level), 0) * 5) +
            (max_tlp_weight * 3),
            100,
        )
        tlp_map = {3: "red", 2: "amber", 1: "green", 0: "white"}
        scored[value] = {
            "score":        score,
            "source_count": source_count,
            "attr_type":    g["attr_type"],
            "event_ids":    list(g["event_ids"]),
            "event_info":   next(iter(g["event_infos"]), ""),
            "avg_level":    round(avg_level, 1),
            "tlp":          tlp_map[max_tlp_weight],
            "tags":         list(g["tags"])[:5],
        }
    return scored


# ── State loaders ─────────────────────────────────────────────────────────────

def load_enrichment_state() -> dict:
    if ENRICHMENT_STATE.exists():
        try:
            return json.loads(ENRICHMENT_STATE.read_text()).get("enriched", {})
        except Exception:
            pass
    return {}


def load_alert_state() -> dict:
    if ALERT_STATE.exists():
        try:
            return json.loads(ALERT_STATE.read_text()).get("alerted_clusters", {})
        except Exception:
            pass
    return {}


# ── Document builders ─────────────────────────────────────────────────────────

def build_ioc_docs(
    iocs: list[dict],
    scored: dict[str, dict],
    enrichment: dict[str, dict],
) -> list[dict]:
    """
    Build one ES document per unique IOC value.
    Merges score data with any available enrichment results.
    """
    now     = datetime.now(timezone.utc).isoformat()
    seen    = set()
    docs    = []

    for ioc in iocs:
        value = ioc["value"]
        if value in seen:
            continue
        seen.add(value)

        s = scored.get(value, {})

        # Look up enrichment by attr_uuid
        enr    = enrichment.get(ioc["uuid"], {})
        vt     = enr.get("vt") or {}
        abuse  = enr.get("abuseipdb") or {}

        doc = {
            "@timestamp":   ioc.get("event_ts", now),
            "ioc_value":    value,
            "attr_type":    ioc["attr_type"],
            "ioc_category": IOC_CATEGORY.get(ioc["attr_type"], "other"),
            "event_id":     ioc["event_id"],
            "event_info":   ioc["event_info"],
            "score":        s.get("score", 0),
            "source_count": s.get("source_count", 1),
            "tlp":          ioc["tlp"],
            "threat_level": ioc["threat_level"],
            "tags":         ioc.get("tags", []),
            "platform":     "tisp",
        }

        # VirusTotal enrichment
        if vt:
            doc["vt_malicious"] = vt.get("malicious", 0)
            doc["vt_total"]     = vt.get("total", 0)
            doc["vt_verdict"]   = vt.get("verdict", "unknown")
            doc["country"]      = vt.get("country", "")
            doc["as_owner"]     = vt.get("as_owner", "")
        else:
            doc["vt_verdict"] = "not_enriched"

        # AbuseIPDB enrichment
        if abuse:
            doc["abuse_score"] = abuse.get("score", 0)
            doc["is_tor"]      = abuse.get("is_tor", False)
            if not doc.get("country"):
                doc["country"] = abuse.get("country", "")

        docs.append(doc)

    return docs


def build_enrichment_docs(enrichment: dict[str, dict]) -> list[dict]:
    """One doc per enrichment record that has actual VT or AbuseIPDB data."""
    docs = []
    for uuid, rec in enrichment.items():
        vt    = rec.get("vt") or {}
        abuse = rec.get("abuseipdb") or {}
        if not vt and not abuse:
            continue

        enriched_at = rec.get("enriched_at", datetime.now(timezone.utc).isoformat())
        doc = {
            "@timestamp":   enriched_at,
            "enriched_at":  enriched_at,
            "ioc_value":    rec.get("value", ""),
            "attr_type":    rec.get("attr_type", ""),
            "ioc_category": IOC_CATEGORY.get(rec.get("attr_type", ""), "other"),
            "platform":     "tisp",
        }
        if vt:
            doc["vt_malicious"] = vt.get("malicious", 0)
            doc["vt_total"]     = vt.get("total", 0)
            doc["vt_verdict"]   = vt.get("verdict", "unknown")
            doc["country"]      = vt.get("country", "")
        if abuse:
            doc["abuse_score"] = abuse.get("score", 0)
            doc["is_tor"]      = abuse.get("is_tor", False)
            if not doc.get("country"):
                doc["country"] = abuse.get("country", "")

        docs.append(doc)
    return docs


def build_alert_docs(alerts: dict[str, dict]) -> list[dict]:
    """One doc per alert record."""
    docs = []
    for fingerprint, rec in alerts.items():
        alerted_at = rec.get("alerted_at", datetime.now(timezone.utc).isoformat())
        docs.append({
            "@timestamp":   alerted_at,
            "alerted_at":   alerted_at,
            "alert_id":     rec.get("alert_id", ""),
            "fingerprint":  fingerprint,
            "cluster_size": rec.get("size", 0),
            "peak_score":   rec.get("peak_score", 0),
            "platform":     "tisp",
        })
    return docs


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Push TISP data from MISP + state files into Elasticsearch",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--since",    metavar="YYYY-MM-DD",
                        help="Only analyse events from this date")
    parser.add_argument("--dry-run",  action="store_true",
                        help="Show what would be indexed without writing to ES")
    args = parser.parse_args()

    # ── Verify ES connectivity ────────────────────────────────────────────────
    health = es_request("GET", "_cluster/health")
    if not health:
        log.error("Cannot reach Elasticsearch at %s — is the container running?", ES_URL)
        sys.exit(1)
    log.info("ES: cluster '%s' status=%s", health["cluster_name"], health["status"])

    # ── Ensure index templates (idempotent) ───────────────────────────────────
    if not args.dry_run:
        ensure_ioc_mapping("tisp-iocs")
        ensure_enrichment_mapping()
        ensure_alert_mapping()

    # ── Fetch MISP data ───────────────────────────────────────────────────────
    misp  = connect_misp()
    iocs  = fetch_misp_iocs(misp, args.since)
    if not iocs:
        log.warning("No IOC attributes found in MISP")
        return

    log.info("MISP: fetched %d raw IOC records", len(iocs))
    scored = compute_scores(iocs)
    log.info("Scoring: %d unique IOC values", len(scored))

    # ── Load state files ──────────────────────────────────────────────────────
    enrichment = load_enrichment_state()
    alerts     = load_alert_state()
    log.info("State: %d enrichment records, %d alert records", len(enrichment), len(alerts))

    # ── Build documents ───────────────────────────────────────────────────────
    ioc_docs   = build_ioc_docs(iocs, scored, enrichment)
    enr_docs   = build_enrichment_docs(enrichment)
    alert_docs = build_alert_docs(alerts)

    today = datetime.now(timezone.utc).strftime("%Y.%m.%d")

    con.print(Panel(
        "[bold yellow]TISP → Elasticsearch[/bold yellow]\n"
        "[dim]Indexing IOCs, enrichment results and alerts[/dim]"
    ))

    if args.dry_run:
        log.info("[DRY RUN] Would index:")
        log.info("  %d IOC docs       → tisp-iocs-%s",  len(ioc_docs),   today)
        log.info("  %d enrichment docs → tisp-enrichment-%s", len(enr_docs), today)
        log.info("  %d alert docs     → tisp-alerts-%s", len(alert_docs), today)
        return

    # ── Bulk-index ────────────────────────────────────────────────────────────
    n_iocs = es_bulk(f"tisp-iocs-{today}",        ioc_docs)
    n_enr  = es_bulk(f"tisp-enrichment-{today}",  enr_docs)
    n_alrt = es_bulk(f"tisp-alerts-{today}",      alert_docs)

    log.info("Indexed: %d IOCs | %d enrichment | %d alerts", n_iocs, n_enr, n_alrt)
    con.print(
        f"[bold green]Done.[/bold green]  "
        f"IOCs: {n_iocs}  |  Enrichment: {n_enr}  |  Alerts: {n_alrt}\n"
        f"Indices: [cyan]tisp-iocs-{today}[/cyan]  "
        f"[cyan]tisp-enrichment-{today}[/cyan]  "
        f"[cyan]tisp-alerts-{today}[/cyan]"
    )


if __name__ == "__main__":
    main()
