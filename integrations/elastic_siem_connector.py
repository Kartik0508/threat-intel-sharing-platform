#!/usr/bin/env python3
"""
Elastic SIEM Connector
======================
Pushes MISP IOCs and events into Elasticsearch SIEM indices and creates
Kibana detection rules for high-severity IOC matches.

Capabilities:
  - Indexes MISP events        → misp-events-YYYY.MM.dd
  - Indexes individual IOCs    → misp-attributes-YYYY.MM.dd
  - Creates Kibana SIEM detection rules (4 rule types)
  - Manages ILM policy (hot/warm/cold/delete lifecycle)
  - Sets up index templates with correct field mappings
  - Incremental sync via state file (only pushes new/changed events)
  - --dry-run: show what would be pushed without writing to ES
  - --force: re-index all events regardless of state
  - --rules-only: only create/update Kibana detection rules
  - --since DATE: only sync events after this date

Usage:
  python3 integrations/elastic_siem_connector.py
  python3 integrations/elastic_siem_connector.py --dry-run
  python3 integrations/elastic_siem_connector.py --since 2026-01-01
  python3 integrations/elastic_siem_connector.py --force
  python3 integrations/elastic_siem_connector.py --rules-only
  python3 integrations/elastic_siem_connector.py --event 42

Config (.env):
  MISP_ADMIN_API_KEY  — MISP API key
  MISP_DIRECT_URL     — MISP URL (http://localhost:8888)
  ES_URL              — Elasticsearch URL (default: http://localhost:9200)
  KIBANA_URL          — Kibana URL (default: http://localhost:5601)
"""

import os
import sys
import json
import time
import logging
import argparse
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
from pymisp import PyMISP
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn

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
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")
ES_URL       = os.getenv("ES_URL", "http://localhost:9200")
KIBANA_URL   = os.getenv("KIBANA_URL", "http://localhost:5601")

STATE_FILE   = Path(__file__).parent / ".elastic_siem_state.json"

# ── Index names ───────────────────────────────────────────────────────────────
TODAY            = datetime.now(timezone.utc).strftime("%Y.%m.%d")
IDX_EVENTS       = f"misp-events-{TODAY}"
IDX_ATTRIBUTES   = f"misp-attributes-{TODAY}"

IDX_EVENTS_PAT   = "misp-events-*"
IDX_ATTRS_PAT    = "misp-attributes-*"

# ── IOC type mappings ─────────────────────────────────────────────────────────
IOC_CATEGORY = {
    "ip-dst": "ip", "ip-src": "ip", "ip-dst|port": "ip", "ip-src|port": "ip",
    "domain": "domain", "hostname": "domain", "domain|ip": "domain",
    "url": "url", "uri": "url",
    "md5": "hash", "sha1": "hash", "sha256": "hash", "sha512": "hash",
    "filename|md5": "hash", "filename|sha1": "hash", "filename|sha256": "hash",
    "email-src": "email", "email-dst": "email", "email-subject": "email",
    "mutex": "mutex", "regkey": "registry", "regkey|value": "registry",
    "filename": "file", "malware-sample": "file",
    "btc": "crypto", "xmr": "crypto",
    "user-agent": "network", "snort": "network", "pattern-in-traffic": "network",
    "vulnerability": "vulnerability", "cve": "vulnerability",
    "AS": "asn",
}

TLP_COLOR = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
THREAT_SEVERITY = {1: "critical", 2: "high", 3: "medium", 4: "low"}
THREAT_RISK     = {1: 4, 2: 3, 3: 2, 4: 1}   # Kibana risk_score (1–100)

# ── ILM Policy ────────────────────────────────────────────────────────────────
ILM_POLICY = {
    "policy": {
        "phases": {
            "hot":  {"min_age": "0ms",   "actions": {"rollover": {"max_age": "30d", "max_size": "50gb"}}},
            "warm": {"min_age": "30d",   "actions": {"shrink": {"number_of_shards": 1}, "forcemerge": {"max_num_segments": 1}}},
            "cold": {"min_age": "90d",   "actions": {"freeze": {}}},
            "delete": {"min_age": "365d","actions": {"delete": {}}},
        }
    }
}

# ── Index templates ───────────────────────────────────────────────────────────
EVENT_TEMPLATE = {
    "index_patterns": ["misp-events-*"],
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.lifecycle.name": "tisp-misp-ilm",
        },
        "mappings": {
            "properties": {
                "@timestamp":        {"type": "date"},
                "event.id":          {"type": "keyword"},
                "event.uuid":        {"type": "keyword"},
                "event.info":        {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "event.date":        {"type": "date"},
                "event.threat_level":{"type": "keyword"},
                "event.tlp":         {"type": "keyword"},
                "event.org":         {"type": "keyword"},
                "event.orgc":        {"type": "keyword"},
                "event.analysis":    {"type": "keyword"},
                "event.attribute_count": {"type": "integer"},
                "event.tags":        {"type": "keyword"},
                "event.severity":    {"type": "keyword"},
                "event.risk_score":  {"type": "integer"},
                "tisp.source":       {"type": "keyword"},
                "tisp.indexed_at":   {"type": "date"},
            }
        },
    },
}

ATTRIBUTE_TEMPLATE = {
    "index_patterns": ["misp-attributes-*"],
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.lifecycle.name": "tisp-misp-ilm",
        },
        "mappings": {
            "properties": {
                "@timestamp":          {"type": "date"},
                "event.id":            {"type": "keyword"},
                "event.uuid":          {"type": "keyword"},
                "event.info":          {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "event.threat_level":  {"type": "keyword"},
                "event.severity":      {"type": "keyword"},
                "event.risk_score":    {"type": "integer"},
                "event.tlp":           {"type": "keyword"},
                "event.org":           {"type": "keyword"},
                "attribute.id":        {"type": "keyword"},
                "attribute.uuid":      {"type": "keyword"},
                "attribute.type":      {"type": "keyword"},
                "attribute.category":  {"type": "keyword"},
                "attribute.value":     {"type": "keyword"},
                "attribute.value_text":{"type": "text"},
                "attribute.ioc_type":  {"type": "keyword"},
                "attribute.to_ids":    {"type": "boolean"},
                "attribute.comment":   {"type": "text"},
                "ioc.type":            {"type": "keyword"},
                "ioc.value":           {"type": "keyword"},
                "ioc.ip":              {"type": "ip"},
                "ioc.domain":          {"type": "keyword"},
                "ioc.url":             {"type": "keyword"},
                "ioc.hash":            {"type": "keyword"},
                "ioc.email":           {"type": "keyword"},
                "tisp.source":         {"type": "keyword"},
                "tisp.indexed_at":     {"type": "date"},
            }
        },
    },
}


# ── Kibana detection rules ────────────────────────────────────────────────────
def _build_detection_rules() -> list[dict]:
    """Four Kibana SIEM detection rules matching IOC types."""
    base = {
        "enabled": True,
        "risk_score": 73,
        "severity": "high",
        "tags": ["TISP", "MISP", "Threat Intelligence"],
        "throttle": "no_actions",
        "actions": [],
        "references": [],
        "false_positives": [],
        "threat": [],
        "version": 1,
    }

    rules = [
        {
            **base,
            "name": "TISP — Known Malicious IP Connection",
            "description": "Detects network connections to/from IPs flagged in MISP as high-severity IOCs.",
            "rule_id": "tisp-malicious-ip-001",
            "type": "eql",
            "language": "eql",
            "index": ["misp-attributes-*", "logs-*", "packetbeat-*"],
            "query": (
                'network where network.direction in ("incoming", "outgoing") '
                'and (destination.ip == ioc.ip or source.ip == ioc.ip) '
                'and ioc.type == "ip" and event.risk_score >= 3'
            ),
            "risk_score": 85,
            "severity": "high",
        },
        {
            **base,
            "name": "TISP — Known Malicious Domain DNS Query",
            "description": "Detects DNS queries for domains flagged as malicious IOCs in MISP.",
            "rule_id": "tisp-malicious-domain-001",
            "type": "eql",
            "language": "eql",
            "index": ["misp-attributes-*", "logs-*", "packetbeat-*"],
            "query": (
                'dns where dns.question.name == ioc.domain '
                'and ioc.type == "domain" and event.risk_score >= 2'
            ),
            "risk_score": 73,
            "severity": "high",
        },
        {
            **base,
            "name": "TISP — File Hash Match (Known Malware)",
            "description": "Detects file creation or process execution matching hashes in MISP malware IOCs.",
            "rule_id": "tisp-malicious-hash-001",
            "type": "eql",
            "language": "eql",
            "index": ["misp-attributes-*", "logs-*", "winlogbeat-*", "filebeat-*"],
            "query": (
                '(file where file.hash.md5 == ioc.hash '
                '   or file.hash.sha1 == ioc.hash '
                '   or file.hash.sha256 == ioc.hash) '
                'and ioc.type == "hash" and event.risk_score >= 2'
            ),
            "risk_score": 90,
            "severity": "critical",
        },
        {
            **base,
            "name": "TISP — HTTP Request to Malicious URL",
            "description": "Detects HTTP/HTTPS requests to URLs flagged as malicious in MISP.",
            "rule_id": "tisp-malicious-url-001",
            "type": "eql",
            "language": "eql",
            "index": ["misp-attributes-*", "logs-*", "packetbeat-*"],
            "query": (
                'network where url.full == ioc.url '
                'and ioc.type == "url" and event.risk_score >= 2'
            ),
            "risk_score": 73,
            "severity": "high",
        },
    ]
    return rules


# ── Elasticsearch client ──────────────────────────────────────────────────────
class ESClient:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})

    def get(self, path: str) -> requests.Response:
        return self.session.get(f"{self.url}/{path.lstrip('/')}", timeout=30)

    def put(self, path: str, body: dict) -> requests.Response:
        return self.session.put(f"{self.url}/{path.lstrip('/')}", json=body, timeout=30)

    def post(self, path: str, body: dict) -> requests.Response:
        return self.session.post(f"{self.url}/{path.lstrip('/')}", json=body, timeout=30)

    def head(self, path: str) -> requests.Response:
        return self.session.head(f"{self.url}/{path.lstrip('/')}", timeout=10)

    def ping(self) -> bool:
        try:
            r = self.get("/")
            return r.status_code == 200
        except Exception:
            return False

    def bulk(self, lines: list[str]) -> dict:
        body = "\n".join(lines) + "\n"
        r = self.session.post(
            f"{self.url}/_bulk",
            data=body,
            headers={"Content-Type": "application/x-ndjson"},
            timeout=60,
        )
        r.raise_for_status()
        return r.json()

    def ensure_ilm_policy(self) -> None:
        r = self.get("/_ilm/policy/tisp-misp-ilm")
        if r.status_code == 404:
            resp = self.put("/_ilm/policy/tisp-misp-ilm", ILM_POLICY)
            if resp.ok:
                log.info("ILM policy created: tisp-misp-ilm")
            else:
                log.warning("ILM policy creation failed: %s", resp.text[:200])
        else:
            log.debug("ILM policy already exists.")

    def ensure_index_template(self, name: str, body: dict) -> None:
        r = self.head(f"/_index_template/{name}")
        if r.status_code == 404:
            resp = self.put(f"/_index_template/{name}", body)
            if resp.ok:
                log.info("Index template created: %s", name)
            else:
                log.warning("Template %s creation failed: %s", name, resp.text[:200])
        else:
            log.debug("Index template %s already exists.", name)

    def setup(self) -> None:
        self.ensure_ilm_policy()
        self.ensure_index_template("tisp-misp-events", EVENT_TEMPLATE)
        self.ensure_index_template("tisp-misp-attributes", ATTRIBUTE_TEMPLATE)


# ── Kibana client ─────────────────────────────────────────────────────────────
class KibanaClient:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "kbn-xsrf": "true",
        })

    def ping(self) -> bool:
        try:
            r = self.session.get(f"{self.url}/api/status", timeout=10)
            return r.status_code == 200
        except Exception:
            return False

    def upsert_detection_rule(self, rule: dict) -> tuple[bool, str]:
        """Create or update a detection rule by rule_id."""
        rule_id = rule["rule_id"]
        # Check if exists
        r = self.session.get(
            f"{self.url}/api/detection_engine/rules",
            params={"rule_id": rule_id},
            timeout=15,
        )
        if r.status_code == 200:
            # Update existing
            resp = self.session.put(
                f"{self.url}/api/detection_engine/rules",
                json=rule,
                timeout=15,
            )
            action = "updated"
        else:
            # Create new
            resp = self.session.post(
                f"{self.url}/api/detection_engine/rules",
                json=rule,
                timeout=15,
            )
            action = "created"

        if resp.ok:
            return True, action
        return False, resp.text[:200]


# ── Document builders ─────────────────────────────────────────────────────────
def _tlp_from_tags(tags: list[str]) -> str:
    for tag in tags:
        t = tag.lower()
        if "tlp:red" in t:   return "red"
        if "tlp:amber" in t: return "amber"
        if "tlp:green" in t: return "green"
    return "white"


def _threat_level_label(level_id) -> str:
    try:
        return {1: "high", 2: "medium", 3: "low", 4: "undefined"}.get(int(level_id), "undefined")
    except (TypeError, ValueError):
        return "undefined"


def build_event_doc(event: dict, indexed_at: str) -> dict:
    tags = [t.get("name", "") for t in event.get("Tag", [])]
    tl   = int(event.get("threat_level_id", 4))
    return {
        "@timestamp":        event.get("timestamp")
                                and datetime.fromtimestamp(int(event["timestamp"]), tz=timezone.utc).isoformat()
                                or indexed_at,
        "event.id":          str(event.get("id", "")),
        "event.uuid":        event.get("uuid", ""),
        "event.info":        event.get("info", ""),
        "event.date":        event.get("date", ""),
        "event.threat_level":_threat_level_label(tl),
        "event.tlp":         _tlp_from_tags(tags),
        "event.org":         event.get("Org", {}).get("name", ""),
        "event.orgc":        event.get("Orgc", {}).get("name", ""),
        "event.analysis":    {0: "initial", 1: "ongoing", 2: "complete"}.get(
                                 int(event.get("analysis", 0)), "initial"),
        "event.attribute_count": int(event.get("attribute_count", 0)),
        "event.tags":        tags,
        "event.severity":    THREAT_SEVERITY.get(tl, "low"),
        "event.risk_score":  THREAT_RISK.get(tl, 1),
        "tisp.source":       "misp",
        "tisp.indexed_at":   indexed_at,
    }


def build_attribute_docs(event: dict, indexed_at: str) -> list[dict]:
    tags    = [t.get("name", "") for t in event.get("Tag", [])]
    tl      = int(event.get("threat_level_id", 4))
    ev_base = {
        "event.id":          str(event.get("id", "")),
        "event.uuid":        event.get("uuid", ""),
        "event.info":        event.get("info", ""),
        "event.threat_level":_threat_level_label(tl),
        "event.severity":    THREAT_SEVERITY.get(tl, "low"),
        "event.risk_score":  THREAT_RISK.get(tl, 1),
        "event.tlp":         _tlp_from_tags(tags),
        "event.org":         event.get("Org", {}).get("name", ""),
    }

    docs = []
    for attr in event.get("Attribute", []):
        atype = attr.get("type", "")
        aval  = attr.get("value", "")
        ioc_t = IOC_CATEGORY.get(atype, "other")

        # Resolve compound types (filename|md5 → use second part as value)
        ioc_val = aval
        if "|" in atype and "|" in aval:
            parts = aval.split("|", 1)
            ioc_val = parts[1]  # e.g. the hash half

        doc = {
            "@timestamp": attr.get("timestamp")
                            and datetime.fromtimestamp(int(attr["timestamp"]), tz=timezone.utc).isoformat()
                            or indexed_at,
            **ev_base,
            "attribute.id":         str(attr.get("id", "")),
            "attribute.uuid":       attr.get("uuid", ""),
            "attribute.type":       atype,
            "attribute.category":   attr.get("category", ""),
            "attribute.value":      aval,
            "attribute.value_text": aval,
            "attribute.ioc_type":   ioc_t,
            "attribute.to_ids":     bool(attr.get("to_ids", False)),
            "attribute.comment":    attr.get("comment", ""),
            "ioc.type":             ioc_t,
            "ioc.value":            ioc_val,
            "tisp.source":          "misp",
            "tisp.indexed_at":      indexed_at,
        }

        # Populate typed ioc fields for EQL rules
        if ioc_t == "ip":
            # Strip port if present (e.g. "1.2.3.4|80")
            ip_val = ioc_val.split("|")[0] if "|" in ioc_val else ioc_val
            doc["ioc.ip"] = ip_val
        elif ioc_t == "domain":
            doc["ioc.domain"] = ioc_val
        elif ioc_t == "url":
            doc["ioc.url"] = ioc_val
        elif ioc_t == "hash":
            doc["ioc.hash"] = ioc_val
        elif ioc_t == "email":
            doc["ioc.email"] = ioc_val

        docs.append(doc)

    return docs


# ── Bulk indexing ─────────────────────────────────────────────────────────────
def _bulk_index(es: ESClient, index: str, docs: list[dict], dry_run: bool) -> tuple[int, int]:
    """Submit docs via bulk API. Returns (ok_count, error_count)."""
    if not docs:
        return 0, 0
    if dry_run:
        return len(docs), 0

    lines = []
    for doc in docs:
        doc_id = hashlib.md5(
            (doc.get("event.uuid", "") + doc.get("attribute.uuid", "") + doc.get("@timestamp", "")).encode()
        ).hexdigest()
        lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}))
        lines.append(json.dumps(doc))

    try:
        result = es.bulk(lines)
    except Exception as exc:
        log.error("Bulk request failed: %s", exc)
        return 0, len(docs)

    ok = sum(1 for item in result.get("items", []) if not item.get("index", {}).get("error"))
    err = len(result.get("items", [])) - ok
    return ok, err


# ── State management ──────────────────────────────────────────────────────────
def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            return {}
    return {}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ── MISP fetch ────────────────────────────────────────────────────────────────
def fetch_misp_events(misp: PyMISP, since: Optional[str], event_id: Optional[int]) -> list[dict]:
    kwargs: dict = {"pythonify": False, "with_attachments": False}
    if event_id:
        kwargs["eventid"] = event_id
    elif since:
        kwargs["date_from"] = since

    raw = misp.search(controller="events", **kwargs)
    if isinstance(raw, dict) and "errors" in raw:
        log.error("MISP search error: %s", raw["errors"])
        return []
    if isinstance(raw, list):
        return [e.get("Event", e) if isinstance(e, dict) else e for e in raw]
    return []


# ── Main sync logic ───────────────────────────────────────────────────────────
def run_sync(
    misp: PyMISP,
    es: ESClient,
    since: Optional[str],
    event_id: Optional[int],
    dry_run: bool,
    force: bool,
    verbose: bool,
) -> dict:
    state = load_state()
    indexed_events = state.get("indexed_events", {})
    indexed_at     = datetime.now(timezone.utc).isoformat()

    log.info("Fetching MISP events…")
    events = fetch_misp_events(misp, since, event_id)
    if not events:
        log.info("No events to process.")
        return {"events_processed": 0, "event_docs": 0, "attr_docs": 0, "errors": 0}

    log.info("Fetched %d MISP event(s).", len(events))

    # Filter already-indexed (unless --force)
    if not force and not event_id:
        pending = []
        for ev in events:
            eid   = str(ev.get("id", ""))
            etag  = ev.get("timestamp", "")
            if indexed_events.get(eid) != etag:
                pending.append(ev)
        log.info("%d new/changed event(s) to index (skipping %d already synced).",
                 len(pending), len(events) - len(pending))
    else:
        pending = events

    if not pending:
        return {"events_processed": 0, "event_docs": 0, "attr_docs": 0, "errors": 0}

    total_ev_ok  = total_ev_err  = 0
    total_att_ok = total_att_err = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=con,
        transient=True,
    ) as prog:
        task = prog.add_task("Indexing events…", total=len(pending))

        for ev in pending:
            eid = str(ev.get("id", ""))

            # Event-level doc
            ev_doc   = build_event_doc(ev, indexed_at)
            ok, err  = _bulk_index(es, IDX_EVENTS, [ev_doc], dry_run)
            total_ev_ok  += ok
            total_ev_err += err

            # Attribute docs
            attr_docs       = build_attribute_docs(ev, indexed_at)
            ok, err         = _bulk_index(es, IDX_ATTRIBUTES, attr_docs, dry_run)
            total_att_ok   += ok
            total_att_err  += err

            if verbose:
                log.info("  Event #%s — %d attrs → ES (%s)",
                         eid, len(attr_docs), "dry-run" if dry_run else "indexed")

            if not dry_run:
                indexed_events[eid] = ev.get("timestamp", "")

            prog.advance(task)

    if not dry_run:
        state["indexed_events"] = indexed_events
        state["last_sync"] = indexed_at
        save_state(state)

    return {
        "events_processed": len(pending),
        "event_docs":  total_ev_ok,
        "attr_docs":   total_att_ok,
        "errors":      total_ev_err + total_att_err,
    }


# ── Detection rule management ─────────────────────────────────────────────────
def run_rules(kibana: KibanaClient, dry_run: bool) -> dict:
    rules   = _build_detection_rules()
    results = {"created": 0, "updated": 0, "failed": 0}

    if dry_run:
        log.info("[DRY-RUN] Would upsert %d Kibana detection rules.", len(rules))
        for r in rules:
            log.info("  [dry-run] rule: %s (%s)", r["name"], r["rule_id"])
        return {"created": len(rules), "updated": 0, "failed": 0}

    if not kibana.ping():
        log.warning("Kibana unreachable at %s — skipping detection rules.", kibana.url)
        return results

    for rule in rules:
        ok, action = kibana.upsert_detection_rule(rule)
        if ok:
            log.info("  Rule %-8s: %s", action, rule["name"])
            results[action] += 1
        else:
            log.warning("  Rule FAILED (%s): %s", rule["name"], action)
            results["failed"] += 1

    return results


# ── CLI ───────────────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Push MISP IOCs into Elasticsearch SIEM and create Kibana detection rules."
    )
    p.add_argument("--since",      metavar="DATE", help="Only sync events on/after YYYY-MM-DD")
    p.add_argument("--event",      metavar="ID",   type=int, help="Sync a single MISP event by ID")
    p.add_argument("--dry-run",    action="store_true", help="Show what would be pushed, don't write")
    p.add_argument("--force",      action="store_true", help="Re-index all events ignoring state")
    p.add_argument("--rules-only", action="store_true", help="Only create/update Kibana detection rules")
    p.add_argument("--no-rules",   action="store_true", help="Skip Kibana detection rule management")
    p.add_argument("--verbose",    action="store_true", help="Per-event logging")
    return p.parse_args()


def main() -> None:
    args  = parse_args()
    label = "[DRY-RUN] " if args.dry_run else ""

    # ── Connect MISP ──────────────────────────────────────────────────────────
    if not args.rules_only:
        try:
            misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False)
            me   = misp.get_user()
            uname = me.get("User", me).get("email", "?") if isinstance(me, dict) else "?"
            log.info("MISP connected as %s", uname)
        except Exception as exc:
            log.error("Cannot connect to MISP: %s", exc)
            sys.exit(1)

    # ── Connect Elasticsearch ─────────────────────────────────────────────────
    if not args.rules_only:
        es = ESClient(ES_URL)
        if not es.ping():
            log.error("Elasticsearch unreachable at %s", ES_URL)
            sys.exit(1)
        log.info("Elasticsearch connected: %s", ES_URL)

        if not args.dry_run:
            es.setup()
            log.info("ILM policy + index templates ensured.")

    # ── Connect Kibana ────────────────────────────────────────────────────────
    kibana = KibanaClient(KIBANA_URL)

    # ── Rules only mode ───────────────────────────────────────────────────────
    if args.rules_only:
        rule_stats = run_rules(kibana, args.dry_run)
        con.print(Panel(
            f"Rules created:  {rule_stats['created']}\n"
            f"Rules updated:  {rule_stats['updated']}\n"
            f"Rules failed:   {rule_stats['failed']}",
            title=f"{label}Kibana Detection Rules",
            border_style="blue",
        ))
        return

    # ── Sync IOCs → Elasticsearch ─────────────────────────────────────────────
    sync_stats = run_sync(
        misp, es,
        since=args.since,
        event_id=args.event,
        dry_run=args.dry_run,
        force=args.force,
        verbose=args.verbose,
    )

    # ── Create Kibana detection rules ─────────────────────────────────────────
    rule_stats: dict = {"created": 0, "updated": 0, "failed": 0}
    if not args.no_rules:
        rule_stats = run_rules(kibana, args.dry_run)

    # ── Summary ───────────────────────────────────────────────────────────────
    tbl = Table(title=f"{label}Elastic SIEM Connector — Index Summary", show_lines=False)
    tbl.add_column("Index",    style="cyan",  no_wrap=True)
    tbl.add_column("Docs",     justify="right")
    tbl.add_column("Status")

    status_ev  = "[green]OK[/green]"  if sync_stats["errors"] == 0 else "[red]ERRORS[/red]"
    status_att = "[green]OK[/green]"  if sync_stats["errors"] == 0 else "[red]ERRORS[/red]"

    tbl.add_row(IDX_EVENTS,     str(sync_stats["event_docs"]),  status_ev)
    tbl.add_row(IDX_ATTRIBUTES, str(sync_stats["attr_docs"]),   status_att)
    con.print(tbl)

    con.print(Panel(
        f"Events processed:   {sync_stats['events_processed']}\n"
        f"Event docs indexed: {sync_stats['event_docs']}\n"
        f"Attr docs indexed:  {sync_stats['attr_docs']}\n"
        f"Index errors:       {sync_stats['errors']}\n"
        f"Rules created:      {rule_stats['created']}\n"
        f"Rules updated:      {rule_stats['updated']}\n"
        f"Rules failed:       {rule_stats['failed']}",
        title=f"{label}Elastic SIEM Connector Summary",
        border_style="green" if sync_stats["errors"] == 0 else "red",
    ))

    if sync_stats["errors"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
