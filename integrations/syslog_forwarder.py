#!/usr/bin/env python3
"""
Syslog / Splunk / QRadar Forwarder
====================================
Forwards MISP threat intelligence events to external SIEM platforms via:

  1. Splunk HEC  — HTTP Event Collector (structured JSON, real-time)
  2. Syslog/UDP  — RFC 5424 syslog datagrams (QRadar, any syslog receiver)
  3. Syslog/TCP  — RFC 5424 over TCP with optional TLS (QRadar, Graylog, etc.)

What is forwarded per MISP event:
  - One summary event doc (event-level metadata + IOC count)
  - One doc per individual IOC attribute (value, type, TLP, severity)
  - STIX bundle reference (if available in stix_output/)

Usage:
  python3 integrations/syslog_forwarder.py --target splunk
  python3 integrations/syslog_forwarder.py --target syslog-udp
  python3 integrations/syslog_forwarder.py --target syslog-tcp
  python3 integrations/syslog_forwarder.py --target splunk --dry-run
  python3 integrations/syslog_forwarder.py --target splunk --since 2026-01-01
  python3 integrations/syslog_forwarder.py --target splunk --event 42
  python3 integrations/syslog_forwarder.py --target splunk --force
  python3 integrations/syslog_forwarder.py --target all

Config (.env):
  MISP_ADMIN_API_KEY      — MISP API key
  MISP_DIRECT_URL         — MISP base URL

  # Splunk HEC
  SPLUNK_HEC_URL          — e.g. https://splunk.tisp.local:8088
  SPLUNK_HEC_TOKEN        — Splunk HEC token
  SPLUNK_HEC_INDEX        — Splunk index (default: tisp_iocs)
  SPLUNK_HEC_SOURCETYPE   — sourcetype (default: misp:ioc)

  # Syslog (UDP or TCP)
  SYSLOG_HOST             — syslog receiver hostname/IP
  SYSLOG_PORT             — port (default UDP:514, TCP:601)
  SYSLOG_TLS              — "true" to enable TLS on TCP
  SYSLOG_APP_NAME         — syslog APP-NAME field (default: tisp)
  SYSLOG_FACILITY         — syslog facility number (default: 16 = local0)
"""

import os
import sys
import re
import ssl
import json
import socket
import logging
import argparse
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from collections import defaultdict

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

SPLUNK_HEC_URL        = os.getenv("SPLUNK_HEC_URL", "https://splunk.tisp.local:8088")
SPLUNK_HEC_TOKEN      = os.getenv("SPLUNK_HEC_TOKEN", "")
SPLUNK_HEC_INDEX      = os.getenv("SPLUNK_HEC_INDEX", "tisp_iocs")
SPLUNK_HEC_SOURCETYPE = os.getenv("SPLUNK_HEC_SOURCETYPE", "misp:ioc")

SYSLOG_HOST     = os.getenv("SYSLOG_HOST", "localhost")
SYSLOG_PORT_UDP = int(os.getenv("SYSLOG_PORT", "514"))
SYSLOG_PORT_TCP = int(os.getenv("SYSLOG_PORT", "601"))
SYSLOG_TLS      = os.getenv("SYSLOG_TLS", "false").lower() == "true"
SYSLOG_APP_NAME = os.getenv("SYSLOG_APP_NAME", "tisp")
SYSLOG_FACILITY = int(os.getenv("SYSLOG_FACILITY", "16"))   # local0

STATE_FILE = Path(__file__).parent / ".syslog_forwarder_state.json"

# ── Severity / TLP helpers ────────────────────────────────────────────────────
TLP_RANK     = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
THREAT_LABEL = {1: "high", 2: "medium", 3: "low", 4: "undefined"}
# RFC 5424 severity: 0=Emergency … 7=Debug
THREAT_SYSLOG_SEV = {1: 2, 2: 3, 3: 4, 4: 6}   # 1→Critical, 2→Error, 3→Warning, 4→Info


def _tlp_from_tags(tags: list[str]) -> str:
    for t in tags:
        tl = t.lower()
        if "tlp:red"   in tl: return "red"
        if "tlp:amber" in tl: return "amber"
        if "tlp:green" in tl: return "green"
    return "white"


def _threat_level(event: dict) -> int:
    try:
        return int(event.get("threat_level_id", 4))
    except (TypeError, ValueError):
        return 4


# ── Document builder ──────────────────────────────────────────────────────────
def build_event_payload(event: dict) -> dict:
    tags = [t.get("name", "") for t in event.get("Tag", [])]
    tl   = _threat_level(event)
    ts   = int(event.get("timestamp", 0))
    return {
        "tisp_type":       "misp_event",
        "event_id":        str(event.get("id", "")),
        "event_uuid":      event.get("uuid", ""),
        "event_info":      event.get("info", ""),
        "event_date":      event.get("date", ""),
        "event_timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else "",
        "threat_level":    THREAT_LABEL.get(tl, "undefined"),
        "tlp":             _tlp_from_tags(tags),
        "org":             event.get("Org", {}).get("name", ""),
        "orgc":            event.get("Orgc", {}).get("name", ""),
        "analysis":        {0: "initial", 1: "ongoing", 2: "complete"}.get(
                               int(event.get("analysis", 0)), "initial"),
        "attribute_count": int(event.get("attribute_count", 0)),
        "tags":            tags,
        "source":          "misp",
        "platform":        "tisp",
    }


def build_attribute_payloads(event: dict) -> list[dict]:
    tags = [t.get("name", "") for t in event.get("Tag", [])]
    tl   = _threat_level(event)
    ev_base = {
        "tisp_type":    "misp_ioc",
        "event_id":     str(event.get("id", "")),
        "event_uuid":   event.get("uuid", ""),
        "event_info":   event.get("info", ""),
        "threat_level": THREAT_LABEL.get(tl, "undefined"),
        "tlp":          _tlp_from_tags(tags),
        "org":          event.get("Org", {}).get("name", ""),
        "source":       "misp",
        "platform":     "tisp",
    }
    docs = []
    for attr in event.get("Attribute", []):
        ts = int(attr.get("timestamp", 0))
        doc = {
            **ev_base,
            "attr_id":        str(attr.get("id", "")),
            "attr_uuid":      attr.get("uuid", ""),
            "attr_type":      attr.get("type", ""),
            "attr_category":  attr.get("category", ""),
            "attr_value":     attr.get("value", ""),
            "attr_to_ids":    bool(attr.get("to_ids", False)),
            "attr_comment":   attr.get("comment", ""),
            "attr_timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else "",
        }
        docs.append(doc)
    return docs


# ── Splunk HEC forwarder ──────────────────────────────────────────────────────
class SplunkHECForwarder:
    """Forward events to Splunk via HTTP Event Collector."""

    def __init__(self):
        self.url   = SPLUNK_HEC_URL.rstrip("/")
        self.token = SPLUNK_HEC_TOKEN
        self.index = SPLUNK_HEC_INDEX
        self.stype = SPLUNK_HEC_SOURCETYPE
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Splunk {self.token}",
            "Content-Type":  "application/json",
        })
        self.session.verify = False

    def ping(self) -> bool:
        try:
            r = self.session.get(f"{self.url}/services/collector/health", timeout=5)
            return r.status_code in (200, 400)   # 400 = missing token but server up
        except Exception:
            return False

    def _wrap(self, payload: dict, ts: Optional[float] = None) -> dict:
        wrapper = {
            "index":      self.index,
            "sourcetype": self.stype,
            "source":     "tisp:misp",
            "event":      payload,
        }
        if ts:
            wrapper["time"] = ts
        return wrapper

    def send_batch(self, payloads: list[dict], dry_run: bool) -> tuple[int, int]:
        if dry_run:
            return len(payloads), 0
        if not payloads:
            return 0, 0

        # Splunk HEC batch: newline-delimited JSON wrappers
        body = "\n".join(json.dumps(self._wrap(p)) for p in payloads)
        try:
            r = self.session.post(
                f"{self.url}/services/collector/event",
                data=body,
                timeout=30,
            )
            if r.ok:
                return len(payloads), 0
            log.warning("Splunk HEC error %s: %s", r.status_code, r.text[:200])
            return 0, len(payloads)
        except Exception as exc:
            log.error("Splunk HEC send failed: %s", exc)
            return 0, len(payloads)


# ── Syslog forwarder ──────────────────────────────────────────────────────────
class SyslogForwarder:
    """Forward events as RFC 5424 syslog messages over UDP or TCP (+TLS)."""

    def __init__(self, proto: str):
        self.proto    = proto            # "udp" or "tcp"
        self.host     = SYSLOG_HOST
        self.port     = SYSLOG_PORT_UDP if proto == "udp" else SYSLOG_PORT_TCP
        self.app_name = SYSLOG_APP_NAME
        self.facility = SYSLOG_FACILITY
        self._sock: Optional[socket.socket] = None

    def _connect_tcp(self) -> None:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(10)
        if SYSLOG_TLS and self.proto == "tcp":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            self._sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            self._sock = raw
        self._sock.connect((self.host, self.port))

    def _build_rfc5424(self, payload: dict, severity: int) -> bytes:
        """Build RFC 5424 syslog message with JSON structured data."""
        pri       = self.facility * 8 + severity
        ts        = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        hostname  = socket.gethostname()
        msg_id    = payload.get("tisp_type", "TISP")[:32]
        proc_id   = str(os.getpid())

        # Structured data (SD-element)
        ev_id  = payload.get("event_id", "-")
        tlp    = payload.get("tlp", "-")
        threat = payload.get("threat_level", "-")
        sd     = (f'[tisp@50000 event_id="{ev_id}" tlp="{tlp}" '
                  f'threat_level="{threat}"]')

        # MSG: compact JSON
        msg_json = json.dumps(payload, separators=(",", ":"))

        header = (f"<{pri}>1 {ts} {hostname} {self.app_name} "
                  f"{proc_id} {msg_id} {sd} BOM{msg_json}")
        return header.encode("utf-8", errors="replace")

    def send_batch(self, payloads: list[dict], severity_map: dict,
                   dry_run: bool) -> tuple[int, int]:
        if dry_run:
            return len(payloads), 0
        if not payloads:
            return 0, 0

        ok_count = err_count = 0

        try:
            if self.proto == "udp":
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(5)
                for p in payloads:
                    sev  = severity_map.get(p.get("event_id", ""), 6)
                    data = self._build_rfc5424(p, sev)
                    # UDP max safe payload ~64KB; truncate if needed
                    if len(data) > 65000:
                        data = data[:65000]
                    try:
                        sock.sendto(data, (self.host, self.port))
                        ok_count += 1
                    except Exception as exc:
                        log.warning("UDP send error: %s", exc)
                        err_count += 1
                sock.close()

            else:  # tcp
                self._connect_tcp()
                for p in payloads:
                    sev  = severity_map.get(p.get("event_id", ""), 6)
                    data = self._build_rfc5424(p, sev)
                    # RFC 6587 octet-counting framing
                    framed = f"{len(data)} ".encode() + data
                    try:
                        self._sock.sendall(framed)
                        ok_count += 1
                    except Exception as exc:
                        log.warning("TCP send error: %s", exc)
                        err_count += 1
                self._sock.close()

        except Exception as exc:
            log.error("Syslog connect/send failed: %s", exc)
            return 0, len(payloads)

        return ok_count, err_count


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


# ── Core forward logic ────────────────────────────────────────────────────────
def run_forward(
    misp: PyMISP,
    targets: list[str],
    since: Optional[str],
    event_id: Optional[int],
    dry_run: bool,
    force: bool,
    verbose: bool,
    tlp_min: str,
) -> dict:
    state           = load_state()
    forwarded_map   = state.get("forwarded_events", {})
    forwarded_at    = datetime.now(timezone.utc).isoformat()
    min_tlp_rank    = TLP_RANK.get(tlp_min.lower(), 0)

    log.info("Fetching MISP events…")
    events = fetch_misp_events(misp, since, event_id)
    if not events:
        log.info("No events found.")
        return {"events": 0, "event_docs": 0, "attr_docs": 0, "errors": 0}

    log.info("Fetched %d event(s).", len(events))

    # TLP filter
    events = [
        e for e in events
        if TLP_RANK.get(_tlp_from_tags([t.get("name","") for t in e.get("Tag",[])]), 0) >= min_tlp_rank
    ]
    log.info("%d event(s) pass TLP filter (%s+).", len(events), tlp_min)

    # Already-forwarded filter
    if not force and not event_id:
        pending = [e for e in events
                   if str(e.get("id","")) not in forwarded_map or
                      forwarded_map[str(e.get("id",""))] != e.get("timestamp","")]
        log.info("%d new/changed event(s) to forward (skipping %d).",
                 len(pending), len(events) - len(pending))
    else:
        pending = events

    if not pending:
        return {"events": 0, "event_docs": 0, "attr_docs": 0, "errors": 0}

    # Build forwarders
    forwarders = {}
    if "splunk" in targets or "all" in targets:
        forwarders["splunk"] = SplunkHECForwarder()
    if "syslog-udp" in targets or "all" in targets:
        forwarders["syslog-udp"] = SyslogForwarder("udp")
    if "syslog-tcp" in targets or "all" in targets:
        forwarders["syslog-tcp"] = SyslogForwarder("tcp")

    stats: dict = defaultdict(int)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=con,
        transient=True,
    ) as prog:
        task = prog.add_task("Forwarding events…", total=len(pending))

        for event in pending:
            eid      = str(event.get("id", ""))
            tl       = _threat_level(event)
            sev      = THREAT_SYSLOG_SEV.get(tl, 6)
            sev_map  = {eid: sev}

            ev_payload   = build_event_payload(event)
            attr_payloads = build_attribute_payloads(event)
            all_payloads  = [ev_payload] + attr_payloads

            for name, fwd in forwarders.items():
                if isinstance(fwd, SplunkHECForwarder):
                    ok, err = fwd.send_batch(all_payloads, dry_run)
                else:
                    ok, err = fwd.send_batch(all_payloads, sev_map, dry_run)
                stats[f"{name}_ok"]  += ok
                stats[f"{name}_err"] += err

            stats["event_docs"] += 1
            stats["attr_docs"]  += len(attr_payloads)
            stats["errors"]     += sum(
                stats[f"{n}_err"] for n in forwarders
            )

            if verbose:
                log.info("  Event #%s — %d payloads → %s (%s)",
                         eid, len(all_payloads),
                         ", ".join(forwarders.keys()),
                         "dry-run" if dry_run else "sent")

            if not dry_run:
                forwarded_map[eid] = event.get("timestamp", "")

            prog.advance(task)

    if not dry_run:
        state["forwarded_events"] = forwarded_map
        state["last_forward"]     = forwarded_at
        save_state(state)

    return {
        "events":     len(pending),
        "event_docs": stats["event_docs"],
        "attr_docs":  stats["attr_docs"],
        "errors":     stats["errors"],
        **{k: v for k, v in stats.items()
           if k.endswith("_ok") or k.endswith("_err")},
    }


# ── CLI ───────────────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Forward MISP IOCs to Splunk (HEC), QRadar, or any syslog receiver."
    )
    p.add_argument(
        "--target", metavar="TARGET", default="splunk",
        choices=["splunk", "syslog-udp", "syslog-tcp", "all"],
        help="Destination: splunk | syslog-udp | syslog-tcp | all (default: splunk)",
    )
    p.add_argument("--since",   metavar="DATE", help="Only forward events on/after YYYY-MM-DD")
    p.add_argument("--event",   metavar="ID",   type=int, help="Forward a single MISP event by ID")
    p.add_argument("--tlp-min", metavar="LEVEL", default="white",
                   choices=["white", "green", "amber", "red"],
                   help="Minimum TLP to include (default: white = all)")
    p.add_argument("--force",   action="store_true", help="Re-forward all events ignoring state")
    p.add_argument("--dry-run", action="store_true", help="Show what would be sent without sending")
    p.add_argument("--verbose", action="store_true", help="Per-event logging")
    return p.parse_args()


def main() -> None:
    args  = parse_args()
    label = "[DRY-RUN] " if args.dry_run else ""

    # ── Connect MISP ──────────────────────────────────────────────────────────
    try:
        misp  = PyMISP(MISP_URL, MISP_API_KEY, ssl=False)
        me    = misp.get_user()
        uname = me.get("User", me).get("email", "?") if isinstance(me, dict) else "?"
        log.info("MISP connected as %s", uname)
    except Exception as exc:
        log.error("Cannot connect to MISP: %s", exc)
        sys.exit(1)

    targets = ["splunk", "syslog-udp", "syslog-tcp"] if args.target == "all" else [args.target]

    # ── Connectivity check (non-dry-run) ──────────────────────────────────────
    if not args.dry_run:
        if "splunk" in targets:
            fwd = SplunkHECForwarder()
            if not fwd.ping():
                log.warning("Splunk HEC unreachable at %s — will attempt anyway.", SPLUNK_HEC_URL)
            else:
                log.info("Splunk HEC reachable: %s", SPLUNK_HEC_URL)

    # ── Forward ───────────────────────────────────────────────────────────────
    result = run_forward(
        misp,
        targets=targets,
        since=args.since,
        event_id=args.event,
        dry_run=args.dry_run,
        force=args.force,
        verbose=args.verbose,
        tlp_min=args.tlp_min,
    )

    # ── Summary table ─────────────────────────────────────────────────────────
    tbl = Table(title=f"{label}Syslog Forwarder — Per-Target Results", show_lines=False)
    tbl.add_column("Target",     style="cyan")
    tbl.add_column("Sent",       justify="right")
    tbl.add_column("Errors",     justify="right")
    tbl.add_column("Status")

    for tgt in targets:
        ok  = result.get(f"{tgt}_ok",  0)
        err = result.get(f"{tgt}_err", 0)
        status = "[green]OK[/green]" if err == 0 else "[red]ERRORS[/red]"
        tbl.add_row(tgt, str(ok), str(err), status)

    con.print(tbl)

    con.print(Panel(
        f"Events forwarded:    {result['events']}\n"
        f"Event-level docs:    {result['event_docs']}\n"
        f"Attribute docs:      {result['attr_docs']}\n"
        f"Total payloads sent: {result['event_docs'] + result['attr_docs']}\n"
        f"Total errors:        {result['errors']}",
        title=f"{label}Syslog / Splunk Forwarder Summary",
        border_style="green" if result["errors"] == 0 else "red",
    ))

    if result["errors"] > 0 and not args.dry_run:
        sys.exit(1)


if __name__ == "__main__":
    main()
