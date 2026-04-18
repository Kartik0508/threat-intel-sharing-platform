#!/usr/bin/env python3
"""
Suricata Rule Exporter
======================
Converts MISP IOCs into Suricata IDS alert rules and optionally triggers
a live Suricata rule reload via its Unix socket or HTTP management API.

Rule types generated:
  - IP indicators (ip-src, ip-dst)  → alert ip rule (any direction)
  - Domain indicators               → alert dns rule (dns.query content match)
  - URL indicators                  → alert http rule (http.uri content match)
  - Hash indicators (md5/sha1/sha256)→ filedata hash rule comment (informational)
  - User-agent indicators           → alert http rule (http.user_agent)
  - Port + IP combos                → alert tcp/udp rule with destination port

Output:
  - Default: integrations/suricata_output/tisp-iocs.rules
  - Configurable via --output or SURICATA_RULES_PATH env var

Usage:
  python3 integrations/suricata_rule_exporter.py
  python3 integrations/suricata_rule_exporter.py --dry-run
  python3 integrations/suricata_rule_exporter.py --output /etc/suricata/rules/tisp-iocs.rules
  python3 integrations/suricata_rule_exporter.py --since 2026-01-01
  python3 integrations/suricata_rule_exporter.py --tlp-min green
  python3 integrations/suricata_rule_exporter.py --severity high
  python3 integrations/suricata_rule_exporter.py --reload
  python3 integrations/suricata_rule_exporter.py --stats

Config (.env):
  MISP_ADMIN_API_KEY      — MISP API key
  MISP_DIRECT_URL         — MISP URL
  SURICATA_RULES_PATH     — output rules file path
  SURICATA_RELOAD_SOCKET  — Unix socket path (default: /var/run/suricata/suricata-command.socket)
  SURICATA_RELOAD_URL     — Suricata HTTP management API (optional)
"""

import os
import sys
import re
import json
import socket
import logging
import argparse
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from collections import defaultdict

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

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

OUTPUT_DIR   = Path(__file__).parent / "suricata_output"
DEFAULT_OUT  = Path(os.getenv("SURICATA_RULES_PATH", str(OUTPUT_DIR / "tisp-iocs.rules")))
RELOAD_SOCK  = os.getenv("SURICATA_RELOAD_SOCKET", "/var/run/suricata/suricata-command.socket")
RELOAD_URL   = os.getenv("SURICATA_RELOAD_URL", "")

STATE_FILE   = Path(__file__).parent / ".suricata_state.json"

# Suricata SID base (custom range 9000000+)
SID_BASE     = 9_000_000

# ── TLP / severity thresholds ─────────────────────────────────────────────────
TLP_RANK  = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
THREAT_RANK = {1: 4, 2: 3, 3: 2, 4: 1}   # 1=high→4, 4=undefined→1

SEVERITY_FILTER_MAP = {
    "critical": {1},
    "high":     {1, 2},
    "medium":   {1, 2, 3},
    "low":      {1, 2, 3, 4},
}

# ── IOC type → rule generator tag ─────────────────────────────────────────────
IP_TYPES     = {"ip-src", "ip-dst"}
IP_PORT_TYPES= {"ip-src|port", "ip-dst|port"}
DOMAIN_TYPES = {"domain", "hostname"}
URL_TYPES    = {"url"}
HASH_TYPES   = {"md5", "sha1", "sha256", "sha512",
                "filename|md5", "filename|sha1", "filename|sha256", "filename|sha512"}
UA_TYPES     = {"user-agent"}
DOMAIN_IP    = {"domain|ip"}

ALL_SUPPORTED = IP_TYPES | IP_PORT_TYPES | DOMAIN_TYPES | URL_TYPES | HASH_TYPES | UA_TYPES | DOMAIN_IP

# ── Helpers ───────────────────────────────────────────────────────────────────
def _tlp_from_tags(tags: list[str]) -> str:
    for tag in tags:
        t = tag.lower()
        if "tlp:red"   in t: return "red"
        if "tlp:amber" in t: return "amber"
        if "tlp:green" in t: return "green"
    return "white"


def _threat_level(event: dict) -> int:
    try:
        return int(event.get("threat_level_id", 4))
    except (TypeError, ValueError):
        return 4


def _escape_content(val: str) -> str:
    """Escape characters that break Suricata content strings."""
    return val.replace(";", "\\;").replace('"', '\\"').replace("|", "\\|")


def _is_valid_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _is_private_ip(val: str) -> bool:
    try:
        return ipaddress.ip_address(val).is_private
    except ValueError:
        return False


def _sanitize_msg(text: str) -> str:
    """Remove characters not allowed in Suricata msg field."""
    return re.sub(r'[";]', '', text)[:80]


def _sid_for(event_id: str, attr_id: str) -> int:
    """Deterministic SID from event+attribute IDs."""
    combined = f"{event_id}:{attr_id}"
    h = 0
    for ch in combined:
        h = (h * 31 + ord(ch)) & 0xFFFFFF
    return SID_BASE + h


# ── Rule builders ─────────────────────────────────────────────────────────────
def _rule_ip(val: str, sid: int, msg: str, severity: int, metadata: str) -> Optional[str]:
    if not _is_valid_ip(val):
        return None
    if _is_private_ip(val):
        return None
    priority = max(1, 5 - severity)  # severity 4→priority 1, 1→priority 4
    return (
        f'alert ip any any -> {val} any '
        f'(msg:"TISP {msg}"; '
        f'flow:established; '
        f'classtype:trojan-activity; '
        f'priority:{priority}; '
        f'reference:url,misp.tisp.local; '
        f'metadata:{metadata}; '
        f'sid:{sid}; rev:1;)'
    )


def _rule_ip_port(ip: str, port: str, sid: int, msg: str, severity: int, metadata: str) -> Optional[str]:
    if not _is_valid_ip(ip):
        return None
    if _is_private_ip(ip):
        return None
    try:
        port_int = int(port)
        if not 1 <= port_int <= 65535:
            return None
    except ValueError:
        return None
    priority = max(1, 5 - severity)
    proto    = "udp" if port_int in (53, 123, 161) else "tcp"
    return (
        f'alert {proto} any any -> {ip} {port_int} '
        f'(msg:"TISP {msg}"; '
        f'flow:established; '
        f'classtype:trojan-activity; '
        f'priority:{priority}; '
        f'reference:url,misp.tisp.local; '
        f'metadata:{metadata}; '
        f'sid:{sid}; rev:1;)'
    )


def _rule_domain(val: str, sid: int, msg: str, severity: int, metadata: str) -> Optional[str]:
    val = val.strip().lower()
    if not val or " " in val or len(val) > 253:
        return None
    escaped = _escape_content(val)
    priority = max(1, 5 - severity)
    return (
        f'alert dns any any -> any any '
        f'(msg:"TISP {msg}"; '
        f'dns.query; content:"{escaped}"; nocase; '
        f'classtype:trojan-activity; '
        f'priority:{priority}; '
        f'reference:url,misp.tisp.local; '
        f'metadata:{metadata}; '
        f'sid:{sid}; rev:1;)'
    )


def _rule_url(val: str, sid: int, msg: str, severity: int, metadata: str) -> Optional[str]:
    val = val.strip()
    if not val:
        return None
    # Extract path component for http.uri
    path = val
    if "://" in val:
        parts = val.split("://", 1)
        rest  = parts[1]
        slash = rest.find("/")
        path  = rest[slash:] if slash != -1 else "/"
    if not path or path == "/":
        return None
    escaped  = _escape_content(path[:200])
    priority = max(1, 5 - severity)
    return (
        f'alert http any any -> any any '
        f'(msg:"TISP {msg}"; '
        f'http.uri; content:"{escaped}"; nocase; '
        f'classtype:trojan-activity; '
        f'priority:{priority}; '
        f'reference:url,misp.tisp.local; '
        f'metadata:{metadata}; '
        f'sid:{sid}; rev:1;)'
    )


def _rule_user_agent(val: str, sid: int, msg: str, severity: int, metadata: str) -> Optional[str]:
    val = val.strip()
    if not val:
        return None
    escaped  = _escape_content(val[:200])
    priority = max(1, 5 - severity)
    return (
        f'alert http any any -> any any '
        f'(msg:"TISP {msg}"; '
        f'http.user_agent; content:"{escaped}"; nocase; '
        f'classtype:trojan-activity; '
        f'priority:{priority}; '
        f'reference:url,misp.tisp.local; '
        f'metadata:{metadata}; '
        f'sid:{sid}; rev:1;)'
    )


def _rule_hash_comment(atype: str, val: str, msg: str) -> str:
    """Hash rules are emitted as informational comments (Suricata can't match hashes natively)."""
    return f"# HASH [{atype.upper()}] {val}  | {msg}"


# ── Core exporter ─────────────────────────────────────────────────────────────
def _build_metadata(event: dict, attr: dict) -> str:
    ev_id  = event.get("id", "?")
    org    = event.get("Org", {}).get("name", "unknown")
    date   = event.get("date", "")
    tlp    = _tlp_from_tags([t.get("name","") for t in event.get("Tag",[])])
    return f"tisp_event_id {ev_id}, tisp_org {org}, tisp_date {date}, tlp {tlp}"


def export_rules(
    events: list[dict],
    tlp_min: str,
    severity_levels: set,
    to_ids_only: bool,
) -> tuple[list[str], dict]:
    """
    Convert MISP events → Suricata rule lines.
    Returns (rule_lines, stats_dict).
    """
    rules: list[str] = []
    stats: dict = defaultdict(int)
    seen_sids: set = set()

    min_tlp_rank = TLP_RANK.get(tlp_min.lower(), 0)

    for event in events:
        tags    = [t.get("name","") for t in event.get("Tag", [])]
        tlp     = _tlp_from_tags(tags)
        tl      = _threat_level(event)

        # TLP filter
        if TLP_RANK.get(tlp, 0) < min_tlp_rank:
            stats["skipped_tlp"] += 1
            continue

        # Severity filter
        if tl not in severity_levels:
            stats["skipped_severity"] += 1
            continue

        ev_id  = str(event.get("id", ""))
        ev_info = _sanitize_msg(event.get("info", ""))

        for attr in event.get("Attribute", []):
            atype = attr.get("type", "")
            aval  = attr.get("value", "")

            if atype not in ALL_SUPPORTED:
                stats["skipped_unsupported_type"] += 1
                continue

            # to_ids filter
            if to_ids_only and not attr.get("to_ids", False):
                stats["skipped_not_to_ids"] += 1
                continue

            if not aval:
                continue

            sid      = _sid_for(ev_id, str(attr.get("id", aval)))
            msg      = f"IOC {atype} [{ev_info}]"
            sev      = THREAT_RANK.get(tl, 1)
            metadata = _build_metadata(event, attr)

            rule = None

            if atype in IP_TYPES:
                rule = _rule_ip(aval, sid, msg, sev, metadata)
                if rule:
                    stats["ip"] += 1

            elif atype in IP_PORT_TYPES:
                if "|" in aval:
                    ip_part, port_part = aval.rsplit("|", 1)
                else:
                    ip_part, port_part = aval, "0"
                rule = _rule_ip_port(ip_part, port_part, sid, msg, sev, metadata)
                if rule:
                    stats["ip_port"] += 1

            elif atype in DOMAIN_IP:
                # domain|ip → emit domain rule from first part
                domain_part = aval.split("|")[0]
                rule = _rule_domain(domain_part, sid, f"Domain IOC [{ev_info}]", sev, metadata)
                if rule:
                    stats["domain"] += 1

            elif atype in DOMAIN_TYPES:
                rule = _rule_domain(aval, sid, msg, sev, metadata)
                if rule:
                    stats["domain"] += 1

            elif atype in URL_TYPES:
                rule = _rule_url(aval, sid, msg, sev, metadata)
                if rule:
                    stats["url"] += 1

            elif atype in UA_TYPES:
                rule = _rule_user_agent(aval, sid, msg, sev, metadata)
                if rule:
                    stats["user_agent"] += 1

            elif atype in HASH_TYPES:
                rule = _rule_hash_comment(atype, aval, ev_info)
                stats["hash_comment"] += 1

            if rule:
                if sid not in seen_sids:
                    rules.append(rule)
                    seen_sids.add(sid)
                else:
                    stats["deduped"] += 1

    stats["total_rules"] = len(rules)
    return rules, dict(stats)


# ── File writer ───────────────────────────────────────────────────────────────
def write_rules_file(rules: list[str], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    header = (
        f"# TISP — Auto-generated Suricata IOC rules\n"
        f"# Generated: {ts}\n"
        f"# Total rules: {len([r for r in rules if not r.startswith('#')])}\n"
        f"# Total hash comments: {len([r for r in rules if r.startswith('# HASH')])}\n"
        f"# SID range: {SID_BASE} – {SID_BASE + 0xFFFFFF}\n"
        f"# DO NOT EDIT — regenerated automatically by suricata_rule_exporter.py\n"
        f"#\n"
    )
    out_path.write_text(header + "\n".join(rules) + "\n")


# ── Suricata reload ───────────────────────────────────────────────────────────
def reload_suricata_socket(sock_path: str) -> tuple[bool, str]:
    """Send reload-rules command via Suricata Unix socket."""
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect(sock_path)
        # Read welcome banner
        data = sock.recv(4096)
        log.debug("Suricata socket banner: %s", data.decode(errors="replace").strip())
        # Send command
        cmd = json.dumps({"command": "reload-rules"}) + "\n"
        sock.sendall(cmd.encode())
        resp = sock.recv(4096).decode(errors="replace").strip()
        sock.close()
        if "OK" in resp or "ok" in resp.lower():
            return True, resp
        return False, resp
    except FileNotFoundError:
        return False, f"Socket not found: {sock_path}"
    except Exception as exc:
        return False, str(exc)


def reload_suricata_http(url: str) -> tuple[bool, str]:
    """Send reload via Suricata HTTP management API (suricatasc REST bridge)."""
    import requests as _req
    try:
        r = _req.post(f"{url}/reload-rules", timeout=10)
        if r.ok:
            return True, r.text[:200]
        return False, f"HTTP {r.status_code}: {r.text[:200]}"
    except Exception as exc:
        return False, str(exc)


def trigger_reload(dry_run: bool) -> tuple[bool, str]:
    if dry_run:
        return True, "[dry-run] reload skipped"
    if RELOAD_URL:
        ok, msg = reload_suricata_http(RELOAD_URL)
        return ok, msg
    ok, msg = reload_suricata_socket(RELOAD_SOCK)
    return ok, msg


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


# ── Stats printer ─────────────────────────────────────────────────────────────
def print_stats(rules: list[str], stats: dict, out_path: Path, dry_run: bool) -> None:
    label = "[DRY-RUN] " if dry_run else ""

    tbl = Table(title=f"{label}Suricata Rule Export — Rule Breakdown", show_lines=False)
    tbl.add_column("Rule Type",   style="cyan")
    tbl.add_column("Count",       justify="right")
    tbl.add_column("Description")

    type_info = [
        ("ip",           "alert ip rules (any direction)"),
        ("ip_port",      "alert tcp/udp rules (with port)"),
        ("domain",       "alert dns rules (dns.query match)"),
        ("url",          "alert http rules (http.uri match)"),
        ("user_agent",   "alert http rules (http.user_agent match)"),
        ("hash_comment", "# HASH comment lines (informational)"),
    ]
    for key, desc in type_info:
        count = stats.get(key, 0)
        if count:
            tbl.add_row(key.replace("_", " ").title(), str(count), desc)

    tbl.add_row("─" * 15, "─" * 6, "─" * 40, style="dim")
    tbl.add_row("Total active rules",
                str(stats.get("total_rules", 0) - stats.get("hash_comment", 0)),
                "Suricata alert rules written")
    con.print(tbl)

    skipped_tlp  = stats.get("skipped_tlp", 0)
    skipped_sev  = stats.get("skipped_severity", 0)
    skipped_ids  = stats.get("skipped_not_to_ids", 0)
    skipped_type = stats.get("skipped_unsupported_type", 0)
    deduped      = stats.get("deduped", 0)

    con.print(Panel(
        f"Total rule lines:     {len(rules)}\n"
        f"Active alert rules:   {len(rules) - stats.get('hash_comment', 0)}\n"
        f"Hash comments:        {stats.get('hash_comment', 0)}\n"
        f"Deduped (same SID):   {deduped}\n"
        f"Skipped (TLP):        {skipped_tlp}\n"
        f"Skipped (severity):   {skipped_sev}\n"
        f"Skipped (not to_ids): {skipped_ids}\n"
        f"Skipped (unsupported type): {skipped_type}\n"
        f"Output file:          {out_path}",
        title=f"{label}Suricata Rule Exporter Summary",
        border_style="green",
    ))


# ── CLI ───────────────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Export MISP IOCs as Suricata IDS alert rules."
    )
    p.add_argument("--output",    metavar="FILE",   default=str(DEFAULT_OUT),
                   help="Output .rules file path (default: integrations/suricata_output/tisp-iocs.rules)")
    p.add_argument("--since",     metavar="DATE",   help="Only export events on/after YYYY-MM-DD")
    p.add_argument("--event",     metavar="ID",     type=int, help="Export a single MISP event by ID")
    p.add_argument("--tlp-min",   metavar="LEVEL",  default="white",
                   choices=["white", "green", "amber", "red"],
                   help="Minimum TLP level to include (default: white = all)")
    p.add_argument("--severity",  metavar="LEVEL",  default="low",
                   choices=["low", "medium", "high", "critical"],
                   help="Minimum threat severity to include (default: low = all)")
    p.add_argument("--to-ids",    action="store_true",
                   help="Only export attributes flagged as IDS rules in MISP (to_ids=True)")
    p.add_argument("--reload",    action="store_true",
                   help="Trigger Suricata rule reload after export")
    p.add_argument("--dry-run",   action="store_true",
                   help="Generate rules but do not write to file")
    p.add_argument("--stats",     action="store_true",
                   help="Show detailed stats after export")
    p.add_argument("--verbose",   action="store_true",
                   help="Per-event logging")
    return p.parse_args()


def main() -> None:
    args      = parse_args()
    out_path  = Path(args.output)
    sev_set   = SEVERITY_FILTER_MAP.get(args.severity, {1, 2, 3, 4})

    # ── Connect MISP ──────────────────────────────────────────────────────────
    try:
        misp  = PyMISP(MISP_URL, MISP_API_KEY, ssl=False)
        me    = misp.get_user()
        uname = me.get("User", me).get("email", "?") if isinstance(me, dict) else "?"
        log.info("MISP connected as %s", uname)
    except Exception as exc:
        log.error("Cannot connect to MISP: %s", exc)
        sys.exit(1)

    # ── Fetch events ──────────────────────────────────────────────────────────
    log.info("Fetching MISP events…")
    events = fetch_misp_events(misp, args.since, args.event)
    if not events:
        log.info("No events fetched.")
        return
    log.info("Fetched %d event(s). Building Suricata rules…", len(events))

    # ── Build rules ───────────────────────────────────────────────────────────
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=con,
        transient=True,
    ) as prog:
        task  = prog.add_task("Processing events…", total=len(events))
        rules: list[str] = []
        stats: dict = defaultdict(int)

        for event in events:
            ev_rules, ev_stats = export_rules(
                [event],
                tlp_min=args.tlp_min,
                severity_levels=sev_set,
                to_ids_only=args.to_ids,
            )
            rules.extend(ev_rules)
            for k, v in ev_stats.items():
                stats[k] += v

            if args.verbose:
                log.info("  Event #%s — %d rules generated",
                         event.get("id","?"), len(ev_rules))
            prog.advance(task)

    # ── Write file ────────────────────────────────────────────────────────────
    if not args.dry_run:
        write_rules_file(rules, out_path)
        log.info("Rules written: %s (%d lines)", out_path, len(rules))

        # Persist state
        state = load_state()
        state["last_export"]  = datetime.now(timezone.utc).isoformat()
        state["total_rules"]  = len(rules)
        state["output_path"]  = str(out_path)
        save_state(state)
    else:
        log.info("[DRY-RUN] Would write %d rule lines to %s", len(rules), out_path)

    # ── Reload Suricata ───────────────────────────────────────────────────────
    if args.reload:
        ok, msg = trigger_reload(args.dry_run)
        if ok:
            log.info("Suricata reload: OK — %s", msg)
        else:
            log.warning("Suricata reload failed: %s", msg)

    # ── Stats ─────────────────────────────────────────────────────────────────
    print_stats(rules, dict(stats), out_path, args.dry_run)


if __name__ == "__main__":
    main()
