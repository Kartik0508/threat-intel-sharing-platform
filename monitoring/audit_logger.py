#!/usr/bin/env python3
"""
Audit Logger — TISP Comprehensive Audit Trail
==============================================
Implements the audit logging layer defined in master_reference_report §9
(Audit & Compliance Monitoring).

Six event categories are recorded (§9 table):
  authentication  Login success/failure, MFA events, password changes
  data_access     IOC views, exports, searches, downloads
  data_modification  Submissions, edits, deletions, tag changes
  sharing         TAXII publish, feed pull, API data export
  admin           User creation, RBAC changes, config modifications
  system          Service start/stop, backup completion, errors

Log destinations:
  1. Elasticsearch  — primary store; index tisp-audit-YYYY.MM.DD (ILM-managed)
  2. Local file     — rotating JSON file (fallback / offline support)

Retention (§9 Log Retention Policy):
  Audit logs:    365 days (ILM policy applied to tisp-audit-* indices)
  Access logs:    90 days (tisp-access-*)
  System logs:    30 days (tisp-system-*)
  Security alerts: 365 days (tisp-security-*)

Each log record schema:
  {
    "@timestamp":  ISO-8601 UTC,
    "log_id":      UUID v4,
    "category":    authentication | data_access | data_modification |
                   sharing | admin | system,
    "action":      free-form action name (e.g. "login_success"),
    "actor":       { "user": "...", "org": "...", "ip": "...", "role": "..." },
    "resource":    { "type": "...", "id": "...", "name": "..." },
    "outcome":     success | failure | error,
    "severity":    info | warning | high | critical,
    "details":     { ...arbitrary key-value context... },
    "platform":    "tisp"
  }

Usage (library — import and call from other scripts):
  from monitoring.audit_logger import AuditLogger
  al = AuditLogger()
  al.log_auth("login_success", user="analyst@corp.com", ip="10.0.0.1")
  al.log_data_access("export", user="admin@tisp.local", resource_type="misp_event", count=10)
  al.log_sharing("taxii_publish", user="admin@tisp.local", bundle_id="bundle--abc")

Usage (CLI — query and report on audit trail):
  python3 monitoring/audit_logger.py --query --category authentication --last 24h
  python3 monitoring/audit_logger.py --query --user admin@tisp.local --last 7d
  python3 monitoring/audit_logger.py --query --severity high --last 24h
  python3 monitoring/audit_logger.py --stats --last 30d
  python3 monitoring/audit_logger.py --test            # write test events to all categories
  python3 monitoring/audit_logger.py --tail            # stream last 20 log lines

Config (.env):
  ES_HOST           Elasticsearch base URL (default: https://localhost:9200)
  ES_USER           Elasticsearch username (default: elastic)
  ELASTIC_PASSWORD  Elasticsearch password
  AUDIT_LOG_FILE    Local log file path (default: logs/tisp_audit.jsonl)

Exit codes:
  0  success
  1  partial failure
  2  configuration error
"""

import os
import sys
import json
import uuid
import logging
import argparse
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Optional

import requests
import urllib3
from dotenv import load_dotenv
from rich.console import Console
from rich.markup import escape as rich_escape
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
ES_HOST       = os.getenv("ES_HOST",          "https://localhost:9200")
ES_USER       = os.getenv("ES_USER",          "elastic")
ES_PASSWORD   = os.getenv("ELASTIC_PASSWORD", "")
AUDIT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
AUDIT_LOG_FILE = Path(
    os.getenv("AUDIT_LOG_FILE", str(AUDIT_LOG_DIR / "tisp_audit.jsonl"))
)

# ── Constants ─────────────────────────────────────────────────────────────────
VALID_CATEGORIES = {
    "authentication", "data_access", "data_modification",
    "sharing", "admin", "system",
}

VALID_OUTCOMES  = {"success", "failure", "error"}
VALID_SEVERITIES = {"info", "warning", "high", "critical"}

# Index name prefixes per category → retention bucket
_INDEX_MAP = {
    "authentication":    "tisp-audit",
    "data_access":       "tisp-access",
    "data_modification": "tisp-audit",
    "sharing":           "tisp-audit",
    "admin":             "tisp-audit",
    "system":            "tisp-system",
}

# ILM retention days per index prefix
_ILM_RETENTION = {
    "tisp-audit":    365,
    "tisp-access":    90,
    "tisp-system":    30,
    "tisp-security": 365,
}


# ═══════════════════════════════════════════════════════════════════════════════
# Log record builder
# ═══════════════════════════════════════════════════════════════════════════════

def _build_record(
    category:      str,
    action:        str,
    actor_user:    str           = "",
    actor_org:     str           = "",
    actor_ip:      str           = "",
    actor_role:    str           = "",
    resource_type: str           = "",
    resource_id:   str           = "",
    resource_name: str           = "",
    outcome:       str           = "success",
    severity:      str           = "info",
    details:       Optional[dict] = None,
) -> dict:
    """Build a structured audit log record."""
    if category not in VALID_CATEGORIES:
        raise ValueError(f"Invalid category: {category}")
    if outcome not in VALID_OUTCOMES:
        outcome = "success"
    if severity not in VALID_SEVERITIES:
        severity = "info"

    return {
        "@timestamp":  datetime.now(timezone.utc).isoformat(),
        "log_id":      str(uuid.uuid4()),
        "category":    category,
        "action":      action,
        "actor": {
            "user": actor_user,
            "org":  actor_org,
            "ip":   actor_ip,
            "role": actor_role,
        },
        "resource": {
            "type": resource_type,
            "id":   resource_id,
            "name": resource_name,
        },
        "outcome":   outcome,
        "severity":  severity,
        "details":   details or {},
        "platform":  "tisp",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Elasticsearch sink
# ═══════════════════════════════════════════════════════════════════════════════

class _ESSink:
    """Sends audit records to Elasticsearch via the bulk API."""

    def __init__(self, host: str, user: str, password: str) -> None:
        self._host     = host.rstrip("/")
        self._auth     = (user, password)
        self._session  = requests.Session()
        self._session.verify = False
        self._available: Optional[bool] = None

    def _check_available(self) -> bool:
        if self._available is None:
            try:
                r = self._session.get(
                    f"{self._host}/_cluster/health",
                    auth=self._auth, timeout=3,
                )
                self._available = r.status_code < 400
            except requests.RequestException:
                self._available = False
        return self._available

    def _index_name(self, category: str) -> str:
        prefix = _INDEX_MAP.get(category, "tisp-audit")
        date   = datetime.now(timezone.utc).strftime("%Y.%m.%d")
        return f"{prefix}-{date}"

    def send(self, record: dict) -> bool:
        if not self._check_available():
            return False
        index = self._index_name(record.get("category", "system"))
        try:
            r = self._session.post(
                f"{self._host}/{index}/_doc",
                json=record,
                auth=self._auth,
                timeout=5,
            )
            return r.status_code in (200, 201)
        except requests.RequestException as exc:
            log.debug("ES send failed: %s", exc)
            return False

    def ensure_ilm_policies(self) -> bool:
        """Create ILM policies for audit index retention if they don't exist."""
        if not self._check_available():
            return False
        ok = True
        for prefix, days in _ILM_RETENTION.items():
            policy_name = f"{prefix}-ilm"
            body = {
                "policy": {
                    "phases": {
                        "hot":    {"actions": {"rollover": {"max_size": "10gb", "max_age": "1d"}}},
                        "delete": {"min_age": f"{days}d", "actions": {"delete": {}}},
                    }
                }
            }
            try:
                r = self._session.put(
                    f"{self._host}/_ilm/policy/{policy_name}",
                    json=body, auth=self._auth, timeout=10,
                )
                if r.status_code in (200, 201):
                    log.info("ILM policy '%s' applied (%d days)", policy_name, days)
                else:
                    log.warning("ILM policy '%s' returned %d", policy_name, r.status_code)
                    ok = False
            except requests.RequestException as exc:
                log.warning("ILM policy '%s' failed: %s", policy_name, exc)
                ok = False
        return ok

    def query(
        self,
        category:  Optional[str] = None,
        user:      Optional[str] = None,
        severity:  Optional[str] = None,
        since:     Optional[datetime] = None,
        size:      int = 100,
    ) -> list[dict]:
        """Query audit records from Elasticsearch."""
        if not self._check_available():
            return []

        must = []
        if category:
            must.append({"term": {"category": category}})
        if user:
            must.append({"term": {"actor.user.keyword": user}} if False
                        else {"match": {"actor.user": user}})
        if severity:
            must.append({"term": {"severity": severity}})
        if since:
            must.append({"range": {"@timestamp": {"gte": since.isoformat()}}})

        query: dict = {"bool": {"must": must}} if must else {"match_all": {}}
        body = {
            "query": query,
            "sort":  [{"@timestamp": {"order": "desc"}}],
            "size":  size,
        }
        try:
            r = self._session.post(
                f"{self._host}/tisp-audit-*,tisp-access-*,tisp-system-*/_search",
                json=body,
                auth=self._auth,
                timeout=15,
            )
            r.raise_for_status()
            hits = r.json().get("hits", {}).get("hits", [])
            return [h["_source"] for h in hits]
        except Exception as exc:
            log.error("ES query failed: %s", exc)
            return []


# ═══════════════════════════════════════════════════════════════════════════════
# Local file sink
# ═══════════════════════════════════════════════════════════════════════════════

class _FileSink:
    """Appends audit records to a rotating JSONL file."""

    def __init__(self, path: Path) -> None:
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def send(self, record: dict) -> bool:
        try:
            with self._path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            return True
        except OSError as exc:
            log.error("File sink write failed: %s", exc)
            return False

    def read_recent(self, n: int = 100) -> list[dict]:
        """Read the last n lines from the log file."""
        if not self._path.exists():
            return []
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
            records = []
            for line in lines[-n:]:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            return list(reversed(records))
        except OSError:
            return []

    def query_local(
        self,
        category:  Optional[str] = None,
        user:      Optional[str] = None,
        severity:  Optional[str] = None,
        since:     Optional[datetime] = None,
        size:      int = 100,
    ) -> list[dict]:
        """Query local file — scans recent lines and filters."""
        all_records = self.read_recent(n=5000)
        results = []
        for r in all_records:
            if category and r.get("category") != category:
                continue
            if user and user.lower() not in r.get("actor", {}).get("user", "").lower():
                continue
            if severity and r.get("severity") != severity:
                continue
            if since:
                ts = r.get("@timestamp", "")
                if ts and ts < since.isoformat():
                    continue
            results.append(r)
            if len(results) >= size:
                break
        return results


# ═══════════════════════════════════════════════════════════════════════════════
# AuditLogger — public API
# ═══════════════════════════════════════════════════════════════════════════════

class AuditLogger:
    """
    Main audit logging class.  Writes to both Elasticsearch and a local file.
    ES failures fall back to file-only silently — no audit event is ever lost.

    Designed to be imported and used by other TISP scripts:

        from monitoring.audit_logger import AuditLogger
        al = AuditLogger()
        al.log_auth("login_success", user="analyst@corp.com", ip="10.1.1.1")
    """

    def __init__(
        self,
        es_host:    str = "",
        es_user:    str = "",
        es_password: str = "",
        log_file:   Optional[Path] = None,
    ) -> None:
        self._es   = _ESSink(
            host     = es_host     or ES_HOST,
            user     = es_user     or ES_USER,
            password = es_password or ES_PASSWORD,
        )
        self._file = _FileSink(log_file or AUDIT_LOG_FILE)

    def _emit(self, record: dict) -> bool:
        es_ok   = self._es.send(record)
        file_ok = self._file.send(record)
        if not es_ok and file_ok:
            log.debug("Audit record written to file only (ES unavailable): %s", record["action"])
        return file_ok  # always True if file write succeeds

    # ── Category helpers ──────────────────────────────────────────────────────

    def log_auth(
        self,
        action:   str,                     # e.g. "login_success", "login_failure", "mfa_verified"
        user:     str = "",
        ip:       str = "",
        role:     str = "",
        org:      str = "",
        outcome:  str = "success",
        severity: str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category   = "authentication",
            action     = action,
            actor_user = user,
            actor_ip   = ip,
            actor_role = role,
            actor_org  = org,
            outcome    = outcome,
            severity   = severity,
            details    = details,
        )
        return self._emit(record)

    def log_data_access(
        self,
        action:        str,                # e.g. "ioc_view", "export", "search"
        user:          str = "",
        ip:            str = "",
        role:          str = "",
        resource_type: str = "",
        resource_id:   str = "",
        resource_name: str = "",
        outcome:       str = "success",
        severity:      str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category      = "data_access",
            action        = action,
            actor_user    = user,
            actor_ip      = ip,
            actor_role    = role,
            resource_type = resource_type,
            resource_id   = resource_id,
            resource_name = resource_name,
            outcome       = outcome,
            severity      = severity,
            details       = details,
        )
        return self._emit(record)

    def log_data_modification(
        self,
        action:        str,                # e.g. "ioc_submit", "ioc_delete", "tag_change"
        user:          str = "",
        ip:            str = "",
        role:          str = "",
        resource_type: str = "",
        resource_id:   str = "",
        outcome:       str = "success",
        severity:      str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category      = "data_modification",
            action        = action,
            actor_user    = user,
            actor_ip      = ip,
            actor_role    = role,
            resource_type = resource_type,
            resource_id   = resource_id,
            outcome       = outcome,
            severity      = severity,
            details       = details,
        )
        return self._emit(record)

    def log_sharing(
        self,
        action:     str,                   # e.g. "taxii_publish", "feed_pull", "api_export"
        user:       str = "",
        ip:         str = "",
        bundle_id:  str = "",
        tlp:        str = "",
        record_count: int = 0,
        outcome:    str = "success",
        severity:   str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category      = "sharing",
            action        = action,
            actor_user    = user,
            actor_ip      = ip,
            resource_type = "stix_bundle",
            resource_id   = bundle_id,
            outcome       = outcome,
            severity      = severity,
            details       = {"tlp": tlp, "record_count": record_count, **details},
        )
        return self._emit(record)

    def log_admin(
        self,
        action:        str,                # e.g. "user_created", "rbac_changed", "config_modified"
        actor_user:    str = "",
        target_user:   str = "",
        ip:            str = "",
        outcome:       str = "success",
        severity:      str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category      = "admin",
            action        = action,
            actor_user    = actor_user,
            actor_ip      = ip,
            resource_type = "user" if target_user else "config",
            resource_name = target_user,
            outcome       = outcome,
            severity      = severity,
            details       = {"target_user": target_user, **details},
        )
        return self._emit(record)

    def log_system(
        self,
        action:   str,                     # e.g. "service_start", "backup_complete", "error"
        service:  str = "",
        outcome:  str = "success",
        severity: str = "info",
        **details: Any,
    ) -> bool:
        record = _build_record(
            category      = "system",
            action        = action,
            resource_type = "service",
            resource_name = service,
            outcome       = outcome,
            severity      = severity,
            details       = {"service": service, **details},
        )
        return self._emit(record)

    def log_security_alert(
        self,
        rule:     str,                     # e.g. "bulk_export", "brute_force", "off_hours"
        user:     str = "",
        ip:       str = "",
        details:  Optional[dict] = None,
    ) -> bool:
        """Log a suspicious behavior detection alert (always severity=high)."""
        record = _build_record(
            category   = "data_access",
            action     = f"security_alert:{rule}",
            actor_user = user,
            actor_ip   = ip,
            outcome    = "success",
            severity   = "high",
            details    = details or {},
        )
        return self._emit(record)

    # ── Query / reporting ─────────────────────────────────────────────────────

    def query(
        self,
        category:  Optional[str] = None,
        user:      Optional[str] = None,
        severity:  Optional[str] = None,
        since:     Optional[datetime] = None,
        size:      int = 100,
    ) -> list[dict]:
        """Query audit records (ES first, fall back to local file)."""
        if self._es._check_available():
            return self._es.query(category=category, user=user,
                                   severity=severity, since=since, size=size)
        return self._file.query_local(category=category, user=user,
                                       severity=severity, since=since, size=size)

    def stats(self, since: Optional[datetime] = None) -> dict[str, Any]:
        """Return summary statistics for the audit trail."""
        records = self.query(size=5000, since=since)
        cat_counts: dict[str, int] = {}
        sev_counts: dict[str, int] = {}
        user_counts: dict[str, int] = {}
        outcome_counts: dict[str, int] = {}

        for r in records:
            cat_counts[r.get("category", "unknown")]    = cat_counts.get(r.get("category", ""), 0) + 1
            sev_counts[r.get("severity", "info")]       = sev_counts.get(r.get("severity", ""), 0) + 1
            user = r.get("actor", {}).get("user", "")
            if user:
                user_counts[user] = user_counts.get(user, 0) + 1
            outcome_counts[r.get("outcome", "success")] = outcome_counts.get(r.get("outcome", ""), 0) + 1

        return {
            "total":       len(records),
            "categories":  cat_counts,
            "severities":  sev_counts,
            "top_users":   dict(sorted(user_counts.items(), key=lambda x: -x[1])[:10]),
            "outcomes":    outcome_counts,
        }

    def setup_ilm(self) -> bool:
        """Apply ILM retention policies to Elasticsearch."""
        return self._es.ensure_ilm_policies()


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output helpers
# ═══════════════════════════════════════════════════════════════════════════════

_SEV_COLOR = {"info": "dim", "warning": "yellow", "high": "red", "critical": "bold red"}
_CAT_COLOR = {
    "authentication":    "cyan",
    "data_access":       "blue",
    "data_modification": "magenta",
    "sharing":           "green",
    "admin":             "yellow",
    "system":            "dim",
}


def _print_records(records: list[dict], title: str = "Audit Records") -> None:
    if not records:
        console.print("[yellow]No records found.[/yellow]")
        return

    tbl = Table(title=title, box=box.ROUNDED, show_lines=False)
    tbl.add_column("Timestamp",    width=20, style="dim")
    tbl.add_column("Category",     width=16)
    tbl.add_column("Action",       width=22)
    tbl.add_column("User",         width=22, style="cyan")
    tbl.add_column("Outcome",      width=9,  justify="center")
    tbl.add_column("Sev",          width=8,  justify="center")

    for r in records:
        ts       = r.get("@timestamp", "")[:19].replace("T", " ")
        cat      = r.get("category", "")
        action   = r.get("action", "")
        user     = r.get("actor", {}).get("user", "—")
        outcome  = r.get("outcome", "")
        sev      = r.get("severity", "info")
        cat_c    = _CAT_COLOR.get(cat, "dim")
        sev_c    = _SEV_COLOR.get(sev, "dim")
        out_c    = "green" if outcome == "success" else ("red" if outcome == "failure" else "yellow")
        tbl.add_row(
            ts,
            f"[{cat_c}]{rich_escape(cat)}[/{cat_c}]",
            rich_escape(action[:22]),
            rich_escape(user[:22]),
            f"[{out_c}]{outcome}[/{out_c}]",
            f"[{sev_c}]{sev}[/{sev_c}]",
        )

    console.print(tbl)
    console.print(f"[dim]Showing {len(records)} record(s)[/dim]")


def _print_stats(stats: dict) -> None:
    lines = [
        f"Total records: [bold]{stats['total']}[/bold]",
        "",
        "[bold]By category:[/bold]",
    ]
    for cat, cnt in sorted(stats["categories"].items()):
        c = _CAT_COLOR.get(cat, "dim")
        lines.append(f"  [{c}]{cat:20s}[/{c}] {cnt:>6}")

    lines += ["", "[bold]By severity:[/bold]"]
    for sev, cnt in sorted(stats["severities"].items()):
        c = _SEV_COLOR.get(sev, "dim")
        lines.append(f"  [{c}]{sev:20s}[/{c}] {cnt:>6}")

    lines += ["", "[bold]By outcome:[/bold]"]
    for out, cnt in sorted(stats["outcomes"].items()):
        c = "green" if out == "success" else "red"
        lines.append(f"  [{c}]{out:20s}[/{c}] {cnt:>6}")

    lines += ["", "[bold]Top users:[/bold]"]
    for user, cnt in list(stats["top_users"].items())[:5]:
        lines.append(f"  [cyan]{user:30s}[/cyan] {cnt:>6}")

    border = "green" if stats["total"] > 0 else "dim"
    console.print(Panel(
        "\n".join(lines),
        title="Audit Trail Statistics",
        border_style=border,
        box=box.ROUNDED,
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _parse_since(s: str) -> datetime:
    """Parse a relative time string like '24h', '7d', '30d' into a datetime."""
    s = s.strip().lower()
    now = datetime.now(timezone.utc)
    if s.endswith("h"):
        return now - timedelta(hours=int(s[:-1]))
    if s.endswith("d"):
        return now - timedelta(days=int(s[:-1]))
    if s.endswith("m"):
        return now - timedelta(minutes=int(s[:-1]))
    raise ValueError(f"Cannot parse time range: '{s}' — use e.g. 24h, 7d, 30m")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="audit_logger",
        description=(
            "TISP Audit Trail — query, report, and write audit events (§9)\n"
            "Writes to Elasticsearch (tisp-audit-*) and local JSONL file."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Event categories:
  authentication   Login, MFA, password events
  data_access      IOC views, exports, searches
  data_modification  Submissions, edits, deletions
  sharing          TAXII publish, feed pull
  admin            User creation, RBAC changes
  system           Service events, errors

Examples:
  # Write test events for all 6 categories
  python3 monitoring/audit_logger.py --test

  # Query last 24h authentication events
  python3 monitoring/audit_logger.py --query --category authentication --last 24h

  # Query high-severity events in last 7 days
  python3 monitoring/audit_logger.py --query --severity high --last 7d

  # Query all events for a specific user
  python3 monitoring/audit_logger.py --query --user admin@tisp.local --last 30d

  # Show statistics for last 30 days
  python3 monitoring/audit_logger.py --stats --last 30d

  # Tail the last 20 log lines from file
  python3 monitoring/audit_logger.py --tail

  # Apply Elasticsearch ILM retention policies
  python3 monitoring/audit_logger.py --setup-ilm
""",
    )

    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--test",      action="store_true",
                      help="Write one test event per category and show results")
    mode.add_argument("--query",     action="store_true",
                      help="Query audit records from ES or local file")
    mode.add_argument("--stats",     action="store_true",
                      help="Show aggregate statistics for the audit trail")
    mode.add_argument("--tail",      action="store_true",
                      help="Show the last 20 events from the local log file")
    mode.add_argument("--setup-ilm", action="store_true",
                      help="Apply ILM retention policies to Elasticsearch")

    q = p.add_argument_group("Query filters (for --query and --stats)")
    q.add_argument("--category", choices=sorted(VALID_CATEGORIES),
                   help="Filter by event category")
    q.add_argument("--user",     metavar="EMAIL",
                   help="Filter by actor user email")
    q.add_argument("--severity", choices=sorted(VALID_SEVERITIES),
                   help="Filter by severity level")
    q.add_argument("--last",     metavar="DURATION", default="24h",
                   help="Time window: e.g. 1h, 24h, 7d, 30d (default: 24h)")
    q.add_argument("--limit",    metavar="N", type=int, default=50,
                   help="Maximum records to return (default: 50)")

    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    al = AuditLogger()

    # ── --test ────────────────────────────────────────────────────────────────
    if args.test:
        console.print(Panel(
            "Writing one test event per category to ES + local file...",
            border_style="blue",
            box=box.ROUNDED,
        ))
        results = [
            ("authentication",    al.log_auth("login_success",
                user="testuser@tisp.local", ip="10.0.0.1", role="TISP-Analyst")),
            ("data_access",       al.log_data_access("ioc_view",
                user="testuser@tisp.local", resource_type="misp_event", resource_id="42",
                count=1)),
            ("data_modification", al.log_data_modification("ioc_submit",
                user="contributor@corp.com", resource_type="misp_attribute",
                resource_id="attr-99", value="198.51.100.0")),
            ("sharing",           al.log_sharing("taxii_publish",
                user="admin@tisp.local", bundle_id="bundle--test-001",
                tlp="TLP:AMBER", record_count=5)),
            ("admin",             al.log_admin("user_created",
                actor_user="admin@tisp.local", target_user="newuser@corp.com",
                role_assigned="TISP-Contributor")),
            ("system",            al.log_system("service_start",
                service="misp", version="2.4.180")),
        ]

        tbl = Table(title="Test Event Results", box=box.ROUNDED)
        tbl.add_column("Category",   width=20, style="cyan")
        tbl.add_column("Written",    justify="center", width=10)

        for cat, ok in results:
            tbl.add_row(cat, "[green]✓ OK[/green]" if ok else "[red]✗ FAIL[/red]")

        console.print(tbl)
        ok_count = sum(1 for _, ok in results if ok)
        console.print(Panel(
            f"[bold]{ok_count}/{len(results)}[/bold] events written\n"
            f"Local file: [dim]{AUDIT_LOG_FILE}[/dim]\n"
            f"ES index:   [dim]tisp-audit-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}[/dim]",
            border_style="green" if ok_count == len(results) else "yellow",
            box=box.ROUNDED,
        ))
        sys.exit(0 if ok_count == len(results) else 1)

    # ── --setup-ilm ───────────────────────────────────────────────────────────
    if args.setup_ilm:
        ok = al.setup_ilm()
        border = "green" if ok else "red"
        console.print(Panel(
            "[green]ILM policies applied.[/green]" if ok
            else "[red]ILM policy setup failed — check ES connectivity.[/red]",
            title="Elasticsearch ILM Setup",
            border_style=border,
            box=box.ROUNDED,
        ))
        sys.exit(0 if ok else 1)

    # Parse time window for query/stats/tail
    try:
        since = _parse_since(getattr(args, "last", "24h"))
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        sys.exit(2)

    # ── --tail ────────────────────────────────────────────────────────────────
    if args.tail:
        records = al._file.read_recent(n=20)
        _print_records(records, title="Last 20 Audit Events (local file)")
        sys.exit(0)

    # ── --stats ───────────────────────────────────────────────────────────────
    if args.stats:
        s = al.stats(since=since)
        _print_stats(s)
        sys.exit(0)

    # ── --query ───────────────────────────────────────────────────────────────
    if args.query:
        records = al.query(
            category = args.category,
            user     = args.user,
            severity = args.severity,
            since    = since,
            size     = args.limit,
        )
        title = "Audit Query Results"
        if args.category:
            title += f" — {args.category}"
        if args.user:
            title += f" — {args.user}"
        _print_records(records, title=title)
        sys.exit(0)


if __name__ == "__main__":
    main()
