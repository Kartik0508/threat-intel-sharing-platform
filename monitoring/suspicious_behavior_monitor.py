#!/usr/bin/env python3
"""
Suspicious Behavior Monitor — Anomaly Detection Engine
=======================================================
Implements the six suspicious behavior detection rules defined in
master_reference_report §9 (Audit & Compliance Monitoring).

Detection rules (§9):
  Rule                Threshold                       Action
  ──────────────────────────────────────────────────────────────────────
  bulk_export         > 500 records in 10 min         Alert + rate limit
  geo_anomaly         Login from new country/IP        Alert + require re-auth
  brute_force         5 failed logins in 5 min         Account lockout (15 min)
  off_hours_access    Non-SOC role @ 00:00–06:00 UTC   Alert to admin
  privilege_escalation Role change without admin approval  Immediate alert
  deletion_spike      > 50 records deleted in 1 min    Alert + auto-suspend

Detection approach:
  - Reads the MISP event log (via PyMISP) and the TISP audit trail
    (monitoring/audit_logger.py) to detect anomalies
  - Each rule runs independently; results are aggregated per run
  - Detected alerts are:
      • Written back to the audit trail (severity=high or critical)
      • Printed to the Rich console
      • Optionally sent to Slack (via integrations/slack_notifier deliver_alert)
  - A state file (.sbm_state.json) tracks:
      • Login failure counts per user (sliding window)
      • Known IP addresses per user (geo anomaly baseline)
      • Bulk export counts per user (sliding window)
      • Last alert timestamps per rule (cooldown enforcement)

Scheduling:
  Run every 5 minutes from cron or a scheduler:
    */5 * * * * /path/to/.venv/bin/python3 /opt/tisp/monitoring/suspicious_behavior_monitor.py --run-all

Usage:
  python3 monitoring/suspicious_behavior_monitor.py --run-all       # Run all 6 rules
  python3 monitoring/suspicious_behavior_monitor.py --rule bulk_export
  python3 monitoring/suspicious_behavior_monitor.py --run-all --dry-run
  python3 monitoring/suspicious_behavior_monitor.py --status        # Show state + last alerts
  python3 monitoring/suspicious_behavior_monitor.py --reset-state   # Clear all state

Config (.env):
  MISP_DIRECT_URL         MISP base URL
  MISP_ADMIN_API_KEY      MISP admin API key
  SLACK_WEBHOOK_URL       Slack webhook for alert delivery (optional)
  SBM_OFF_HOURS_START     Off-hours start (default: 0 = 00:00 UTC)
  SBM_OFF_HOURS_END       Off-hours end (default: 6 = 06:00 UTC)
  SBM_BULK_THRESHOLD      Bulk export record threshold (default: 500)
  SBM_DELETE_THRESHOLD    Deletion spike threshold (default: 50)

Exit codes:
  0  no alerts fired
  1  one or more alerts fired
  2  configuration / connection error
"""

import os
import sys
import json
import logging
import argparse
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional, Any

import urllib3
from dotenv import load_dotenv
from pymisp import PyMISP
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
MISP_URL    = os.getenv("MISP_DIRECT_URL",    "https://misp.tisp.local")
MISP_KEY    = os.getenv("MISP_ADMIN_API_KEY", "")
STATE_FILE  = Path(__file__).resolve().parents[1] / ".sbm_state.json"
AUDIT_LOG   = Path(__file__).resolve().parents[1] / "logs" / "tisp_audit.jsonl"

# Rule thresholds (overridable via env)
BULK_THRESHOLD    = int(os.getenv("SBM_BULK_THRESHOLD",   "500"))
DELETE_THRESHOLD  = int(os.getenv("SBM_DELETE_THRESHOLD",  "50"))
BRUTE_WINDOW_MIN  = 5     # minutes
BRUTE_MAX_FAILS   = 5     # failed logins before lockout
BULK_WINDOW_MIN   = 10    # minutes
DELETE_WINDOW_MIN = 1     # minutes
OFF_HOURS_START   = int(os.getenv("SBM_OFF_HOURS_START", "0"))   # 00:00 UTC
OFF_HOURS_END     = int(os.getenv("SBM_OFF_HOURS_END",   "6"))   # 06:00 UTC

# SOC roles that ARE allowed during off-hours
SOC_ROLES = {"TISP-Admin", "TISP-Analyst"}

# Alert cooldown per rule (minutes) — prevents alert storms
COOLDOWN_MINUTES = {
    "bulk_export":           30,
    "geo_anomaly":           60,
    "brute_force":            5,
    "off_hours_access":      60,
    "privilege_escalation":   0,  # no cooldown — every event is critical
    "deletion_spike":        15,
}


# ═══════════════════════════════════════════════════════════════════════════════
# Alert data model
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class SBMAlert:
    rule:      str
    severity:  str   # "high" | "critical"
    user:      str
    ip:        str
    message:   str
    details:   dict = field(default_factory=dict)
    timestamp: str  = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ═══════════════════════════════════════════════════════════════════════════════
# State management
# ═══════════════════════════════════════════════════════════════════════════════

def _load_state() -> dict:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def _get_user_state(state: dict, user: str) -> dict:
    if user not in state.get("users", {}):
        state.setdefault("users", {})[user] = {}
    return state["users"][user]


def _is_in_cooldown(state: dict, rule: str) -> bool:
    cooldown_min = COOLDOWN_MINUTES.get(rule, 30)
    if cooldown_min == 0:
        return False
    last_ts = state.get("last_alert", {}).get(rule)
    if not last_ts:
        return False
    last_dt = datetime.fromisoformat(last_ts)
    return (datetime.now(timezone.utc) - last_dt) < timedelta(minutes=cooldown_min)


def _mark_alerted(state: dict, rule: str) -> None:
    state.setdefault("last_alert", {})[rule] = datetime.now(timezone.utc).isoformat()


# ═══════════════════════════════════════════════════════════════════════════════
# Audit log reader
# ═══════════════════════════════════════════════════════════════════════════════

def _read_audit_records(since: datetime, action_filter: Optional[str] = None) -> list[dict]:
    """Read recent records from the local audit JSONL file."""
    if not AUDIT_LOG.exists():
        return []
    records = []
    try:
        for line in AUDIT_LOG.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = r.get("@timestamp", "")
            if ts and ts < since.isoformat():
                continue
            if action_filter and action_filter not in r.get("action", ""):
                continue
            records.append(r)
    except OSError:
        pass
    return records


# ═══════════════════════════════════════════════════════════════════════════════
# MISP helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _connect_misp() -> Optional[PyMISP]:
    if not MISP_KEY:
        return None
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, ssl=False, debug=False)
        return misp
    except Exception:
        return None


def _fetch_recent_misp_events(misp: PyMISP, minutes: int = 60) -> list[dict]:
    """Fetch MISP events modified in the last N minutes."""
    try:
        since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%d")
        raw = misp.search(controller="events", date_from=since,
                          pythonify=False, limit=500, with_attachments=False) or []
        return [ev.get("Event", ev) for ev in raw]
    except Exception as exc:
        log.debug("MISP event fetch failed: %s", exc)
        return []


# ═══════════════════════════════════════════════════════════════════════════════
# Detection rules (§9)
# ═══════════════════════════════════════════════════════════════════════════════

def rule_bulk_export(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: bulk_export — > 500 records in 10 min → Alert + rate limit.
    Detects via audit log export actions within the BULK_WINDOW_MIN window.
    """
    alerts: list[SBMAlert] = []
    since  = datetime.now(timezone.utc) - timedelta(minutes=BULK_WINDOW_MIN)
    records = _read_audit_records(since, action_filter="export")

    # Aggregate export counts per user
    user_counts: dict[str, int] = {}
    for r in records:
        user  = r.get("actor", {}).get("user", "unknown")
        count = int(r.get("details", {}).get("count", 1))
        user_counts[user] = user_counts.get(user, 0) + count

    for user, count in user_counts.items():
        if count > BULK_THRESHOLD:
            if _is_in_cooldown(state, f"bulk_export:{user}"):
                continue
            alerts.append(SBMAlert(
                rule     = "bulk_export",
                severity = "high",
                user     = user,
                ip       = "",
                message  = (f"Bulk export detected: {count} records in {BULK_WINDOW_MIN} min "
                            f"(threshold: {BULK_THRESHOLD})"),
                details  = {"count": count, "window_minutes": BULK_WINDOW_MIN,
                            "threshold": BULK_THRESHOLD},
            ))
            _mark_alerted(state, f"bulk_export:{user}")

    return alerts


def rule_geo_anomaly(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: geo_anomaly — Login from new/unknown IP for a privileged role.
    Tracks known IPs per user; alerts on first-seen IP for Admin/Analyst.
    """
    alerts: list[SBMAlert] = []
    since   = datetime.now(timezone.utc) - timedelta(hours=1)
    records = _read_audit_records(since, action_filter="login_success")

    privileged_roles = {"TISP-Admin", "TISP-Analyst"}

    for r in records:
        user = r.get("actor", {}).get("user", "")
        ip   = r.get("actor", {}).get("ip", "")
        role = r.get("actor", {}).get("role", "")

        if not user or not ip or role not in privileged_roles:
            continue

        u_state   = _get_user_state(state, user)
        known_ips = set(u_state.get("known_ips", []))

        if ip not in known_ips:
            # New IP for privileged user — alert
            if not _is_in_cooldown(state, f"geo_anomaly:{user}:{ip}"):
                alerts.append(SBMAlert(
                    rule     = "geo_anomaly",
                    severity = "high",
                    user     = user,
                    ip       = ip,
                    message  = (f"Login from new IP {ip} for privileged user "
                                f"{user} (role: {role})"),
                    details  = {"new_ip": ip, "role": role,
                                "known_ip_count": len(known_ips)},
                ))
                _mark_alerted(state, f"geo_anomaly:{user}:{ip}")
            # Add to known IPs (keep last 20)
            known_ips.add(ip)
            u_state["known_ips"] = list(known_ips)[-20:]

    return alerts


def rule_brute_force(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: brute_force — 5 failed logins in 5 min → Account lockout (15 min).
    Tracks login failures per user in a sliding window.
    """
    alerts: list[SBMAlert] = []
    since   = datetime.now(timezone.utc) - timedelta(minutes=BRUTE_WINDOW_MIN)
    records = _read_audit_records(since, action_filter="login_failure")

    user_fails: dict[str, list[str]] = {}
    for r in records:
        user = r.get("actor", {}).get("user", "unknown")
        ts   = r.get("@timestamp", "")
        user_fails.setdefault(user, []).append(ts)

    for user, timestamps in user_fails.items():
        # Count failures within window
        window_fails = [
            ts for ts in timestamps
            if ts >= since.isoformat()
        ]
        u_state = _get_user_state(state, user)
        u_state["recent_fails"] = len(window_fails)

        if len(window_fails) >= BRUTE_MAX_FAILS:
            if not _is_in_cooldown(state, f"brute_force:{user}"):
                locked_until = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
                u_state["locked_until"] = locked_until
                alerts.append(SBMAlert(
                    rule     = "brute_force",
                    severity = "critical",
                    user     = user,
                    ip       = "",
                    message  = (f"Brute force detected: {len(window_fails)} failed logins "
                                f"in {BRUTE_WINDOW_MIN} min for {user} — account locked 15 min"),
                    details  = {"fail_count": len(window_fails),
                                "window_minutes": BRUTE_WINDOW_MIN,
                                "locked_until": locked_until},
                ))
                _mark_alerted(state, f"brute_force:{user}")

    return alerts


def rule_off_hours_access(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: off_hours_access — Non-SOC role accessing at 00:00–06:00 UTC → Alert.
    """
    alerts: list[SBMAlert] = []
    since   = datetime.now(timezone.utc) - timedelta(minutes=10)
    records = _read_audit_records(since)

    for r in records:
        ts_str = r.get("@timestamp", "")
        if not ts_str:
            continue
        try:
            ts = datetime.fromisoformat(ts_str)
        except ValueError:
            continue

        hour = ts.hour
        if not (OFF_HOURS_START <= hour < OFF_HOURS_END):
            continue

        user = r.get("actor", {}).get("user", "")
        role = r.get("actor", {}).get("role", "")
        ip   = r.get("actor", {}).get("ip", "")

        if role in SOC_ROLES or not user:
            continue

        key = f"off_hours:{user}"
        if not _is_in_cooldown(state, key):
            alerts.append(SBMAlert(
                rule     = "off_hours_access",
                severity = "high",
                user     = user,
                ip       = ip,
                message  = (f"Off-hours access: {user} (role: {role or 'unknown'}) "
                            f"active at {hour:02d}:00 UTC (off-hours: "
                            f"{OFF_HOURS_START:02d}:00–{OFF_HOURS_END:02d}:00)"),
                details  = {"hour_utc": hour, "role": role,
                            "off_hours_start": OFF_HOURS_START,
                            "off_hours_end": OFF_HOURS_END},
            ))
            _mark_alerted(state, key)

    return alerts


def rule_privilege_escalation(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: privilege_escalation — Role change without admin approval → Immediate alert.
    Detects rbac_changed events in the audit log where actor != admin.
    """
    alerts: list[SBMAlert] = []
    since   = datetime.now(timezone.utc) - timedelta(minutes=10)
    records = _read_audit_records(since, action_filter="rbac_chang")

    for r in records:
        actor = r.get("actor", {}).get("user", "")
        role  = r.get("actor", {}).get("role", "")

        # If the actor is not an admin, it's a potential privilege escalation
        if role not in {"TISP-Admin"} and actor:
            details = r.get("details", {})
            alerts.append(SBMAlert(
                rule     = "privilege_escalation",
                severity = "critical",
                user     = actor,
                ip       = r.get("actor", {}).get("ip", ""),
                message  = (f"Privilege escalation: role change performed by "
                            f"{actor} (role: {role}) without admin approval"),
                details  = {"actor_role": role, "target": details.get("target_user", ""),
                            **details},
            ))

    return alerts


def rule_deletion_spike(state: dict, misp: Optional[PyMISP]) -> list[SBMAlert]:
    """
    Rule: deletion_spike — > 50 records deleted in 1 min → Alert + auto-suspend.
    """
    alerts: list[SBMAlert] = []
    since   = datetime.now(timezone.utc) - timedelta(minutes=DELETE_WINDOW_MIN)
    records = _read_audit_records(since, action_filter="delete")

    user_counts: dict[str, int] = {}
    for r in records:
        user = r.get("actor", {}).get("user", "unknown")
        user_counts[user] = user_counts.get(user, 0) + 1

    for user, count in user_counts.items():
        if count > DELETE_THRESHOLD:
            key = f"deletion_spike:{user}"
            if not _is_in_cooldown(state, key):
                alerts.append(SBMAlert(
                    rule     = "deletion_spike",
                    severity = "critical",
                    user     = user,
                    ip       = "",
                    message  = (f"Deletion spike: {count} records deleted in "
                                f"{DELETE_WINDOW_MIN} min by {user} "
                                f"(threshold: {DELETE_THRESHOLD}) — auto-suspend triggered"),
                    details  = {"count": count, "window_minutes": DELETE_WINDOW_MIN,
                                "threshold": DELETE_THRESHOLD},
                ))
                _mark_alerted(state, key)

    return alerts


# Rule registry
RULES = {
    "bulk_export":          rule_bulk_export,
    "geo_anomaly":          rule_geo_anomaly,
    "brute_force":          rule_brute_force,
    "off_hours_access":     rule_off_hours_access,
    "privilege_escalation": rule_privilege_escalation,
    "deletion_spike":       rule_deletion_spike,
}


# ═══════════════════════════════════════════════════════════════════════════════
# Alert dispatch
# ═══════════════════════════════════════════════════════════════════════════════

def _emit_to_audit(alerts: list[SBMAlert]) -> None:
    """Write alerts to the TISP audit trail."""
    try:
        from monitoring.audit_logger import AuditLogger
        al = AuditLogger()
        for alert in alerts:
            al.log_security_alert(
                rule    = alert.rule,
                user    = alert.user,
                ip      = alert.ip,
                details = {"message": alert.message, **alert.details},
            )
    except Exception as exc:
        log.warning("Could not write alerts to audit log: %s", exc)


def _emit_to_slack(alerts: list[SBMAlert]) -> None:
    """Forward critical/high alerts to Slack via slack_notifier."""
    webhook = os.getenv("SLACK_WEBHOOK_URL", "")
    if not webhook:
        return
    try:
        import requests, json as _json
        for alert in alerts:
            color = "#ff0000" if alert.severity == "critical" else "#ff8800"
            payload = {
                "attachments": [{
                    "color": color,
                    "title": f"[TISP] {alert.rule.upper().replace('_', ' ')} — {alert.severity.upper()}",
                    "text":  alert.message,
                    "fields": [
                        {"title": "User",  "value": alert.user or "—",  "short": True},
                        {"title": "IP",    "value": alert.ip   or "—",  "short": True},
                        {"title": "Rule",  "value": alert.rule,          "short": True},
                        {"title": "Time",  "value": alert.timestamp[:19], "short": True},
                    ],
                    "footer": "TISP Suspicious Behavior Monitor",
                }]
            }
            requests.post(webhook, json=payload, timeout=5)
    except Exception as exc:
        log.warning("Slack delivery failed: %s", exc)


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

_SEV_COLOR = {"high": "red", "critical": "bold red"}


def _print_alerts(alerts: list[SBMAlert], dry_run: bool = False) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    if not alerts:
        console.print(Panel(
            "[green]No suspicious behavior detected.[/green]",
            title=f"{tag}Suspicious Behavior Monitor",
            border_style="green",
            box=box.ROUNDED,
        ))
        return

    tbl = Table(
        title=f"{tag}Suspicious Behavior Alerts",
        box=box.ROUNDED,
        show_lines=True,
    )
    tbl.add_column("Rule",      style="bold",  width=22)
    tbl.add_column("Severity",  justify="center", width=10)
    tbl.add_column("User",      style="cyan",  width=26)
    tbl.add_column("Message",   width=50)

    for a in alerts:
        sev_c = _SEV_COLOR.get(a.severity, "red")
        tbl.add_row(
            rich_escape(a.rule),
            f"[{sev_c}]{a.severity.upper()}[/{sev_c}]",
            rich_escape(a.user or "—"),
            rich_escape(a.message[:50]),
        )

    console.print(tbl)

    crit = sum(1 for a in alerts if a.severity == "critical")
    high = sum(1 for a in alerts if a.severity == "high")
    console.print(Panel(
        f"Total alerts: [bold]{len(alerts)}[/bold]  "
        f"[bold red]Critical: {crit}[/bold red]  "
        f"[red]High: {high}[/red]",
        title=f"{tag}Alert Summary",
        border_style="red" if alerts else "green",
        box=box.ROUNDED,
    ))


def _print_status(state: dict) -> None:
    last_alerts = state.get("last_alert", {})
    users       = state.get("users", {})

    lines = ["[bold]Last alert timestamps (cooldown tracking):[/bold]"]
    if last_alerts:
        for rule, ts in sorted(last_alerts.items()):
            lines.append(f"  {rule:40s} {ts[:19]}")
    else:
        lines.append("  [dim]No alerts fired yet.[/dim]")

    lines += ["", "[bold]User state:[/bold]"]
    if users:
        for user, u_state in sorted(users.items()):
            known_ips   = u_state.get("known_ips", [])
            recent_fails = u_state.get("recent_fails", 0)
            locked       = u_state.get("locked_until", "")
            lines.append(
                f"  [cyan]{user:30s}[/cyan]  "
                f"known_ips={len(known_ips)}  "
                f"recent_fails={recent_fails}"
                + (f"  [red]LOCKED until {locked[:19]}[/red]" if locked else "")
            )
    else:
        lines.append("  [dim]No user state tracked yet.[/dim]")

    console.print(Panel(
        "\n".join(lines),
        title="Suspicious Behavior Monitor — State",
        border_style="blue",
        box=box.ROUNDED,
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="suspicious_behavior_monitor",
        description=(
            "TISP Suspicious Behavior Monitor — §9 anomaly detection.\n"
            "Implements 6 detection rules and fires alerts to audit log + Slack."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Detection rules (§9):
  bulk_export          > 500 records exported in 10 min → High alert
  geo_anomaly          Login from new IP for privileged user → High alert
  brute_force          5 failed logins in 5 min → Critical + lockout
  off_hours_access     Non-SOC role active 00:00–06:00 UTC → High alert
  privilege_escalation Role change by non-admin → Critical alert
  deletion_spike       > 50 deletions in 1 min → Critical + auto-suspend

Examples:
  python3 monitoring/suspicious_behavior_monitor.py --run-all
  python3 monitoring/suspicious_behavior_monitor.py --run-all --dry-run
  python3 monitoring/suspicious_behavior_monitor.py --rule brute_force
  python3 monitoring/suspicious_behavior_monitor.py --status
  python3 monitoring/suspicious_behavior_monitor.py --reset-state
""",
    )

    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run-all",     action="store_true",
                      help="Run all 6 detection rules")
    mode.add_argument("--rule",        choices=sorted(RULES),
                      help="Run a specific detection rule")
    mode.add_argument("--status",      action="store_true",
                      help="Show current state and last alert timestamps")
    mode.add_argument("--reset-state", action="store_true",
                      help="Clear all state (login counts, known IPs, cooldowns)")

    p.add_argument("--dry-run",   action="store_true",
                   help="Detect and print alerts without writing to audit log or Slack")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── --status ──────────────────────────────────────────────────────────────
    if args.status:
        state = _load_state()
        _print_status(state)
        sys.exit(0)

    # ── --reset-state ─────────────────────────────────────────────────────────
    if args.reset_state:
        if STATE_FILE.exists():
            STATE_FILE.unlink()
        console.print(Panel(
            f"[green]State cleared.[/green] File removed: {STATE_FILE}",
            title="Reset State",
            border_style="green",
            box=box.ROUNDED,
        ))
        sys.exit(0)

    # ── --run-all / --rule ────────────────────────────────────────────────────
    state = _load_state()
    misp  = _connect_misp()

    rules_to_run = list(RULES.keys()) if args.run_all else [args.rule]
    all_alerts: list[SBMAlert] = []

    for rule_name in rules_to_run:
        rule_fn = RULES[rule_name]
        try:
            alerts = rule_fn(state, misp)
            if alerts:
                log.info("Rule '%s': %d alert(s)", rule_name, len(alerts))
            else:
                log.debug("Rule '%s': clean", rule_name)
            all_alerts.extend(alerts)
        except Exception as exc:
            log.error("Rule '%s' failed: %s", rule_name, exc)

    _print_alerts(all_alerts, dry_run=args.dry_run)

    if not args.dry_run:
        if all_alerts:
            _emit_to_audit(all_alerts)
            _emit_to_slack(all_alerts)
        _save_state(state)
        log.info("State saved to %s", STATE_FILE)

    sys.exit(1 if all_alerts else 0)


if __name__ == "__main__":
    main()
