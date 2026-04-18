#!/usr/bin/env python3
"""
Slack / Teams Notifier
======================
Sends TISP platform alerts to Slack (and optionally Microsoft Teams) via
incoming webhooks.

Alert types (mapped to Kibana alerting rules in master_reference_report §13.3):
  misp-events    — poll MISP for new HIGH/MEDIUM severity events; post one
                   summary per qualifying event (deduplicated via state file)
  ioc-spike      — compare last-hour IOC submissions vs. 24-h hourly average;
                   alert HIGH if > 2× average  [Kibana rule: Slack + email]
  threat-family  — scan MISP events for unrecognised malware families;
                   alert MEDIUM per new family  [Kibana rule: Slack]
  service-health — HTTP health-check all TISP services; alert CRITICAL on
                   any failure  [Kibana rule: PagerDuty / Slack]
  test           — post a test message to verify webhook connectivity

Delivery targets:
  Slack  — Incoming Webhook (Block Kit attachments with colour coding)
  Teams  — Incoming Webhook (MessageCard format)  [optional]

Usage:
  python3 integrations/slack_notifier.py --alert-type misp-events
  python3 integrations/slack_notifier.py --alert-type ioc-spike
  python3 integrations/slack_notifier.py --alert-type threat-family
  python3 integrations/slack_notifier.py --alert-type service-health
  python3 integrations/slack_notifier.py --alert-type test
  python3 integrations/slack_notifier.py --alert-type all
  python3 integrations/slack_notifier.py --alert-type misp-events --dry-run
  python3 integrations/slack_notifier.py --alert-type misp-events --since 2026-04-01
  python3 integrations/slack_notifier.py --alert-type misp-events --min-threat-level 1
  python3 integrations/slack_notifier.py --reset-state

Config (.env):
  MISP_DIRECT_URL           MISP base URL
  MISP_ADMIN_API_KEY        MISP API key

  SLACK_WEBHOOK_URL         Slack incoming webhook URL
  TEAMS_WEBHOOK_URL         Microsoft Teams webhook URL (optional)
  SLACK_MIN_SEVERITY        Minimum severity to notify: low/medium/high/critical
                            (default: medium)
  SLACK_PLATFORM_URL        Base URL shown in messages (default: https://tisp.local)

Severity → Kibana alert mapping:
  CRITICAL  service down, failed-auth spike      #FF0000
  HIGH      IOC spike (>2×), bulk export         #FF6600
  MEDIUM    new threat family                    #FFD700
  LOW       low-trust source submission          #36A64F

Exit codes:
  0  all messages delivered successfully
  1  partial failure (some webhooks failed)
  2  configuration / connection error
"""

import os
import sys
import json
import time
import logging
import argparse
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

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
MISP_URL     = os.getenv("MISP_DIRECT_URL", "https://misp.tisp.local")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

SLACK_WEBHOOK_URL  = os.getenv("SLACK_WEBHOOK_URL", "")
TEAMS_WEBHOOK_URL  = os.getenv("TEAMS_WEBHOOK_URL", "")
SLACK_MIN_SEVERITY = os.getenv("SLACK_MIN_SEVERITY", "medium").lower()
PLATFORM_URL       = os.getenv("SLACK_PLATFORM_URL", "https://tisp.local")

STATE_FILE = Path(__file__).parent / ".slack_state.json"

# ── Severity constants ────────────────────────────────────────────────────────
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SEVERITY_COLOR = {
    "critical": "#FF0000",
    "high":     "#FF6600",
    "medium":   "#FFD700",
    "low":      "#36A64F",
    "info":     "#0078D7",
}

SEVERITY_EMOJI = {
    "critical": "🚨",
    "high":     "🔴",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "ℹ️",
}

# MISP threat_level_id → normalised severity string
THREAT_LEVEL_SEV = {1: "high", 2: "medium", 3: "low", 4: "low"}

# TISP service health endpoints (service name → URL)
TISP_SERVICES = {
    "MISP":    os.getenv("MISP_DIRECT_URL", "https://misp.tisp.local"),
    "OpenCTI": "https://opencti.tisp.local",
    "TheHive": os.getenv("THEHIVE_URL", "https://thehive.tisp.local"),
    "Kibana":  "https://kibana.tisp.local",
    "TAXII":   "https://taxii.tisp.local/taxii/",
}

# Malware-family galaxy/tag keywords used by threat-family detection
FAMILY_KEYWORDS = ("malware", "ransomware", "rat", "banker", "trojan", "backdoor", "worm")

# State-file key for known baseline malware families
BASELINE_FAMILIES_KEY = "known_malware_families"


# ═══════════════════════════════════════════════════════════════════════════════
# State management
# ═══════════════════════════════════════════════════════════════════════════════

def _load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            log.warning("State file corrupted — starting fresh.")
    return {
        "sent_event_ids":         [],
        "sent_spike_timestamps":  [],
        "known_malware_families": [],
        "sent_family_alerts":     [],
        "last_health_alert":      {},
        "last_run":               {},
    }


def _save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ═══════════════════════════════════════════════════════════════════════════════
# MISP connection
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


# ── Small helpers ─────────────────────────────────────────────────────────────

def _tlp_from_tags(tags: list) -> str:
    for t in tags:
        name = (t.get("name", "") if isinstance(t, dict) else str(t)).lower()
        if "tlp:red"          in name: return "RED"
        if "tlp:amber+strict" in name: return "AMBER+STRICT"
        if "tlp:amber"        in name: return "AMBER"
        if "tlp:green"        in name: return "GREEN"
    return "WHITE"


def _severity_passes_filter(severity: str) -> bool:
    """True if severity meets or exceeds the configured minimum."""
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(SLACK_MIN_SEVERITY, 1)


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _ts_utc(ts: int) -> str:
    if not ts:
        return "unknown"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _event_dict(raw_ev: dict) -> dict:
    """Normalise a raw MISP search result to a plain event dict."""
    return raw_ev.get("Event", raw_ev) if "Event" in raw_ev else raw_ev


# ═══════════════════════════════════════════════════════════════════════════════
# Slack / Teams payload builders
# ═══════════════════════════════════════════════════════════════════════════════

def build_slack_payload(
    alert_type: str,
    severity:   str,
    title:      str,
    body:       str,
    fields:     list[dict],
    footer:     str = "",
) -> dict:
    """
    Build a Slack Block Kit payload using a colour-coded attachment.

    fields: list of {"label": str, "value": str}
    Slack renders fields as a two-column mrkdwn grid (max 10 per section).
    """
    sev   = severity.lower()
    color = SEVERITY_COLOR.get(sev, "#888888")
    emoji = SEVERITY_EMOJI.get(sev, "•")

    header_text = f"{emoji} {severity.upper()}: {title}"

    # Convert fields to Slack mrkdwn field objects
    slack_fields = [
        {"type": "mrkdwn", "text": f"*{f['label']}:*\n{f['value']}"}
        for f in fields
    ]

    blocks: list[dict] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": header_text, "emoji": True},
        },
    ]

    # Chunk into sections of 10 (Slack limit)
    for i in range(0, len(slack_fields), 10):
        blocks.append({
            "type":   "section",
            "fields": slack_fields[i:i + 10],
        })

    if body:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": body},
        })

    blocks.append({"type": "divider"})
    blocks.append({
        "type": "context",
        "elements": [
            {
                "type": "mrkdwn",
                "text": (
                    f"*TISP Platform* | {PLATFORM_URL} | "
                    f"Alert: `{alert_type}` | {footer or _now_utc()}"
                ),
            }
        ],
    })

    return {
        "attachments": [
            {
                "color":  color,
                "blocks": blocks,
            }
        ]
    }


def build_teams_payload(
    alert_type: str,
    severity:   str,
    title:      str,
    body:       str,
    fields:     list[dict],
) -> dict:
    """Build a Microsoft Teams MessageCard payload."""
    sev    = severity.lower()
    color  = SEVERITY_COLOR.get(sev, "#888888").lstrip("#")
    emoji  = SEVERITY_EMOJI.get(sev, "•")
    header = f"{emoji} {severity.upper()}: {title}"

    facts = [{"name": f["label"], "value": str(f["value"])} for f in fields]
    facts += [
        {"name": "Alert Type",   "value": alert_type},
        {"name": "Generated at", "value": _now_utc()},
        {"name": "Platform",     "value": PLATFORM_URL},
    ]

    return {
        "@type":      "MessageCard",
        "@context":   "http://schema.org/extensions",
        "themeColor": color,
        "summary":    header,
        "sections": [
            {
                "activityTitle":    header,
                "activitySubtitle": "TISP Threat Intelligence Sharing Platform",
                "facts":            facts,
                "text":             body or "",
                "markdown":         True,
            }
        ],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Webhook delivery
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class DeliveryResult:
    target: str
    ok:     bool
    status: int = 0
    error:  str = ""


def _post_webhook(url: str, payload: dict, label: str) -> DeliveryResult:
    try:
        r = requests.post(
            url,
            json=payload,
            timeout=15,
            headers={"Content-Type": "application/json"},
        )
        if r.status_code == 200:
            log.info("Webhook delivered to %s (200 OK)", label)
            return DeliveryResult(target=label, ok=True, status=200)
        log.warning("Webhook %s returned %d: %s", label, r.status_code, r.text[:120])
        return DeliveryResult(
            target=label, ok=False, status=r.status_code, error=r.text[:120]
        )
    except requests.RequestException as exc:
        log.error("Webhook delivery to %s failed: %s", label, exc)
        return DeliveryResult(target=label, ok=False, error=str(exc))


def deliver_alert(
    alert_type: str,
    severity:   str,
    title:      str,
    body:       str,
    fields:     list[dict],
    dry_run:    bool = False,
    footer:     str  = "",
) -> list[DeliveryResult]:
    """
    Deliver an alert to all configured webhook targets.
    In dry-run mode, prints the formatted payload instead of posting.
    Dry-run always shows the payload regardless of whether webhook URLs are set.
    """
    results: list[DeliveryResult] = []

    slack_payload = build_slack_payload(alert_type, severity, title, body, fields, footer)
    teams_payload = build_teams_payload(alert_type, severity, title, body, fields)

    # ── Dry-run: always print payload, never post ──────────────────────────────
    if dry_run:
        preview = json.dumps(slack_payload, indent=2)
        console.print(
            Panel(
                f"[bold]Slack payload (truncated):[/bold]\n"
                f"[dim]{preview[:1200]}{'…' if len(preview) > 1200 else ''}[/dim]",
                title=f"[yellow][DRY-RUN][/yellow] {title[:70]}",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
        results.append(DeliveryResult(target="slack", ok=True, status=0))
        if TEAMS_WEBHOOK_URL:
            results.append(DeliveryResult(target="teams", ok=True, status=0))
        return results

    # ── Live delivery ──────────────────────────────────────────────────────────
    if not SLACK_WEBHOOK_URL and not TEAMS_WEBHOOK_URL:
        log.warning(
            "No webhook URLs configured — set SLACK_WEBHOOK_URL or "
            "TEAMS_WEBHOOK_URL in .env"
        )
        return results

    if SLACK_WEBHOOK_URL:
        results.append(_post_webhook(SLACK_WEBHOOK_URL, slack_payload, "Slack"))

    if TEAMS_WEBHOOK_URL:
        results.append(_post_webhook(TEAMS_WEBHOOK_URL, teams_payload, "Teams"))

    return results


# ═══════════════════════════════════════════════════════════════════════════════
# Alert type 1 — MISP Events
# (master_reference_report §12.1: "Platform → Slack | On alert | Summary notifications")
# ═══════════════════════════════════════════════════════════════════════════════

def alert_misp_events(
    misp:             PyMISP,
    state:            dict,
    since:            Optional[str],
    min_threat_level: int,
    dry_run:          bool,
) -> list[dict]:
    """
    Poll MISP for new HIGH / MEDIUM severity events and send one Slack alert
    per qualifying event.  Deduplicates via sent_event_ids in the state file.
    """
    sent_ids = set(state.get("sent_event_ids", []))
    results:  list[dict] = []

    kwargs: dict = {"pythonify": False, "limit": 100, "with_attachments": False}
    if since:
        kwargs["date_from"] = since

    try:
        raw = misp.search(controller="events", **kwargs)
    except Exception as exc:
        log.error("MISP search failed: %s", exc)
        return results

    if not isinstance(raw, list):
        log.warning("MISP search returned unexpected type: %s", type(raw))
        return results

    qualifying = []
    for ev in raw:
        event  = _event_dict(ev)
        ev_id  = str(event.get("id", ""))
        tl     = int(event.get("threat_level_id", 4))
        if ev_id in sent_ids:
            continue
        if tl > min_threat_level:
            continue
        qualifying.append((ev_id, event, tl))

    log.info(
        "misp-events: %d qualifying event(s) to notify (fetched %d total)",
        len(qualifying), len(raw),
    )

    for ev_id, event, tl in qualifying:
        severity = THREAT_LEVEL_SEV.get(tl, "low")
        if not _severity_passes_filter(severity):
            log.debug("Event #%s severity=%s below filter — skipping", ev_id, severity)
            continue

        tags      = event.get("Tag", [])
        tlp       = _tlp_from_tags(tags)
        ts        = int(event.get("timestamp", 0))
        org       = event.get("Org",  {}).get("name", "unknown")
        orgc      = event.get("Orgc", {}).get("name", "unknown")
        attr_cnt  = int(event.get("attribute_count", 0))
        info      = event.get("info", "No description")[:200]
        tag_names = [t.get("name", "") for t in tags if t.get("name")]

        fields = [
            {"label": "MISP Event ID",   "value": f"#{ev_id}"},
            {"label": "Threat Level",    "value": f"{severity.upper()} (level {tl})"},
            {"label": "TLP",             "value": tlp},
            {"label": "Submitting Org",  "value": orgc},
            {"label": "Owning Org",      "value": org},
            {"label": "IOC Count",       "value": str(attr_cnt)},
            {"label": "Event Time",      "value": _ts_utc(ts)},
        ]
        if tag_names:
            fields.append({"label": "Tags", "value": ", ".join(tag_names[:8])})

        misp_link = f"{MISP_URL}/events/view/{ev_id}"
        body      = f"*Event:* {info}\n<{misp_link}|View in MISP>"

        delivery = deliver_alert(
            alert_type = "misp-events",
            severity   = severity,
            title      = f"New MISP Event #{ev_id}",
            body       = body,
            fields     = fields,
            dry_run    = dry_run,
        )

        sent = all(r.ok for r in delivery) if delivery else False
        if sent and not dry_run:
            sent_ids.add(ev_id)

        results.append({
            "alert_type": "misp-events",
            "ev_id":      ev_id,
            "severity":   severity,
            "title":      info[:60],
            "fired":      True,
            "sent":       sent,
            "targets":    [r.target for r in delivery if r.ok],
        })

    state["sent_event_ids"] = list(sent_ids)
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# Alert type 2 — IOC Spike
# (master_reference_report §13.3: "> 2× average submissions in 1h → HIGH → Slack + email")
# ═══════════════════════════════════════════════════════════════════════════════

def alert_ioc_spike(
    misp:    PyMISP,
    state:   dict,
    dry_run: bool,
) -> list[dict]:
    """
    Compare IOC attribute submissions in the last 1 hour vs. the 23-hour
    baseline average.  Fire a HIGH alert if last-hour count > 2× the average
    and the absolute count exceeds a minimum threshold (avoids noise at low
    volumes).  Repeat alerts are suppressed for 1 hour.
    """
    now          = datetime.now(timezone.utc)
    one_h_ago    = now - timedelta(hours=1)
    twenty4_ago  = now - timedelta(hours=24)

    def _count_in_window(ts_from: int, ts_to: int, raw_attrs: list) -> int:
        return sum(
            1 for item in raw_attrs
            if ts_from <= int((_event_dict(item)).get("timestamp", 0)) <= ts_to
        )

    count_1h = count_24h = 0
    try:
        attrs_24h = misp.search(
            controller="attributes",
            date_from=twenty4_ago.strftime("%Y-%m-%d"),
            pythonify=False,
            limit=10000,
        )
        if isinstance(attrs_24h, list):
            ts_1h_from = int(one_h_ago.timestamp())
            ts_now     = int(now.timestamp())
            ts_24h_from = int(twenty4_ago.timestamp())

            count_1h  = _count_in_window(ts_1h_from, ts_now, attrs_24h)
            count_24h = _count_in_window(ts_24h_from, ts_now, attrs_24h)
    except Exception as exc:
        log.warning("IOC count query failed: %s", exc)

    # 23-hour baseline (excluding the last hour)
    count_23h  = max(count_24h - count_1h, 0)
    avg_hourly = count_23h / 23.0 if count_23h > 0 else 0.0
    ratio      = (count_1h / avg_hourly) if avg_hourly > 0 else 0.0
    is_spike   = count_1h >= 10 and ratio > 2.0

    log.info(
        "ioc-spike: last_1h=%d  23h_avg/h=%.1f  ratio=%.2fx  spike=%s",
        count_1h, avg_hourly, ratio, is_spike,
    )

    if not is_spike:
        return [{
            "alert_type": "ioc-spike",
            "fired":      False,
            "count_1h":   count_1h,
            "avg":        round(avg_hourly, 1),
            "ratio":      round(ratio, 2),
        }]

    # Suppress repeat alerts within 1 hour
    sent_spikes = state.get("sent_spike_timestamps", [])
    cutoff      = (now - timedelta(hours=1)).isoformat()
    recent      = [s for s in sent_spikes if s >= cutoff]
    if recent and not dry_run:
        log.info("ioc-spike: already alerted within 1h — suppressing.")
        return [{
            "alert_type": "ioc-spike",
            "fired":      False,
            "suppressed": True,
            "count_1h":   count_1h,
        }]

    fields = [
        {"label": "IOCs (last 1h)",    "value": str(count_1h)},
        {"label": "Hourly Avg (23h)",  "value": str(round(avg_hourly, 1))},
        {"label": "Spike Ratio",       "value": f"{ratio:.1f}× baseline"},
        {"label": "Threshold",         "value": "> 2× average"},
        {"label": "Alert Time",        "value": _now_utc()},
    ]
    body = (
        f"IOC submission rate is *{ratio:.1f}× above* the 23-hour hourly average.\n"
        "This may indicate an active campaign being observed across multiple "
        "organisations — review recent MISP events immediately."
    )

    delivery = deliver_alert(
        alert_type = "ioc-spike",
        severity   = "high",
        title      = f"IOC Volume Spike: {count_1h} IOCs in 1h ({ratio:.1f}× avg)",
        body       = body,
        fields     = fields,
        dry_run    = dry_run,
    )

    sent = all(r.ok for r in delivery) if delivery else False
    if sent and not dry_run:
        state["sent_spike_timestamps"] = recent + [now.isoformat()]

    return [{
        "alert_type": "ioc-spike",
        "severity":   "high",
        "fired":      True,
        "count_1h":   count_1h,
        "avg":        round(avg_hourly, 1),
        "ratio":      round(ratio, 2),
        "sent":       sent,
    }]


# ═══════════════════════════════════════════════════════════════════════════════
# Alert type 3 — New Threat Family
# (master_reference_report §13.3: "Unrecognised malware family → MEDIUM → Slack")
# ═══════════════════════════════════════════════════════════════════════════════

def alert_threat_family(
    misp:    PyMISP,
    state:   dict,
    since:   Optional[str],
    dry_run: bool,
) -> list[dict]:
    """
    Scan MISP event tags for malware-family galaxy tags not previously seen.
    Send one MEDIUM alert per new family.  Builds and persists a baseline of
    known families in the state file so subsequent runs only alert on truly
    new discoveries.
    """
    results: list[dict] = []
    known_families   = set(state.get(BASELINE_FAMILIES_KEY, []))
    alerted_families = set(state.get("sent_family_alerts", []))

    kwargs: dict = {"pythonify": False, "limit": 200}
    if since:
        kwargs["date_from"] = since

    try:
        raw = misp.search(controller="events", **kwargs)
    except Exception as exc:
        log.error("MISP search failed: %s", exc)
        return results

    if not isinstance(raw, list):
        return results

    # Map: family_tag → list of event IDs where it appears
    new_families: dict[str, list[str]] = {}

    for ev in raw:
        event  = _event_dict(ev)
        ev_id  = str(event.get("id", ""))
        tags   = event.get("Tag", [])
        for t in tags:
            name = (t.get("name", "") if isinstance(t, dict) else str(t)).strip()
            # Only inspect tags that look like malware/threat-family galaxy entries
            if not any(kw in name.lower() for kw in FAMILY_KEYWORDS):
                continue
            if name in known_families:
                continue
            if name in alerted_families:
                continue
            new_families.setdefault(name, []).append(ev_id)

    log.info("threat-family: %d new family tag(s) detected", len(new_families))

    if not new_families:
        # Update baseline with current tag universe so future runs stay accurate
        for ev in raw:
            event = _event_dict(ev)
            for t in event.get("Tag", []):
                name = (t.get("name", "") if isinstance(t, dict) else str(t)).strip()
                if any(kw in name.lower() for kw in FAMILY_KEYWORDS):
                    known_families.add(name)
        state[BASELINE_FAMILIES_KEY] = list(known_families)
        results.append({"alert_type": "threat-family", "fired": False, "new_count": 0})
        return results

    for family, ev_ids in new_families.items():
        severity = "medium"
        if not _severity_passes_filter(severity):
            continue

        fields = [
            {"label": "New Family Tag",    "value": family},
            {"label": "Seen in Events",    "value": ", ".join(f"#{i}" for i in ev_ids[:5])},
            {"label": "Occurrence Count",  "value": str(len(ev_ids))},
            {"label": "Detection Time",    "value": _now_utc()},
        ]
        body = (
            f"A previously unseen threat family has been identified in MISP events.\n"
            f"*Family tag:* `{family}`\n"
            "Analysts should review, correlate with existing intelligence, and "
            "update the platform taxonomy if appropriate."
        )

        delivery = deliver_alert(
            alert_type = "threat-family",
            severity   = severity,
            title      = f"New Threat Family: {family[:70]}",
            body       = body,
            fields     = fields,
            dry_run    = dry_run,
        )

        sent = all(r.ok for r in delivery) if delivery else False
        if sent and not dry_run:
            alerted_families.add(family)
            known_families.add(family)

        results.append({
            "alert_type": "threat-family",
            "severity":   severity,
            "fired":      True,
            "family":     family,
            "ev_ids":     ev_ids,
            "sent":       sent,
        })

    state[BASELINE_FAMILIES_KEY] = list(known_families)
    state["sent_family_alerts"]  = list(alerted_families)
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# Alert type 4 — Service Health Check
# (master_reference_report §13.3: "Health check fails → CRITICAL → PagerDuty / Slack")
# ═══════════════════════════════════════════════════════════════════════════════

def alert_service_health(
    state:   dict,
    dry_run: bool,
) -> list[dict]:
    """
    HTTP health-check every TISP service endpoint.  Send a CRITICAL alert
    when one or more services fail to respond with HTTP < 500.  Repeat alerts
    for the same set of failed services are suppressed for 30 minutes.
    """
    now             = datetime.now(timezone.utc)
    failed_services: list[str] = []
    checked:         list[dict] = []

    for svc_name, svc_url in TISP_SERVICES.items():
        ok      = False
        latency = 0.0
        error   = ""
        try:
            t0      = time.monotonic()
            r       = requests.get(svc_url, timeout=5, verify=False, allow_redirects=True)
            latency = (time.monotonic() - t0) * 1000
            ok      = r.status_code < 500
        except requests.RequestException as exc:
            error = str(exc)[:80]

        checked.append({
            "service": svc_name,
            "url":     svc_url,
            "status":  "UP" if ok else "DOWN",
            "latency": f"{latency:.0f}ms" if ok else "—",
            "error":   error,
        })
        if not ok:
            failed_services.append(svc_name)

    up_count = len(checked) - len(failed_services)
    log.info(
        "service-health: %d/%d UP — down: %s",
        up_count, len(checked), failed_services or "none",
    )

    if not failed_services:
        return [{
            "alert_type": "service-health",
            "fired":      False,
            "checked":    len(checked),
            "all_up":     True,
        }]

    # Suppress repeat alerts for the same failure set within 30 minutes
    last_alerts: dict = state.get("last_health_alert") or {}
    failure_key = ",".join(sorted(failed_services))
    cutoff      = (now - timedelta(minutes=30)).isoformat()
    last_ts     = last_alerts.get(failure_key, "")
    if last_ts and last_ts >= cutoff and not dry_run:
        log.info(
            "service-health: same failure already alerted within 30 min — suppressing."
        )
        return [{
            "alert_type": "service-health",
            "fired":      False,
            "suppressed": True,
            "failed":     failed_services,
        }]

    svc_lines = []
    for svc in checked:
        icon = "✅" if svc["status"] == "UP" else "❌"
        svc_lines.append(f"{icon} *{svc['service']}* — {svc['status']} ({svc['latency']})")

    fields = [
        {"label": "Failed Services",  "value": ", ".join(failed_services)},
        {"label": "Services Checked", "value": str(len(checked))},
        {"label": "Services UP",      "value": str(up_count)},
        {"label": "Check Time",       "value": _now_utc()},
    ]

    # Append error detail for downed services
    for svc in checked:
        if svc["status"] == "DOWN" and svc["error"]:
            fields.append({"label": f"{svc['service']} Error", "value": svc["error"][:80]})

    body = "\n".join(svc_lines)

    delivery = deliver_alert(
        alert_type = "service-health",
        severity   = "critical",
        title      = f"TISP Service Down: {', '.join(failed_services)}",
        body       = body,
        fields     = fields,
        dry_run    = dry_run,
    )

    sent = all(r.ok for r in delivery) if delivery else False
    if sent and not dry_run:
        last_alerts[failure_key]   = now.isoformat()
        state["last_health_alert"] = last_alerts

    return [{
        "alert_type": "service-health",
        "severity":   "critical",
        "fired":      True,
        "failed":     failed_services,
        "checked":    len(checked),
        "sent":       sent,
    }]


# ═══════════════════════════════════════════════════════════════════════════════
# Alert type 5 — Test Message
# ═══════════════════════════════════════════════════════════════════════════════

def alert_test(dry_run: bool) -> list[dict]:
    """Send a test message to verify webhook connectivity and message formatting."""
    fields = [
        {"label": "Test Type",    "value": "Webhook connectivity check"},
        {"label": "Platform",     "value": "TISP Threat Intelligence Sharing Platform"},
        {"label": "Script",       "value": "slack_notifier.py"},
        {"label": "Timestamp",    "value": _now_utc()},
        {"label": "Slack Target", "value": SLACK_WEBHOOK_URL[:40] + "…" if SLACK_WEBHOOK_URL else "not configured"},
        {"label": "Teams Target", "value": TEAMS_WEBHOOK_URL[:40] + "…" if TEAMS_WEBHOOK_URL else "not configured"},
        {"label": "Result",       "value": "✅ Webhook delivery confirmed" if not dry_run else "📋 Dry-run only"},
    ]
    body = (
        "This is a *test alert* from the TISP Slack Notifier.\n"
        "If you received this message, webhook delivery is working correctly.\n\n"
        "*Configured alert types:* `misp-events` | `ioc-spike` | "
        "`threat-family` | `service-health`"
    )

    delivery = deliver_alert(
        alert_type = "test",
        severity   = "info",
        title      = "TISP Alert System — Test Message",
        body       = body,
        fields     = fields,
        dry_run    = dry_run,
    )

    return [{
        "alert_type": "test",
        "severity":   "info",
        "fired":      True,
        "sent":       all(r.ok for r in delivery) if delivery else False,
        "targets":    [r.target for r in delivery if r.ok],
    }]


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output helpers
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class RunSummary:
    total_fired:  int = 0
    total_sent:   int = 0
    total_failed: int = 0
    rows: list[dict] = field(default_factory=list)


_SEV_COLOR = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "green",
    "info":     "cyan",
}


def _collect_rows(alert_results: list[dict], summary: RunSummary, dry_run: bool = False) -> None:
    for r in alert_results:
        atype      = r.get("alert_type", "?")
        fired      = r.get("fired", False)
        sent       = r.get("sent", False)
        suppressed = r.get("suppressed", False)
        all_up     = r.get("all_up", False)
        sev        = r.get("severity", "—")

        # Build human-readable detail string
        detail = ""
        if atype == "misp-events":
            detail = f"Event #{r.get('ev_id', '?')} — {r.get('title', '')[:40]}"
        elif atype == "ioc-spike":
            if fired:
                detail = f"{r.get('count_1h')} IOCs/h, {r.get('ratio')}× avg"
            elif suppressed:
                detail = "suppressed (fired within 1h)"
            else:
                detail = f"no spike ({r.get('count_1h', 0)} IOCs/h, {r.get('ratio', 0):.1f}× avg)"
        elif atype == "threat-family":
            if fired:
                detail = str(r.get("family", ""))[:50]
            else:
                detail = "no new families"
        elif atype == "service-health":
            if all_up:
                detail = f"all {r.get('checked', 0)} services UP"
            elif suppressed:
                detail = f"suppressed — {', '.join(r.get('failed', []))}"
            else:
                detail = f"DOWN: {', '.join(r.get('failed', []))}"
        elif atype == "test":
            detail = f"targets: {', '.join(r.get('targets', ['—']))}"

        if fired:
            summary.total_fired += 1
        if sent:
            summary.total_sent += 1
        elif fired and not sent and not suppressed and not dry_run:
            summary.total_failed += 1

        summary.rows.append({
            "alert_type": atype,
            "fired":      fired,
            "severity":   sev,
            "detail":     detail,
            "sent":       sent,
            "suppressed": suppressed,
        })


def _print_summary(summary: RunSummary, dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""

    if summary.rows:
        tbl = Table(
            title=f"{tag}Slack Notifier — Run Summary",
            box=box.ROUNDED,
            show_lines=False,
        )
        tbl.add_column("Alert Type",  style="cyan",     width=16)
        tbl.add_column("Fired",       justify="center", width=7)
        tbl.add_column("Severity",    justify="center", width=10)
        tbl.add_column("Detail",      style="white",    width=50)
        tbl.add_column("Sent",        justify="center", width=7)

        for row in summary.rows:
            sev       = row.get("severity", "—")
            sc        = _SEV_COLOR.get(sev, "dim")
            sev_str   = f"[{sc}]{sev.upper() if sev != '—' else '—'}[/{sc}]"

            fired_str = "[green]YES[/green]" if row["fired"] else "[dim]no[/dim]"
            if row.get("suppressed"):
                fired_str = "[yellow]SUPP[/yellow]"

            sent_str = (
                "[green]✓[/green]"     if row["sent"]                else
                "[yellow]dry[/yellow]" if dry_run and row["fired"]   else
                "[dim]—[/dim]"
            )

            tbl.add_row(
                row["alert_type"],
                fired_str,
                sev_str,
                row["detail"][:50],
                sent_str,
            )
        console.print(tbl)

    border = "red" if summary.total_failed > 0 else "green"
    console.print(
        Panel(
            f"Alerts fired:  [bold]{summary.total_fired}[/bold]\n"
            f"Messages sent: [green]{summary.total_sent}[/green]\n"
            f"Failures:      [red]{summary.total_failed}[/red]",
            title=f"{tag}Complete",
            border_style=border,
            box=box.ROUNDED,
        )
    )


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

ALERT_TYPES = ["misp-events", "ioc-spike", "threat-family", "service-health", "test", "all"]


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="slack_notifier",
        description=(
            "Send TISP platform alerts to Slack and/or Microsoft Teams via webhooks."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Alert types:
  misp-events    Poll MISP for new HIGH/MEDIUM events and send per-event alerts
  ioc-spike      Alert when IOC rate exceeds 2× the 23-hour hourly average
  threat-family  Alert on previously unseen malware family tags in MISP
  service-health HTTP health-check MISP/OpenCTI/TheHive/Kibana/TAXII
  test           Send a test message to confirm webhook connectivity
  all            Run every check above in sequence

Examples:
  python3 integrations/slack_notifier.py --alert-type misp-events
  python3 integrations/slack_notifier.py --alert-type ioc-spike
  python3 integrations/slack_notifier.py --alert-type service-health
  python3 integrations/slack_notifier.py --alert-type all
  python3 integrations/slack_notifier.py --alert-type test
  python3 integrations/slack_notifier.py --alert-type misp-events --dry-run
  python3 integrations/slack_notifier.py --alert-type misp-events --since 2026-04-01
  python3 integrations/slack_notifier.py --alert-type misp-events --min-threat-level 1
  python3 integrations/slack_notifier.py --alert-type misp-events --min-severity high
  python3 integrations/slack_notifier.py --reset-state
""",
    )
    p.add_argument(
        "--alert-type", "-t",
        choices=ALERT_TYPES,
        required=True,
        help="Which alert check to run (use 'all' for every check)",
    )
    p.add_argument(
        "--since", metavar="YYYY-MM-DD",
        help="Only process MISP events from this date onward "
             "(applies to: misp-events, threat-family)",
    )
    p.add_argument(
        "--min-threat-level", metavar="1-4", type=int, default=2,
        choices=[1, 2, 3, 4],
        help=(
            "Minimum MISP threat level to notify "
            "(1=High … 4=Undefined, default: 2=Medium)"
        ),
    )
    p.add_argument(
        "--min-severity",
        choices=list(SEVERITY_ORDER.keys()),
        default=None,
        help="Override SLACK_MIN_SEVERITY from .env (low/medium/high/critical)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Format and print payloads without posting to webhooks",
    )
    p.add_argument(
        "--reset-state",
        action="store_true",
        help="Clear deduplication state — re-notify all qualifying events",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable DEBUG logging",
    )
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Allow CLI to override env-configured severity floor
    global SLACK_MIN_SEVERITY
    if args.min_severity:
        SLACK_MIN_SEVERITY = args.min_severity

    # Warn (but do not abort) when no webhook is configured
    if not SLACK_WEBHOOK_URL and not TEAMS_WEBHOOK_URL and not args.dry_run:
        console.print(
            "[yellow]Warning:[/yellow] Neither SLACK_WEBHOOK_URL nor "
            "TEAMS_WEBHOOK_URL is set in .env — messages will not be delivered.\n"
            "Add the variable(s) and re-run, or use --dry-run to preview payloads."
        )

    # MISP is required for event-based alert types
    needs_misp = args.alert_type in ("misp-events", "ioc-spike", "threat-family", "all")
    misp: Optional[PyMISP] = None
    if needs_misp:
        if not MISP_API_KEY:
            console.print("[red]Error:[/red] MISP_ADMIN_API_KEY is not set in .env")
            sys.exit(2)
        misp = connect_misp()

    # Load and optionally reset state
    state = _load_state()
    if args.reset_state:
        log.info("Resetting deduplication state.")
        state.update({
            "sent_event_ids":        [],
            "sent_spike_timestamps": [],
            "sent_family_alerts":    [],
            "last_health_alert":     {},
        })
        # Preserve the malware family baseline — only reset alert history
        log.info(
            "Known malware family baseline preserved (%d entries).",
            len(state.get("known_malware_families", [])),
        )

    summary    = RunSummary()
    alert_type = args.alert_type

    # ── misp-events ────────────────────────────────────────────────────────────
    if alert_type in ("misp-events", "all"):
        log.info("▶ Running: misp-events")
        res = alert_misp_events(
            misp             = misp,
            state            = state,
            since            = args.since,
            min_threat_level = args.min_threat_level,
            dry_run          = args.dry_run,
        )
        _collect_rows(res, summary, args.dry_run)

    # ── ioc-spike ─────────────────────────────────────────────────────────────
    if alert_type in ("ioc-spike", "all"):
        log.info("▶ Running: ioc-spike")
        res = alert_ioc_spike(
            misp    = misp,
            state   = state,
            dry_run = args.dry_run,
        )
        _collect_rows(res, summary, args.dry_run)

    # ── threat-family ─────────────────────────────────────────────────────────
    if alert_type in ("threat-family", "all"):
        log.info("▶ Running: threat-family")
        res = alert_threat_family(
            misp    = misp,
            state   = state,
            since   = args.since,
            dry_run = args.dry_run,
        )
        _collect_rows(res, summary, args.dry_run)

    # ── service-health ────────────────────────────────────────────────────────
    if alert_type in ("service-health", "all"):
        log.info("▶ Running: service-health")
        res = alert_service_health(
            state   = state,
            dry_run = args.dry_run,
        )
        _collect_rows(res, summary, args.dry_run)

    # ── test ──────────────────────────────────────────────────────────────────
    if alert_type == "test":
        log.info("▶ Running: test")
        res = alert_test(dry_run=args.dry_run)
        _collect_rows(res, summary, args.dry_run)

    # ── Persist state ──────────────────────────────────────────────────────────
    if not args.dry_run:
        state["last_run"][alert_type] = datetime.now(timezone.utc).isoformat()
        _save_state(state)
        log.info("State saved → %s", STATE_FILE)

    # ── Print rich summary ─────────────────────────────────────────────────────
    _print_summary(summary, args.dry_run)

    # ── Exit code ──────────────────────────────────────────────────────────────
    sys.exit(1 if summary.total_failed > 0 else 0)


if __name__ == "__main__":
    main()
