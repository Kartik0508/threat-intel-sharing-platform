#!/usr/bin/env python3
"""
monitoring/report_generator.py
TISP — Automated Report Generator (§13 Phase 10)

Generates 5 report types:
  threat-digest     Weekly — HTML + PDF — All analysts
  trend             Monthly — PDF — Management
  source-reliability Monthly — CSV + PDF — Admins
  compliance-audit  Quarterly — PDF — Compliance team
  incident-summary  Per-incident — PDF — SOC + management

Data sources:
  • MISP (events, attributes, organisations)
  • Elasticsearch tisp-audit-* / misp-events-* / misp-attributes-*
  • .trust_scores.json (trust score state)

CLI:
  --report-type     threat-digest | trend | source-reliability |
                    compliance-audit | incident-summary
  --format          html | pdf | csv | all  (default: all)
  --output-dir      directory for generated files (default: reports/)
  --since           ISO date — report window start (default: auto per type)
  --incident-id     MISP event ID for incident-summary
  --dry-run         collect data only, do not write files
  --list-reports    list previously generated reports
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import textwrap
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# ── Third-party ──────────────────────────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table as RichTable
    from rich.text import Text
    console = Console()
    _RICH_OK = True
except ImportError:
    _RICH_OK = False
    RichTable = None  # type: ignore[assignment,misc]

    class _FallbackConsole:
        def print(self, *a, **kw): print(*a)
    console = _FallbackConsole()

try:
    from pymisp import PyMISP
    MISP_OK = True
except ImportError:
    MISP_OK = False

try:
    from elasticsearch import Elasticsearch
    ES_OK = True
except ImportError:
    ES_OK = False

try:
    from jinja2 import Environment, BaseLoader
    JINJA_OK = True
except ImportError:
    JINJA_OK = False

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer,
        Table as RLTable, TableStyle,
        HRFlowable, PageBreak,
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    RL_OK = True
    TISP_BLUE   = colors.HexColor("#1a3a5c")
    TISP_ACCENT = colors.HexColor("#2196F3")
    TISP_RED    = colors.HexColor("#c0392b")
    TISP_GREEN  = colors.HexColor("#27ae60")
    TISP_GREY   = colors.HexColor("#7f8c8d")
    TISP_LIGHT  = colors.HexColor("#ecf0f1")
except ImportError:
    RL_OK = False
    TISP_BLUE = TISP_ACCENT = TISP_RED = TISP_GREEN = TISP_GREY = TISP_LIGHT = None

# ── Config ────────────────────────────────────────────────────────────────────

MISP_URL      = os.getenv("MISP_URL",      "https://misp.tisp.local")
MISP_KEY      = os.getenv("MISP_KEY",      "")
ES_HOST       = os.getenv("ES_HOST",       "https://localhost:9200")
ES_USER       = os.getenv("ES_USERNAME",   "elastic")
ES_PASS       = os.getenv("ES_PASSWORD",   "")
TRUST_STATE   = Path(".trust_scores.json")
REPORTS_DIR   = Path("reports")

REPORT_TYPES = ["threat-digest", "trend", "source-reliability",
                "compliance-audit", "incident-summary"]

# Window sizes per report type (days)
WINDOW = {
    "threat-digest":     7,
    "trend":             30,
    "source-reliability": 30,
    "compliance-audit":  90,
    "incident-summary":  7,
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def _parse_since(since_str: str | None, window_days: int) -> datetime:
    if since_str:
        try:
            dt = datetime.fromisoformat(since_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
    return _utcnow() - timedelta(days=window_days)


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _date_str(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d")


def _fmt_dt(iso_str: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return iso_str[:16] if iso_str else "—"


def _slug(report_type: str, dt: datetime) -> str:
    return f"tisp_{report_type.replace('-', '_')}_{dt.strftime('%Y%m%d_%H%M%S')}"


# ── MISP data layer ───────────────────────────────────────────────────────────

class MISPData:
    def __init__(self):
        self._misp = None

    def _get(self):
        if self._misp is None:
            if not MISP_OK:
                return None
            try:
                self._misp = PyMISP(MISP_URL, MISP_KEY, False)
            except Exception:
                return None
        return self._misp

    def events(self, since: datetime, limit: int = 500) -> list[dict]:
        m = self._get()
        if m is None:
            return []
        try:
            since_ts = int(since.timestamp())
            result = m.search(
                controller="events",
                published=True,
                timestamp=since_ts,
                limit=limit,
                pythonify=False,
            )
            if isinstance(result, list):
                return [e.get("Event", e) for e in result]
            return []
        except Exception:
            return []

    def event_by_id(self, event_id: str | int) -> dict | None:
        m = self._get()
        if m is None:
            return None
        try:
            result = m.get_event(event_id, pythonify=False)
            if isinstance(result, dict):
                return result.get("Event", result)
            return None
        except Exception:
            return None

    def orgs(self) -> dict[str, str]:
        """id -> name"""
        m = self._get()
        if m is None:
            return {}
        try:
            result = m.get_sharing_groups(pythonify=False) if hasattr(m, "get_sharing_groups") else []
            # Fallback: parse org names from events
            return {}
        except Exception:
            return {}

    def available(self) -> bool:
        return self._get() is not None


# ── Elasticsearch data layer ───────────────────────────────────────────────────

class ESData:
    def __init__(self):
        self._es = None

    def _get(self):
        if self._es is None:
            if not ES_OK:
                return None
            try:
                self._es = Elasticsearch(
                    ES_HOST,
                    basic_auth=(ES_USER, ES_PASS),
                    verify_certs=False,
                    ssl_show_warn=False,
                    request_timeout=10,
                )
                if not self._es.ping():
                    self._es = None
            except Exception:
                self._es = None
        return self._es

    def available(self) -> bool:
        return self._get() is not None

    def audit_summary(self, since: datetime, until: datetime) -> dict:
        es = self._get()
        if es is None:
            return {}
        try:
            resp = es.search(
                index="tisp-audit-*",
                body={
                    "query": {
                        "range": {
                            "@timestamp": {"gte": _ts(since), "lte": _ts(until)}
                        }
                    },
                    "size": 0,
                    "aggs": {
                        "by_category": {"terms": {"field": "category.keyword", "size": 20}},
                        "by_severity": {"terms": {"field": "severity.keyword", "size": 10}},
                        "by_outcome":  {"terms": {"field": "outcome.keyword",  "size": 10}},
                        "by_user":     {"terms": {"field": "actor.keyword",    "size": 20}},
                    },
                },
            )
            aggs = resp.get("aggregations", {})
            total = resp.get("hits", {}).get("total", {}).get("value", 0)
            return {
                "total":       total,
                "by_category": {b["key"]: b["doc_count"] for b in aggs.get("by_category", {}).get("buckets", [])},
                "by_severity": {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])},
                "by_outcome":  {b["key"]: b["doc_count"] for b in aggs.get("by_outcome",  {}).get("buckets", [])},
                "by_user":     {b["key"]: b["doc_count"] for b in aggs.get("by_user",     {}).get("buckets", [])},
            }
        except Exception:
            return {}

    def failed_auth_count(self, since: datetime, until: datetime) -> int:
        es = self._get()
        if es is None:
            return 0
        try:
            resp = es.count(
                index="tisp-audit-*",
                body={
                    "query": {
                        "bool": {
                            "must": [
                                {"range": {"@timestamp": {"gte": _ts(since), "lte": _ts(until)}}},
                                {"term": {"category.keyword": "authentication"}},
                                {"term": {"outcome.keyword": "failure"}},
                            ]
                        }
                    }
                },
            )
            return resp.get("count", 0)
        except Exception:
            return 0

    def recent_events(self, index: str, since: datetime, until: datetime,
                      size: int = 100) -> list[dict]:
        es = self._get()
        if es is None:
            return []
        try:
            resp = es.search(
                index=index,
                body={
                    "query": {
                        "range": {
                            "@timestamp": {"gte": _ts(since), "lte": _ts(until)}
                        }
                    },
                    "size": size,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                },
            )
            return [h["_source"] for h in resp.get("hits", {}).get("hits", [])]
        except Exception:
            return []


# ── Trust score data layer ─────────────────────────────────────────────────────

def _score_to_band(score: int) -> str:
    if score >= 80:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "BLOCKED"


def load_trust_scores() -> dict[str, dict]:
    if not TRUST_STATE.exists():
        return {}
    try:
        with TRUST_STATE.open() as f:
            state = json.load(f)
        orgs = state.get("orgs", state)
        # Derive band from score if not stored
        for rec in orgs.values():
            if "band" not in rec:
                rec["band"] = _score_to_band(int(rec.get("score", 0)))
        return orgs
    except Exception:
        return {}


# ── Report data collector ─────────────────────────────────────────────────────

class ReportData:
    def __init__(self, report_type: str, since: datetime, until: datetime,
                 incident_id: str | None = None):
        self.report_type = report_type
        self.since       = since
        self.until       = until
        self.incident_id = incident_id
        self.misp        = MISPData()
        self.es          = ESData()
        self.generated   = _utcnow()

    def collect(self) -> dict[str, Any]:
        fn = {
            "threat-digest":      self._collect_threat_digest,
            "trend":              self._collect_trend,
            "source-reliability": self._collect_source_reliability,
            "compliance-audit":   self._collect_compliance_audit,
            "incident-summary":   self._collect_incident_summary,
        }[self.report_type]
        return fn()

    # ── Threat Digest ──────────────────────────────────────────────────────
    def _collect_threat_digest(self) -> dict:
        events = self.misp.events(self.since)
        attrs  = []
        type_counter: Counter = Counter()
        severity_counter: Counter = Counter()
        org_counter: Counter = Counter()
        tags_counter: Counter = Counter()

        for ev in events:
            org_name = ev.get("Orgc", {}).get("name", ev.get("org_id", "Unknown"))
            org_counter[org_name] += 1
            tl = int(ev.get("threat_level_id", 4))
            sev = {1: "HIGH", 2: "MEDIUM", 3: "LOW", 4: "UNDEFINED"}.get(tl, "UNDEFINED")
            severity_counter[sev] += 1
            for attr in ev.get("Attribute", []):
                attrs.append(attr)
                type_counter[attr.get("type", "unknown")] += 1
            for tag in ev.get("Tag", []):
                tname = tag.get("name", "")
                if tname:
                    tags_counter[tname] += 1

        audit = self.es.audit_summary(self.since, self.until)
        return {
            "total_events":    len(events),
            "total_attributes": len(attrs),
            "severity_counts": dict(severity_counter),
            "top_ioc_types":   type_counter.most_common(10),
            "top_orgs":        org_counter.most_common(10),
            "top_tags":        tags_counter.most_common(10),
            "recent_events":   events[:20],
            "audit_summary":   audit,
        }

    # ── Trend Report ───────────────────────────────────────────────────────
    def _collect_trend(self) -> dict:
        events = self.misp.events(self.since)
        # Group events by week
        weekly: defaultdict = defaultdict(int)
        type_trend: defaultdict = defaultdict(lambda: defaultdict(int))
        org_trend: defaultdict = defaultdict(int)

        for ev in events:
            ts_raw = ev.get("timestamp", "0")
            try:
                ts = datetime.fromtimestamp(int(ts_raw), tz=timezone.utc)
                week = ts.strftime("%Y-W%W")
            except Exception:
                week = "unknown"
            weekly[week] += 1
            org = ev.get("Orgc", {}).get("name", "Unknown")
            org_trend[org] += 1
            for attr in ev.get("Attribute", []):
                type_trend[week][attr.get("type", "unknown")] += 1

        trust = load_trust_scores()
        audit = self.es.audit_summary(self.since, self.until)

        return {
            "total_events":  len(events),
            "weekly_events": dict(sorted(weekly.items())),
            "org_events":    dict(sorted(org_trend.items(), key=lambda x: -x[1])),
            "type_by_week":  {k: dict(v) for k, v in type_trend.items()},
            "trust_scores":  trust,
            "audit_summary": audit,
        }

    # ── Source Reliability ─────────────────────────────────────────────────
    def _collect_source_reliability(self) -> dict:
        trust = load_trust_scores()
        events = self.misp.events(self.since)

        org_events: Counter = Counter()
        for ev in events:
            org = ev.get("Orgc", {}).get("name", "Unknown")
            org_events[org] += 1

        rows = []
        for name, rec in trust.items():
            rows.append({
                "org":             name,
                "score":           rec.get("score", 0),
                "band":            rec.get("band", "UNKNOWN"),
                "total_subs":      rec.get("total_submissions", 0),
                "clean_subs":      rec.get("clean_submissions", 0),
                "false_positives": rec.get("false_positives", 0),
                "violations":      rec.get("violations", 0),
                "suspended":       rec.get("suspended", False),
                "events_in_window": org_events.get(name, 0),
            })
        rows.sort(key=lambda r: -r["score"])

        return {
            "trust_rows":    rows,
            "total_orgs":    len(rows),
            "high_count":    sum(1 for r in rows if r["band"] == "HIGH"),
            "medium_count":  sum(1 for r in rows if r["band"] == "MEDIUM"),
            "low_count":     sum(1 for r in rows if r["band"] == "LOW"),
            "blocked_count": sum(1 for r in rows if r["band"] == "BLOCKED"),
            "suspended_count": sum(1 for r in rows if r["suspended"]),
        }

    # ── Compliance Audit ───────────────────────────────────────────────────
    def _collect_compliance_audit(self) -> dict:
        audit   = self.es.audit_summary(self.since, self.until)
        fa      = self.es.failed_auth_count(self.since, self.until)
        trust   = load_trust_scores()

        # Security policy compliance checks
        checks = {
            "Audit logging active":         audit.get("total", 0) > 0,
            "Authentication events logged": "authentication" in audit.get("by_category", {}),
            "Data access events logged":    "data_access" in audit.get("by_category", {}),
            "Admin events logged":          "admin" in audit.get("by_category", {}),
            "Trust scores configured":      len(trust) > 0,
            "Failed auth rate acceptable":  fa < 100,
        }

        return {
            "audit_summary": audit,
            "failed_auth":   fa,
            "trust_summary": {
                "orgs":    len(trust),
                "blocked": sum(1 for r in trust.values() if r.get("band") == "BLOCKED"),
                "suspended": sum(1 for r in trust.values() if r.get("suspended", False)),
            },
            "compliance_checks": checks,
            "passed":  sum(1 for v in checks.values() if v),
            "total_checks": len(checks),
        }

    # ── Incident Summary ───────────────────────────────────────────────────
    def _collect_incident_summary(self) -> dict:
        if not self.incident_id:
            return {"error": "No --incident-id provided"}

        ev = self.misp.event_by_id(self.incident_id)
        if ev is None:
            return {"error": f"Event {self.incident_id} not found or MISP unavailable"}

        attrs = ev.get("Attribute", [])
        type_counts: Counter = Counter(a.get("type", "unknown") for a in attrs)
        tags = [t.get("name", "") for t in ev.get("Tag", [])]

        tl = int(ev.get("threat_level_id", 4))
        severity = {1: "HIGH", 2: "MEDIUM", 3: "LOW", 4: "UNDEFINED"}.get(tl, "UNDEFINED")

        return {
            "event_id":     ev.get("id", self.incident_id),
            "uuid":         ev.get("uuid", ""),
            "title":        ev.get("info", "Unknown Incident"),
            "severity":     severity,
            "date":         ev.get("date", ""),
            "org":          ev.get("Orgc", {}).get("name", "Unknown"),
            "attributes":   len(attrs),
            "ioc_types":    dict(type_counts.most_common(10)),
            "tags":         tags,
            "sample_iocs":  [
                {"type": a["type"], "value": a.get("value", "")[:80]}
                for a in attrs[:20]
            ],
        }


# ── PDF builder ───────────────────────────────────────────────────────────────

def _get_styles():
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TISPTitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=TISP_BLUE,
        spaceAfter=6,
        alignment=TA_CENTER,
    )
    subtitle_style = ParagraphStyle(
        "TISPSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        textColor=TISP_GREY,
        spaceAfter=20,
        alignment=TA_CENTER,
    )
    h1_style = ParagraphStyle(
        "TISPH1",
        parent=styles["Heading1"],
        fontSize=14,
        textColor=TISP_BLUE,
        spaceBefore=16,
        spaceAfter=8,
        borderPad=4,
    )
    h2_style = ParagraphStyle(
        "TISPH2",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=TISP_ACCENT,
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "TISPBody",
        parent=styles["Normal"],
        fontSize=9,
        spaceAfter=4,
        leading=13,
    )
    return {
        "title":    title_style,
        "subtitle": subtitle_style,
        "h1":       h1_style,
        "h2":       h2_style,
        "body":     body_style,
        "normal":   styles["Normal"],
    }


def _table_style(header_color=None) -> TableStyle:
    hc = header_color or TISP_BLUE
    return TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  hc),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0),  9),
        ("FONTSIZE",     (0, 1), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TISP_LIGHT]),
        ("GRID",         (0, 0), (-1, -1), 0.3, TISP_GREY),
        ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",   (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("WORDWRAP",     (0, 0), (-1, -1), True),
    ])


def _cover_elements(title: str, subtitle: str, since: datetime,
                    until: datetime, styles: dict) -> list:
    elements = []
    elements.append(Spacer(1, 2 * cm))
    elements.append(Paragraph("TISP", ParagraphStyle(
        "Brand", fontSize=36, textColor=TISP_BLUE, alignment=TA_CENTER,
        fontName="Helvetica-Bold",
    )))
    elements.append(Paragraph("Threat Intelligence Sharing Platform", ParagraphStyle(
        "BrandSub", fontSize=12, textColor=TISP_GREY, alignment=TA_CENTER,
    )))
    elements.append(Spacer(1, 1 * cm))
    elements.append(HRFlowable(width="80%", color=TISP_ACCENT, thickness=2))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(Paragraph(title, styles["title"]))
    elements.append(Paragraph(subtitle, styles["subtitle"]))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(HRFlowable(width="80%", color=TISP_ACCENT, thickness=1))
    elements.append(Spacer(1, 1 * cm))
    meta = [
        ["Report Period", f"{_date_str(since)}  →  {_date_str(until)}"],
        ["Generated",     _utcnow().strftime("%Y-%m-%d %H:%M UTC")],
        ["Classification", "TISP INTERNAL — RESTRICTED"],
    ]
    t = RLTable(meta, colWidths=[4 * cm, 10 * cm])
    t.setStyle(TableStyle([
        ("FONTNAME",  (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",  (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), TISP_BLUE),
        ("VALIGN",    (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",(0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(t)
    elements.append(PageBreak())
    return elements


# ── Report type builders ──────────────────────────────────────────────────────

def build_threat_digest_pdf(data: dict, since: datetime, until: datetime,
                            out_path: Path) -> bool:
    if not RL_OK:
        return False
    styles = _get_styles()
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    e = _cover_elements("Weekly Threat Digest",
                        f"Period: {_date_str(since)} to {_date_str(until)}",
                        since, until, styles)

    # Executive summary
    e.append(Paragraph("Executive Summary", styles["h1"]))
    e.append(Paragraph(
        f"During the reporting period <b>{_date_str(since)}</b> to "
        f"<b>{_date_str(until)}</b>, TISP processed "
        f"<b>{data['total_events']}</b> threat events containing "
        f"<b>{data['total_attributes']}</b> indicators of compromise (IOCs).",
        styles["body"]))
    e.append(Spacer(1, 0.3 * cm))

    # Severity table
    e.append(Paragraph("Threat Severity Distribution", styles["h2"]))
    sev_data = [["Severity", "Count"]] + [
        [k, str(v)] for k, v in sorted(
            data["severity_counts"].items(),
            key=lambda x: ["HIGH","MEDIUM","LOW","UNDEFINED"].index(x[0])
                          if x[0] in ["HIGH","MEDIUM","LOW","UNDEFINED"] else 99
        )
    ]
    if len(sev_data) > 1:
        t = RLTable(sev_data, colWidths=[6 * cm, 4 * cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Top IOC types
    e.append(Paragraph("Top IOC Types", styles["h2"]))
    if data["top_ioc_types"]:
        ioc_data = [["IOC Type", "Count"]] + [[t, str(c)] for t, c in data["top_ioc_types"]]
        t = RLTable(ioc_data, colWidths=[8 * cm, 4 * cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Top contributing orgs
    e.append(Paragraph("Top Contributing Organizations", styles["h2"]))
    if data["top_orgs"]:
        org_data = [["Organization", "Events"]] + [[o, str(c)] for o, c in data["top_orgs"]]
        t = RLTable(org_data, colWidths=[10 * cm, 4 * cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Recent events
    e.append(Paragraph("Recent Threat Events", styles["h2"]))
    ev_rows = [["ID", "Date", "Title", "Severity", "Org"]]
    for ev in data["recent_events"][:15]:
        tl  = int(ev.get("threat_level_id", 4))
        sev = {1:"HIGH",2:"MEDIUM",3:"LOW",4:"UNDEFINED"}.get(tl,"UNDEFINED")
        ev_rows.append([
            str(ev.get("id", "—")),
            ev.get("date", "—"),
            textwrap.shorten(ev.get("info", "—"), 40),
            sev,
            ev.get("Orgc", {}).get("name", "—")[:20],
        ])
    if len(ev_rows) > 1:
        t = RLTable(ev_rows, colWidths=[1.2*cm, 2.2*cm, 6*cm, 2.2*cm, 3.4*cm])
        t.setStyle(_table_style())
        e.append(t)

    # Audit summary
    audit = data.get("audit_summary", {})
    if audit:
        e.append(Paragraph("Audit Activity", styles["h1"]))
        e.append(Paragraph(
            f"Total audit events in period: <b>{audit.get('total', 0)}</b>",
            styles["body"]))
        if audit.get("by_category"):
            cat_data = [["Category", "Count"]] + [
                [k, str(v)] for k, v in sorted(audit["by_category"].items(), key=lambda x: -x[1])
            ]
            t = RLTable(cat_data, colWidths=[8*cm, 4*cm])
            t.setStyle(_table_style())
            e.append(t)

    doc.build(e)
    return True


def build_trend_pdf(data: dict, since: datetime, until: datetime,
                    out_path: Path) -> bool:
    if not RL_OK:
        return False
    styles = _get_styles()
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    e = _cover_elements("Monthly Trend Report",
                        f"Period: {_date_str(since)} to {_date_str(until)}",
                        since, until, styles)

    e.append(Paragraph("Platform Activity Overview", styles["h1"]))
    e.append(Paragraph(
        f"TISP recorded <b>{data['total_events']}</b> threat events during this period. "
        "The following sections detail activity trends by week, organization, and IOC type.",
        styles["body"]))
    e.append(Spacer(1, 0.3 * cm))

    # Weekly breakdown
    e.append(Paragraph("Weekly Event Volume", styles["h2"]))
    wk_data = [["Week", "Events"]] + [
        [k, str(v)] for k, v in data["weekly_events"].items()
    ]
    if len(wk_data) > 1:
        t = RLTable(wk_data, colWidths=[5*cm, 4*cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Org breakdown
    e.append(Paragraph("Events by Organization", styles["h2"]))
    org_data = [["Organization", "Events"]] + [
        [k, str(v)] for k, v in list(data["org_events"].items())[:15]
    ]
    if len(org_data) > 1:
        t = RLTable(org_data, colWidths=[10*cm, 4*cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Trust score trend
    e.append(Paragraph("Organization Trust Scores", styles["h1"]))
    trust = data.get("trust_scores", {})
    if trust:
        tr_data = [["Organization", "Score", "Band", "Submissions", "Suspended"]]
        for name, rec in sorted(trust.items(), key=lambda x: -x[1].get("score", 0)):
            tr_data.append([
                name,
                str(rec.get("score", 0)),
                rec.get("band", "—"),
                str(rec.get("total_submissions", 0)),
                "YES" if rec.get("suspended") else "no",
            ])
        t = RLTable(tr_data, colWidths=[5*cm, 2*cm, 3*cm, 3*cm, 2*cm])
        t.setStyle(_table_style())
        e.append(t)

    doc.build(e)
    return True


def build_source_reliability_pdf(data: dict, since: datetime, until: datetime,
                                  out_path: Path) -> bool:
    if not RL_OK:
        return False
    styles = _get_styles()
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    e = _cover_elements("Source Reliability Report",
                        f"Period: {_date_str(since)} to {_date_str(until)}",
                        since, until, styles)

    e.append(Paragraph("Summary", styles["h1"]))
    e.append(Paragraph(
        f"<b>{data['total_orgs']}</b> organizations tracked. "
        f"HIGH: <b>{data['high_count']}</b> | "
        f"MEDIUM: <b>{data['medium_count']}</b> | "
        f"LOW: <b>{data['low_count']}</b> | "
        f"BLOCKED: <b>{data['blocked_count']}</b> | "
        f"Suspended: <b>{data['suspended_count']}</b>",
        styles["body"]))
    e.append(Spacer(1, 0.3 * cm))

    e.append(Paragraph("Organization Trust Scores", styles["h2"]))
    rows = [["Organization", "Score", "Band", "Total Subs", "FP", "Violations",
             "Events (period)", "Suspended"]]
    for r in data["trust_rows"]:
        rows.append([
            r["org"],
            str(r["score"]),
            r["band"],
            str(r["total_subs"]),
            str(r["false_positives"]),
            str(r["violations"]),
            str(r["events_in_window"]),
            "YES" if r["suspended"] else "—",
        ])
    t = RLTable(rows, colWidths=[3.5*cm,1.5*cm,2.5*cm,2*cm,1.2*cm,2*cm,2.5*cm,2*cm])
    t.setStyle(_table_style())
    e.append(t)

    doc.build(e)
    return True


def build_compliance_audit_pdf(data: dict, since: datetime, until: datetime,
                                out_path: Path) -> bool:
    if not RL_OK:
        return False
    styles = _get_styles()
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    e = _cover_elements("Compliance Audit Report",
                        f"Period: {_date_str(since)} to {_date_str(until)}",
                        since, until, styles)

    # Compliance check table
    e.append(Paragraph("Compliance Controls Check", styles["h1"]))
    audit = data.get("audit_summary", {})
    checks = data.get("compliance_checks", {})
    passed = data.get("passed", 0)
    total  = data.get("total_checks", 0)
    e.append(Paragraph(
        f"Controls passed: <b>{passed}/{total}</b> — "
        f"{'COMPLIANT' if passed == total else 'PARTIALLY COMPLIANT'}",
        styles["body"]))
    e.append(Spacer(1, 0.3 * cm))

    chk_rows = [["Control", "Status"]]
    for ctrl, ok in checks.items():
        chk_rows.append([ctrl, "PASS" if ok else "FAIL"])
    t = RLTable(chk_rows, colWidths=[12*cm, 3*cm])
    ts = _table_style()
    # Colour PASS/FAIL cells
    for i, (_, ok) in enumerate(checks.items(), start=1):
        ts.add("TEXTCOLOR", (1, i), (1, i), TISP_GREEN if ok else TISP_RED)
        ts.add("FONTNAME",  (1, i), (1, i), "Helvetica-Bold")
    t.setStyle(ts)
    e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    # Audit volume
    e.append(Paragraph("Audit Event Volume", styles["h1"]))
    e.append(Paragraph(
        f"Total audit events: <b>{audit.get('total', 0)}</b> | "
        f"Failed authentication attempts: <b>{data.get('failed_auth', 0)}</b>",
        styles["body"]))
    e.append(Spacer(1, 0.3 * cm))

    if audit.get("by_category"):
        e.append(Paragraph("Events by Category", styles["h2"]))
        cat_rows = [["Category", "Count"]] + [
            [k, str(v)] for k, v in sorted(
                audit["by_category"].items(), key=lambda x: -x[1])
        ]
        t = RLTable(cat_rows, colWidths=[8*cm, 4*cm])
        t.setStyle(_table_style())
        e.append(t)

    if audit.get("by_severity"):
        e.append(Paragraph("Events by Severity", styles["h2"]))
        sev_rows = [["Severity", "Count"]] + [
            [k, str(v)] for k, v in sorted(
                audit["by_severity"].items(), key=lambda x: -x[1])
        ]
        t = RLTable(sev_rows, colWidths=[8*cm, 4*cm])
        t.setStyle(_table_style())
        e.append(t)

    ts_data = data.get("trust_summary", {})
    if ts_data:
        e.append(Paragraph("Trust Score Summary", styles["h1"]))
        e.append(Paragraph(
            f"Organizations tracked: <b>{ts_data.get('orgs', 0)}</b> | "
            f"Blocked: <b>{ts_data.get('blocked', 0)}</b> | "
            f"Suspended: <b>{ts_data.get('suspended', 0)}</b>",
            styles["body"]))

    doc.build(e)
    return True


def build_incident_summary_pdf(data: dict, since: datetime, until: datetime,
                                out_path: Path) -> bool:
    if not RL_OK:
        return False
    if "error" in data:
        return False
    styles = _get_styles()
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    e = _cover_elements(
        f"Incident Summary — Event {data['event_id']}",
        data["title"][:60],
        since, until, styles,
    )

    e.append(Paragraph("Incident Details", styles["h1"]))
    meta = [
        ["Event ID",  str(data["event_id"])],
        ["UUID",      data["uuid"]],
        ["Title",     data["title"]],
        ["Severity",  data["severity"]],
        ["Date",      data["date"]],
        ["Source Org",data["org"]],
        ["Total IOCs",str(data["attributes"])],
    ]
    t = RLTable(meta, colWidths=[4*cm, 12*cm])
    t.setStyle(TableStyle([
        ("FONTNAME",  (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",  (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), TISP_BLUE),
        ("TOPPADDING",(0, 0), (-1, -1), 3),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 3),
        ("GRID", (0, 0), (-1, -1), 0.3, TISP_GREY),
    ]))
    e.append(t)
    e.append(Spacer(1, 0.4 * cm))

    if data["tags"]:
        e.append(Paragraph("Tags", styles["h2"]))
        e.append(Paragraph(", ".join(data["tags"][:20]), styles["body"]))
        e.append(Spacer(1, 0.3 * cm))

    e.append(Paragraph("IOC Type Breakdown", styles["h2"]))
    if data["ioc_types"]:
        ioc_rows = [["Type", "Count"]] + [
            [k, str(v)] for k, v in sorted(data["ioc_types"].items(), key=lambda x: -x[1])
        ]
        t = RLTable(ioc_rows, colWidths=[6*cm, 4*cm])
        t.setStyle(_table_style())
        e.append(t)
    e.append(Spacer(1, 0.3 * cm))

    e.append(Paragraph("Sample Indicators (first 20)", styles["h2"]))
    if data["sample_iocs"]:
        ioc_rows = [["Type", "Value"]] + [
            [i["type"], i["value"]] for i in data["sample_iocs"]
        ]
        t = RLTable(ioc_rows, colWidths=[4*cm, 12*cm])
        t.setStyle(_table_style())
        e.append(t)

    doc.build(e)
    return True


# ── HTML builder ──────────────────────────────────────────────────────────────

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{{ title }}</title>
<style>
  body { font-family: Arial, sans-serif; margin: 40px; color: #222; }
  h1 { color: #1a3a5c; border-bottom: 2px solid #2196F3; padding-bottom: 6px; }
  h2 { color: #2196F3; margin-top: 24px; }
  table { border-collapse: collapse; width: 100%; margin-top: 10px; }
  th { background: #1a3a5c; color: #fff; padding: 8px; text-align: left; font-size: 13px; }
  td { padding: 6px 8px; font-size: 12px; border-bottom: 1px solid #ddd; }
  tr:nth-child(even) { background: #f5f7fa; }
  .meta { background: #f0f4f8; padding: 14px; border-radius: 6px; margin-bottom: 20px; }
  .badge-HIGH { color: #c0392b; font-weight: bold; }
  .badge-MEDIUM { color: #e67e22; font-weight: bold; }
  .badge-LOW { color: #27ae60; font-weight: bold; }
  .badge-BLOCKED { color: #fff; background: #c0392b; padding: 2px 6px; border-radius: 4px; }
  .badge-PASS { color: #27ae60; font-weight: bold; }
  .badge-FAIL { color: #c0392b; font-weight: bold; }
  footer { margin-top: 40px; color: #999; font-size: 11px; border-top: 1px solid #ddd; padding-top: 10px; }
</style>
</head>
<body>
<h1>TISP — {{ title }}</h1>
<div class="meta">
  <strong>Period:</strong> {{ since }} → {{ until }}<br>
  <strong>Generated:</strong> {{ generated }}<br>
  <strong>Classification:</strong> TISP INTERNAL — RESTRICTED
</div>
{{ body }}
<footer>TISP Threat Intelligence Sharing Platform &bull; Auto-generated report</footer>
</body>
</html>"""


def _render_kv_table(pairs: list[tuple[str, str]]) -> str:
    rows = "".join(f"<tr><td><strong>{k}</strong></td><td>{v}</td></tr>" for k, v in pairs)
    return f"<table>{rows}</table>"


def _render_table(headers: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{h}</th>" for h in headers)
    trs = ""
    for row in rows:
        trs += "<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
    return f"<table><tr>{th}</tr>{trs}</table>"


def build_html(report_type: str, data: dict, since: datetime,
               until: datetime, out_path: Path) -> bool:
    if not JINJA_OK:
        return False

    body = ""

    if report_type == "threat-digest":
        body += "<h2>Executive Summary</h2>"
        body += f"<p>Events: <strong>{data['total_events']}</strong> | "
        body += f"IOCs: <strong>{data['total_attributes']}</strong></p>"
        body += "<h2>Severity Distribution</h2>"
        body += _render_table(
            ["Severity", "Count"],
            [[k, str(v)] for k, v in data["severity_counts"].items()]
        )
        body += "<h2>Top IOC Types</h2>"
        body += _render_table(
            ["IOC Type", "Count"],
            [[t, str(c)] for t, c in data["top_ioc_types"]]
        )
        body += "<h2>Top Contributing Organizations</h2>"
        body += _render_table(
            ["Organization", "Events"],
            [[o, str(c)] for o, c in data["top_orgs"]]
        )
        body += "<h2>Recent Events</h2>"
        ev_rows = []
        for ev in data["recent_events"][:15]:
            tl  = int(ev.get("threat_level_id", 4))
            sev = {1:"HIGH",2:"MEDIUM",3:"LOW",4:"UNDEFINED"}.get(tl,"UNDEFINED")
            badge = f'<span class="badge-{sev}">{sev}</span>'
            ev_rows.append([
                str(ev.get("id", "—")),
                ev.get("date", "—"),
                textwrap.shorten(ev.get("info", "—"), 60),
                badge,
                ev.get("Orgc", {}).get("name", "—"),
            ])
        body += _render_table(["ID", "Date", "Title", "Severity", "Org"], ev_rows)

    elif report_type == "trend":
        body += "<h2>Weekly Event Volume</h2>"
        body += _render_table(
            ["Week", "Events"],
            [[k, str(v)] for k, v in data["weekly_events"].items()]
        )
        body += "<h2>Events by Organization</h2>"
        body += _render_table(
            ["Organization", "Events"],
            [[k, str(v)] for k, v in list(data["org_events"].items())[:15]]
        )
        body += "<h2>Trust Scores</h2>"
        trust = data.get("trust_scores", {})
        if trust:
            tr_rows = []
            for name, rec in sorted(trust.items(), key=lambda x: -x[1].get("score", 0)):
                band = rec.get("band", "—")
                badge = f'<span class="badge-{band}">{band}</span>'
                tr_rows.append([
                    name, str(rec.get("score", 0)), badge,
                    str(rec.get("total_submissions", 0)),
                    "YES" if rec.get("suspended") else "—",
                ])
            body += _render_table(
                ["Organization", "Score", "Band", "Submissions", "Suspended"],
                tr_rows
            )

    elif report_type == "source-reliability":
        body += f"<p>Organizations tracked: <strong>{data['total_orgs']}</strong> | "
        body += (f"HIGH: {data['high_count']} | MEDIUM: {data['medium_count']} | "
                 f"LOW: {data['low_count']} | BLOCKED: {data['blocked_count']}</p>")
        sr_rows = []
        for r in data["trust_rows"]:
            band = r["band"]
            badge = f'<span class="badge-{band}">{band}</span>'
            sr_rows.append([
                r["org"], str(r["score"]), badge,
                str(r["total_subs"]), str(r["false_positives"]),
                str(r["violations"]), str(r["events_in_window"]),
                "YES" if r["suspended"] else "—",
            ])
        body += _render_table(
            ["Organization","Score","Band","Total Subs","FP","Violations","Events","Suspended"],
            sr_rows
        )

    elif report_type == "compliance-audit":
        checks = data.get("compliance_checks", {})
        passed = data.get("passed", 0)
        total  = data.get("total_checks", 0)
        body += f"<h2>Compliance Check</h2><p>Controls passed: <strong>{passed}/{total}</strong></p>"
        chk_rows = []
        for ctrl, ok in checks.items():
            result = "PASS" if ok else "FAIL"
            chk_rows.append([ctrl, f'<span class="badge-{result}">{result}</span>'])
        body += _render_table(["Control", "Status"], chk_rows)
        audit = data.get("audit_summary", {})
        if audit:
            body += f"<h2>Audit Events</h2><p>Total: <strong>{audit.get('total', 0)}</strong></p>"
            if audit.get("by_category"):
                body += _render_table(
                    ["Category", "Count"],
                    [[k, str(v)] for k, v in sorted(
                        audit["by_category"].items(), key=lambda x: -x[1])]
                )

    elif report_type == "incident-summary":
        if "error" in data:
            body += f"<p style='color:red'><strong>Error:</strong> {data['error']}</p>"
        else:
            body += "<h2>Incident Details</h2>"
            body += _render_kv_table([
                ("Event ID",   str(data["event_id"])),
                ("UUID",       data["uuid"]),
                ("Title",      data["title"]),
                ("Severity",   f'<span class="badge-{data["severity"]}">{data["severity"]}</span>'),
                ("Date",       data["date"]),
                ("Source Org", data["org"]),
                ("Total IOCs", str(data["attributes"])),
            ])
            if data["tags"]:
                body += f"<h2>Tags</h2><p>{', '.join(data['tags'][:20])}</p>"
            body += "<h2>IOC Types</h2>"
            body += _render_table(
                ["Type", "Count"],
                [[k, str(v)] for k, v in sorted(data["ioc_types"].items(), key=lambda x: -x[1])]
            )
            body += "<h2>Sample Indicators</h2>"
            body += _render_table(
                ["Type", "Value"],
                [[i["type"], i["value"]] for i in data["sample_iocs"]]
            )

    titles = {
        "threat-digest":      "Weekly Threat Digest",
        "trend":              "Monthly Trend Report",
        "source-reliability": "Source Reliability Report",
        "compliance-audit":   "Compliance Audit Report",
        "incident-summary":   "Incident Summary",
    }

    env = Environment(loader=BaseLoader())
    tmpl = env.from_string(_HTML_TEMPLATE)
    html = tmpl.render(
        title=titles.get(report_type, report_type),
        since=_date_str(since),
        until=_date_str(until),
        generated=_utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        body=body,
    )
    out_path.write_text(html, encoding="utf-8")
    return True


# ── CSV builder (source-reliability only) ────────────────────────────────────

def build_source_reliability_csv(data: dict, out_path: Path) -> bool:
    rows = data.get("trust_rows", [])
    if not rows:
        return False
    headers = ["Organization","Score","Band","TotalSubmissions","CleanSubmissions",
               "FalsePositives","Violations","EventsInPeriod","Suspended"]
    with out_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=headers)
        w.writeheader()
        for r in rows:
            w.writerow({
                "Organization":      r["org"],
                "Score":             r["score"],
                "Band":              r["band"],
                "TotalSubmissions":  r["total_subs"],
                "CleanSubmissions":  r["clean_subs"],
                "FalsePositives":    r["false_positives"],
                "Violations":        r["violations"],
                "EventsInPeriod":    r["events_in_window"],
                "Suspended":         r["suspended"],
            })
    return True


# ── Report runner ─────────────────────────────────────────────────────────────

def generate(report_type: str, fmt: str, output_dir: Path,
             since: datetime, until: datetime,
             incident_id: str | None, dry_run: bool) -> list[Path]:
    collector = ReportData(report_type, since, until, incident_id)

    console.print(f"[bold]Collecting data for:[/bold] {report_type} "
                  f"({_date_str(since)} → {_date_str(until)})")

    data = collector.collect()

    if "error" in data and report_type == "incident-summary":
        console.print(f"[red]Error:[/red] {data['error']}")
        return []

    if dry_run:
        _print_dry_run_summary(report_type, data)
        return []

    output_dir.mkdir(parents=True, exist_ok=True)
    slug  = _slug(report_type, _utcnow())
    files = []

    want = {fmt} if fmt != "all" else {"html", "pdf", "csv"}

    if "pdf" in want:
        pdf_path = output_dir / f"{slug}.pdf"
        ok = {
            "threat-digest":      lambda: build_threat_digest_pdf(data, since, until, pdf_path),
            "trend":              lambda: build_trend_pdf(data, since, until, pdf_path),
            "source-reliability": lambda: build_source_reliability_pdf(data, since, until, pdf_path),
            "compliance-audit":   lambda: build_compliance_audit_pdf(data, since, until, pdf_path),
            "incident-summary":   lambda: build_incident_summary_pdf(data, since, until, pdf_path),
        }[report_type]()
        if ok:
            files.append(pdf_path)
            console.print(f"  [green]✓[/green] PDF  → {pdf_path}")
        else:
            console.print(f"  [yellow]⚠[/yellow] PDF skipped (reportlab not available or data error)")

    if "html" in want:
        html_path = output_dir / f"{slug}.html"
        ok = build_html(report_type, data, since, until, html_path)
        if ok:
            files.append(html_path)
            console.print(f"  [green]✓[/green] HTML → {html_path}")
        else:
            console.print(f"  [yellow]⚠[/yellow] HTML skipped (jinja2 not available)")

    if "csv" in want and report_type == "source-reliability":
        csv_path = output_dir / f"{slug}.csv"
        ok = build_source_reliability_csv(data, csv_path)
        if ok:
            files.append(csv_path)
            console.print(f"  [green]✓[/green] CSV  → {csv_path}")

    return files


def _print_dry_run_summary(report_type: str, data: dict) -> None:
    t = RichTable(title=f"[DRY-RUN] {report_type}", show_header=True,
                  header_style="bold blue")
    t.add_column("Key", style="cyan")
    t.add_column("Value")

    def _add(k, v):
        t.add_row(str(k), str(v))

    if report_type == "threat-digest":
        _add("Total events",     data.get("total_events", 0))
        _add("Total attributes", data.get("total_attributes", 0))
        for sev, cnt in data.get("severity_counts", {}).items():
            _add(f"  Severity/{sev}", cnt)
        _add("Top IOC types", ", ".join(f"{tp}({c})" for tp, c in data.get("top_ioc_types", [])[:5]))
        _add("Top orgs",     ", ".join(f"{o}({c})" for o, c in data.get("top_orgs", [])[:5]))
        _add("Audit events", data.get("audit_summary", {}).get("total", "N/A (ES offline)"))

    elif report_type == "trend":
        _add("Total events",   data.get("total_events", 0))
        _add("Weeks covered",  len(data.get("weekly_events", {})))
        _add("Orgs active",    len(data.get("org_events", {})))
        _add("Trust orgs",     len(data.get("trust_scores", {})))

    elif report_type == "source-reliability":
        _add("Total orgs",  data.get("total_orgs", 0))
        _add("HIGH band",   data.get("high_count", 0))
        _add("MEDIUM band", data.get("medium_count", 0))
        _add("LOW band",    data.get("low_count", 0))
        _add("BLOCKED",     data.get("blocked_count", 0))
        _add("Suspended",   data.get("suspended_count", 0))

    elif report_type == "compliance-audit":
        _add("Audit events",   data.get("audit_summary", {}).get("total", "N/A"))
        _add("Failed auth",    data.get("failed_auth", 0))
        _add("Checks passed",  f"{data.get('passed', 0)}/{data.get('total_checks', 0)}")
        for ctrl, ok in data.get("compliance_checks", {}).items():
            _add(f"  {ctrl}", "PASS" if ok else "FAIL")

    elif report_type == "incident-summary":
        if "error" in data:
            _add("Error", data["error"])
        else:
            _add("Event ID",   data.get("event_id"))
            _add("Title",      data.get("title"))
            _add("Severity",   data.get("severity"))
            _add("Attributes", data.get("attributes"))
            _add("IOC types",  len(data.get("ioc_types", {})))

    console.print(t)


def _list_reports(output_dir: Path) -> None:
    if not output_dir.exists():
        console.print("[yellow]No reports directory found.[/yellow]")
        return
    files = sorted(output_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        console.print("[yellow]No reports generated yet.[/yellow]")
        return
    t = RichTable(title="Generated Reports", show_header=True, header_style="bold blue")
    t.add_column("File", style="cyan")
    t.add_column("Size")
    t.add_column("Modified")
    for f in files:
        stat = f.stat()
        size = f"{stat.st_size // 1024} KB" if stat.st_size > 1024 else f"{stat.st_size} B"
        mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
        t.add_row(f.name, size, mtime)
    console.print(t)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="TISP Automated Report Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              %(prog)s --report-type threat-digest --dry-run
              %(prog)s --report-type source-reliability --format all
              %(prog)s --report-type compliance-audit --since 2026-01-01
              %(prog)s --report-type incident-summary --incident-id 42
              %(prog)s --list-reports
        """),
    )
    parser.add_argument("--report-type", choices=REPORT_TYPES,
                        help="Type of report to generate")
    parser.add_argument("--format", choices=["html", "pdf", "csv", "all"],
                        default="all", dest="fmt",
                        help="Output format (default: all)")
    parser.add_argument("--output-dir", default="reports",
                        help="Output directory (default: reports/)")
    parser.add_argument("--since",
                        help="Report window start — ISO date (default: auto per type)")
    parser.add_argument("--incident-id",
                        help="MISP event ID for incident-summary report")
    parser.add_argument("--dry-run", action="store_true",
                        help="Collect and display data without writing files")
    parser.add_argument("--list-reports", action="store_true",
                        help="List previously generated reports")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)

    if args.list_reports:
        _list_reports(output_dir)
        return

    if not args.report_type:
        parser.print_help()
        sys.exit(0)

    until   = _utcnow()
    window  = WINDOW[args.report_type]
    since   = _parse_since(args.since, window)

    files = generate(
        report_type  = args.report_type,
        fmt          = args.fmt,
        output_dir   = output_dir,
        since        = since,
        until        = until,
        incident_id  = args.incident_id,
        dry_run      = args.dry_run,
    )

    if files and not args.dry_run:
        console.print(f"\n[green bold]Done.[/green bold] {len(files)} file(s) written to {output_dir}/")


if __name__ == "__main__":
    main()
