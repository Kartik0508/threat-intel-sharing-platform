#!/usr/bin/env python3
"""
TISP Kibana Dashboard Setup
============================
Creates Kibana data views and imports pre-built dashboards for the
TISP platform via the Kibana Saved Objects API.

Dashboards created:
  [TISP] IOC Overview        — IOC type/TLP breakdown, timeline, top scored
  [TISP] Enrichment & Alerts — VT/AbuseIPDB verdicts, alert history

Run AFTER tisp_to_es.py so there is data in ES to visualise.

Usage:
  python3 monitoring/kibana_dashboards/setup_kibana.py
  python3 monitoring/kibana_dashboards/setup_kibana.py --kibana-url https://kibana.tisp.local

Config (.env):
  KIBANA_URL — Kibana base URL (default: https://kibana.tisp.local)
"""

import os
import sys
import json
import time
import logging
import argparse
from pathlib import Path
from typing import Optional
from io import BytesIO

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

import requests
import urllib3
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

KIBANA_URL = os.getenv("KIBANA_URL", "https://kibana.tisp.local")

# Kibana requires this header on all mutating requests (CSRF protection)
KIBANA_HEADERS = {
    "kbn-xsrf": "true",
    "Content-Type": "application/json",
}


# ── Kibana API helpers ────────────────────────────────────────────────────────

def kibana_request(
    method: str,
    path: str,
    body: Optional[dict] = None,
    multipart: Optional[dict] = None,
) -> Optional[dict]:
    """
    Fire a request against the Kibana API.
    `multipart` is used for the saved_objects/_import endpoint.
    """
    url = f"{KIBANA_URL.rstrip('/')}/{path.lstrip('/')}"
    headers = {"kbn-xsrf": "true"}   # omit Content-Type for multipart
    try:
        if multipart:
            r = requests.request(method, url, headers=headers,
                                 files=multipart, verify=False, timeout=60)
        else:
            headers["Content-Type"] = "application/json"
            r = requests.request(method, url, headers=headers,
                                 json=body, verify=False, timeout=30)

        if r.status_code in (200, 201):
            return r.json()
        log.warning("Kibana %s %s → %d: %s", method, path, r.status_code, r.text[:200])
        return None
    except requests.RequestException as e:
        log.error("Kibana request error: %s", e)
        return None


def wait_for_kibana(max_wait: int = 120) -> bool:
    """Poll Kibana /api/status until it reports 'available'."""
    deadline = time.monotonic() + max_wait
    log.info("Waiting for Kibana to be available…")
    while time.monotonic() < deadline:
        try:
            r = requests.get(
                f"{KIBANA_URL}/api/status",
                verify=False, timeout=10,
            )
            if r.status_code == 200:
                level = r.json().get("status", {}).get("overall", {}).get("level", "")
                if level == "available":
                    log.info("Kibana ready")
                    return True
                log.debug("Kibana status: %s", level)
        except requests.RequestException:
            pass
        time.sleep(5)
    log.error("Kibana did not become available within %d s", max_wait)
    return False


# ── Data View creation ────────────────────────────────────────────────────────

DATA_VIEWS = [
    {
        "id":            "tisp-iocs-dv",
        "title":         "tisp-iocs-*",
        "name":          "TISP IOCs",
        "timeFieldName": "@timestamp",
    },
    {
        "id":            "tisp-enrichment-dv",
        "title":         "tisp-enrichment-*",
        "name":          "TISP Enrichment",
        "timeFieldName": "@timestamp",
    },
    {
        "id":            "tisp-alerts-dv",
        "title":         "tisp-alerts-*",
        "name":          "TISP Alerts",
        "timeFieldName": "@timestamp",
    },
]


def create_data_views() -> list[str]:
    """
    Create Kibana data views for each TISP index pattern.
    Returns list of IDs that were successfully created.
    """
    created = []
    for dv in DATA_VIEWS:
        payload = {
            "data_view": {
                "id":            dv["id"],
                "title":         dv["title"],
                "name":          dv["name"],
                "timeFieldName": dv["timeFieldName"],
            }
        }
        result = kibana_request("POST", "/api/data_views/data_view", payload)
        if result and "data_view" in result:
            log.info("Data view created: %s (%s)", dv["name"], dv["title"])
            created.append(dv["id"])
        else:
            # May already exist — try update
            update_payload = {"data_view": {"name": dv["name"]}}
            upd = kibana_request("POST", f"/api/data_views/data_view/{dv['id']}", update_payload)
            if upd:
                log.info("Data view already exists, updated: %s", dv["name"])
                created.append(dv["id"])
            else:
                log.warning("Could not create or update data view: %s", dv["name"])
    return created


# ── Visualization & Dashboard definitions ─────────────────────────────────────
# Each visualization uses Kibana's classic "agg-based" format which is
# stable across Kibana 7/8. visState is stored as a JSON *string*.

def _vs(obj: dict) -> str:
    """Serialize visState dict to the JSON string Kibana expects."""
    return json.dumps(obj)


def _search_source(dv_id: str) -> str:
    return json.dumps({
        "query":  {"query": "", "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


# ──────────────────────────────────────────────────────────────────────────────
# IOC OVERVIEW VISUALIZATIONS  (data view: tisp-iocs-dv)
# ──────────────────────────────────────────────────────────────────────────────

IOC_VIS = [
    # 1. IOC type pie
    {
        "id": "tisp-vis-ioc-types",
        "title": "IOC Type Distribution",
        "visState": _vs({
            "title": "IOC Type Distribution",
            "type": "pie",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "segment",
                    "params": {
                        "field": "attr_type",
                        "orderBy": "1", "order": "desc", "size": 10,
                        "otherBucket": True, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "type": "pie", "addTooltip": True, "addLegend": True,
                "legendPosition": "right", "isDonut": False,
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
    # 2. TLP distribution donut
    {
        "id": "tisp-vis-tlp-dist",
        "title": "TLP Distribution",
        "visState": _vs({
            "title": "TLP Distribution",
            "type": "pie",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "segment",
                    "params": {
                        "field": "tlp",
                        "orderBy": "1", "order": "desc", "size": 5,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "type": "pie", "addTooltip": True, "addLegend": True,
                "legendPosition": "right", "isDonut": True,
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
    # 3. IOC category donut (pie confirmed working in Kibana 8.13)
    {
        "id": "tisp-vis-ioc-category",
        "title": "IOC Category Breakdown",
        "visState": _vs({
            "title": "IOC Category Breakdown",
            "type": "pie",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "segment",
                    "params": {
                        "field": "ioc_category",
                        "orderBy": "1", "order": "desc", "size": 8,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "type": "pie", "addTooltip": True, "addLegend": True,
                "legendPosition": "right", "isDonut": True,
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
    # 4. Top scored IOCs table
    {
        "id": "tisp-vis-top-scored",
        "title": "Top Scored IOCs",
        "visState": _vs({
            "title": "Top Scored IOCs",
            "type": "table",
            "aggs": [
                {
                    "id": "1", "enabled": True, "type": "max", "schema": "metric",
                    "params": {"field": "score"}
                },
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "ioc_value",
                        "orderBy": "1", "order": "desc", "size": 25,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
                {
                    "id": "3", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "attr_type",
                        "orderBy": "1", "order": "desc", "size": 1,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "perPage": 25,
                "showPartialRows": False,
                "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None},
                "showTotal": False,
                "totalFunc": "sum",
                "legendPosition": "right",
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
    # 5. Total IOC count metric
    {
        "id": "tisp-vis-total-count",
        "title": "Total IOC Count",
        "visState": _vs({
            "title": "Total IOC Count",
            "type": "metric",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}
            ],
            "params": {
                "addTooltip": True, "addLegend": False, "type": "gauge",
                "gauge": {
                    "verticalSplit": False, "extendRange": True,
                    "percentageMode": False, "gaugeType": "Metric",
                    "gaugeStyle": "Full", "backStyle": "Full",
                    "orientation": "vertical", "colorSchema": "Green to Red",
                    "gaugeColorMode": "None",
                    "colorsRange": [{"from": 0, "to": 9999}],
                    "invertColors": False,
                    "labels": {"show": True, "color": "black"},
                    "scale": {"show": False, "labels": False, "color": "#333"},
                    "type": "simple",
                },
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
    # 6. Score stats — metric (avg / max / min)
    {
        "id": "tisp-vis-score-dist",
        "title": "Score Stats (Avg / Max / Min)",
        "visState": _vs({
            "title": "Score Stats (Avg / Max / Min)",
            "type": "metric",
            "aggs": [
                {"id": "1", "enabled": True, "type": "avg", "schema": "metric",
                 "params": {"field": "score"}},
                {"id": "2", "enabled": True, "type": "max", "schema": "metric",
                 "params": {"field": "score"}},
                {"id": "3", "enabled": True, "type": "min", "schema": "metric",
                 "params": {"field": "score"}},
            ],
            "params": {
                "addTooltip": True, "addLegend": False, "type": "gauge",
                "gauge": {
                    "verticalSplit": True, "extendRange": True,
                    "percentageMode": False, "gaugeType": "Metric",
                    "gaugeStyle": "Full", "backStyle": "Full",
                    "orientation": "vertical", "colorSchema": "Green to Red",
                    "gaugeColorMode": "None",
                    "colorsRange": [{"from": 0, "to": 100}],
                    "invertColors": False,
                    "labels": {"show": True, "color": "black"},
                    "scale": {"show": False, "labels": False, "color": "#333"},
                    "type": "simple",
                },
            },
        }),
        "dv_id": "tisp-iocs-dv",
    },
]

# ──────────────────────────────────────────────────────────────────────────────
# ENRICHMENT & ALERTS VISUALIZATIONS
# ──────────────────────────────────────────────────────────────────────────────

ENR_VIS = [
    # 7. VT verdict pie
    {
        "id": "tisp-vis-vt-verdict",
        "title": "VirusTotal Verdict",
        "visState": _vs({
            "title": "VirusTotal Verdict",
            "type": "pie",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "segment",
                    "params": {
                        "field": "vt_verdict",
                        "orderBy": "1", "order": "desc", "size": 10,
                        "otherBucket": False, "missingBucket": True,
                        "missingBucketLabel": "not enriched",
                    }
                },
            ],
            "params": {
                "type": "pie", "addTooltip": True, "addLegend": True,
                "legendPosition": "right", "isDonut": True,
            },
        }),
        "dv_id": "tisp-enrichment-dv",
    },
    # 8. AbuseIPDB top IPs by score — table (replaces histogram)
    {
        "id": "tisp-vis-abuse-scores",
        "title": "AbuseIPDB Top IPs by Score",
        "visState": _vs({
            "title": "AbuseIPDB Top IPs by Score",
            "type": "table",
            "aggs": [
                {"id": "1", "enabled": True, "type": "max", "schema": "metric",
                 "params": {"field": "abuse_score"}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "ioc_value",
                        "orderBy": "1", "order": "desc", "size": 15,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "perPage": 15,
                "showPartialRows": False,
                "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None},
                "showTotal": False, "totalFunc": "sum", "legendPosition": "right",
            },
        }),
        "dv_id": "tisp-enrichment-dv",
    },
    # 9. Top VT malicious detections table
    {
        "id": "tisp-vis-top-malicious",
        "title": "Top VT Detections",
        "visState": _vs({
            "title": "Top VT Detections",
            "type": "table",
            "aggs": [
                {
                    "id": "1", "enabled": True, "type": "max", "schema": "metric",
                    "params": {"field": "vt_malicious"}
                },
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "ioc_value",
                        "orderBy": "1", "order": "desc", "size": 20,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
                {
                    "id": "3", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "attr_type",
                        "orderBy": "1", "order": "desc", "size": 1,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "perPage": 20,
                "showPartialRows": False,
                "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None},
                "showTotal": False, "totalFunc": "sum", "legendPosition": "right",
            },
        }),
        "dv_id": "tisp-enrichment-dv",
    },
    # 10. Alert cluster size metric
    {
        "id": "tisp-vis-total-alerts",
        "title": "Total Alerts Fired",
        "visState": _vs({
            "title": "Total Alerts Fired",
            "type": "metric",
            "aggs": [
                {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}
            ],
            "params": {
                "addTooltip": True, "addLegend": False, "type": "gauge",
                "gauge": {
                    "verticalSplit": False, "extendRange": True,
                    "percentageMode": False, "gaugeType": "Metric",
                    "gaugeStyle": "Full", "backStyle": "Full",
                    "orientation": "vertical", "colorSchema": "Green to Red",
                    "gaugeColorMode": "None",
                    "colorsRange": [{"from": 0, "to": 999}],
                    "invertColors": False,
                    "labels": {"show": True, "color": "black"},
                    "scale": {"show": False, "labels": False, "color": "#333"},
                    "type": "simple",
                },
            },
        }),
        "dv_id": "tisp-alerts-dv",
    },
    # 11. Alert records table — fingerprint + cluster_size + peak_score + alert_id
    {
        "id": "tisp-vis-alert-clusters",
        "title": "Alert Records",
        "visState": _vs({
            "title": "Alert Records",
            "type": "table",
            "aggs": [
                {"id": "1", "enabled": True, "type": "max", "schema": "metric",
                 "params": {"field": "cluster_size"}},
                {"id": "3", "enabled": True, "type": "max", "schema": "metric",
                 "params": {"field": "peak_score"}},
                {
                    "id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                    "params": {
                        "field": "alert_id",
                        "orderBy": "1", "order": "desc", "size": 20,
                        "otherBucket": False, "missingBucket": False,
                    }
                },
            ],
            "params": {
                "perPage": 20,
                "showPartialRows": False,
                "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None},
                "showTotal": False, "totalFunc": "sum", "legendPosition": "right",
            },
        }),
        "dv_id": "tisp-alerts-dv",
    },
]


# ──────────────────────────────────────────────────────────────────────────────
# Dashboard panel layout helpers
# ──────────────────────────────────────────────────────────────────────────────

def _panel(vis_id: str, panel_idx: str, x: int, y: int, w: int, h: int) -> dict:
    return {
        "version":         "8.13.4",
        "type":            "visualization",
        "gridData":        {"x": x, "y": y, "w": w, "h": h, "i": panel_idx},
        "panelIndex":      panel_idx,
        "embeddableConfig": {"enhancements": {}},
        "panelRefName":    f"panel_{panel_idx}",
    }


def _ref(panel_idx: str, vis_id: str) -> dict:
    return {"name": f"panel_{panel_idx}", "type": "visualization", "id": vis_id}


# ──────────────────────────────────────────────────────────────────────────────
# Saved Object builders
# ──────────────────────────────────────────────────────────────────────────────

def _vis_saved_object(vis: dict) -> dict:
    dv_id    = vis["dv_id"]
    ref_name = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {
        "type": "visualization",
        "id":   vis["id"],
        "attributes": {
            "title":       vis["title"],
            "visState":    vis["visState"],
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query":  {"query": "", "language": "kuery"},
                    "filter": [],
                    "indexRefName": ref_name,
                })
            },
        },
        "references": [{"name": ref_name, "type": "index-pattern", "id": dv_id}],
    }


def _dashboard_saved_object(
    dash_id: str,
    title: str,
    description: str,
    panels: list[dict],
    refs: list[dict],
) -> dict:
    return {
        "type": "dashboard",
        "id":   dash_id,
        "attributes": {
            "title":       title,
            "description": description,
            "panelsJSON":  json.dumps(panels),
            "optionsJSON": json.dumps({
                "useMargins":       True,
                "syncColors":       False,
                "hidePanelTitles":  False,
            }),
            "timeRestore":  True,
            "timeTo":       "now",
            "timeFrom":     "now-30d",
            "refreshInterval": {"value": 300000, "pause": False},
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query":  {"query": "", "language": "kuery"},
                    "filter": [],
                })
            },
        },
        "references": refs,
    }


def build_ioc_dashboard() -> dict:
    """[TISP] IOC Overview dashboard — 6 panels in a 2-row layout."""
    panels = [
        _panel("tisp-vis-ioc-types",    "1",  x=0,  y=0,  w=24, h=15),
        _panel("tisp-vis-tlp-dist",     "2",  x=24, y=0,  w=24, h=15),
        _panel("tisp-vis-ioc-category", "3",  x=0,  y=15, w=30, h=15),
        _panel("tisp-vis-total-count",  "4",  x=30, y=15, w=18, h=15),
        _panel("tisp-vis-score-dist",   "5",  x=0,  y=30, w=24, h=15),
        _panel("tisp-vis-top-scored",   "6",  x=24, y=30, w=24, h=20),
    ]
    refs = [
        _ref("1", "tisp-vis-ioc-types"),
        _ref("2", "tisp-vis-tlp-dist"),
        _ref("3", "tisp-vis-ioc-category"),
        _ref("4", "tisp-vis-total-count"),
        _ref("5", "tisp-vis-score-dist"),
        _ref("6", "tisp-vis-top-scored"),
    ]
    return _dashboard_saved_object(
        dash_id     = "tisp-ioc-overview-dashboard",
        title       = "[TISP] IOC Overview",
        description = "IOC ingestion stats: type/TLP distribution, scoring and top IOCs",
        panels      = panels,
        refs        = refs,
    )


def build_enrichment_dashboard() -> dict:
    """[TISP] Enrichment & Alerts dashboard — 5 panels.
    Layout: alerts at top (always visible), enrichment below (empty without API keys).
    """
    panels = [
        # Row 1: Alerts summary (top — always has data)
        _panel("tisp-vis-total-alerts",   "1", x=0,  y=0,  w=12, h=10),
        _panel("tisp-vis-alert-clusters", "2", x=12, y=0,  w=36, h=20),
        # Row 2: Enrichment (requires VT/AbuseIPDB API keys)
        _panel("tisp-vis-vt-verdict",     "3", x=0,  y=20, w=16, h=18),
        _panel("tisp-vis-abuse-scores",   "4", x=16, y=20, w=16, h=18),
        _panel("tisp-vis-top-malicious",  "5", x=32, y=20, w=16, h=18),
    ]
    refs = [
        _ref("1", "tisp-vis-total-alerts"),
        _ref("2", "tisp-vis-alert-clusters"),
        _ref("3", "tisp-vis-vt-verdict"),
        _ref("4", "tisp-vis-abuse-scores"),
        _ref("5", "tisp-vis-top-malicious"),
    ]
    return _dashboard_saved_object(
        dash_id     = "tisp-enrichment-alerts-dashboard",
        title       = "[TISP] Enrichment & Alerts",
        description = "VirusTotal/AbuseIPDB verdicts and TheHive alert history",
        panels      = panels,
        refs        = refs,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Import via Kibana Saved Objects API
# ──────────────────────────────────────────────────────────────────────────────

def import_saved_objects(objects: list[dict]) -> bool:
    """
    Import a list of saved-object dicts via POST /api/saved_objects/_import.
    Returns True if all objects imported without errors.
    """
    ndjson_lines = [json.dumps(obj) for obj in objects]
    ndjson_bytes = ("\n".join(ndjson_lines) + "\n").encode()

    result = kibana_request(
        "POST",
        "/api/saved_objects/_import?overwrite=true",
        multipart={"file": ("tisp-dashboards.ndjson", BytesIO(ndjson_bytes), "application/ndjson")},
    )
    if not result:
        return False
    if result.get("errors"):
        for err in result["errors"][:5]:
            log.warning("Import error: %s — %s", err.get("id"), err.get("error", {}).get("message"))
        return False
    success = result.get("successCount", 0)
    log.info("Imported %d saved objects", success)
    return True


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    global KIBANA_URL

    default_url = KIBANA_URL
    parser = argparse.ArgumentParser(
        description="Create TISP Kibana data views and dashboards",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--kibana-url", default=default_url,
                        help=f"Kibana base URL (default: {default_url})")
    args = parser.parse_args()

    KIBANA_URL = args.kibana_url.rstrip("/")

    con.print(Panel(
        "[bold yellow]TISP Kibana Dashboard Setup[/bold yellow]\n"
        f"[dim]Target: {KIBANA_URL}[/dim]"
    ))

    # ── Wait for Kibana ───────────────────────────────────────────────────────
    if not wait_for_kibana():
        sys.exit(1)

    # ── Data views ────────────────────────────────────────────────────────────
    log.info("Creating data views…")
    created_dvs = create_data_views()
    log.info("Data views ready: %s", created_dvs)

    # ── Build all saved objects ───────────────────────────────────────────────
    all_objects = []

    # Visualizations
    for vis in IOC_VIS + ENR_VIS:
        all_objects.append(_vis_saved_object(vis))

    # Dashboards
    all_objects.append(build_ioc_dashboard())
    all_objects.append(build_enrichment_dashboard())

    log.info("Importing %d saved objects (%d visualizations, 2 dashboards)…",
             len(all_objects), len(IOC_VIS) + len(ENR_VIS))

    # ── Import ────────────────────────────────────────────────────────────────
    ok = import_saved_objects(all_objects)

    if ok:
        con.print("\n[bold green]Setup complete![/bold green]\n")
        con.print("[bold]Dashboards available at:[/bold]")
        con.print(f"  [cyan]{KIBANA_URL}/app/dashboards[/cyan]")
        con.print(f"\n  • [TISP] IOC Overview")
        con.print(f"  • [TISP] Enrichment & Alerts")
        con.print(f"\n[dim]Tip: set time range to 'Last 7 days' if no data appears[/dim]")
    else:
        con.print("[red]Some objects failed to import — check logs above[/red]")
        sys.exit(1)


if __name__ == "__main__":
    main()
