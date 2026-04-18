#!/usr/bin/env python3
"""
TISP Dashboard Fix — agg-based visualization edition
=====================================================
Recreates the 5 original TISP dashboards using Kibana's stable agg-based
"visualization" type (pie, table, metric) instead of Lens.

This avoids all Kibana 8.13 Lens migration crashes
(defaultYExtents / addTimeMarker / currentIndexPatternId errors).

Data views used:
  misp-events-dv      → misp-events-*
  misp-attributes-dv  → misp-attributes-*
  tisp-iocs-dv        → tisp-iocs-*
  tisp-alerts-dv      → tisp-alerts-*

Run:
  python3 monitoring/kibana_dashboards/fix_dashboards.py
"""

import json
import sys
from io import BytesIO

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

KIBANA = "https://kibana.tisp.local"
AUTH   = ("elastic", "3l@st1c#Secur3_2024!")
HDR    = {"kbn-xsrf": "true"}   # no Content-Type — multipart sets its own


# ── Helpers ───────────────────────────────────────────────────────────────────

def _vs(obj: dict) -> str:
    """Serialize visState to the JSON string Kibana expects."""
    return json.dumps(obj)


def _search_src(dv_id: str) -> str:
    return json.dumps({
        "query":       {"query": "", "language": "kuery"},
        "filter":      [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


def _vis(vis_id: str, title: str, vis_state: dict, dv_id: str,
         query: str = "") -> dict:
    """Build a visualization saved-object dict."""
    ref_name = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {
        "type": "visualization",
        "id":   vis_id,
        "attributes": {
            "title":       title,
            "visState":    _vs(vis_state),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query":       {"query": query, "language": "kuery"},
                    "filter":      [],
                    "indexRefName": ref_name,
                }),
            },
        },
        "references": [{"name": ref_name, "type": "index-pattern", "id": dv_id}],
    }


def _panel(vis_id: str, panel_idx: str,
           x: int, y: int, w: int, h: int) -> dict:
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


def _dash(dash_id: str, title: str, description: str,
          panels: list, refs: list) -> dict:
    return {
        "type": "dashboard",
        "id":   dash_id,
        "attributes": {
            "title":       title,
            "description": description,
            "panelsJSON":  json.dumps(panels),
            "optionsJSON": json.dumps({
                "useMargins":      True,
                "syncColors":      False,
                "hidePanelTitles": False,
            }),
            "timeRestore":     True,
            "timeTo":          "now",
            "timeFrom":        "now-30d",
            "refreshInterval": {"value": 300000, "pause": False},
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query":  {"query": "", "language": "kuery"},
                    "filter": [],
                }),
            },
        },
        "references": refs,
    }


# ── Reusable visState builders ─────────────────────────────────────────────────

def pie_terms(title: str, field: str, size: int = 8,
              donut: bool = False) -> dict:
    return {
        "title": title, "type": "pie",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count",
             "schema": "metric", "params": {}},
            {"id": "2", "enabled": True, "type": "terms",
             "schema": "segment",
             "params": {"field": field, "orderBy": "1", "order": "desc",
                        "size": size, "otherBucket": True,
                        "missingBucket": False}},
        ],
        "params": {"type": "pie", "addTooltip": True, "addLegend": True,
                   "legendPosition": "right", "isDonut": donut},
    }


def metric_count(title: str) -> dict:
    return {
        "title": title, "type": "metric",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count",
             "schema": "metric", "params": {}},
        ],
        "params": {
            "addTooltip": True, "addLegend": False, "type": "gauge",
            "gauge": {
                "verticalSplit": False, "extendRange": True,
                "percentageMode": False, "gaugeType": "Metric",
                "gaugeStyle": "Full", "backStyle": "Full",
                "orientation": "vertical", "colorSchema": "Green to Red",
                "gaugeColorMode": "None",
                "colorsRange": [{"from": 0, "to": 999999}],
                "invertColors": False,
                "labels": {"show": True, "color": "black"},
                "scale": {"show": False, "labels": False, "color": "#333"},
                "type": "simple",
            },
        },
    }


def table_terms(title: str, fields_sizes: list,
                metric_type: str = "count",
                metric_field: str = "",
                metric_label: str = "Count") -> dict:
    """
    Table with one metric and one or more terms buckets.
    fields_sizes: list of (field, size) tuples.
    """
    aggs = []
    if metric_type == "count":
        aggs.append({"id": "1", "enabled": True, "type": "count",
                     "schema": "metric",
                     "params": {"customLabel": metric_label}})
    else:
        aggs.append({"id": "1", "enabled": True, "type": metric_type,
                     "schema": "metric",
                     "params": {"field": metric_field,
                                "customLabel": metric_label}})
    for i, (field, size) in enumerate(fields_sizes, start=2):
        aggs.append({
            "id": str(i), "enabled": True, "type": "terms",
            "schema": "bucket",
            "params": {"field": field, "orderBy": "1", "order": "desc",
                       "size": size, "otherBucket": False,
                       "missingBucket": False},
        })
    return {
        "title": title, "type": "table",
        "aggs": aggs,
        "params": {
            "perPage": 20, "showPartialRows": False,
            "showMetricsAtAllLevels": False,
            "sort": {"columnIndex": None, "direction": None},
            "showTotal": False, "totalFunc": "sum",
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
# 1.  THREAT OVERVIEW
#     Sources: misp-attributes-dv, misp-events-dv
# ══════════════════════════════════════════════════════════════════════════════

threat_overview_vis = [
    _vis("to-ioc-type-pie", "IOC Type Distribution",
         pie_terms("IOC Type Distribution", "ioc.type", size=10),
         "misp-attributes-dv"),
    _vis("to-threat-level-pie", "Threat Level Distribution",
         pie_terms("Threat Level Distribution", "event.threat_level", size=6),
         "misp-events-dv"),
    _vis("to-tlp-donut", "TLP Distribution",
         pie_terms("TLP Distribution", "event.tlp", size=5, donut=True),
         "misp-events-dv"),
    _vis("to-top-orgs-table", "Top Contributing Organizations",
         table_terms("Top Contributing Organizations",
                     [("event.org", 20)], metric_label="Events"),
         "misp-events-dv"),
    _vis("to-total-iocs-metric", "Total IOCs Ingested",
         metric_count("Total IOCs Ingested"),
         "misp-attributes-dv"),
    _vis("to-total-events-metric", "Total Events",
         metric_count("Total Events"),
         "misp-events-dv"),
]

threat_overview_panels = [
    _panel("to-ioc-type-pie",       "1", x=0,  y=0,  w=24, h=15),
    _panel("to-threat-level-pie",   "2", x=24, y=0,  w=24, h=15),
    _panel("to-tlp-donut",          "3", x=0,  y=15, w=24, h=15),
    _panel("to-top-orgs-table",     "4", x=24, y=15, w=24, h=15),
    _panel("to-total-iocs-metric",  "5", x=0,  y=30, w=24, h=8),
    _panel("to-total-events-metric","6", x=24, y=30, w=24, h=8),
]
threat_overview_refs = [
    _ref("1", "to-ioc-type-pie"),
    _ref("2", "to-threat-level-pie"),
    _ref("3", "to-tlp-donut"),
    _ref("4", "to-top-orgs-table"),
    _ref("5", "to-total-iocs-metric"),
    _ref("6", "to-total-events-metric"),
]


# ══════════════════════════════════════════════════════════════════════════════
# 2.  SHARING TRENDS
#     Sources: misp-attributes-dv, misp-events-dv
# ══════════════════════════════════════════════════════════════════════════════

sharing_trends_vis = [
    _vis("st-ioc-type-pie", "IOC Type Breakdown",
         pie_terms("IOC Type Breakdown", "ioc.type", size=10),
         "misp-attributes-dv"),
    _vis("st-attr-category-pie", "Attribute Category Breakdown",
         pie_terms("Attribute Category Breakdown",
                   "attribute.category", size=8, donut=True),
         "misp-attributes-dv"),
    _vis("st-tlp-sharing-pie", "TLP Sharing Distribution",
         pie_terms("TLP Sharing Distribution", "event.tlp", size=5, donut=True),
         "misp-events-dv"),
    _vis("st-org-sharing-table", "Organization Sharing Activity",
         table_terms("Organization Sharing Activity",
                     [("event.org", 20)], metric_label="Events"),
         "misp-events-dv"),
    _vis("st-top-ioc-values-table", "Top 20 Submitted IOC Values",
         table_terms("Top 20 Submitted IOC Values",
                     [("ioc.value", 20)], metric_label="Submissions"),
         "misp-attributes-dv"),
    _vis("st-ioc-count-metric", "Total IOC Submissions",
         metric_count("Total IOC Submissions"),
         "misp-attributes-dv"),
]

sharing_trends_panels = [
    _panel("st-ioc-type-pie",        "1", x=0,  y=0,  w=24, h=15),
    _panel("st-attr-category-pie",   "2", x=24, y=0,  w=24, h=15),
    _panel("st-tlp-sharing-pie",     "3", x=0,  y=15, w=24, h=15),
    _panel("st-org-sharing-table",   "4", x=24, y=15, w=24, h=15),
    _panel("st-top-ioc-values-table","5", x=0,  y=30, w=36, h=18),
    _panel("st-ioc-count-metric",    "6", x=36, y=30, w=12, h=8),
]
sharing_trends_refs = [
    _ref("1", "st-ioc-type-pie"),
    _ref("2", "st-attr-category-pie"),
    _ref("3", "st-tlp-sharing-pie"),
    _ref("4", "st-org-sharing-table"),
    _ref("5", "st-top-ioc-values-table"),
    _ref("6", "st-ioc-count-metric"),
]


# ══════════════════════════════════════════════════════════════════════════════
# 3.  INCIDENT HEATMAP
#     Sources: misp-events-dv, tisp-alerts-dv
# ══════════════════════════════════════════════════════════════════════════════

incident_heatmap_vis = [
    _vis("ih-threat-level-pie", "Threat Level Distribution",
         pie_terms("Threat Level Distribution", "event.threat_level", size=6),
         "misp-events-dv"),
    _vis("ih-severity-pie", "Event Severity Distribution",
         pie_terms("Event Severity Distribution", "event.severity", size=6, donut=True),
         "misp-events-dv"),
    _vis("ih-top-tags-table", "Top ATT&CK / Threat Tags",
         table_terms("Top ATT&CK / Threat Tags",
                     [("event.tags", 20)], metric_label="Events"),
         "misp-events-dv"),
    _vis("ih-alert-records-table", "Alert Records (Cluster Summary)",
         table_terms("Alert Records (Cluster Summary)",
                     [("alert_id", 20)],
                     metric_type="max", metric_field="peak_score",
                     metric_label="Peak Score"),
         "tisp-alerts-dv"),
    _vis("ih-total-alerts-metric", "Total Alerts Fired",
         metric_count("Total Alerts Fired"),
         "tisp-alerts-dv"),
    _vis("ih-total-events-metric", "Total Events Ingested",
         metric_count("Total Events Ingested"),
         "misp-events-dv"),
]

incident_heatmap_panels = [
    _panel("ih-threat-level-pie",    "1", x=0,  y=0,  w=24, h=15),
    _panel("ih-severity-pie",        "2", x=24, y=0,  w=24, h=15),
    _panel("ih-top-tags-table",      "3", x=0,  y=15, w=24, h=18),
    _panel("ih-alert-records-table", "4", x=24, y=15, w=24, h=18),
    _panel("ih-total-alerts-metric", "5", x=0,  y=33, w=24, h=8),
    _panel("ih-total-events-metric", "6", x=24, y=33, w=24, h=8),
]
incident_heatmap_refs = [
    _ref("1", "ih-threat-level-pie"),
    _ref("2", "ih-severity-pie"),
    _ref("3", "ih-top-tags-table"),
    _ref("4", "ih-alert-records-table"),
    _ref("5", "ih-total-alerts-metric"),
    _ref("6", "ih-total-events-metric"),
]


# ══════════════════════════════════════════════════════════════════════════════
# 4.  COMPLIANCE AUDIT
#     Sources: tisp-iocs-dv, tisp-alerts-dv
# ══════════════════════════════════════════════════════════════════════════════

compliance_audit_vis = [
    _vis("ca-ioc-category-pie", "IOC Category Breakdown",
         pie_terms("IOC Category Breakdown", "ioc_category", size=8),
         "tisp-iocs-dv"),
    _vis("ca-tlp-donut", "TLP Distribution (Scored IOCs)",
         pie_terms("TLP Distribution (Scored IOCs)", "tlp", size=5, donut=True),
         "tisp-iocs-dv"),
    _vis("ca-high-score-table", "High-Confidence IOCs (Score ≥ 70)",
         table_terms("High-Confidence IOCs (Score ≥ 70)",
                     [("ioc_value", 25), ("attr_type", 1)],
                     metric_type="max", metric_field="score",
                     metric_label="Max Score"),
         "tisp-iocs-dv", query="score: >=70"),
    _vis("ca-cross-org-table", "Cross-Org Correlated IOCs (seen by >1 org)",
         table_terms("Cross-Org Correlated IOCs",
                     [("ioc_value", 20), ("ioc_category", 1)],
                     metric_type="max", metric_field="source_count",
                     metric_label="Source Count"),
         "tisp-iocs-dv", query="source_count: >1"),
    _vis("ca-total-iocs-metric", "Total Scored IOCs",
         metric_count("Total Scored IOCs"),
         "tisp-iocs-dv"),
    _vis("ca-total-alerts-metric", "Total Alerts Fired",
         metric_count("Total Alerts Fired"),
         "tisp-alerts-dv"),
]

compliance_audit_panels = [
    _panel("ca-ioc-category-pie",    "1", x=0,  y=0,  w=24, h=15),
    _panel("ca-tlp-donut",           "2", x=24, y=0,  w=24, h=15),
    _panel("ca-high-score-table",    "3", x=0,  y=15, w=36, h=18),
    _panel("ca-total-iocs-metric",   "4", x=36, y=15, w=12, h=8),
    _panel("ca-cross-org-table",     "5", x=0,  y=33, w=36, h=18),
    _panel("ca-total-alerts-metric", "6", x=36, y=33, w=12, h=8),
]
compliance_audit_refs = [
    _ref("1", "ca-ioc-category-pie"),
    _ref("2", "ca-tlp-donut"),
    _ref("3", "ca-high-score-table"),
    _ref("4", "ca-total-iocs-metric"),
    _ref("5", "ca-cross-org-table"),
    _ref("6", "ca-total-alerts-metric"),
]


# ══════════════════════════════════════════════════════════════════════════════
# 5.  SOURCE RELIABILITY
#     Sources: tisp-iocs-dv
# ══════════════════════════════════════════════════════════════════════════════

source_reliability_vis = [
    _vis("sr-ioc-category-pie", "IOC Category Distribution",
         pie_terms("IOC Category Distribution", "ioc_category", size=8),
         "tisp-iocs-dv"),
    _vis("sr-attr-type-pie", "Attribute Type Distribution",
         pie_terms("Attribute Type Distribution", "attr_type", size=10, donut=True),
         "tisp-iocs-dv"),
    _vis("sr-vt-verdict-pie", "VirusTotal Verdict Distribution",
         pie_terms("VirusTotal Verdict Distribution", "vt_verdict", size=6),
         "tisp-iocs-dv"),
    _vis("sr-top-scored-table", "Top Scored IOCs",
         table_terms("Top Scored IOCs",
                     [("ioc_value", 25), ("attr_type", 1)],
                     metric_type="max", metric_field="score",
                     metric_label="Max Score"),
         "tisp-iocs-dv"),
    _vis("sr-score-stats-metric", "Score Stats (Avg / Max / Min)",
         {
             "title": "Score Stats (Avg / Max / Min)", "type": "metric",
             "aggs": [
                 {"id": "1", "enabled": True, "type": "avg", "schema": "metric",
                  "params": {"field": "score", "customLabel": "Avg Score"}},
                 {"id": "2", "enabled": True, "type": "max", "schema": "metric",
                  "params": {"field": "score", "customLabel": "Max Score"}},
                 {"id": "3", "enabled": True, "type": "min", "schema": "metric",
                  "params": {"field": "score", "customLabel": "Min Score"}},
             ],
             "params": {
                 "addTooltip": True, "addLegend": False, "type": "gauge",
                 "gauge": {
                     "verticalSplit": True, "extendRange": True,
                     "percentageMode": False, "gaugeType": "Metric",
                     "gaugeStyle": "Full", "backStyle": "Full",
                     "orientation": "vertical",
                     "colorSchema": "Green to Red",
                     "gaugeColorMode": "None",
                     "colorsRange": [{"from": 0, "to": 100}],
                     "invertColors": False,
                     "labels": {"show": True, "color": "black"},
                     "scale": {"show": False, "labels": False, "color": "#333"},
                     "type": "simple",
                 },
             },
         },
         "tisp-iocs-dv"),
    _vis("sr-total-iocs-metric", "Total IOCs in Scoring System",
         metric_count("Total IOCs in Scoring System"),
         "tisp-iocs-dv"),
]

source_reliability_panels = [
    _panel("sr-ioc-category-pie",   "1", x=0,  y=0,  w=16, h=15),
    _panel("sr-attr-type-pie",      "2", x=16, y=0,  w=16, h=15),
    _panel("sr-vt-verdict-pie",     "3", x=32, y=0,  w=16, h=15),
    _panel("sr-top-scored-table",   "4", x=0,  y=15, w=36, h=20),
    _panel("sr-score-stats-metric", "5", x=36, y=15, w=12, h=10),
    _panel("sr-total-iocs-metric",  "6", x=36, y=25, w=12, h=8),
]
source_reliability_refs = [
    _ref("1", "sr-ioc-category-pie"),
    _ref("2", "sr-attr-type-pie"),
    _ref("3", "sr-vt-verdict-pie"),
    _ref("4", "sr-top-scored-table"),
    _ref("5", "sr-score-stats-metric"),
    _ref("6", "sr-total-iocs-metric"),
]


# ══════════════════════════════════════════════════════════════════════════════
# Ensure data views exist
# ══════════════════════════════════════════════════════════════════════════════

DATA_VIEWS = [
    ("misp-events-dv",     "misp-events-*",     "MISP Events"),
    ("misp-attributes-dv", "misp-attributes-*", "MISP Attributes"),
    ("tisp-iocs-dv",       "tisp-iocs-*",       "TISP IOCs"),
    ("tisp-alerts-dv",     "tisp-alerts-*",     "TISP Alerts"),
]


def ensure_data_views():
    print("=== Data Views ===")
    ok_ids = []
    for dv_id, pattern, name in DATA_VIEWS:
        # Try create
        body = {"data_view": {"id": dv_id, "title": pattern,
                              "name": name, "timeFieldName": "@timestamp"}}
        r = requests.post(f"{KIBANA}/api/data_views/data_view",
                          json=body, headers={**HDR, "Content-Type": "application/json"},
                          auth=AUTH, verify=False, timeout=30)
        if r.status_code in (200, 201):
            print(f"  [OK] created {name} ({pattern})")
            ok_ids.append(dv_id)
        elif r.status_code == 400:
            # Already exists — just update the name
            r2 = requests.post(f"{KIBANA}/api/data_views/data_view/{dv_id}",
                               json={"data_view": {"name": name}},
                               headers={**HDR, "Content-Type": "application/json"},
                               auth=AUTH, verify=False, timeout=30)
            print(f"  [OK] exists  {name}")
            ok_ids.append(dv_id)
        else:
            print(f"  [FAIL] {name}: {r.status_code} {r.text[:80]}")
    return ok_ids


# ══════════════════════════════════════════════════════════════════════════════
# Import via _import API
# ══════════════════════════════════════════════════════════════════════════════

def import_objects(objects: list) -> bool:
    ndjson = ("\n".join(json.dumps(o) for o in objects) + "\n").encode()
    r = requests.post(
        f"{KIBANA}/api/saved_objects/_import?overwrite=true",
        headers=HDR,
        files={"file": ("dashboards.ndjson", BytesIO(ndjson), "application/ndjson")},
        auth=AUTH, verify=False, timeout=60,
    )
    if r.status_code not in (200, 201):
        print(f"  [FAIL] import: {r.status_code} {r.text[:200]}")
        return False
    result = r.json()
    if result.get("errors"):
        for e in result["errors"][:5]:
            print(f"  [ERR] {e.get('id')} — {e.get('error', {}).get('message')}")
        return False
    print(f"  [OK] imported {result.get('successCount', 0)} objects")
    return True


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    ensure_data_views()

    all_objects = []

    print("\n=== Building visualizations & dashboards ===")

    # 1. Threat Overview
    all_objects.extend(threat_overview_vis)
    all_objects.append(_dash(
        "tisp-threat-overview",
        "TISP — Threat Overview",
        "Platform-wide threat intelligence: IOC types, threat levels, TLP distribution, "
        "top contributing organizations, and submission counts.",
        threat_overview_panels, threat_overview_refs,
    ))

    # 2. Sharing Trends
    all_objects.extend(sharing_trends_vis)
    all_objects.append(_dash(
        "tisp-sharing-trends",
        "TISP — Sharing Trends",
        "IOC sharing patterns: type/category breakdown, TLP distribution, "
        "organization activity, and top submitted IOC values.",
        sharing_trends_panels, sharing_trends_refs,
    ))

    # 3. Incident Heatmap
    all_objects.extend(incident_heatmap_vis)
    all_objects.append(_dash(
        "tisp-incident-heatmap",
        "TISP — Incident Heatmap",
        "Incident analysis: threat levels, event severity, ATT&CK tags, "
        "alert cluster records, and total event/alert counts.",
        incident_heatmap_panels, incident_heatmap_refs,
    ))

    # 4. Compliance Audit
    all_objects.extend(compliance_audit_vis)
    all_objects.append(_dash(
        "tisp-compliance-audit",
        "TISP — Compliance Audit",
        "Audit view: IOC category and TLP breakdown, high-confidence IOCs (score ≥ 70), "
        "cross-org correlated IOCs, and alert counts.",
        compliance_audit_panels, compliance_audit_refs,
    ))

    # 5. Source Reliability
    all_objects.extend(source_reliability_vis)
    all_objects.append(_dash(
        "tisp-source-reliability",
        "TISP — Source Reliability",
        "IOC scoring analysis: category and attribute type distribution, "
        "VirusTotal verdict breakdown, top scored IOCs, and score statistics.",
        source_reliability_panels, source_reliability_refs,
    ))

    print(f"  {len(all_objects)} total objects "
          f"({len(all_objects)-5} visualizations, 5 dashboards)")

    print("\n=== Importing ===")
    ok = import_objects(all_objects)

    if ok:
        print("\n=== Done ===")
        print("Dashboards available at: https://kibana.tisp.local/app/dashboards")
        print("  • TISP — Threat Overview")
        print("  • TISP — Sharing Trends")
        print("  • TISP — Incident Heatmap")
        print("  • TISP — Compliance Audit")
        print("  • TISP — Source Reliability")
        print("\nTip: dashboards default to 'last 30 days'.")
        print("     misp-* data is from ~Apr 16; tisp-iocs/alerts data runs Apr 15–17.")
    else:
        print("\n[FAIL] Import had errors — see above")
        sys.exit(1)
