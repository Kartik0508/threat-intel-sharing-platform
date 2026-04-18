#!/usr/bin/env python3
"""
Correlation Engine
==================
Cross-source IOC correlation between MISP and TheHive.

What this does:
  1. IOC Scoring     — scores every IOC by number of independent sources,
                       threat level, and TLP of the reporting events
  2. Cross-source    — flags IOCs seen in both MISP AND as TheHive observables
                       (same IOC in an open case = high-priority pivot point)
  3. Campaign Graph  — builds a NetworkX co-occurrence graph where nodes are
                       IOCs and edges mean "appeared together in the same event"
                       Connected components = likely campaign clusters
  4. Export          — STIX 2.1 Sighting objects for cross-source matches
                       D3.js JSON for graph visualization
                       JSON report for downstream use

Scoring formula (0–100):
  base_score   = min(source_count, 10) * 5          # 5 pts per source, max 10 sources
  level_bonus  = (4 - avg_threat_level) * 5          # threat 1 (High) → +15, threat 4 → 0
  cross_bonus  = +25 if seen in TheHive case
  max = 100

Usage:
  python3 analysis/correlation_engine.py               # full analysis
  python3 analysis/correlation_engine.py --top 20      # top 20 scored IOCs
  python3 analysis/correlation_engine.py --min-score 30
  python3 analysis/correlation_engine.py --since 2024-01-01
  python3 analysis/correlation_engine.py --export-graph graph.json
  python3 analysis/correlation_engine.py --export-stix sightings.json
  python3 analysis/correlation_engine.py --no-thehive  # skip TheHive (MISP only)

Config (loaded from .env):
  MISP_ADMIN_API_KEY    — MISP admin API key
  MISP_DIRECT_URL       — MISP direct URL (default: http://localhost:8888)
  THEHIVE_URL           — TheHive URL (default: https://thehive.tisp.local)
  THEHIVE_ADMIN_EMAIL   — TheHive login email
  THEHIVE_ADMIN_PASSWORD — TheHive login password
"""

import os
import sys
import json
import uuid
import logging
import argparse
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
import networkx as nx
import pandas as pd
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from pymisp import PyMISP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = console = None  # set in main
log = logging.getLogger(__name__)
con = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL        = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY    = os.getenv("MISP_ADMIN_API_KEY", "")
THEHIVE_URL     = os.getenv("THEHIVE_URL", "https://thehive.tisp.local")
THEHIVE_EMAIL   = os.getenv("THEHIVE_ADMIN_EMAIL", "admin@tisp.local")
THEHIVE_PASS    = os.getenv("THEHIVE_ADMIN_PASSWORD", "")

# IOC types to analyze
NETWORK_TYPES = {"ip-dst", "ip-src", "domain", "url", "hostname"}
HASH_TYPES    = {"md5", "sha1", "sha256"}
ALL_TYPES     = NETWORK_TYPES | HASH_TYPES | {"email-src", "yara"}

# Max IOCs per event to include in graph (prevents O(n²) edge explosion)
MAX_IOCS_PER_EVENT_FOR_GRAPH = 200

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


def fetch_misp_iocs(misp: PyMISP, since: Optional[str] = None) -> list[dict]:
    """
    Fetch all IOC attributes from MISP.
    Returns a flat list of dicts with keys:
      source, event_id, event_info, threat_level, tlp, attr_type, value
    """
    kwargs: dict = {"pythonify": True, "controller": "events", "limit": 1000}
    if since:
        kwargs["date_from"] = since

    events = misp.search(**kwargs)
    if not isinstance(events, list):
        return []

    records = []
    for ev in events:
        if isinstance(ev, dict):
            ev_id    = str(ev.get("id", ""))
            ev_info  = ev.get("info", "")
            ev_level = int(ev.get("threat_level_id", 4))
            attrs    = ev.get("Attribute", [])
            tags     = [t.get("name", "") for t in ev.get("Tag", [])]
        else:
            ev_id    = str(getattr(ev, "id", ""))
            ev_info  = getattr(ev, "info", "")
            ev_level = int(getattr(ev, "threat_level_id", 4))
            attrs    = getattr(ev, "attributes", [])
            raw_tags = getattr(ev, "tags", [])
            tags     = [getattr(t, "name", str(t)) for t in raw_tags]

        # Determine TLP from tags
        tlp = "white"
        for tag in tags:
            tl = tag.lower()
            if "tlp:red"   in tl: tlp = "red";   break
            if "tlp:amber" in tl: tlp = "amber";  break
            if "tlp:green" in tl: tlp = "green";  break

        for attr in attrs:
            if isinstance(attr, dict):
                a_type  = attr.get("type", "")
                a_value = attr.get("value", "").strip()
            else:
                a_type  = getattr(attr, "type", "")
                a_value = getattr(attr, "value", "").strip()

            if a_type not in ALL_TYPES or not a_value:
                continue

            records.append({
                "source":       "misp",
                "event_id":     ev_id,
                "event_info":   ev_info[:80],
                "threat_level": ev_level,
                "tlp":          tlp,
                "attr_type":    a_type,
                "value":        a_value.lower(),
            })

    log.info("MISP: loaded %d IOC attributes from %d event(s)",
             len(records), len(events))
    return records


# ── TheHive ───────────────────────────────────────────────────────────────────

class TheHiveSession:
    """
    TheHive 5 client.
    Auth: tries session login first; falls back to HTTP basic auth.
    Both are confirmed supported by TheHive 5 docs.
    """

    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.email    = email
        self.password = password
        self.session  = requests.Session()
        self.session.verify = False
        self._authenticated = False
        self._login()

    def _login(self) -> None:
        """Establish a session via POST /api/login."""
        try:
            r = self.session.post(
                f"{self.base_url}/api/login",
                json={"user": self.email, "password": self.password},
                timeout=15,
            )
            # Success: TheHive returns a user object (has 'login' field, no 'type':'Error')
            if r.status_code == 200:
                body = r.json()
                if "type" not in body or "Error" not in body.get("type", ""):
                    self._authenticated = True
                    log.info("TheHive: session established as %s", self.email)
                    return
            log.warning("TheHive: session login failed (%d) — trying basic auth", r.status_code)
        except (requests.RequestException, json.JSONDecodeError) as e:
            log.warning("TheHive: session login error: %s — trying basic auth", e)

        # Fallback: basic auth (per TheHive 5 docs: curl -u user:pass)
        try:
            r = requests.get(
                f"{self.base_url}/api/v1/user/current",
                auth=(self.email, self.password),
                verify=False,
                timeout=10,
            )
            if r.status_code == 200:
                self.session.auth = (self.email, self.password)
                self._authenticated = True
                log.info("TheHive: basic auth established as %s", self.email)
            else:
                log.warning("TheHive: basic auth failed (%d)", r.status_code)
        except requests.RequestException as e:
            log.warning("TheHive: connection error: %s", e)

    @property
    def ok(self) -> bool:
        return self._authenticated

    def search_observables(self, values: list[str]) -> list[dict]:
        """
        Search TheHive for observables matching the given IOC values.
        Processes in batches of 50 to avoid oversized requests.
        Returns list of dicts: case_id, case_title, obs_type, value
        """
        if not self._authenticated or not values:
            return []

        results = []
        for i in range(0, len(values), 50):
            batch = values[i : i + 50]
            results.extend(self._query_observables_batch(batch))
        return results

    def _query_observables_batch(self, values: list[str]) -> list[dict]:
        """
        Query observables using TheHive 5 Query API.

        Correct filter syntax per docs:
          _or: [ { _eq: { _field: "data", _value: "..." } }, ... ]
        """
        query = {
            "query": [
                {"_name": "listObservable"},
                {
                    "_name": "filter",
                    "_or": [
                        {"_eq": {"_field": "data", "_value": v}}
                        for v in values
                    ],
                },
                {"_name": "page", "from": 0, "to": 100},
            ]
        }
        try:
            r = self.session.post(
                f"{self.base_url}/api/v1/query",
                json=query,
                params={"name": "correlation-observable-search"},
                timeout=30,
            )
            if r.status_code != 200:
                log.debug("TheHive observable query returned %d", r.status_code)
                return []
            data = r.json()
            if not isinstance(data, list):
                return []
        except (requests.RequestException, json.JSONDecodeError) as e:
            log.warning("TheHive observable query error: %s", e)
            return []

        results = []
        for obs in data:
            obs_value  = (obs.get("data") or "").strip().lower()
            obs_type   = obs.get("dataType", "")
            # _parent holds the case ID for observables attached to cases
            case_id    = obs.get("_parent", "")
            case_title = ""
            if isinstance(obs.get("case"), dict):
                case_title = obs["case"].get("title", "")
            if obs_value:
                results.append({
                    "case_id":    str(case_id),
                    "case_title": case_title[:60],
                    "obs_type":   obs_type,
                    "value":      obs_value,
                })
        return results


def connect_thehive() -> Optional[TheHiveSession]:
    """Connect to TheHive. Returns None if connection fails."""
    if not THEHIVE_PASS:
        log.warning("TheHive: THEHIVE_ADMIN_PASSWORD not set — skipping TheHive")
        return None
    th = TheHiveSession(THEHIVE_URL, THEHIVE_EMAIL, THEHIVE_PASS)
    return th if th.ok else None


# ── IOC Scoring ───────────────────────────────────────────────────────────────

TLP_WEIGHT = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
LEVEL_WEIGHT = {1: 3, 2: 2, 3: 1, 4: 0}  # threat_level_id: 1=High … 4=Undefined


def score_iocs(records: list[dict], thehive_hits: set[str]) -> pd.DataFrame:
    """
    Compute a score for each unique IOC value.

    Columns: attr_type, value, source_count, avg_threat_level, tlp_max,
             in_thehive, score, event_ids, event_infos
    """
    if not records:
        return pd.DataFrame()

    # Group by (attr_type, value)
    grouped: dict[tuple, dict] = defaultdict(lambda: {
        "event_ids":    set(),
        "event_infos":  set(),
        "threat_levels": [],
        "tlp_weights":  [],
    })

    for r in records:
        key = (r["attr_type"], r["value"])
        g   = grouped[key]
        g["event_ids"].add(r["event_id"])
        g["event_infos"].add(r["event_info"])
        g["threat_levels"].append(r["threat_level"])
        g["tlp_weights"].append(TLP_WEIGHT.get(r["tlp"], 0))

    rows = []
    for (attr_type, value), g in grouped.items():
        source_count    = len(g["event_ids"])
        avg_level       = sum(g["threat_levels"]) / len(g["threat_levels"])
        max_tlp_weight  = max(g["tlp_weights"])
        in_thehive      = value in thehive_hits

        # Scoring: base (5 per source, max 50) + threat bonus + TLP bonus + cross-source bonus
        base_score     = min(source_count, 10) * 5
        threat_bonus   = LEVEL_WEIGHT.get(round(avg_level), 0) * 5
        tlp_bonus      = max_tlp_weight * 3
        cross_bonus    = 25 if in_thehive else 0

        score = min(base_score + threat_bonus + tlp_bonus + cross_bonus, 100)

        rows.append({
            "attr_type":      attr_type,
            "value":          value,
            "source_count":   source_count,
            "avg_threat_level": round(avg_level, 1),
            "tlp_max":        {3: "red", 2: "amber", 1: "green", 0: "white"}[max_tlp_weight],
            "in_thehive":     in_thehive,
            "score":          score,
            "event_ids":      ", ".join(sorted(g["event_ids"])),
            "event_infos":    " | ".join(list(g["event_infos"])[:2]),
        })

    df = pd.DataFrame(rows).sort_values("score", ascending=False)
    return df


# ── Campaign Graph ────────────────────────────────────────────────────────────

def build_campaign_graph(records: list[dict], scored_df: pd.DataFrame) -> nx.Graph:
    """
    Build IOC co-occurrence graph.
    Nodes = IOC values (with type, score attributes).
    Edges = two IOCs appeared together in the same event (weight = co-occurrence count).

    To keep the graph manageable:
    - Only include IOCs with score > 0
    - Limit to MAX_IOCS_PER_EVENT_FOR_GRAPH IOCs per event (take highest-scored)
    """
    if scored_df.empty:
        return nx.Graph()

    # Build a score lookup: value → score
    score_lookup = dict(zip(scored_df["value"], scored_df["score"]))
    type_lookup  = dict(zip(scored_df["value"], scored_df["attr_type"]))

    # Group IOC values by event_id
    event_iocs: dict[str, list[str]] = defaultdict(list)
    for r in records:
        v = r["value"]
        if score_lookup.get(v, 0) > 0:
            event_iocs[r["event_id"]].append(v)

    G = nx.Graph()

    # Add nodes
    for _, row in scored_df.iterrows():
        if row["score"] > 0:
            G.add_node(
                row["value"],
                attr_type=row["attr_type"],
                score=row["score"],
                in_thehive=row["in_thehive"],
                source_count=row["source_count"],
            )

    # Add edges for co-occurrence within each event
    for ev_id, iocs in event_iocs.items():
        # Sort by score descending, cap at MAX_IOCS_PER_EVENT_FOR_GRAPH
        iocs_sorted = sorted(iocs, key=lambda v: score_lookup.get(v, 0), reverse=True)
        iocs_capped = iocs_sorted[:MAX_IOCS_PER_EVENT_FOR_GRAPH]

        for i in range(len(iocs_capped)):
            for j in range(i + 1, len(iocs_capped)):
                a, b = iocs_capped[i], iocs_capped[j]
                if G.has_edge(a, b):
                    G[a][b]["weight"] += 1
                else:
                    G.add_edge(a, b, weight=1, event_id=ev_id)

    return G


def find_campaign_clusters(G: nx.Graph) -> list[list[str]]:
    """Return connected components sorted by size (largest first)."""
    if G.number_of_nodes() == 0:
        return []
    components = sorted(nx.connected_components(G), key=len, reverse=True)
    return [list(c) for c in components]


# ── STIX 2.1 Sightings Export ─────────────────────────────────────────────────

TISP_IDENTITY_ID = "identity--11223344-5566-7788-99aa-bbccddeeff00"

def export_stix_sightings(cross_matches: list[dict]) -> dict:
    """
    Build STIX 2.1 Sighting objects for IOCs confirmed in both MISP and TheHive.
    A Sighting means: "This indicator was observed in a TheHive case."
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects = []

    for match in cross_matches:
        sighting = {
            "type":              "sighting",
            "spec_version":      "2.1",
            "id":                f"sighting--{uuid.uuid4()}",
            "created":           now,
            "modified":          now,
            "created_by_ref":    TISP_IDENTITY_ID,
            "sighting_of_ref":   f"indicator--{uuid.uuid4()}",  # placeholder
            "observed_data_refs": [],
            "summary":           True,
            "description": (
                f"IOC '{match['value']}' (type: {match['attr_type']}) "
                f"observed in TheHive case '{match['case_title']}' "
                f"and reported in MISP event(s): {match['event_ids']}"
            ),
            "x_tisp_ioc_value":  match["value"],
            "x_tisp_ioc_type":   match["attr_type"],
            "x_tisp_case_id":    match["case_id"],
            "x_tisp_misp_events": match["event_ids"],
        }
        objects.append(sighting)

    return {
        "type":    "bundle",
        "id":      f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


# ── D3.js Graph Export ────────────────────────────────────────────────────────

def export_d3_graph(G: nx.Graph, clusters: list[list[str]]) -> dict:
    """Export graph as D3.js force-directed layout JSON."""
    # Map node → cluster index
    node_cluster = {}
    for i, cluster in enumerate(clusters):
        for node in cluster:
            node_cluster[node] = i

    nodes = []
    for node, data in G.nodes(data=True):
        nodes.append({
            "id":          node,
            "type":        data.get("attr_type", ""),
            "score":       data.get("score", 0),
            "in_thehive":  data.get("in_thehive", False),
            "sources":     data.get("source_count", 1),
            "cluster":     node_cluster.get(node, 0),
        })

    links = []
    for a, b, data in G.edges(data=True):
        links.append({
            "source": a,
            "target": b,
            "weight": data.get("weight", 1),
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "nodes": nodes,
        "links": links,
        "clusters": [
            {"id": i, "size": len(c), "sample": c[:3]}
            for i, c in enumerate(clusters)
        ],
    }


# ── Rich Output ───────────────────────────────────────────────────────────────

def _display_value(attr_type: str, value: str, max_len: int = 55) -> str:
    """Return a display-friendly version of an IOC value."""
    if attr_type == "yara":
        # Show only the rule name (first line: "rule RuleName")
        for line in value.splitlines():
            line = line.strip()
            if line.startswith("rule "):
                return line.split("{")[0].strip()
        return value[:max_len]
    return value[:max_len] + ("…" if len(value) > max_len else "")


def print_scored_table(df: pd.DataFrame, min_score: int, top_n: int) -> None:
    con.print(Panel(
        "[bold yellow]IOC Correlation Scores[/bold yellow]\n"
        "[dim]Ranked by composite score: source count + threat level + TLP + TheHive cross-match[/dim]"
    ))

    filtered = df[df["score"] >= min_score].head(top_n)
    if filtered.empty:
        con.print(f"  [dim]No IOCs with score >= {min_score}[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Score",    style="bold",   justify="right", width=6)
    tbl.add_column("Type",     style="cyan",   width=10)
    tbl.add_column("Value",    style="white",  max_width=55)
    tbl.add_column("Sources",  style="yellow", justify="right", width=8)
    tbl.add_column("TL",       style="green",  justify="right", width=4)
    tbl.add_column("TLP",      style="dim",    width=7)
    tbl.add_column("Hive",     style="red",    width=5)
    tbl.add_column("Events",   style="dim",    max_width=20)

    for _, row in filtered.iterrows():
        score  = int(row["score"])
        if score >= 70:
            score_str = f"[bold red]{score}[/bold red]"
        elif score >= 40:
            score_str = f"[yellow]{score}[/yellow]"
        else:
            score_str = str(score)

        hive_str = "[bold red]YES[/bold red]" if row["in_thehive"] else "no"

        tbl.add_row(
            score_str,
            row["attr_type"],
            _display_value(row["attr_type"], row["value"]),
            str(int(row["source_count"])),
            str(row["avg_threat_level"]),
            row["tlp_max"],
            hive_str,
            row["event_ids"],
        )
    con.print(tbl)


def print_cluster_summary(clusters: list[list[str]], G: nx.Graph) -> None:
    con.print(Panel(
        "[bold yellow]Campaign Clusters (Connected Components)[/bold yellow]\n"
        "[dim]IOCs connected by co-occurrence — each cluster = possible campaign[/dim]"
    ))

    if not clusters:
        con.print("  [dim]No clusters found.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Cluster", style="cyan",   width=8)
    tbl.add_column("IOCs",    style="yellow", justify="right", width=6)
    tbl.add_column("Edges",   style="green",  justify="right", width=6)
    tbl.add_column("Sample IOCs", style="white", max_width=80)

    for i, cluster in enumerate(clusters[:15]):
        subgraph  = G.subgraph(cluster)
        edge_count = subgraph.number_of_edges()
        # For display, get node type from graph attributes
        def _node_display(n: str) -> str:
            ntype = G.nodes[n].get("attr_type", "") if n in G.nodes else ""
            return _display_value(ntype, n, max_len=50)

        sample = ", ".join(_node_display(n) for n in cluster[:4])
        if len(cluster) > 4:
            sample += "…"
        tbl.add_row(f"C{i+1}", str(len(cluster)), str(edge_count), sample)

    con.print(tbl)


def print_thehive_matches(matches: list[dict]) -> None:
    con.print(Panel(
        "[bold red]Cross-Source Matches: MISP + TheHive[/bold red]\n"
        "[dim]IOCs present in both MISP events and active TheHive cases[/dim]"
    ))

    if not matches:
        con.print("  [dim]No cross-source matches found.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Type",        style="cyan",  width=10)
    tbl.add_column("Value",       style="bold white", max_width=45)
    tbl.add_column("MISP Events", style="yellow", width=12)
    tbl.add_column("Case ID",     style="red",   width=10)
    tbl.add_column("Case Title",  style="white", max_width=40)

    for m in matches:
        tbl.add_row(
            m["attr_type"],
            m["value"],
            m["event_ids"],
            m["case_id"],
            m["case_title"] or "[dim]unknown[/dim]",
        )
    con.print(tbl)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Cross-source IOC correlation: MISP + TheHive",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--since",        metavar="YYYY-MM-DD",
                        help="Only analyze events from this date")
    parser.add_argument("--top",          type=int, default=20,
                        help="Max rows to show in scored table (default: 20)")
    parser.add_argument("--min-score",    type=int, default=10,
                        help="Minimum score to display (default: 10)")
    parser.add_argument("--no-thehive",   action="store_true",
                        help="Skip TheHive integration (MISP only)")
    parser.add_argument("--export-graph", metavar="FILE",
                        help="Export D3.js graph JSON to FILE")
    parser.add_argument("--export-stix",  metavar="FILE",
                        help="Export STIX 2.1 sightings JSON to FILE")
    parser.add_argument("--output",       metavar="FILE",
                        help="Write full JSON report to FILE")

    args = parser.parse_args()

    # ── Connect ──────────────────────────────────────────────────────────────
    misp = connect_misp()

    th = None
    if not args.no_thehive:
        th = connect_thehive()
        if not th:
            con.print("[yellow]TheHive unavailable — running MISP-only analysis[/yellow]")

    # ── Fetch MISP IOCs ───────────────────────────────────────────────────────
    records = fetch_misp_iocs(misp, since=args.since)
    if not records:
        con.print("[yellow]No IOC records found in MISP.[/yellow]")
        sys.exit(0)

    con.print(f"\n[bold green]Loaded {len(records):,} IOC records from MISP[/bold green]")

    # ── TheHive Observable Lookup ─────────────────────────────────────────────
    thehive_hits: set[str] = set()
    thehive_matches: list[dict] = []

    if th:
        all_values = list({r["value"] for r in records})
        log.info("TheHive: searching %d unique IOC values in observables...", len(all_values))
        obs_results = th.search_observables(all_values)

        if obs_results:
            # Build a lookup: value → case info
            obs_lookup: dict[str, dict] = {}
            for obs in obs_results:
                obs_lookup[obs["value"]] = obs
                thehive_hits.add(obs["value"])

            log.info("TheHive: found %d matching observable(s)", len(thehive_hits))

            # Build cross-source match records for display
            seen_pairs: set[tuple] = set()
            for r in records:
                v = r["value"]
                if v in obs_lookup:
                    obs = obs_lookup[v]
                    pair = (v, obs["case_id"])
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        thehive_matches.append({
                            "attr_type":  r["attr_type"],
                            "value":      v,
                            "event_ids":  r["event_id"],
                            "case_id":    obs["case_id"],
                            "case_title": obs["case_title"],
                        })
        else:
            log.info("TheHive: no observable matches found")

    # ── Score IOCs ────────────────────────────────────────────────────────────
    scored_df = score_iocs(records, thehive_hits)

    # ── Build Graph ───────────────────────────────────────────────────────────
    G        = build_campaign_graph(records, scored_df)
    clusters = find_campaign_clusters(G)

    log.info("Graph: %d nodes, %d edges, %d cluster(s)",
             G.number_of_nodes(), G.number_of_edges(), len(clusters))

    # ── Print Results ─────────────────────────────────────────────────────────
    con.print()
    print_scored_table(scored_df, args.min_score, args.top)
    print_cluster_summary(clusters, G)

    if th:
        print_thehive_matches(thehive_matches)

    # ── Summary ───────────────────────────────────────────────────────────────
    cross_count = len(thehive_matches)
    con.print(
        f"[bold]Summary:[/bold] "
        f"{len(scored_df)} unique IOCs scored · "
        f"{len(clusters)} campaign cluster(s) · "
        f"{cross_count} MISP↔TheHive cross-match(es)"
    )

    # ── Exports ───────────────────────────────────────────────────────────────
    if args.export_graph:
        d3 = export_d3_graph(G, clusters)
        Path(args.export_graph).write_text(json.dumps(d3, indent=2))
        con.print(f"[green]Graph exported to: {args.export_graph}[/green]")

    if args.export_stix and thehive_matches:
        bundle = export_stix_sightings(thehive_matches)
        Path(args.export_stix).write_text(json.dumps(bundle, indent=2))
        con.print(f"[green]STIX sightings exported to: {args.export_stix}[/green]")

    if args.output:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_records":  len(records),
                "unique_iocs":    len(scored_df),
                "graph_nodes":    G.number_of_nodes(),
                "graph_edges":    G.number_of_edges(),
                "clusters":       len(clusters),
                "thehive_hits":   cross_count,
            },
            "scored_iocs":       scored_df.to_dict(orient="records"),
            "campaign_clusters": [
                {"cluster_id": i + 1, "size": len(c), "iocs": c}
                for i, c in enumerate(clusters)
            ],
            "thehive_matches":   thehive_matches,
        }
        Path(args.output).write_text(json.dumps(report, indent=2))
        con.print(f"[green]Full report saved to: {args.output}[/green]")


if __name__ == "__main__":
    main()
