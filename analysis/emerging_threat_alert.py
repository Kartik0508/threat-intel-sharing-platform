#!/usr/bin/env python3
"""
Emerging Threat Alert Engine
==============================
Monitors MISP for new high-priority IOC clusters and automatically creates
TheHive alerts when thresholds are crossed.

How it works:
  1. Pulls all IOC attributes from MISP and scores them (same logic as
     correlation_engine.py)
  2. Groups scored IOCs into campaign clusters (connected components)
  3. Compares against the previous run's state — only NEW clusters or
     clusters with newly-promoted IOCs trigger alerts
  4. For each new alert-worthy cluster: creates a TheHive alert with all
     cluster IOCs added as observables
  5. Saves state to .alert_state.json to prevent duplicate alerts

Alert threshold:
  A cluster triggers an alert when ANY of its IOCs has score >= MIN_SCORE
  (default: 20) AND the cluster has not been alerted in the last ALERT_COOLDOWN
  hours (default: 24h).

Usage:
  python3 analysis/emerging_threat_alert.py              # run alerting
  python3 analysis/emerging_threat_alert.py --dry-run    # preview only
  python3 analysis/emerging_threat_alert.py --min-score 30
  python3 analysis/emerging_threat_alert.py --since 2024-01-01
  python3 analysis/emerging_threat_alert.py --force      # ignore cooldown

Config (loaded from .env):
  MISP_ADMIN_API_KEY    — MISP admin API key
  MISP_DIRECT_URL       — MISP direct URL (default: http://localhost:8888)
  THEHIVE_URL           — TheHive URL (default: https://thehive.tisp.local)
  THEHIVE_ADMIN_EMAIL   — TheHive login
  THEHIVE_ADMIN_PASSWORD — TheHive password
"""

import os
import sys
import json
import hashlib
import logging
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from pathlib import Path
from collections import defaultdict
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
import networkx as nx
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
log = logging.getLogger(__name__)
con = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL       = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY   = os.getenv("MISP_ADMIN_API_KEY", "")
THEHIVE_URL    = os.getenv("THEHIVE_URL", "https://thehive.tisp.local")
THEHIVE_EMAIL  = os.getenv("THEHIVE_ADMIN_EMAIL", "admin@tisp.local")
THEHIVE_PASS   = os.getenv("THEHIVE_ADMIN_PASSWORD", "")

STATE_FILE     = Path(__file__).parent / ".alert_state.json"

# Scoring constants (must match correlation_engine.py)
ALL_TYPES      = {"ip-dst","ip-src","domain","url","hostname","md5","sha1","sha256","email-src"}
TLP_WEIGHT     = {"red": 3, "amber": 2, "green": 1, "white": 0, "clear": 0}
LEVEL_WEIGHT   = {1: 3, 2: 2, 3: 1, 4: 0}

# Alert thresholds
DEFAULT_MIN_SCORE      = 20   # minimum cluster peak score to alert
DEFAULT_MIN_CLUSTER    = 2    # minimum IOCs in a cluster to alert (singletons skipped)
DEFAULT_ALERT_COOLDOWN = 24   # hours before re-alerting same cluster
MAX_OBSERVABLES        = 100  # max observables per TheHive alert


# ── State Management ──────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"alerted_clusters": {}}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def cluster_fingerprint(iocs: list[str]) -> str:
    """Stable fingerprint for a cluster based on its sorted IOC values."""
    return hashlib.md5("|".join(sorted(iocs)).encode()).hexdigest()[:16]


def is_on_cooldown(state: dict, fingerprint: str, cooldown_hours: int) -> bool:
    """Return True if this cluster was alerted within the cooldown window."""
    record = state.get("alerted_clusters", {}).get(fingerprint)
    if not record:
        return False
    alerted_at = datetime.fromisoformat(record["alerted_at"])
    return datetime.now(timezone.utc) - alerted_at < timedelta(hours=cooldown_hours)


def mark_alerted(state: dict, fingerprint: str, alert_id: str, cluster_size: int, peak_score: int = 0) -> None:
    state.setdefault("alerted_clusters", {})[fingerprint] = {
        "alerted_at":  datetime.now(timezone.utc).isoformat(),
        "alert_id":    alert_id,
        "size":        cluster_size,
        "peak_score":  peak_score,
    }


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


def fetch_misp_records(misp: PyMISP, since: Optional[str]) -> list[dict]:
    """Fetch IOC attributes from MISP. Returns flat list of dicts."""
    kwargs: dict = {"pythonify": True, "controller": "events", "limit": 1000}
    if since:
        kwargs["date_from"] = since

    events = misp.search(**kwargs)
    if not isinstance(events, list):
        return []

    records = []
    for ev in events:
        ev_id    = str(getattr(ev, "id", ev.get("id", "")) if not isinstance(ev, dict) else ev.get("id", ""))
        ev_info  = getattr(ev, "info", "") if not isinstance(ev, dict) else ev.get("info", "")
        ev_level = int(getattr(ev, "threat_level_id", 4) if not isinstance(ev, dict) else ev.get("threat_level_id", 4))
        attrs    = getattr(ev, "attributes", []) if not isinstance(ev, dict) else ev.get("Attribute", [])
        raw_tags = getattr(ev, "tags", []) if not isinstance(ev, dict) else ev.get("Tag", [])

        tlp = "white"
        for t in raw_tags:
            name = getattr(t, "name", t.get("name", "")) if isinstance(t, dict) else getattr(t, "name", str(t))
            if "tlp:red"   in name.lower(): tlp = "red";   break
            if "tlp:amber" in name.lower(): tlp = "amber";  break
            if "tlp:green" in name.lower(): tlp = "green";  break

        ev_uuid = getattr(ev, "uuid", "") if not isinstance(ev, dict) else ev.get("uuid", "")

        for attr in attrs:
            a_type  = getattr(attr, "type", "") if not isinstance(attr, dict) else attr.get("type", "")
            a_value = (getattr(attr, "value", "") if not isinstance(attr, dict) else attr.get("value", "")).strip()
            if a_type not in ALL_TYPES or not a_value:
                continue
            records.append({
                "event_id":    ev_id,
                "event_uuid":  ev_uuid,
                "event_info":  ev_info[:80],
                "threat_level": ev_level,
                "tlp":         tlp,
                "attr_type":   a_type,
                "value":       a_value.lower(),
            })
    return records


# ── Scoring & Clustering ──────────────────────────────────────────────────────

def score_iocs(records: list[dict]) -> dict[str, dict]:
    """
    Score each unique IOC value.
    Returns dict: value → {score, attr_type, event_ids, threat_level, tlp}
    """
    grouped = defaultdict(lambda: {
        "event_ids": set(), "event_infos": set(),
        "attr_type": "", "threat_levels": [], "tlp_weights": [],
    })
    for r in records:
        g = grouped[r["value"]]
        g["event_ids"].add(r["event_id"])
        g["event_infos"].add(r["event_info"])
        g["attr_type"]     = r["attr_type"]
        g["threat_levels"].append(r["threat_level"])
        g["tlp_weights"].append(TLP_WEIGHT.get(r["tlp"], 0))

    scored = {}
    for value, g in grouped.items():
        source_count   = len(g["event_ids"])
        avg_level      = sum(g["threat_levels"]) / len(g["threat_levels"])
        max_tlp_weight = max(g["tlp_weights"])

        score = min(
            (min(source_count, 10) * 5) +
            (LEVEL_WEIGHT.get(round(avg_level), 0) * 5) +
            (max_tlp_weight * 3),
            100
        )
        scored[value] = {
            "score":       score,
            "attr_type":   g["attr_type"],
            "event_ids":   list(g["event_ids"]),
            "event_infos": list(g["event_infos"])[:2],
            "avg_level":   round(avg_level, 1),
            "tlp":         {3: "red", 2: "amber", 1: "green", 0: "white"}[max_tlp_weight],
        }
    return scored


def build_graph_and_clusters(
    records: list[dict],
    scored: dict[str, dict],
) -> tuple[nx.Graph, list[list[str]]]:
    """Build co-occurrence graph and return connected components."""
    G = nx.Graph()

    # Add nodes for all scored IOCs
    for value, s in scored.items():
        if s["score"] > 0:
            G.add_node(value, attr_type=s["attr_type"], score=s["score"])

    # Group values by event
    event_iocs: dict[str, list[str]] = defaultdict(list)
    for r in records:
        if r["value"] in scored and scored[r["value"]]["score"] > 0:
            event_iocs[r["event_id"]].append(r["value"])

    # Add co-occurrence edges (cap at 200 IOCs per event)
    for ev_id, iocs in event_iocs.items():
        capped = sorted(iocs, key=lambda v: scored[v]["score"], reverse=True)[:200]
        for i in range(len(capped)):
            for j in range(i + 1, len(capped)):
                a, b = capped[i], capped[j]
                if G.has_edge(a, b):
                    G[a][b]["weight"] += 1
                else:
                    G.add_edge(a, b, weight=1)

    clusters = [
        list(c) for c in
        sorted(nx.connected_components(G), key=len, reverse=True)
    ]
    return G, clusters


# ── TheHive Alert Creation ────────────────────────────────────────────────────

class TheHiveClient:
    """Minimal TheHive 5 session client for alert creation."""

    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url.rstrip("/")
        self.session  = requests.Session()
        self.session.verify = False
        self._ok = False
        self._login(email, password)

    def _login(self, email: str, password: str) -> None:
        try:
            r = self.session.post(
                f"{self.base_url}/api/login",
                json={"user": email, "password": password},
                timeout=15,
            )
            if r.status_code == 200:
                body = r.json()
                if "type" not in body or "Error" not in body.get("type", ""):
                    self._ok = True
                    log.info("TheHive: connected as %s", email)
                    return
            log.warning("TheHive: login failed (%d): %s", r.status_code, r.text[:100])
        except (requests.RequestException, json.JSONDecodeError) as e:
            log.warning("TheHive: connection error: %s", e)

    @property
    def ok(self) -> bool:
        return self._ok

    def create_alert(self, payload: dict) -> Optional[dict]:
        """
        Create a TheHive alert.
        Returns the created alert dict, or None on failure.
        """
        try:
            r = self.session.post(
                f"{self.base_url}/api/v1/alert",
                json=payload,
                timeout=30,
            )
            if r.status_code in (200, 201):
                return r.json()
            log.error("TheHive alert creation failed (%d): %s", r.status_code, r.text[:200])
            return None
        except requests.RequestException as e:
            log.error("TheHive alert creation error: %s", e)
            return None

    def add_observables_bulk(self, alert_id: str,
                             observables: list[dict],
                             max_workers: int = 10) -> int:
        """Submit observables concurrently using a small thread pool.
        max_workers=5 keeps memory low while still parallelising requests.
        Returns count of successfully added observables.
        """
        if not observables:
            return 0

        def _post(obs: dict) -> bool:
            try:
                r = self.session.post(
                    f"{self.base_url}/api/v1/alert/{alert_id}/observable",
                    json=obs,
                    timeout=30,
                )
                return r.status_code in (200, 201)
            except requests.RequestException:
                return False

        added = 0
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_post, obs) for obs in observables]
            for future in as_completed(futures):
                if future.result():
                    added += 1
        return added


# ── Observable Type Mapping ───────────────────────────────────────────────────

MISP_TO_THEHIVE_TYPE = {
    "ip-dst":    "ip",
    "ip-src":    "ip",
    "domain":    "domain",
    "hostname":  "hostname",
    "url":       "url",
    "md5":       "hash",
    "sha1":      "hash",
    "sha256":    "hash",
    "email-src": "mail",
    "email-dst": "mail",
}


# ── Alert Building ────────────────────────────────────────────────────────────

def build_alert_payload(
    cluster: list[str],
    scored: dict[str, dict],
    cluster_id: int,
) -> dict:
    """Build the TheHive alert payload for a cluster."""
    peak_score   = max(scored[v]["score"] for v in cluster if v in scored)
    event_ids    = set()
    event_infos  = set()
    type_counts: dict[str, int] = defaultdict(int)

    for v in cluster:
        if v in scored:
            s = scored[v]
            event_ids.update(s["event_ids"])
            event_infos.update(s["event_infos"])
            type_counts[s["attr_type"]] += 1

    # Determine severity from peak score
    if peak_score >= 70:
        severity = 3   # High
    elif peak_score >= 40:
        severity = 2   # Medium
    else:
        severity = 1   # Low

    type_summary = ", ".join(f"{v}×{k}" for k, v in sorted(type_counts.items(), reverse=True)[:4])
    event_refs   = ", ".join(f"#{e}" for e in sorted(event_ids))
    info_sample  = " | ".join(list(event_infos)[:2])

    return {
        "title": (
            f"[TISP] Emerging Threat Cluster #{cluster_id} — "
            f"{len(cluster)} IOCs, score {peak_score}"
        ),
        "description": (
            f"**TISP Emerging Threat Alert**\n\n"
            f"- **Cluster size:** {len(cluster)} IOCs\n"
            f"- **Peak score:** {peak_score}/100\n"
            f"- **IOC types:** {type_summary}\n"
            f"- **MISP events:** {event_refs}\n"
            f"- **Source events:** {info_sample}\n\n"
            f"*Generated by TISP Emerging Threat Alert Engine — "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}*"
        ),
        "type":     "external",
        "source":   "tisp-emerging-threat",
        "sourceRef": f"tisp-cluster-{cluster_id}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "severity": severity,
        "tlp":      1,   # Green
        "pap":      1,
        "tags":     ["tisp", "emerging-threat", f"cluster-{cluster_id}", "automated"],
    }


# ── Main Logic ────────────────────────────────────────────────────────────────

def run_alerting(
    misp: PyMISP,
    th: Optional[TheHiveClient],
    since: Optional[str],
    min_score: int,
    min_cluster_size: int,
    cooldown_hours: int,
    dry_run: bool,
    force: bool,
) -> list[dict]:
    """
    Run the full alerting pipeline.
    Returns list of alert summary dicts.
    """
    # Fetch and score IOCs
    records = fetch_misp_records(misp, since)
    if not records:
        log.warning("No IOC records found in MISP")
        return []

    log.info("Loaded %d IOC records from %d unique events",
             len(records), len({r["event_id"] for r in records}))

    scored   = score_iocs(records)
    _, clusters = build_graph_and_clusters(records, scored)

    log.info("Found %d cluster(s)", len(clusters))

    state     = load_state()
    summaries = []

    # Single pass — handle multi-IOC clusters (alert) and singletons (tag) together
    singleton_tagged  = 0
    singleton_skipped = 0

    # Build lookups needed for singleton MISP tagging
    value_to_events: dict[str, list[str]] = defaultdict(list)
    event_id_to_uuid: dict[str, str] = {}
    for r in records:
        value_to_events[r["value"]].append(r["event_id"])
        if r.get("event_uuid"):
            event_id_to_uuid[r["event_id"]] = r["event_uuid"]

    events_to_tag: set[str] = set()

    for i, cluster in enumerate(clusters, 1):
        # ── Singleton branch ──────────────────────────────────────────────────
        if len(cluster) < min_cluster_size:
            value = cluster[0]
            s = scored.get(value, {})
            if s.get("score", 0) >= min_score:
                for ev_id in value_to_events.get(value, []):
                    events_to_tag.add(ev_id)
                singleton_tagged += 1
            else:
                singleton_skipped += 1
            continue

        # ── Multi-IOC cluster branch ──────────────────────────────────────────
        peak_score = max(
            (scored[v]["score"] for v in cluster if v in scored),
            default=0,
        )

        if peak_score < min_score:
            log.debug("Cluster #%d: score %d < threshold %d — skipping", i, peak_score, min_score)
            continue

        fingerprint = cluster_fingerprint(cluster)

        if not force and is_on_cooldown(state, fingerprint, cooldown_hours):
            log.info("Cluster #%d: on cooldown — skipping (use --force to override)", i)
            continue

        log.info("Cluster #%d: %d IOCs, peak score %d — ALERT", i, len(cluster), peak_score)

        summary = {
            "cluster_id":  i,
            "size":        len(cluster),
            "peak_score":  peak_score,
            "fingerprint": fingerprint,
            "alert_id":    None,
            "status":      "dry-run" if dry_run else "pending",
        }

        if dry_run:
            summaries.append(summary)
            continue

        if not th or not th.ok:
            log.warning("TheHive not available — skipping alert creation")
            summary["status"] = "skipped (no TheHive)"
            summaries.append(summary)
            continue

        payload  = build_alert_payload(cluster, scored, i)
        alert    = th.create_alert(payload)

        if not alert:
            summary["status"] = "failed"
            summaries.append(summary)
            continue

        alert_id = alert.get("_id", alert.get("id", ""))
        log.info("  Created TheHive alert %s: %s", alert_id, payload["title"])

        # Build observable list (capped at MAX_OBSERVABLES) — concurrent submit
        top_iocs = sorted(cluster, key=lambda v: scored.get(v, {}).get("score", 0), reverse=True)
        observables = []
        for value in top_iocs[:MAX_OBSERVABLES]:
            if value not in scored:
                continue
            obs_type = MISP_TO_THEHIVE_TYPE.get(scored[value]["attr_type"])
            if not obs_type:
                continue
            observables.append({"dataType": obs_type, "data": value, "tlp": 1})

        added_obs = th.add_observables_bulk(alert_id, observables)
        log.info("  Added %d observable(s) to alert %s", added_obs, alert_id)

        mark_alerted(state, fingerprint, alert_id, len(cluster), peak_score)
        summary["alert_id"] = alert_id
        summary["status"]   = "created"
        summary["observables_added"] = added_obs
        summaries.append(summary)

    # ── MISP singleton tagging (events already collected above) ───────────────
    if singleton_tagged > 0 and not dry_run:
        log.info("Singleton pass: tagging %d event(s) containing high-score singletons",
                 len(events_to_tag))
        for ev_id in events_to_tag:
            ev_uuid = event_id_to_uuid.get(ev_id)
            if not ev_uuid:
                continue
            try:
                misp.tag(ev_uuid, "tisp:high-confidence-ioc")
            except Exception as e:
                log.debug("Could not tag event %s (%s): %s", ev_id, ev_uuid, e)

    log.info(
        "Singleton IOCs — tagged: %d (score≥%d) | below threshold: %d",
        singleton_tagged, min_score, singleton_skipped,
    )

    if not dry_run:
        save_state(state)

    return summaries


# ── Rich Output ───────────────────────────────────────────────────────────────

def print_summary(summaries: list[dict], dry_run: bool) -> None:
    prefix = "[DRY RUN] " if dry_run else ""
    con.print(Panel(
        f"[bold yellow]{prefix}Emerging Threat Alert Summary[/bold yellow]\n"
        "[dim]Clusters that crossed the score threshold this run[/dim]"
    ))

    if not summaries:
        con.print("  [dim]No new alerts triggered.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Cluster",    style="cyan",   width=9)
    tbl.add_column("IOCs",       style="yellow", justify="right", width=6)
    tbl.add_column("Score",      style="bold",   justify="right", width=7)
    tbl.add_column("Status",     style="green",  width=12)
    tbl.add_column("Alert ID",   style="dim",    width=14)
    tbl.add_column("Observables",style="white",  justify="right", width=12)

    for s in summaries:
        score = s["peak_score"]
        score_str = (
            f"[bold red]{score}[/bold red]" if score >= 70 else
            f"[yellow]{score}[/yellow]" if score >= 40 else
            str(score)
        )
        status = s["status"]
        status_str = (
            f"[bold green]{status}[/bold green]" if status == "created" else
            f"[yellow]{status}[/yellow]"
        )
        tbl.add_row(
            f"C{s['cluster_id']}",
            str(s["size"]),
            score_str,
            status_str,
            s.get("alert_id") or "—",
            str(s.get("observables_added", "—")),
        )
    con.print(tbl)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Monitor MISP for emerging threats and create TheHive alerts",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--since",      metavar="YYYY-MM-DD",
                        help="Only analyze MISP events from this date")
    parser.add_argument("--min-score",  type=int, default=DEFAULT_MIN_SCORE,
                        help=f"Minimum cluster score to alert (default: {DEFAULT_MIN_SCORE})")
    parser.add_argument("--min-cluster-size", type=int, default=DEFAULT_MIN_CLUSTER,
                        help=f"Minimum IOCs in a cluster to alert (default: {DEFAULT_MIN_CLUSTER}, skips singletons)")
    parser.add_argument("--cooldown",   type=int, default=DEFAULT_ALERT_COOLDOWN,
                        help=f"Hours before re-alerting same cluster (default: {DEFAULT_ALERT_COOLDOWN})")
    parser.add_argument("--dry-run",    action="store_true",
                        help="Show what would be alerted without creating TheHive alerts")
    parser.add_argument("--force",      action="store_true",
                        help="Ignore cooldown and re-alert all qualifying clusters")
    parser.add_argument("--no-thehive", action="store_true",
                        help="Skip TheHive (log alerts only)")

    args = parser.parse_args()

    misp = connect_misp()

    th = None
    if not args.no_thehive and not args.dry_run:
        if THEHIVE_PASS:
            th = TheHiveClient(THEHIVE_URL, THEHIVE_EMAIL, THEHIVE_PASS)
            if not th.ok:
                con.print("[yellow]TheHive unavailable — alerts will be logged only[/yellow]")
                th = None
        else:
            log.warning("THEHIVE_ADMIN_PASSWORD not set — skipping TheHive")

    if args.dry_run:
        log.info("DRY RUN — no alerts will be created")

    summaries = run_alerting(
        misp             = misp,
        th               = th,
        since            = args.since,
        min_score        = args.min_score,
        min_cluster_size = args.min_cluster_size,
        cooldown_hours   = args.cooldown,
        dry_run          = args.dry_run,
        force            = args.force,
    )

    print_summary(summaries, args.dry_run)

    created   = sum(1 for s in summaries if s["status"] == "created")
    dry_count = sum(1 for s in summaries if s["status"] == "dry-run")

    if args.dry_run:
        con.print(f"[bold]{dry_count} alert(s) would be created[/bold]")
    else:
        con.print(f"[bold]{created} alert(s) created in TheHive · "
                  f"State saved to: {STATE_FILE}[/bold]")
        con.print(f"[dim]High-score singleton IOCs (score≥{args.min_score}) tagged in MISP "
                  f"as [tisp:high-confidence-ioc][/dim]")


if __name__ == "__main__":
    main()
