#!/usr/bin/env python3
"""
IOC Pattern Detector
====================
Pulls all IOC attributes from MISP and runs four analyses:

  1. Frequency Analysis   — IOC values that appear across multiple events
                            (same IP/domain/hash seen in multiple ingestion runs
                            indicates repeated or persistent infrastructure)

  2. IP Subnet Clustering — groups IPv4 addresses by /24 prefix
                            (3+ IPs from the same /24 strongly suggests a
                            coordinated hosting block or botnet subnet)

  3. Domain Pattern Clustering — groups domains by registrable parent domain
                            (multiple subdomains of the same parent = likely
                            DGA or attacker-controlled domain family)

  4. Event Correlation    — pairwise Jaccard similarity between MISP events
                            based on shared IOC values
                            (high overlap = same campaign / same threat actor)

Usage:
  python3 analysis/pattern_detector.py                  # run all analyses
  python3 analysis/pattern_detector.py --type ip-dst    # filter by IOC type
  python3 analysis/pattern_detector.py --top 20         # show top 20 per section
  python3 analysis/pattern_detector.py --since 2024-01-01
  python3 analysis/pattern_detector.py --output report.json

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — direct URL (default: http://localhost:8888)
"""

import os
import sys
import json
import ipaddress
import logging
import argparse
import re
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from urllib.parse import urlparse

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import pandas as pd
import numpy as np
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from pymisp import PyMISP

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log  = logging.getLogger(__name__)
con  = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

# IOC types we care about in pattern analysis
NETWORK_TYPES = {"ip-dst", "ip-src", "domain", "url", "hostname"}
HASH_TYPES    = {"md5", "sha1", "sha256", "sha512"}
EMAIL_TYPES   = {"email-src", "email-dst"}
ALL_TYPES     = NETWORK_TYPES | HASH_TYPES | EMAIL_TYPES

# Minimum /24 cluster size to report
MIN_SUBNET_CLUSTER = 2
# Minimum domain cluster size to report
MIN_DOMAIN_CLUSTER = 2
# Minimum event similarity to report in correlation (0.0–1.0)
MIN_JACCARD        = 0.05


# ── MISP Connection ───────────────────────────────────────────────────────────

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("Connected to MISP as %s", me["User"]["email"])
        return misp
    except Exception as e:
        log.error("Cannot connect to MISP: %s", e)
        sys.exit(1)


# ── Data Collection ───────────────────────────────────────────────────────────

def fetch_attributes(
    misp: PyMISP,
    ioc_type: str | None = None,
    since: str | None = None,
) -> pd.DataFrame:
    """
    Fetch all IOC attributes from MISP and return as a DataFrame.

    Columns: event_id, event_info, event_date, attr_type, value
    """
    search_kwargs: dict = {
        "pythonify":       True,
        "controller":      "events",
        "include_context": True,
        "limit":           1000,
    }
    if since:
        search_kwargs["date_from"] = since

    log.info("Fetching events from MISP...")
    events = misp.search(**search_kwargs)
    if not isinstance(events, list):
        log.error("Unexpected response from MISP search: %s", type(events))
        return pd.DataFrame()

    log.info("Fetched %d event(s)", len(events))

    rows = []
    for ev in events:
        if isinstance(ev, dict):
            ev_id   = ev.get("id", "")
            ev_info = ev.get("info", "")
            ev_date = str(ev.get("date", ""))
            attrs   = ev.get("Attribute", [])
        else:
            ev_id   = getattr(ev, "id", "")
            ev_info = getattr(ev, "info", "")
            ev_date = str(getattr(ev, "date", ""))
            attrs   = getattr(ev, "attributes", [])

        for attr in attrs:
            if isinstance(attr, dict):
                a_type  = attr.get("type", "")
                a_value = attr.get("value", "").strip()
            else:
                a_type  = getattr(attr, "type", "")
                a_value = getattr(attr, "value", "").strip()

            # Filter to known useful types only
            if a_type not in ALL_TYPES:
                continue
            # Apply type filter if requested
            if ioc_type and a_type != ioc_type:
                continue
            if not a_value:
                continue

            rows.append({
                "event_id":   str(ev_id),
                "event_info": ev_info[:80],
                "event_date": ev_date,
                "attr_type":  a_type,
                "value":      a_value,
            })

    if not rows:
        log.warning("No matching attributes found")
        return pd.DataFrame(columns=["event_id", "event_info", "event_date", "attr_type", "value"])

    df = pd.DataFrame(rows)
    log.info("Collected %d IOC attribute(s) across %d event(s)",
             len(df), df["event_id"].nunique())
    return df


# ── Analysis 1: Frequency ─────────────────────────────────────────────────────

def analysis_frequency(df: pd.DataFrame, top_n: int) -> pd.DataFrame:
    """
    Find IOC values that appear in more than one event.
    Returns DataFrame sorted by event_count desc, then total_occurrences desc.
    """
    if df.empty:
        return pd.DataFrame()

    # Count distinct events per (type, value) pair
    freq = (
        df.groupby(["attr_type", "value"])
        .agg(
            event_count=("event_id", "nunique"),
            total_occurrences=("event_id", "count"),
            events=("event_id", lambda x: ", ".join(sorted(x.unique()))),
        )
        .reset_index()
        .sort_values(["event_count", "total_occurrences"], ascending=False)
    )

    # Only show IOCs seen in 2+ events (true cross-event pattern)
    repeated = freq[freq["event_count"] >= 2]
    return repeated.head(top_n)


# ── Analysis 2: IP Subnet Clustering ─────────────────────────────────────────

def _ipv4_subnet24(value: str) -> str | None:
    """Extract /24 subnet prefix from an IPv4 address string. Returns None if not IPv4."""
    # Strip port suffix if present (e.g. 1.2.3.4:8080)
    ip_str = value.split(":")[0] if ":" in value else value
    try:
        addr = ipaddress.IPv4Address(ip_str)
        # Zero out the last octet to get the /24
        return str(ipaddress.IPv4Network(f"{ip_str}/24", strict=False).network_address)
    except ValueError:
        return None


def analysis_subnet_clusters(df: pd.DataFrame, top_n: int) -> pd.DataFrame:
    """
    Group IPv4 addresses into /24 subnets and find subnets with
    MIN_SUBNET_CLUSTER or more distinct IPs.
    """
    ip_df = df[df["attr_type"].isin({"ip-dst", "ip-src"})].copy()
    if ip_df.empty:
        return pd.DataFrame()

    ip_df["subnet24"] = ip_df["value"].apply(_ipv4_subnet24)
    ip_df = ip_df.dropna(subset=["subnet24"])

    clusters = (
        ip_df.groupby("subnet24")
        .agg(
            ip_count=("value",    "nunique"),
            event_count=("event_id", "nunique"),
            sample_ips=("value",  lambda x: ", ".join(sorted(x.unique())[:5])),
            events=("event_id",   lambda x: ", ".join(sorted(x.unique()))),
        )
        .reset_index()
        .sort_values(["ip_count", "event_count"], ascending=False)
    )

    return clusters[clusters["ip_count"] >= MIN_SUBNET_CLUSTER].head(top_n)


# ── Analysis 3: Domain Pattern Clustering ────────────────────────────────────

_PUBLIC_SUFFIXES = {
    # Common two-part TLDs (co.uk, com.au, etc.) — simplified list
    "co.uk", "co.in", "co.jp", "co.nz", "com.au", "com.br", "com.cn",
    "org.uk", "net.au", "ac.uk", "gov.uk",
}


def _registrable_domain(value: str) -> str | None:
    """
    Extract the registrable domain (eTLD+1) from a domain or URL value.
    e.g. sub.evil.com → evil.com | https://foo.bar.net/path → bar.net
    Returns None if unable to parse.
    """
    # If it looks like a URL, extract the hostname first
    if value.startswith(("http://", "https://")):
        try:
            host = urlparse(value).hostname or ""
        except Exception:
            host = ""
    else:
        host = value.lower().strip()

    # Strip trailing dot
    host = host.rstrip(".")
    if not host or host[0].isdigit():
        return None  # IP address, skip

    parts = host.split(".")
    if len(parts) < 2:
        return None

    # Check for known two-part TLDs
    if len(parts) >= 3 and ".".join(parts[-2:]) in _PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])

    # Default: last two labels
    return ".".join(parts[-2:])


def analysis_domain_clusters(df: pd.DataFrame, top_n: int) -> pd.DataFrame:
    """
    Group domains and URLs by their registrable (eTLD+1) parent domain.
    Finds parent domains with MIN_DOMAIN_CLUSTER or more distinct subdomains/URLs.
    """
    dom_df = df[df["attr_type"].isin({"domain", "url", "hostname"})].copy()
    if dom_df.empty:
        return pd.DataFrame()

    dom_df["parent_domain"] = dom_df["value"].apply(_registrable_domain)
    dom_df = dom_df.dropna(subset=["parent_domain"])

    clusters = (
        dom_df.groupby("parent_domain")
        .agg(
            child_count=("value",    "nunique"),
            event_count=("event_id", "nunique"),
            sample_children=("value", lambda x: ", ".join(sorted(x.unique())[:3])),
            events=("event_id",  lambda x: ", ".join(sorted(x.unique()))),
        )
        .reset_index()
        .sort_values(["child_count", "event_count"], ascending=False)
    )

    return clusters[clusters["child_count"] >= MIN_DOMAIN_CLUSTER].head(top_n)


# ── Analysis 4: Event Correlation (Jaccard Similarity) ───────────────────────

def analysis_event_correlation(df: pd.DataFrame, top_n: int) -> pd.DataFrame:
    """
    Compute pairwise Jaccard similarity between MISP events based on shared IOC values.

    Jaccard(A, B) = |A ∩ B| / |A ∪ B|

    A score of 1.0 means identical IOC sets; 0.0 means no overlap.
    Pairs with similarity >= MIN_JACCARD are reported.
    """
    if df.empty:
        return pd.DataFrame()

    event_ids = df["event_id"].unique()
    if len(event_ids) < 2:
        return pd.DataFrame()

    # Build a mapping: event_id → frozenset of normalized IOC values
    event_iocs: dict[str, frozenset] = {}
    for eid in event_ids:
        values = df[df["event_id"] == eid]["value"].str.lower().str.strip()
        event_iocs[eid] = frozenset(values)

    # Build event_id → event_info lookup
    event_info = (
        df[["event_id", "event_info"]]
        .drop_duplicates("event_id")
        .set_index("event_id")["event_info"]
        .to_dict()
    )

    rows = []
    eids = list(event_ids)
    for i in range(len(eids)):
        for j in range(i + 1, len(eids)):
            a, b = eids[i], eids[j]
            set_a, set_b = event_iocs[a], event_iocs[b]
            intersection = len(set_a & set_b)
            if intersection == 0:
                continue
            union = len(set_a | set_b)
            jaccard = intersection / union if union > 0 else 0.0
            if jaccard >= MIN_JACCARD:
                rows.append({
                    "event_a":      a,
                    "event_b":      b,
                    "info_a":       event_info.get(a, "")[:50],
                    "info_b":       event_info.get(b, "")[:50],
                    "shared_iocs":  intersection,
                    "jaccard":      round(jaccard, 4),
                })

    if not rows:
        return pd.DataFrame()

    return (
        pd.DataFrame(rows)
        .sort_values("jaccard", ascending=False)
        .head(top_n)
    )


# ── Rich Output ───────────────────────────────────────────────────────────────

def print_frequency_table(result: pd.DataFrame) -> None:
    con.print(Panel("[bold yellow]Analysis 1: Cross-Event IOC Frequency[/bold yellow]\n"
                    "[dim]IOC values observed in more than one MISP event[/dim]"))

    if result.empty:
        con.print("  [dim]No repeated IOCs found across events.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Type",        style="cyan",   no_wrap=True, width=12)
    tbl.add_column("Value",       style="white",  no_wrap=False, max_width=55)
    tbl.add_column("Events",      style="yellow", justify="right", width=7)
    tbl.add_column("Occurrences", style="green",  justify="right", width=11)
    tbl.add_column("Event IDs",   style="dim",    no_wrap=True, max_width=30)

    for _, row in result.iterrows():
        tbl.add_row(
            row["attr_type"],
            row["value"],
            str(row["event_count"]),
            str(row["total_occurrences"]),
            row["events"],
        )
    con.print(tbl)


def print_subnet_table(result: pd.DataFrame) -> None:
    con.print(Panel("[bold yellow]Analysis 2: IPv4 /24 Subnet Clusters[/bold yellow]\n"
                    f"[dim]Subnets with {MIN_SUBNET_CLUSTER}+ distinct IPs — possible coordinated infrastructure[/dim]"))

    if result.empty:
        con.print(f"  [dim]No /24 subnets with {MIN_SUBNET_CLUSTER}+ IPs found.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Subnet /24",  style="cyan",   width=18)
    tbl.add_column("IP Count",    style="yellow", justify="right", width=9)
    tbl.add_column("Events",      style="yellow", justify="right", width=7)
    tbl.add_column("Sample IPs",  style="white",  max_width=55)
    tbl.add_column("Event IDs",   style="dim",    max_width=20)

    for _, row in result.iterrows():
        tbl.add_row(
            f"{row['subnet24']}/24",
            str(row["ip_count"]),
            str(row["event_count"]),
            row["sample_ips"],
            row["events"],
        )
    con.print(tbl)


def print_domain_table(result: pd.DataFrame) -> None:
    con.print(Panel("[bold yellow]Analysis 3: Domain Family Clusters[/bold yellow]\n"
                    f"[dim]Parent domains with {MIN_DOMAIN_CLUSTER}+ distinct subdomains/URLs[/dim]"))

    if result.empty:
        con.print(f"  [dim]No domain clusters with {MIN_DOMAIN_CLUSTER}+ children found.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Parent Domain", style="cyan",   max_width=35)
    tbl.add_column("Children",      style="yellow", justify="right", width=9)
    tbl.add_column("Events",        style="yellow", justify="right", width=7)
    tbl.add_column("Sample Children", style="white", max_width=60)

    for _, row in result.iterrows():
        tbl.add_row(
            row["parent_domain"],
            str(row["child_count"]),
            str(row["event_count"]),
            row["sample_children"],
        )
    con.print(tbl)


def print_correlation_table(result: pd.DataFrame) -> None:
    con.print(Panel("[bold yellow]Analysis 4: Event Correlation (Jaccard Similarity)[/bold yellow]\n"
                    "[dim]Event pairs ranked by shared IOC overlap — high score = likely same campaign[/dim]"))

    if result.empty:
        con.print("  [dim]No event pairs with sufficient IOC overlap found.[/dim]\n")
        return

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("Event A", style="cyan",   width=9)
    tbl.add_column("Event B", style="cyan",   width=9)
    tbl.add_column("Jaccard", style="yellow", justify="right", width=8)
    tbl.add_column("Shared",  style="green",  justify="right", width=7)
    tbl.add_column("Info A",  style="white",  max_width=40)
    tbl.add_column("Info B",  style="white",  max_width=40)

    for _, row in result.iterrows():
        score = row["jaccard"]
        # Color-code: red = high, yellow = medium, white = low
        if score >= 0.5:
            score_str = f"[bold red]{score:.4f}[/bold red]"
        elif score >= 0.2:
            score_str = f"[yellow]{score:.4f}[/yellow]"
        else:
            score_str = f"{score:.4f}"

        tbl.add_row(
            f"#{row['event_a']}",
            f"#{row['event_b']}",
            score_str,
            str(row["shared_iocs"]),
            row["info_a"],
            row["info_b"],
        )
    con.print(tbl)


# ── JSON Export ───────────────────────────────────────────────────────────────

def build_report(
    df: pd.DataFrame,
    freq: pd.DataFrame,
    subnets: pd.DataFrame,
    domains: pd.DataFrame,
    correlation: pd.DataFrame,
) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_attributes": len(df),
            "unique_values":    int(df["value"].nunique()) if not df.empty else 0,
            "events_analyzed":  int(df["event_id"].nunique()) if not df.empty else 0,
        },
        "frequency": freq.to_dict(orient="records") if not freq.empty else [],
        "subnet_clusters": subnets.to_dict(orient="records") if not subnets.empty else [],
        "domain_clusters": domains.to_dict(orient="records") if not domains.empty else [],
        "event_correlation": correlation.to_dict(orient="records") if not correlation.empty else [],
    }


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Detect IOC patterns and correlations across MISP events",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--type",
        choices=sorted(ALL_TYPES),
        default=None,
        help="Filter to a specific IOC attribute type",
    )
    parser.add_argument(
        "--since",
        default=None,
        metavar="YYYY-MM-DD",
        help="Only analyze events from this date forward",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=15,
        help="Max rows to show per analysis section (default: 15)",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Write full report to a JSON file",
    )
    parser.add_argument(
        "--no-correlation",
        action="store_true",
        help="Skip event correlation analysis (slower for large datasets)",
    )

    args = parser.parse_args()

    misp = connect_misp()
    df   = fetch_attributes(misp, ioc_type=args.type, since=args.since)

    if df.empty:
        con.print("[yellow]No IOC data to analyze.[/yellow]")
        sys.exit(0)

    con.print(f"\n[bold green]Loaded {len(df):,} IOC attributes from "
              f"{df['event_id'].nunique()} event(s)[/bold green]\n")

    # Run all four analyses
    freq        = analysis_frequency(df, args.top)
    subnets     = analysis_subnet_clusters(df, args.top)
    domains     = analysis_domain_clusters(df, args.top)
    correlation = (
        analysis_event_correlation(df, args.top)
        if not args.no_correlation
        else pd.DataFrame()
    )

    # Print rich tables
    print_frequency_table(freq)
    print_subnet_table(subnets)
    print_domain_table(domains)
    if not args.no_correlation:
        print_correlation_table(correlation)

    # Summary line
    con.print(
        f"[bold]Summary:[/bold] "
        f"{len(freq)} repeated IOC(s) · "
        f"{len(subnets)} subnet cluster(s) · "
        f"{len(domains)} domain cluster(s) · "
        f"{len(correlation)} correlated event pair(s)"
    )

    # Optional JSON export
    if args.output:
        report = build_report(df, freq, subnets, domains, correlation)
        out_path = Path(args.output)
        out_path.write_text(json.dumps(report, indent=2))
        con.print(f"\n[green]Report saved to: {out_path}[/green]")


if __name__ == "__main__":
    main()
