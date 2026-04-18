#!/usr/bin/env python3
"""
TISP Multi-Organisation Simulation
=====================================
Simulates three organisations sharing threat intelligence on the TISP
platform to demonstrate cross-org IOC correlation, alert generation and
Kibana visualisation.

Three threat campaigns with deliberate IOC overlaps:

  TISP-Alpha  "Operation ShadowNet"   APT C2 infrastructure   TLP:AMBER
  TISP-Beta   "LockVault Ransomware"  Ransomware distribution  TLP:GREEN
  TISP-Gamma  "PhishStorm"            Credential phishing      TLP:GREEN

Deliberate overlaps (will be detected by the correlation engine):
  apt-staging.tisp.test              shared by ALL three orgs
  45.142.212.55  (IP)                shared by Alpha + Beta
  a1b2c3d4...    (MD5)               shared by Alpha + Beta
  cafebabe...    (SHA256)            shared by Beta  + Gamma

Each org gets its own MISP organisation and user.  Events are submitted
via each org's API key so they carry the correct orgc attribution.

After injecting all IOCs the script runs the full analysis pipeline:
  1. Pattern detection  (pattern_detector.py)
  2. Cross-org correlation (correlation_engine.py)
  3. TheHive alert generation (emerging_threat_alert.py --min-score 5)
  4. Kibana push (tisp_to_es.py)

Usage:
  python3 simulation/run_simulation.py            # run full simulation
  python3 simulation/run_simulation.py --dry-run  # show plan, no MISP writes
  python3 simulation/run_simulation.py --cleanup  # delete simulation data
  python3 simulation/run_simulation.py --force    # re-run even if data exists

Config (.env):
  MISP_ADMIN_API_KEY, MISP_DIRECT_URL
  THEHIVE_URL, THEHIVE_ADMIN_EMAIL, THEHIVE_ADMIN_PASSWORD
"""

import os
import sys
import time
import logging
import argparse
import subprocess
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

import requests
import urllib3
from pymisp import PyMISP, MISPOrganisation, MISPUser, MISPEvent
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.rule import Rule
from rich import box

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
ROOT_DIR     = Path(__file__).resolve().parents[1]

SIM_TAG      = "tisp:simulation"   # tag applied to every simulation event/org

# ── Scenario definitions ──────────────────────────────────────────────────────
#
# overlap map:
#   apt-staging.tisp.test            ← Alpha + Beta + Gamma  (3-source anchor)
#   45.142.212.55                    ← Alpha + Beta
#   a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4 ← Alpha + Beta  (MD5)
#   cafebabecafebabecafebabecafebabe… ← Beta  + Gamma (SHA256)
#
SCENARIOS = [
    {
        "org_name":    "TISP-Alpha",
        "user_email":  "analyst@tisp-alpha.local",
        "user_pass":   "Alpha@TISP#Sim2024!",
        "event_info":  "[SIM] Operation ShadowNet — APT C2 Infrastructure",
        "threat_level": 2,     # Medium
        "tlp_tag":     "tlp:amber",
        "extra_tags":  ["tisp:apt", "tisp:simulation", "tisp:org:alpha"],
        "iocs": [
            # Unique to Alpha
            ("ip-dst",    "91.195.240.117"),
            ("domain",    "shadownet-c2.tisp.test"),
            ("url",       "http://shadownet-c2.tisp.test/gate.php"),
            ("sha256",    "deadbeef" * 8),
            ("email-src", "exfil@shadownet.tisp.test"),
            # OVERLAP with Beta
            ("ip-dst",    "45.142.212.55"),
            ("md5",       "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"),
            # OVERLAP with ALL THREE
            ("domain",    "apt-staging.tisp.test"),
        ],
    },
    {
        "org_name":    "TISP-Beta",
        "user_email":  "analyst@tisp-beta.local",
        "user_pass":   "Beta@TISP#Sim2024!",
        "event_info":  "[SIM] LockVault Ransomware — Distribution Infrastructure",
        "threat_level": 2,     # Medium
        "tlp_tag":     "tlp:green",
        "extra_tags":  ["tisp:ransomware", "tisp:simulation", "tisp:org:beta"],
        "iocs": [
            # Unique to Beta
            ("ip-dst",    "77.91.124.55"),
            ("domain",    "lockvault-pay.tisp.test"),
            ("url",       "http://lockvault-pay.tisp.test/decrypt"),
            ("url",       "http://77.91.124.55/payload.exe"),
            ("sha1",      "aabbccddeeaabbccddeeaabbccddeeaabbccddee"),
            # OVERLAP with Alpha
            ("ip-dst",    "45.142.212.55"),
            ("md5",       "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"),
            # OVERLAP with Gamma
            ("sha256",    "cafebabe" * 8),
            # OVERLAP with ALL THREE
            ("domain",    "apt-staging.tisp.test"),
        ],
    },
    {
        "org_name":    "TISP-Gamma",
        "user_email":  "analyst@tisp-gamma.local",
        "user_pass":   "Gamma@TISP#Sim2024!",
        "event_info":  "[SIM] PhishStorm — Credential Harvesting Campaign",
        "threat_level": 3,     # Low
        "tlp_tag":     "tlp:green",
        "extra_tags":  ["tisp:phishing", "tisp:simulation", "tisp:org:gamma"],
        "iocs": [
            # Unique to Gamma
            ("domain",    "secure-verify.tisp.test"),
            ("url",       "https://secure-verify.tisp.test/login"),
            ("email-src", "phish@secure-verify.tisp.test"),
            ("email-src", "support@banklogin.tisp.test"),
            ("ip-dst",    "194.165.16.100"),
            # OVERLAP with Beta
            ("sha256",    "cafebabe" * 8),
            # OVERLAP with ALL THREE
            ("domain",    "apt-staging.tisp.test"),
        ],
    },
]


# ── MISP helpers ──────────────────────────────────────────────────────────────

def connect_misp(url: str, key: str, label: str = "") -> PyMISP:
    misp = PyMISP(url, key, ssl=False, debug=False)
    me   = misp.get_user("me")
    log.info("MISP: connected%s as %s (org %s)",
             f" [{label}]" if label else "",
             me["User"]["email"],
             me["User"]["org_id"])
    return misp


def find_org(misp: PyMISP, name: str) -> Optional[MISPOrganisation]:
    """Return an existing MISP org by name, or None."""
    for o in misp.organisations(pythonify=True):
        if getattr(o, "name", "") == name:
            return o
    return None


def find_user(misp: PyMISP, email: str):
    """Return an existing MISP user dict by email, or None."""
    try:
        resp = requests.get(
            f"{MISP_URL}/admin/users",
            headers={"Authorization": MISP_API_KEY, "Accept": "application/json"},
            verify=False, timeout=15,
        )
        if not resp.ok:
            return None
        for entry in resp.json():
            u = entry.get("User", entry)
            if u.get("email") == email:
                return entry
    except Exception:
        pass
    return None


def find_sim_events(misp: PyMISP) -> list:
    """Return all events tagged tisp:simulation."""
    results = misp.search(controller="events", tags=[SIM_TAG], pythonify=True)
    return results if isinstance(results, list) else []


def ensure_org(misp: PyMISP, name: str, dry_run: bool) -> Optional[MISPOrganisation]:
    """Create MISP org if it doesn't exist; return the org object."""
    existing = find_org(misp, name)
    if existing:
        log.info("  Org '%s' already exists (id=%s)", name, existing.id)
        return existing
    if dry_run:
        log.info("  [DRY] Would create org '%s'", name)
        return None

    org = MISPOrganisation()
    org.name   = name
    org.local  = True
    org.description = f"TISP Simulation org — {name}"
    result = misp.add_organisation(org, pythonify=True)
    if hasattr(result, "id"):
        log.info("  Created org '%s' (id=%s)", name, result.id)
        return result
    log.error("  Failed to create org '%s': %s", name, result)
    return None


def ensure_user(
    misp: PyMISP,
    email: str,
    password: str,
    org_id: int,
    dry_run: bool,
) -> Optional[str]:
    """
    Create MISP user if it doesn't exist.
    Returns the authkey (only available from the creation response).
    """
    existing = find_user(misp, email)
    if existing:
        # Delete and recreate — MISP only returns authkey on creation
        uid = existing.get("User", {}).get("id") if isinstance(existing, dict) \
              else getattr(existing, "id", None)
        if uid:
            try:
                requests.post(
                    f"{MISP_URL}/admin/users/delete/{uid}",
                    headers={"Authorization": MISP_API_KEY,
                             "Accept": "application/json"},
                    verify=False, timeout=15,
                )
                log.info("  Removed stale user '%s' (id=%s) — will recreate", email, uid)
            except Exception as exc:
                log.warning("  Could not remove stale user '%s': %s", email, exc)
                return None

    if dry_run:
        log.info("  [DRY] Would create user '%s' in org %s", email, org_id)
        return None

    user = MISPUser()
    user.email     = email
    user.org_id    = org_id
    user.role_id   = 3        # Publisher / Analyst
    user.password  = password
    user.change_pw = False

    result = misp.add_user(user, pythonify=True)
    if not hasattr(result, "id"):
        log.error("  Failed to create user '%s': %s", email, result)
        return None

    authkey = getattr(result, "authkey", "")
    if not authkey:
        log.error("  User '%s' created but authkey is empty", email)
        return None

    log.info("  Created user '%s' (id=%s)", email, result.id)
    return authkey


def create_scenario_event(
    misp_org: PyMISP,
    scenario: dict,
    dry_run: bool,
) -> Optional[MISPEvent]:
    """Build and submit a MISP event for one scenario."""
    if dry_run:
        log.info("  [DRY] Would create %d-IOC event: %s",
                 len(scenario["iocs"]), scenario["event_info"])
        return None

    ev = MISPEvent()
    ev.info           = scenario["event_info"]
    ev.threat_level_id = scenario["threat_level"]
    ev.analysis       = 2   # Completed
    ev.distribution   = 0   # Your organisation only

    # Tags
    ev.add_tag(scenario["tlp_tag"])
    for t in scenario["extra_tags"]:
        ev.add_tag(t)

    # IOC attributes
    for ioc_type, ioc_value in scenario["iocs"]:
        attr = ev.add_attribute(ioc_type, ioc_value)
        attr.to_ids = True
        attr.add_tag(scenario["tlp_tag"])

    result = misp_org.add_event(ev, pythonify=True)
    if hasattr(result, "id"):
        log.info("  Created event #%s (%d IOCs): %s",
                 result.id, len(scenario["iocs"]), scenario["event_info"])
        misp_org.publish(result)
        log.info("  Published event #%s", result.id)
        return result
    log.error("  Failed to create event: %s", result)
    return None


# ── Cleanup ───────────────────────────────────────────────────────────────────

def cleanup(misp: PyMISP) -> None:
    con.print(Panel("[bold red]Simulation Cleanup[/bold red]"))

    # Delete simulation events
    sim_events = find_sim_events(misp)
    log.info("Found %d simulation event(s) to delete", len(sim_events))
    for ev in sim_events:
        ev_id = getattr(ev, "id", "?")
        r = misp.delete_event(ev)
        if isinstance(r, dict) and r.get("message") == "Event deleted.":
            log.info("  Deleted event #%s", ev_id)
        else:
            log.warning("  Could not delete event #%s: %s", ev_id, r)

    # Delete simulation users + orgs
    sim_org_names = {s["org_name"] for s in SCENARIOS}
    sim_emails    = {s["user_email"] for s in SCENARIOS}

    # Use REST directly — PyMISP admin_get_users() can fail silently
    try:
        resp = requests.get(
            f"{MISP_URL}/admin/users",
            headers={"Authorization": MISP_API_KEY, "Accept": "application/json"},
            verify=False, timeout=15,
        )
        all_users = resp.json() if resp.ok else []
    except Exception as exc:
        log.warning("Could not list MISP users: %s", exc)
        all_users = []

    for user_entry in all_users:
        u = user_entry.get("User", user_entry)
        if u.get("email") in sim_emails:
            uid = u.get("id")
            try:
                requests.post(
                    f"{MISP_URL}/admin/users/delete/{uid}",
                    headers={"Authorization": MISP_API_KEY, "Accept": "application/json"},
                    verify=False, timeout=15,
                )
                log.info("  Deleted user '%s'", u.get("email"))
            except Exception as exc:
                log.warning("  Could not delete user %s: %s", u.get("email"), exc)

    for name in sim_org_names:
        org = find_org(misp, name)
        if org:
            r = misp.delete_organisation(org)
            log.info("  Deleted org '%s'", name)

    con.print("[bold green]Cleanup complete.[/bold green]")


# ── Pipeline runner ───────────────────────────────────────────────────────────

def run_pipeline_step(title: str, cmd: list[str]) -> bool:
    """Run an analysis script and stream its output. Returns True on success."""
    con.print(Rule(f"[bold cyan]{title}[/bold cyan]"))
    result = subprocess.run(
        [sys.executable] + cmd,
        cwd=str(ROOT_DIR),
    )
    return result.returncode == 0


# ── Summary table ─────────────────────────────────────────────────────────────

def print_overlap_table() -> None:
    """Show the designed IOC overlaps — the cross-org links the engine detects."""
    con.print(Rule("[bold yellow]IOC Overlap Map — Cross-Org Correlation Targets[/bold yellow]"))

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("IOC Value",   width=46)
    tbl.add_column("Type",        width=8)
    tbl.add_column("Alpha",       justify="center", width=7)
    tbl.add_column("Beta",        justify="center", width=7)
    tbl.add_column("Gamma",       justify="center", width=7)
    tbl.add_column("Sources",     justify="center", width=8)

    # Build overlap index
    overlap: dict[tuple, set] = {}
    for s in SCENARIOS:
        for ioc_type, val in s["iocs"]:
            key = (val, ioc_type)
            overlap.setdefault(key, set()).add(s["org_name"])

    # Show only IOCs that appear in >1 org, sorted by source count desc
    multi = [(k, v) for k, v in overlap.items() if len(v) > 1]
    multi.sort(key=lambda x: len(x[1]), reverse=True)

    tick = "[bold green]✓[/bold green]"
    dash = "[dim]—[/dim]"

    for (val, ioc_type), orgs in multi:
        sources = len(orgs)
        score_style = "[bold red]" if sources == 3 else "[yellow]"
        tbl.add_row(
            val[:45],
            ioc_type,
            tick if "TISP-Alpha" in orgs else dash,
            tick if "TISP-Beta"  in orgs else dash,
            tick if "TISP-Gamma" in orgs else dash,
            f"{score_style}{sources}[/{score_style.lstrip('[')}",
        )

    con.print(tbl)
    con.print("[dim]IOCs with ≥2 sources will be scored higher and grouped into a cross-org cluster[/dim]\n")


def print_final_summary(created_events: list[dict]) -> None:
    con.print(Rule("[bold green]Simulation Complete[/bold green]"))

    tbl = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan")
    tbl.add_column("Organisation", width=14)
    tbl.add_column("TLP",         width=7)
    tbl.add_column("IOCs",        justify="right", width=6)
    tbl.add_column("Event #",     justify="right", width=8)
    tbl.add_column("Campaign",    width=45)

    for ev in created_events:
        tbl.add_row(
            ev["org"],
            ev["tlp"],
            str(ev["ioc_count"]),
            str(ev["event_id"]),
            ev["info"][:44],
        )
    con.print(tbl)

    con.print(
        "\n[bold]Next steps:[/bold]\n"
        "  • Open [cyan]https://kibana.tisp.local/app/dashboards[/cyan] → IOC Overview\n"
        "  • Open [cyan]https://thehive.tisp.local[/cyan] → Alerts for cross-org cluster\n"
        "  • Run [cyan]python3 analysis/correlation_engine.py[/cyan] for detailed graph\n"
    )


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="TISP multi-org simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--dry-run",  action="store_true",
                        help="Show what would happen without creating anything")
    parser.add_argument("--cleanup",  action="store_true",
                        help="Delete all simulation events, users and orgs then exit")
    parser.add_argument("--force",    action="store_true",
                        help="Re-run even if simulation events already exist")
    parser.add_argument("--no-pipeline", action="store_true",
                        help="Inject IOCs but skip the analysis pipeline")
    args = parser.parse_args()

    if not MISP_API_KEY:
        log.error("MISP_ADMIN_API_KEY not set in .env")
        sys.exit(1)

    # ── Connect as admin ──────────────────────────────────────────────────────
    misp_admin = connect_misp(MISP_URL, MISP_API_KEY, label="admin")

    # ── Cleanup mode ──────────────────────────────────────────────────────────
    if args.cleanup:
        cleanup(misp_admin)
        return

    # ── Guard against duplicate runs ──────────────────────────────────────────
    existing = find_sim_events(misp_admin)
    if existing and not args.force:
        con.print(
            f"[yellow]Found {len(existing)} existing simulation event(s). "
            f"Use --force to re-run or --cleanup to remove them.[/yellow]"
        )
        return

    # ── Banner ────────────────────────────────────────────────────────────────
    con.print(Panel(
        "[bold yellow]TISP Multi-Organisation Simulation[/bold yellow]\n\n"
        "  [cyan]Alpha[/cyan]  Operation ShadowNet   — APT C2 (TLP:AMBER)\n"
        "  [cyan]Beta[/cyan]   LockVault Ransomware  — Ransomware (TLP:GREEN)\n"
        "  [cyan]Gamma[/cyan]  PhishStorm            — Phishing (TLP:GREEN)\n\n"
        "[dim]Deliberate overlaps will trigger cross-org correlation[/dim]"
    ))

    print_overlap_table()

    if args.dry_run:
        con.print("[yellow]DRY RUN — no changes will be made[/yellow]\n")

    # ── Phase 1: Create orgs, users and events ────────────────────────────────
    con.print(Rule("[bold cyan]Phase 1 — MISP Injection[/bold cyan]"))

    created_events: list[dict] = []

    for scenario in SCENARIOS:
        org_name   = scenario["org_name"]
        user_email = scenario["user_email"]
        user_pass  = scenario["user_pass"]

        log.info("Setting up %s…", org_name)

        # Org
        org = ensure_org(misp_admin, org_name, args.dry_run)
        if not org and not args.dry_run:
            log.error("  Could not get/create org '%s' — aborting", org_name)
            sys.exit(1)

        org_id = getattr(org, "id", 0) if org else 0

        # User + authkey
        authkey = ensure_user(misp_admin, user_email, user_pass, org_id, args.dry_run)
        if not authkey and not args.dry_run:
            log.error("  Cannot get authkey for '%s' — aborting", user_email)
            log.error("  Try --cleanup first to reset the simulation state")
            sys.exit(1)

        # Connect as the org user to attribute event correctly
        if args.dry_run:
            misp_org = None
        else:
            misp_org = connect_misp(MISP_URL, authkey, label=org_name)

        # Create event
        ev = create_scenario_event(misp_org, scenario, args.dry_run)

        if ev and not args.dry_run:
            created_events.append({
                "org":       org_name,
                "tlp":       scenario["tlp_tag"].split(":")[1],
                "ioc_count": len(scenario["iocs"]),
                "event_id":  getattr(ev, "id", "?"),
                "info":      scenario["event_info"],
            })

        con.print()

    if args.dry_run:
        con.print("[bold]Dry run complete — no data was written.[/bold]")
        return

    # ── Phase 2: Run analysis pipeline ───────────────────────────────────────
    if not args.no_pipeline:
        con.print(Rule("[bold cyan]Phase 2 — Analysis Pipeline[/bold cyan]"))
        time.sleep(2)  # give MISP a moment to index the new events

        steps = [
            ("Pattern Detection",
             ["analysis/pattern_detector.py"]),
            ("Cross-Org Correlation",
             ["analysis/correlation_engine.py"]),
            ("Emerging Threat Alerts",
             ["analysis/emerging_threat_alert.py", "--min-score", "5", "--force"]),
            ("Kibana Push",
             ["monitoring/kibana_dashboards/tisp_to_es.py"]),
        ]

        for title, cmd in steps:
            ok = run_pipeline_step(title, cmd)
            if not ok:
                log.warning("Step '%s' exited with non-zero status — continuing", title)
            con.print()

    # ── Final summary ─────────────────────────────────────────────────────────
    print_final_summary(created_events)


if __name__ == "__main__":
    main()
