#!/usr/bin/env python3
"""
Trust Score — Organization Trust Scoring Engine
================================================
Implements the §7.4 trust model from master_reference_report.

Each member organization is assigned a trust score (0–100) that determines
how their submitted data is handled:

  Score bands (§7.4):
    80–100: HIGH TRUST   — data shared automatically
    50–79:  MEDIUM TRUST — data requires analyst review
    20–49:  LOW TRUST    — data quarantined, manual review
    0–19:   BLOCKED      — organization suspended

Score calculation (§7.4):
  Base score:                                      50
  + Org verified (DSA on file, org confirmed):    +10
  + DSA signed:                                   +10
  + History: clean submissions per 100 submitted:  +0 to +20
  + Peer reviews (endorsements from other orgs):   +0 to +10
  - False positives per 100 submissions:           -0 to -30
  - Policy violations:                             -20 each

Simulated organizations (§11 multi-org simulation):
  OrgAlpha   Finance     HIGH TRUST (85)
  OrgBeta    Healthcare  MEDIUM TRUST (60)
  OrgGamma   Energy      HIGH TRUST (80)
  OrgDelta   Government  HIGH TRUST (90)
  OrgEpsilon Technology  LOW TRUST (30)

Trust scores are persisted to a JSON state file (.trust_scores.json).
MISP organizations are fetched via PyMISP and matched by name.

Usage:
  # Show all org trust scores
  python3 scripts/trust_score.py --list

  # Calculate and update scores from MISP submission history
  python3 scripts/trust_score.py --recalculate

  # Show score for a specific org
  python3 scripts/trust_score.py --org OrgAlpha

  # Apply a trust event (false positive, endorsement, violation)
  python3 scripts/trust_score.py --org OrgAlpha --false-positive
  python3 scripts/trust_score.py --org OrgAlpha --endorse
  python3 scripts/trust_score.py --org OrgBeta  --violation

  # Bootstrap the 5 simulation orgs with their §11 reference scores
  python3 scripts/trust_score.py --bootstrap

  # Suspend (block) an organization
  python3 scripts/trust_score.py --org OrgEpsilon --suspend

  # Dry-run: show what would change without writing
  python3 scripts/trust_score.py --recalculate --dry-run

Config (.env):
  MISP_DIRECT_URL       MISP base URL
  MISP_ADMIN_API_KEY    MISP admin API key

State file:
  .trust_scores.json    Persisted org scores and event history

Exit codes:
  0  success
  1  partial failure
  2  configuration error
"""

import os
import sys
import json
import logging
import argparse
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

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
MISP_URL     = os.getenv("MISP_DIRECT_URL",    "https://misp.tisp.local")
MISP_KEY     = os.getenv("MISP_ADMIN_API_KEY", "")
STATE_FILE   = Path(__file__).resolve().parents[1] / ".trust_scores.json"

# ── Score constants (§7.4) ────────────────────────────────────────────────────
BASE_SCORE           = 50
BONUS_ORG_VERIFIED   = 10
BONUS_DSA_SIGNED     = 10
BONUS_HISTORY_MAX    = 20   # +0 to +20 based on clean_per_100
BONUS_ENDORSEMENT    = 5    # per endorsement, up to +10 total
PENALTY_FP_MAX       = 30   # -0 to -30 based on fp_per_100
PENALTY_VIOLATION    = 20   # per policy violation

# Score band thresholds (§7.4)
BAND_HIGH    = 80
BAND_MEDIUM  = 50
BAND_LOW     = 20

# ── Simulation org reference scores (§11) ─────────────────────────────────────
SIMULATION_ORGS = [
    {"name": "OrgAlpha",   "sector": "Finance",     "verified": True,  "dsa": True,  "target_score": 85},
    {"name": "OrgBeta",    "sector": "Healthcare",  "verified": True,  "dsa": True,  "target_score": 60},
    {"name": "OrgGamma",   "sector": "Energy",      "verified": True,  "dsa": True,  "target_score": 80},
    {"name": "OrgDelta",   "sector": "Government",  "verified": True,  "dsa": True,  "target_score": 90},
    {"name": "OrgEpsilon", "sector": "Technology",  "verified": False, "dsa": False, "target_score": 30},
]


# ═══════════════════════════════════════════════════════════════════════════════
# Data model
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class TrustEvent:
    """A single event that changed an org's trust score."""
    timestamp:   str
    event_type:  str   # "false_positive" | "endorsement" | "violation" | "recalculate" | "suspend"
    delta:       int   # signed change applied
    note:        str   = ""


@dataclass
class OrgTrustRecord:
    """Persisted trust record for one organization."""
    name:              str
    sector:            str            = ""
    misp_org_id:       Optional[int]  = None
    verified:          bool           = False
    dsa_signed:        bool           = False
    suspended:         bool           = False

    # Submission stats (used for score calculation)
    total_submissions: int            = 0
    false_positives:   int            = 0
    clean_submissions: int            = 0
    endorsements:      int            = 0
    violations:        int            = 0

    # Current score
    score:             int            = BASE_SCORE

    # Event history (last 50)
    history:           list           = field(default_factory=list)

    @property
    def band(self) -> str:
        if self.suspended or self.score < BAND_LOW:
            return "BLOCKED"
        if self.score >= BAND_HIGH:
            return "HIGH"
        if self.score >= BAND_MEDIUM:
            return "MEDIUM"
        return "LOW"

    @property
    def band_color(self) -> str:
        return {
            "HIGH":    "green",
            "MEDIUM":  "yellow",
            "LOW":     "red",
            "BLOCKED": "bold red",
        }.get(self.band, "dim")

    def calculate_score(self) -> int:
        """Recompute score from stored stats per §7.4 formula."""
        if self.suspended:
            return max(0, min(19, self.score))

        score = BASE_SCORE

        # Verified org bonus
        if self.verified:
            score += BONUS_ORG_VERIFIED

        # DSA signed bonus
        if self.dsa_signed:
            score += BONUS_DSA_SIGNED

        # History bonus: clean submissions per 100 → +0 to +20
        if self.total_submissions > 0:
            clean_rate = self.clean_submissions / self.total_submissions
            history_bonus = round(clean_rate * BONUS_HISTORY_MAX)
            score += history_bonus

        # Endorsement bonus: each endorsement = +5, max +10
        endorse_bonus = min(self.endorsements * BONUS_ENDORSEMENT, 10)
        score += endorse_bonus

        # False positive penalty: fp per 100 → -0 to -30
        if self.total_submissions > 0:
            fp_rate = self.false_positives / self.total_submissions
            fp_penalty = round(fp_rate * PENALTY_FP_MAX)
            score -= fp_penalty

        # Policy violation penalty: -20 each
        score -= self.violations * PENALTY_VIOLATION

        return max(0, min(100, score))

    def add_event(self, event_type: str, delta: int, note: str = "") -> None:
        evt = TrustEvent(
            timestamp  = datetime.now(timezone.utc).isoformat(),
            event_type = event_type,
            delta      = delta,
            note       = note,
        )
        self.history.append(asdict(evt))
        # Keep last 50 events
        if len(self.history) > 50:
            self.history = self.history[-50:]


# ═══════════════════════════════════════════════════════════════════════════════
# State persistence
# ═══════════════════════════════════════════════════════════════════════════════

def _load_state() -> dict[str, OrgTrustRecord]:
    """Load trust records from state file. Returns empty dict if not found."""
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text())
        records = {}
        for name, raw in data.items():
            r = OrgTrustRecord(**{k: v for k, v in raw.items()
                                  if k in OrgTrustRecord.__dataclass_fields__})
            records[name] = r
        return records
    except (json.JSONDecodeError, TypeError) as exc:
        log.warning("Could not load state file %s: %s", STATE_FILE, exc)
        return {}


def _save_state(records: dict[str, OrgTrustRecord]) -> None:
    """Persist trust records to state file."""
    data = {}
    for name, r in records.items():
        d = asdict(r)
        data[name] = d
    STATE_FILE.write_text(json.dumps(data, indent=2))
    log.info("Trust scores saved to %s", STATE_FILE)


# ═══════════════════════════════════════════════════════════════════════════════
# MISP integration
# ═══════════════════════════════════════════════════════════════════════════════

def connect_misp() -> Optional[PyMISP]:
    if not MISP_KEY:
        log.warning("MISP_ADMIN_API_KEY not set — MISP sync disabled")
        return None
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP connected as %s", me["User"]["email"])
        return misp
    except Exception as exc:
        log.warning("MISP connection failed: %s — continuing without MISP sync", exc)
        return None


def fetch_misp_orgs(misp: PyMISP) -> list[dict]:
    """Return list of MISP org dicts."""
    try:
        orgs = misp.organisations()
        return [o.get("Organisation", o) for o in orgs]
    except Exception as exc:
        log.error("Failed to fetch MISP orgs: %s", exc)
        return []


def fetch_misp_event_stats(misp: PyMISP) -> dict[str, dict]:
    """
    Count events and attributes per org from MISP.
    Returns dict of org_name → {total, published, attribute_count}.
    """
    stats: dict[str, dict] = {}
    try:
        events = misp.search(controller="events", pythonify=False,
                             limit=1000, with_attachments=False) or []
        for ev in events:
            ev = ev.get("Event", ev) if "Event" in ev else ev
            org_name = ev.get("Orgc", {}).get("name", "") or ev.get("org", "")
            if not org_name:
                continue
            if org_name not in stats:
                stats[org_name] = {"total": 0, "published": 0, "attr_count": 0}
            stats[org_name]["total"] += 1
            if ev.get("published") in (True, 1, "1"):
                stats[org_name]["published"] += 1
            stats[org_name]["attr_count"] += int(ev.get("attribute_count", 0) or 0)
    except Exception as exc:
        log.error("Failed to fetch MISP event stats: %s", exc)
    return stats


# ═══════════════════════════════════════════════════════════════════════════════
# Score operations
# ═══════════════════════════════════════════════════════════════════════════════

def bootstrap_simulation_orgs(
    records: dict[str, OrgTrustRecord],
    misp:    Optional[PyMISP],
    dry_run: bool = False,
) -> list[dict]:
    """
    Seed the 5 §11 simulation orgs with reference trust profiles.
    Existing records are preserved; only missing orgs are added.
    """
    misp_orgs = {o["name"]: o for o in fetch_misp_orgs(misp)} if misp else {}
    results   = []

    for cfg in SIMULATION_ORGS:
        name = cfg["name"]
        if name in records:
            log.info("Bootstrap: %s already exists (score=%d) — skipping", name, records[name].score)
            results.append({"name": name, "action": "skip", "score": records[name].score})
            continue

        # Build a record that produces the §11 reference score
        target = cfg["target_score"]
        r = OrgTrustRecord(
            name       = name,
            sector     = cfg["sector"],
            verified   = cfg["verified"],
            dsa_signed = cfg["dsa"],
            misp_org_id= misp_orgs.get(name, {}).get("id"),
        )

        # Back-calculate submissions to hit target score
        # Start from base and figure out what history stats produce the target
        r.total_submissions = 100
        base = BASE_SCORE
        if r.verified:   base += BONUS_ORG_VERIFIED
        if r.dsa_signed: base += BONUS_DSA_SIGNED

        # Remaining gap from history/fp
        gap = target - base
        if gap >= 0:
            # Positive gap: use history bonus (clean submissions), no FP penalty
            history_bonus       = min(gap, BONUS_HISTORY_MAX)
            clean_rate          = history_bonus / BONUS_HISTORY_MAX
            r.clean_submissions = round(clean_rate * r.total_submissions)
            r.false_positives   = 0
        else:
            # Negative gap: zero history bonus (clean=0) + FP penalty to close gap
            r.clean_submissions = 0
            fp_penalty          = abs(gap)
            fp_rate             = min(fp_penalty / PENALTY_FP_MAX, 1.0)
            r.false_positives   = round(fp_rate * r.total_submissions)

        r.score = r.calculate_score()
        r.add_event("bootstrap", r.score - BASE_SCORE,
                    f"Seeded from §11 simulation config (target={target})")

        if not dry_run:
            records[name] = r

        log.info("%s bootstrap: score=%d band=%s", name, r.score, r.band)
        results.append({"name": name, "action": "created", "score": r.score, "band": r.band})

    return results


def recalculate_scores(
    records: dict[str, OrgTrustRecord],
    misp:    Optional[PyMISP],
    dry_run: bool = False,
) -> list[dict]:
    """
    Refresh trust scores for all orgs using current stats and MISP event counts.
    """
    if misp:
        event_stats = fetch_misp_event_stats(misp)
        misp_orgs   = {o["name"]: o for o in fetch_misp_orgs(misp)}

        for name, ev_stat in event_stats.items():
            if name not in records:
                # Auto-discover new org from MISP
                records[name] = OrgTrustRecord(
                    name        = name,
                    misp_org_id = misp_orgs.get(name, {}).get("id"),
                )
            r = records[name]
            r.total_submissions = max(r.total_submissions, ev_stat["total"])
            r.clean_submissions = max(r.clean_submissions, ev_stat["published"])

    results = []
    for name, r in records.items():
        old_score = r.score
        new_score = r.calculate_score()
        delta     = new_score - old_score

        if not dry_run:
            r.score = new_score
            if delta != 0:
                r.add_event("recalculate", delta,
                            f"Score recalculated: {old_score} → {new_score}")

        log.info("%-15s score: %d → %d  band: %s", name, old_score, new_score, r.band)
        results.append({
            "name":      name,
            "old_score": old_score,
            "new_score": new_score,
            "delta":     delta,
            "band":      r.band,
        })

    return results


def apply_trust_event(
    records:    dict[str, OrgTrustRecord],
    org_name:   str,
    event_type: str,   # "false_positive" | "endorsement" | "violation" | "suspend"
    note:       str    = "",
    dry_run:    bool   = False,
) -> dict:
    """Apply a single trust event to an org and recalculate its score."""
    r = records.get(org_name)
    if not r:
        return {"success": False, "error": f"Org '{org_name}' not found — run --bootstrap first"}

    old_score = r.score

    if event_type == "false_positive":
        r.false_positives   += 1
        r.total_submissions  = max(r.total_submissions, r.false_positives)
    elif event_type == "endorsement":
        r.endorsements += 1
    elif event_type == "violation":
        r.violations += 1
    elif event_type == "suspend":
        r.suspended = True
    else:
        return {"success": False, "error": f"Unknown event type: {event_type}"}

    new_score = r.calculate_score()
    delta     = new_score - old_score

    if not dry_run:
        r.score = new_score
        r.add_event(event_type, delta, note or event_type)

    log.info("%s %s: score %d → %d (delta=%+d) band=%s",
             org_name, event_type, old_score, new_score, delta, r.band)

    return {
        "success":   True,
        "org":       org_name,
        "event":     event_type,
        "old_score": old_score,
        "new_score": new_score,
        "delta":     delta,
        "band":      r.band,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

def _band_str(band: str) -> str:
    colors = {"HIGH": "green", "MEDIUM": "yellow", "LOW": "red", "BLOCKED": "bold red"}
    c = colors.get(band, "dim")
    return f"[{c}]{band}[/{c}]"


def _score_bar(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    empty  = width - filled
    if score >= BAND_HIGH:
        color = "green"
    elif score >= BAND_MEDIUM:
        color = "yellow"
    elif score >= BAND_LOW:
        color = "red"
    else:
        color = "bold red"
    return f"[{color}]{'█' * filled}[/{color}][dim]{'░' * empty}[/dim]"


def _print_scores_table(records: dict[str, OrgTrustRecord]) -> None:
    tbl = Table(
        title="Organization Trust Scores (§7.4)",
        box=box.ROUNDED,
        show_lines=False,
    )
    tbl.add_column("Organization", style="cyan", width=14)
    tbl.add_column("Sector",       width=12)
    tbl.add_column("Score",        justify="right", width=6)
    tbl.add_column("Band",         justify="center", width=9)
    tbl.add_column("Progress",     width=22)
    tbl.add_column("Ver", justify="center", width=4)
    tbl.add_column("DSA", justify="center", width=4)
    tbl.add_column("FP",  justify="right",  width=5)
    tbl.add_column("Vio", justify="right",  width=4)
    tbl.add_column("Events", justify="right", width=7)

    for name, r in sorted(records.items()):
        tbl.add_row(
            rich_escape(name),
            rich_escape(r.sector or "—"),
            str(r.score),
            _band_str(r.band),
            _score_bar(r.score),
            "[green]✓[/green]" if r.verified   else "[dim]—[/dim]",
            "[green]✓[/green]" if r.dsa_signed else "[dim]—[/dim]",
            str(r.false_positives),
            str(r.violations),
            str(r.total_submissions),
        )

    console.print(tbl)

    # Band legend
    console.print(
        f"  [green]HIGH ≥{BAND_HIGH}[/green]  auto-share  │  "
        f"[yellow]MEDIUM {BAND_MEDIUM}–{BAND_HIGH-1}[/yellow]  analyst review  │  "
        f"[red]LOW {BAND_LOW}–{BAND_MEDIUM-1}[/red]  quarantine  │  "
        f"[bold red]BLOCKED <{BAND_LOW}[/bold red]  suspended"
    )


def _print_org_detail(r: OrgTrustRecord) -> None:
    # Breakdown
    breakdown = [f"Base score:             {BASE_SCORE:+d}"]
    if r.verified:
        breakdown.append(f"Org verified:           +{BONUS_ORG_VERIFIED}")
    if r.dsa_signed:
        breakdown.append(f"DSA signed:             +{BONUS_DSA_SIGNED}")
    if r.total_submissions > 0:
        clean_rate = r.clean_submissions / r.total_submissions
        hb = round(clean_rate * BONUS_HISTORY_MAX)
        breakdown.append(f"History bonus (×{clean_rate:.0%}):  +{hb}")
        fp_rate = r.false_positives / r.total_submissions
        fp_pen  = round(fp_rate * PENALTY_FP_MAX)
        if fp_pen:
            breakdown.append(f"FP penalty   (×{fp_rate:.0%}):  -{fp_pen}")
    if r.endorsements:
        eb = min(r.endorsements * BONUS_ENDORSEMENT, 10)
        breakdown.append(f"Endorsements ({r.endorsements}×):      +{eb}")
    if r.violations:
        vp = r.violations * PENALTY_VIOLATION
        breakdown.append(f"Violations   ({r.violations}×):      -{vp}")
    if r.suspended:
        breakdown.append("[bold red]SUSPENDED[/bold red]")

    breakdown.append(f"\n[bold]Final score: {r.score}[/bold] ({r.band})")

    console.print(Panel(
        "\n".join(breakdown),
        title=f"Trust Score Detail — {r.name}",
        border_style=r.band_color,
        box=box.ROUNDED,
    ))

    # History
    if r.history:
        htbl = Table(title="Recent Events", box=box.SIMPLE, show_header=True)
        htbl.add_column("Timestamp", style="dim", width=22)
        htbl.add_column("Event",     width=16)
        htbl.add_column("Delta",     justify="right", width=7)
        htbl.add_column("Note",      style="dim")
        for evt in r.history[-10:]:
            delta_str = f"[green]+{evt['delta']}[/green]" if evt['delta'] > 0 \
                   else (f"[red]{evt['delta']}[/red]" if evt['delta'] < 0 else "[dim]0[/dim]")
            htbl.add_row(
                rich_escape(evt.get("timestamp", "")[:19]),
                rich_escape(evt.get("event_type", "")),
                delta_str,
                rich_escape(evt.get("note", "")),
            )
        console.print(htbl)


def _print_event_result(result: dict, event_type: str, dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    if not result["success"]:
        console.print(Panel(
            f"[red]{rich_escape(result.get('error', 'Unknown error'))}[/red]",
            title=f"{tag}Trust Event FAILED",
            border_style="red",
            box=box.ROUNDED,
        ))
        return

    delta = result["delta"]
    delta_str = f"[green]+{delta}[/green]" if delta > 0 else (f"[red]{delta}[/red]" if delta < 0 else "[dim]0[/dim]")
    band  = result["band"]
    color = {"HIGH": "green", "MEDIUM": "yellow", "LOW": "red", "BLOCKED": "bold red"}.get(band, "dim")

    console.print(Panel(
        f"Organization : [cyan]{rich_escape(result['org'])}[/cyan]\n"
        f"Event        : {rich_escape(event_type)}\n"
        f"Score        : {result['old_score']} → [bold]{result['new_score']}[/bold]  ({delta_str})\n"
        f"Trust band   : [{color}]{band}[/{color}]",
        title=f"{tag}Trust Event Applied",
        border_style=color,
        box=box.ROUNDED,
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="trust_score",
        description=(
            "TISP Organization Trust Scoring Engine — §7.4\n"
            "Calculates and manages trust scores for member organizations."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Score formula (§7.4):
  Base:             50
  + Org verified:  +10
  + DSA signed:    +10
  + History:        +0 to +20
  + Endorsements:   +0 to +10
  - False positives: 0 to -30
  - Violations:    -20 each

Bands:
  80–100  HIGH TRUST    auto-share
  50–79   MEDIUM TRUST  analyst review
  20–49   LOW TRUST     quarantine
  0–19    BLOCKED       suspended

Examples:
  python3 scripts/trust_score.py --bootstrap
  python3 scripts/trust_score.py --list
  python3 scripts/trust_score.py --recalculate
  python3 scripts/trust_score.py --org OrgAlpha
  python3 scripts/trust_score.py --org OrgBeta --false-positive
  python3 scripts/trust_score.py --org OrgGamma --endorse
  python3 scripts/trust_score.py --org OrgEpsilon --violation
  python3 scripts/trust_score.py --org OrgEpsilon --suspend
""",
    )

    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list",        action="store_true",
                      help="Show trust scores for all organizations")
    mode.add_argument("--recalculate", action="store_true",
                      help="Recalculate scores from MISP stats and stored history")
    mode.add_argument("--bootstrap",   action="store_true",
                      help="Seed the 5 §11 simulation orgs with reference scores")
    mode.add_argument("--org",         metavar="NAME",
                      help="Show or apply an event to a specific organization")

    # Trust events (only with --org)
    evt = p.add_argument_group("Trust events (require --org)")
    evt.add_argument("--false-positive", action="store_true",
                     help="Record a false positive submission from this org")
    evt.add_argument("--endorse",        action="store_true",
                     help="Record a peer endorsement for this org")
    evt.add_argument("--violation",      action="store_true",
                     help="Record a policy violation by this org")
    evt.add_argument("--suspend",        action="store_true",
                     help="Suspend (block) this organization")
    evt.add_argument("--note",           metavar="TEXT",
                     help="Optional note to attach to the trust event")

    p.add_argument("--dry-run",  action="store_true",
                   help="Show what would change without writing anything")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    records = _load_state()
    misp    = connect_misp()

    # ── --bootstrap ───────────────────────────────────────────────────────────
    if args.bootstrap:
        results = bootstrap_simulation_orgs(records, misp, dry_run=args.dry_run)
        tag = "[DRY-RUN] " if args.dry_run else ""
        tbl = Table(title=f"{tag}Bootstrap — §11 Simulation Orgs", box=box.ROUNDED)
        tbl.add_column("Organization", style="cyan", width=14)
        tbl.add_column("Sector",       width=12)
        tbl.add_column("Action",       justify="center", width=10)
        tbl.add_column("Score",        justify="right",  width=6)
        tbl.add_column("Band",         justify="center", width=9)
        for r in results:
            name = r["name"]
            rec  = records.get(name)
            band = rec.band if rec else r.get("band", "—")
            tbl.add_row(
                rich_escape(name),
                rich_escape(next((o["sector"] for o in SIMULATION_ORGS if o["name"] == name), "")),
                r["action"],
                str(r.get("score", "—")),
                _band_str(band) if band != "—" else "—",
            )
        console.print(tbl)
        if not args.dry_run:
            _save_state(records)
        sys.exit(0)

    # ── --list ────────────────────────────────────────────────────────────────
    if args.list:
        if not records:
            console.print("[yellow]No trust records found — run --bootstrap first.[/yellow]")
            sys.exit(0)
        _print_scores_table(records)
        sys.exit(0)

    # ── --recalculate ─────────────────────────────────────────────────────────
    if args.recalculate:
        if not records:
            console.print("[yellow]No records to recalculate — run --bootstrap first.[/yellow]")
            sys.exit(0)
        results = recalculate_scores(records, misp, dry_run=args.dry_run)
        tag = "[DRY-RUN] " if args.dry_run else ""
        tbl = Table(title=f"{tag}Recalculated Trust Scores", box=box.ROUNDED)
        tbl.add_column("Organization", style="cyan", width=14)
        tbl.add_column("Old",  justify="right", width=5)
        tbl.add_column("New",  justify="right", width=5)
        tbl.add_column("Δ",    justify="right", width=5)
        tbl.add_column("Band", justify="center", width=9)
        for r in results:
            delta     = r["delta"]
            delta_str = f"[green]+{delta}[/green]" if delta > 0 else \
                        (f"[red]{delta}[/red]" if delta < 0 else "[dim]0[/dim]")
            tbl.add_row(
                rich_escape(r["name"]),
                str(r["old_score"]),
                str(r["new_score"]),
                delta_str,
                _band_str(r["band"]),
            )
        console.print(tbl)
        if not args.dry_run:
            _save_state(records)
        sys.exit(0)

    # ── --org ─────────────────────────────────────────────────────────────────
    if args.org:
        event_flags = {
            "false_positive": args.false_positive,
            "endorsement":    args.endorse,
            "violation":      args.violation,
            "suspend":        args.suspend,
        }
        active_events = [k for k, v in event_flags.items() if v]

        if not active_events:
            # Just display org detail
            r = records.get(args.org)
            if not r:
                console.print(f"[yellow]Org '{args.org}' not found — run --bootstrap first.[/yellow]")
                sys.exit(1)
            _print_org_detail(r)
            sys.exit(0)

        if len(active_events) > 1:
            console.print("[red]Error:[/red] Specify only one trust event at a time.")
            sys.exit(2)

        event_type = active_events[0]
        result = apply_trust_event(
            records, args.org, event_type,
            note    = args.note or "",
            dry_run = args.dry_run,
        )
        _print_event_result(result, event_type, args.dry_run)

        if result["success"] and not args.dry_run:
            _save_state(records)

        sys.exit(0 if result["success"] else 1)


if __name__ == "__main__":
    main()
