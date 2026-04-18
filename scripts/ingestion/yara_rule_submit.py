#!/usr/bin/env python3
"""
YARA Rule Submitter
====================
Parses YARA rule files and submits them to MISP as `yara` attributes.

How it works:
  - Each .yar / .yara file becomes one MISP event
  - Each individual rule inside the file becomes one MISP attribute (type: yara)
  - Rules are validated with yara-python before submission — invalid rules are
    skipped with a warning rather than aborting the whole file
  - A state file (.yara_state.json) tracks submitted rule names to avoid duplicates

Usage:
  python3 yara_rule_submit.py --demo                  # create & submit a sample rule
  python3 yara_rule_submit.py --file rules/apt29.yar  # submit a single rule file
  python3 yara_rule_submit.py --dir  rules/           # submit all .yar/.yara files
  python3 yara_rule_submit.py --list                  # list already-submitted rules

Options:
  --tlp    {white,green,amber,red}  TLP marking (default: green)
  --threat-level {1,2,3,4}         1=High … 4=Undefined (default: 2)
  --dry-run                         validate & parse but do NOT submit to MISP

Config (loaded from .env):
  MISP_ADMIN_API_KEY  — MISP admin API key
  MISP_DIRECT_URL     — direct URL (default: http://localhost:8888)
"""

import os
import re
import sys
import json
import logging
import argparse
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

from pymisp import PyMISP, MISPEvent, MISPAttribute

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

STATE_FILE = Path(__file__).parent / ".yara_state.json"

TLP_TAGS = {
    "white": "tlp:white",
    "clear": "tlp:clear",
    "green": "tlp:green",
    "amber": "tlp:amber",
    "red":   "tlp:red",
}

# ── YARA Rule Parsing ─────────────────────────────────────────────────────────

# Matches: rule RuleName [: tag1 tag2] { ... }
# Uses brace-counting to handle nested braces in string blocks
_RULE_START = re.compile(
    r'(?:^|\n)((?:private\s+|global\s+)*rule\s+(\w+)\s*(?::\s*[\w\s]+)?\{)',
    re.MULTILINE,
)


def extract_rules(source: str) -> list[tuple[str, str]]:
    """
    Extract individual rules from YARA source text.
    Returns a list of (rule_name, rule_text) tuples.

    Strategy: find each `rule Name {` header, then walk forward counting
    braces until the matching closing `}` is found.
    """
    rules = []
    matches = list(_RULE_START.finditer(source))

    for i, m in enumerate(matches):
        start      = m.start(1)    # start of 'rule ...'
        name       = m.group(2)    # captured rule name
        brace_pos  = source.index("{", m.end(1) - 1)  # position of opening {

        # Count braces from the opening `{` to find the matching closing `}`
        depth = 0
        pos   = brace_pos
        end   = -1
        while pos < len(source):
            ch = source[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos + 1
                    break
            pos += 1

        if end == -1:
            log.warning("Unbalanced braces in rule '%s' — skipping", name)
            continue

        rule_text = source[start:end].strip()
        rules.append((name, rule_text))

    return rules


def validate_rule(rule_text: str, rule_name: str) -> bool:
    """
    Validate a YARA rule using yara-python.
    Returns True if valid, False otherwise.
    """
    if not YARA_AVAILABLE:
        log.debug("yara-python not available — skipping validation for '%s'", rule_name)
        return True
    try:
        yara.compile(source=rule_text)
        return True
    except yara.SyntaxError as e:
        log.warning("YARA syntax error in '%s': %s", rule_name, e)
        return False
    except Exception as e:
        log.warning("YARA validation error in '%s': %s", rule_name, e)
        return False


# ── State Management ──────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"submitted_rules": {}}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def is_submitted(state: dict, rule_name: str) -> bool:
    return rule_name in state.get("submitted_rules", {})


def mark_submitted(state: dict, rule_name: str, event_id: int, filepath: str) -> None:
    state.setdefault("submitted_rules", {})[rule_name] = {
        "event_id": event_id,
        "file":     filepath,
        "date":     datetime.utcnow().isoformat(),
    }


# ── MISP Helpers ──────────────────────────────────────────────────────────────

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


def create_yara_event(
    misp: PyMISP,
    title: str,
    tlp: str,
    threat_level: int,
) -> object:
    """Create a MISP event for a YARA rule file. Returns the event object."""
    event = MISPEvent()
    event.info            = title
    event.threat_level_id = threat_level
    event.analysis        = 2   # Completed (rules are finished artifacts)
    event.distribution    = 1   # This community only

    result = misp.add_event(event, pythonify=True)
    if isinstance(result, dict) and result.get("errors"):
        log.error("Failed to create event: %s", result["errors"])
        return None

    misp.tag(result, TLP_TAGS.get(tlp, "tlp:green"))
    misp.tag(result, "type:YARA")
    misp.tag(result, "tisp:yara-rules")

    return result


def submit_rule_attribute(
    misp: PyMISP,
    event_id: int,
    rule_name: str,
    rule_text: str,
) -> bool:
    """Add a single YARA rule as a MISP attribute. Returns True on success."""
    attr = MISPAttribute()
    attr.type     = "yara"
    attr.category = "Artifacts dropped"
    attr.value    = rule_text
    attr.comment  = rule_name
    attr.to_ids   = False   # YARA rules are detection content, not network indicators

    res = misp.add_attribute(event_id, attr, pythonify=True)
    if hasattr(res, "id"):
        return True
    log.warning("Failed to add attribute for rule '%s': %s", rule_name, res)
    return False


# ── File Processing ───────────────────────────────────────────────────────────

def process_file(
    filepath: Path,
    misp: PyMISP,
    state: dict,
    tlp: str,
    threat_level: int,
    dry_run: bool,
    force: bool,
) -> dict:
    """
    Parse and submit all rules from a single YARA file.
    Returns a summary dict.
    """
    log.info("Processing: %s", filepath.name)

    try:
        source = filepath.read_text(errors="replace")
    except Exception as e:
        log.error("Cannot read %s: %s", filepath, e)
        return {"file": str(filepath), "error": str(e)}

    rules = extract_rules(source)
    if not rules:
        log.warning("%s — no rules found (empty or non-standard format)", filepath.name)
        return {"file": str(filepath), "parsed": 0, "submitted": 0, "skipped": 0, "invalid": 0}

    log.info("  Found %d rule(s)", len(rules))

    submitted = 0
    skipped   = 0
    invalid   = 0
    event_id  = None

    # Validate all rules first; collect valid ones
    valid_rules: list[tuple[str, str]] = []
    for name, text in rules:
        if not validate_rule(text, name):
            invalid += 1
            continue
        if not force and is_submitted(state, name):
            log.info("  [skip] '%s' already submitted (use --force to resubmit)", name)
            skipped += 1
            continue
        valid_rules.append((name, text))

    if not valid_rules:
        log.info("  Nothing new to submit for %s", filepath.name)
        return {
            "file":      str(filepath),
            "parsed":    len(rules),
            "submitted": 0,
            "skipped":   skipped,
            "invalid":   invalid,
        }

    if dry_run:
        for name, _ in valid_rules:
            log.info("  [dry-run] Would submit: %s", name)
        return {
            "file":      str(filepath),
            "parsed":    len(rules),
            "submitted": len(valid_rules),
            "skipped":   skipped,
            "invalid":   invalid,
        }

    # Create one MISP event per file
    title = f"[TISP-YARA] {filepath.stem} — {datetime.utcnow().strftime('%Y-%m-%d')}"
    event = create_yara_event(misp, title, tlp, threat_level)
    if not event:
        return {"file": str(filepath), "error": "Failed to create MISP event"}

    event_id = event.id
    log.info("  Created event #%s: %s", event_id, title)

    for name, text in valid_rules:
        ok = submit_rule_attribute(misp, event_id, name, text)
        if ok:
            mark_submitted(state, name, event_id, str(filepath))
            submitted += 1
            log.info("  [ok] Submitted rule: %s", name)
        else:
            invalid += 1

    log.info(
        "  %s → event #%s | submitted: %d | skipped: %d | invalid: %d",
        filepath.name, event_id, submitted, skipped, invalid,
    )

    return {
        "file":      str(filepath),
        "event_id":  event_id,
        "parsed":    len(rules),
        "submitted": submitted,
        "skipped":   skipped,
        "invalid":   invalid,
    }


# ── Demo Rule ─────────────────────────────────────────────────────────────────

DEMO_YARA_SOURCE = '''\
/*
 * TISP Demo YARA Rules
 * Illustrative rules — DO NOT use in production
 */

rule TISP_Demo_Suspicious_PowerShell
{
    meta:
        description = "Detects common PowerShell obfuscation patterns used in malware droppers"
        author      = "TISP Demo"
        date        = "2024-01-01"
        tlp         = "green"
        severity    = "medium"
    strings:
        $enc1 = "FromBase64String" nocase
        $enc2 = "-EncodedCommand" nocase
        $enc3 = "IEX(" nocase
        $enc4 = "Invoke-Expression" nocase
        $dl1  = "DownloadString" nocase
        $dl2  = "WebClient" nocase
    condition:
        2 of ($enc*) or (1 of ($enc*) and 1 of ($dl*))
}

rule TISP_Demo_Cobalt_Strike_Beacon
{
    meta:
        description = "Detects Cobalt Strike beacon configuration patterns in memory"
        author      = "TISP Demo"
        date        = "2024-01-01"
        tlp         = "amber"
        severity    = "high"
        reference   = "https://www.cobaltstrike.com"
    strings:
        $beacon1  = "beacon.dll" nocase
        $beacon2  = "ReflectiveLoader" nocase
        $config1  = { 69 68 69 68 69 6B }
        $config2  = "CDN" nocase wide
    condition:
        ($beacon1 or $beacon2) and ($config1 or $config2)
}

rule TISP_Demo_Ransomware_FileExt_Rename
{
    meta:
        description = "Detects mass file-renaming patterns typical of ransomware"
        author      = "TISP Demo"
        date        = "2024-01-01"
        tlp         = "red"
        severity    = "critical"
    strings:
        $ext1 = ".locked" nocase
        $ext2 = ".encrypted" nocase
        $ext3 = ".crypt" nocase
        $ext4 = ".enc" nocase
        $note1 = "YOUR FILES ARE ENCRYPTED" nocase
        $note2 = "HOW TO RECOVER" nocase
        $note3 = "bitcoin" nocase
    condition:
        (1 of ($ext*)) and (1 of ($note*))
}
'''


def run_demo(misp: PyMISP, state: dict, tlp: str, threat_level: int, dry_run: bool) -> None:
    """Write demo YARA source to a temp file and process it."""
    import tempfile

    log.info("Running demo — creating sample YARA rules...")
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yar", prefix="tisp_demo_", delete=False
    ) as f:
        f.write(DEMO_YARA_SOURCE)
        tmp_path = Path(f.name)

    try:
        summary = process_file(tmp_path, misp, state, tlp, threat_level, dry_run, force=True)
        if not dry_run and summary.get("event_id"):
            print(f"\nDemo event #{summary['event_id']} created")
            print(f"  View at: {MISP_URL}/events/view/{summary['event_id']}")
    finally:
        tmp_path.unlink(missing_ok=True)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Submit YARA rules to MISP",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--file",  help="Path to a single YARA rule file (.yar/.yara)")
    source_group.add_argument("--dir",   help="Directory containing YARA rule files")
    source_group.add_argument("--demo",  action="store_true", help="Submit built-in demo YARA rules")
    source_group.add_argument("--list",  action="store_true", help="List rules already submitted to MISP")

    parser.add_argument("--tlp",          default="green",
                        choices=["white", "clear", "green", "amber", "red"])
    parser.add_argument("--threat-level", default=2, type=int, choices=[1, 2, 3, 4],
                        help="1=High 2=Medium 3=Low 4=Undefined (default: 2)")
    parser.add_argument("--dry-run",      action="store_true",
                        help="Parse and validate rules but do NOT submit to MISP")
    parser.add_argument("--force",        action="store_true",
                        help="Re-submit rules even if already in state file")

    args = parser.parse_args()

    if not YARA_AVAILABLE:
        log.warning("yara-python not installed — rule validation disabled")
        log.warning("Install with: uv pip install yara-python")

    # List mode — no MISP connection needed
    if args.list:
        state = load_state()
        submitted = state.get("submitted_rules", {})
        if not submitted:
            print("No rules submitted yet.")
            return
        print(f"\n{'Rule Name':<50} {'Event ID':<10} {'Date':<20} {'File'}")
        print("-" * 110)
        for name, info in sorted(submitted.items()):
            print(f"{name:<50} {str(info.get('event_id','?')):<10} "
                  f"{info.get('date','')[:19]:<20} {Path(info.get('file','')).name}")
        print(f"\n{len(submitted)} rule(s) on record\n")
        return

    misp  = connect_misp()
    state = load_state()

    if args.dry_run:
        log.info("DRY RUN — rules will be validated but NOT submitted to MISP")

    if args.demo:
        run_demo(misp, state, args.tlp, args.threat_level, args.dry_run)
        if not args.dry_run:
            save_state(state)
        return

    # Collect files to process
    if args.file:
        filepath = Path(args.file)
        if not filepath.exists():
            log.error("File not found: %s", filepath)
            sys.exit(1)
        files = [filepath]
    else:
        dirpath = Path(args.dir)
        if not dirpath.is_dir():
            log.error("Directory not found: %s", dirpath)
            sys.exit(1)
        files = sorted(
            p for p in dirpath.rglob("*")
            if p.suffix.lower() in (".yar", ".yara") and p.is_file()
        )
        if not files:
            log.error("No .yar/.yara files found in %s", dirpath)
            sys.exit(1)
        log.info("Found %d YARA file(s) in %s", len(files), dirpath)

    # Process each file
    total_submitted = 0
    total_skipped   = 0
    total_invalid   = 0
    results         = []

    for fp in files:
        summary = process_file(fp, misp, state, args.tlp, args.threat_level, args.dry_run, args.force)
        results.append(summary)
        total_submitted += summary.get("submitted", 0)
        total_skipped   += summary.get("skipped",   0)
        total_invalid   += summary.get("invalid",   0)

    if not args.dry_run:
        save_state(state)

    # Summary
    prefix = "[DRY RUN] " if args.dry_run else ""
    print(f"\n{prefix}Processed {len(files)} file(s)")
    print(f"  Rules submitted : {total_submitted}")
    print(f"  Rules skipped   : {total_skipped}  (already submitted)")
    print(f"  Rules invalid   : {total_invalid}  (syntax errors / unsupported)")
    if not args.dry_run:
        print(f"  State saved to  : {STATE_FILE}")


if __name__ == "__main__":
    main()
