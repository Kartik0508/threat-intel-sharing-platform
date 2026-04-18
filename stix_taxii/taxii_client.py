#!/usr/bin/env python3
"""
TAXII 2.1 Client
================
Subscribes to external TAXII 2.1 feeds, pulls STIX 2.1 bundles,
validates them, and ingests IOCs into MISP.

Features:
  - Connect to any TAXII 2.1 server (basic auth or bearer token)
  - List all available collections
  - Poll for *new* bundles since last run (state persisted in .taxii_state.json)
  - Validate every bundle with stix_validator before ingestion
  - Extract STIX indicators → create MISP events + attributes
  - Deduplication: skip objects whose STIX ID was already imported
  - Dry-run mode: validate and report without writing to MISP
  - Concurrent attribute submission via ThreadPoolExecutor

Config (.env):
  TAXII_SERVER_URL    TAXII 2.1 server root URL (e.g. https://taxii.example.com/taxii/)
  TAXII_API_ROOT      API root path segment (default: api-root)
  TAXII_USERNAME      Basic auth username (optional)
  TAXII_PASSWORD      Basic auth password (optional)
  TAXII_TOKEN         Bearer token — overrides basic auth when set (optional)
  MISP_DIRECT_URL     MISP base URL
  MISP_ADMIN_API_KEY  MISP API key

Usage:
  python3 stix_taxii/taxii_client.py --list-collections
  python3 stix_taxii/taxii_client.py --collection <collection-id>
  python3 stix_taxii/taxii_client.py --collection <collection-id> --since 2026-01-01
  python3 stix_taxii/taxii_client.py --collection <collection-id> --dry-run
  python3 stix_taxii/taxii_client.py --server https://other.taxii.example/taxii/ \\
                                      --collection <collection-id>

Exit codes:
  0  — success (all bundles ingested / dry-run passed)
  1  — one or more bundles failed validation or ingestion
  2  — configuration / connection error
"""

import os
import sys
import json
import logging
import argparse
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

# ── Project-root on path so stix_taxii.stix_validator can be found ─────────
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stix_taxii.stix_validator import validate_bundle, ValidationResult  # noqa: E402

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from taxii2client.v21 import Server as TaxiiServer, Collection as TaxiiCollection
from pymisp import PyMISP, MISPEvent, MISPAttribute
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
TAXII_SERVER_URL = os.getenv("TAXII_SERVER_URL", "")
TAXII_API_ROOT   = os.getenv("TAXII_API_ROOT", "api-root")
TAXII_USERNAME   = os.getenv("TAXII_USERNAME", "")
TAXII_PASSWORD   = os.getenv("TAXII_PASSWORD", "")
TAXII_TOKEN      = os.getenv("TAXII_TOKEN", "")

MISP_URL         = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY     = os.getenv("MISP_ADMIN_API_KEY", "")

# State file — tracks last-poll timestamp per collection
STATE_FILE = Path(__file__).parent / ".taxii_state.json"

# Dedup file — set of STIX IDs already imported into MISP
SEEN_IDS_FILE = Path(__file__).parent / ".taxii_seen_ids.json"

# ── TLP marking-definition IDs → MISP tag names ───────────────────────────────
TLP_ID_TO_TAG: dict[str, str] = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "tlp:white",
    "marking-definition--34098fce-860f-479c-ae13-9b2505c5cf6d": "tlp:green",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "tlp:amber",
    "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37": "tlp:amber+strict",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "tlp:red",
}

# ── STIX indicator pattern → (misp_type, regex group) ─────────────────────────
# Each tuple: (compiled_pattern, misp_type_string)
_PATTERN_MAP: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\[ipv4-addr:value = '([^']+)'\]"),               "ip-dst"),
    (re.compile(r"\[ipv6-addr:value = '([^']+)'\]"),               "ip-dst"),
    (re.compile(r"\[domain-name:value = '([^']+)'\]"),             "domain"),
    (re.compile(r"\[url:value = '([^']+)'\]"),                     "url"),
    (re.compile(r"\[email-addr:value = '([^']+)'\]"),              "email-src"),
    (re.compile(r"\[file:hashes\.MD5 = '([^']+)'\]"),              "md5"),
    (re.compile(r"\[file:hashes\.'SHA-1' = '([^']+)'\]"),          "sha1"),
    (re.compile(r"\[file:hashes\.'SHA-256' = '([^']+)'\]"),        "sha256"),
    (re.compile(r"\[file:hashes\.'SHA-512' = '([^']+)'\]"),        "sha512"),
    (re.compile(r"\[file:name = '([^']+)'\]"),                     "filename"),
    (re.compile(r"\[windows-registry-key:key = '([^']+)'\]"),      "regkey"),
    (re.compile(r"\[autonomous-system:number = (\d+)\]"),          "AS"),
    (re.compile(r"\[network-traffic:dst_port = (\d+)\]"),          "port"),
]


# ═══════════════════════════════════════════════════════════════════════════════
# State management
# ═══════════════════════════════════════════════════════════════════════════════

def _load_state() -> dict:
    """Return {collection_id: last_poll_iso_str}."""
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            log.warning("State file corrupted — starting fresh.")
    return {}


def _save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def _load_seen_ids() -> set[str]:
    """Return set of STIX object IDs already imported into MISP."""
    if SEEN_IDS_FILE.exists():
        try:
            return set(json.loads(SEEN_IDS_FILE.read_text()))
        except (json.JSONDecodeError, OSError):
            log.warning("Seen-IDs file corrupted — starting fresh.")
    return set()


def _save_seen_ids(seen: set[str]) -> None:
    SEEN_IDS_FILE.write_text(json.dumps(sorted(seen), indent=2))


# ═══════════════════════════════════════════════════════════════════════════════
# Indicator parsing
# ═══════════════════════════════════════════════════════════════════════════════

def parse_indicator(obj: dict) -> Optional[tuple[str, str]]:
    """
    Extract (misp_type, value) from a STIX 2.1 indicator object.
    Returns None if the pattern is unrecognised.
    """
    pattern = obj.get("pattern", "")
    for rx, misp_type in _PATTERN_MAP:
        m = rx.search(pattern)
        if m:
            return misp_type, m.group(1)
    return None


def _tlp_tags_for_object(obj: dict) -> list[str]:
    """Return list of MISP TLP tag strings for a STIX object's marking refs."""
    tags: list[str] = []
    for ref in obj.get("object_marking_refs", []):
        tag = TLP_ID_TO_TAG.get(ref)
        if tag:
            tags.append(tag)
    return tags or ["tlp:white"]


# ═══════════════════════════════════════════════════════════════════════════════
# TAXII server helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _build_session(token: str, username: str, password: str) -> requests.Session:
    """Build a requests.Session with correct auth headers."""
    session = requests.Session()
    session.verify = False  # TISP uses self-signed certs
    if token:
        session.headers["Authorization"] = f"Bearer {token}"
    elif username and password:
        session.auth = (username, password)
    return session


def _connect_server(
    server_url: str,
    token: str,
    username: str,
    password: str,
) -> TaxiiServer:
    """Connect to a TAXII 2.1 server and return the Server object."""
    kwargs: dict = {"verify": False}
    if token:
        kwargs["auth"] = requests.auth.AuthBase.__new__(requests.auth.AuthBase)
        # taxii2-client ≥ 2.3 accepts a requests.Session directly
        session = _build_session(token, "", "")
        return TaxiiServer(server_url, session=session, **{k: v for k, v in kwargs.items() if k != "auth"})
    elif username and password:
        return TaxiiServer(server_url, user=username, password=password, verify=False)
    else:
        return TaxiiServer(server_url, verify=False)


def get_api_root(server: TaxiiServer, api_root_name: str):
    """Return the named API root (or the first one if name not found)."""
    for ar in server.api_roots:
        if api_root_name in ar.url:
            return ar
    # Fallback: first available
    if server.api_roots:
        return server.api_roots[0]
    raise RuntimeError("TAXII server has no API roots.")


# ═══════════════════════════════════════════════════════════════════════════════
# List collections
# ═══════════════════════════════════════════════════════════════════════════════

def cmd_list_collections(server_url: str, api_root_name: str,
                         token: str, username: str, password: str) -> None:
    """Print a rich table of all collections on the TAXII server."""
    console.print(f"\n[bold cyan]Connecting to[/bold cyan] {server_url}")
    try:
        server = _connect_server(server_url, token, username, password)
    except Exception as exc:
        console.print(f"[red]Connection failed:[/red] {exc}")
        sys.exit(2)

    try:
        api_root = get_api_root(server, api_root_name)
        collections = api_root.collections
    except Exception as exc:
        console.print(f"[red]Failed to list collections:[/red] {exc}")
        sys.exit(2)

    table = Table(title="TAXII Collections", box=box.ROUNDED)
    table.add_column("ID",          style="cyan",  no_wrap=True)
    table.add_column("Title",       style="white")
    table.add_column("Description", style="dim")
    table.add_column("Can Read",    justify="center")
    table.add_column("Can Write",   justify="center")

    for col in collections:
        can_read  = "[green]✓[/green]" if getattr(col, "can_read",  True) else "[red]✗[/red]"
        can_write = "[green]✓[/green]" if getattr(col, "can_write", False) else "[red]✗[/red]"
        table.add_row(
            col.id,
            getattr(col, "title",       "—"),
            (getattr(col, "description", "") or "")[:80],
            can_read,
            can_write,
        )

    console.print(table)
    console.print(f"\n[dim]{len(collections)} collection(s) found on {api_root.url}[/dim]\n")


# ═══════════════════════════════════════════════════════════════════════════════
# Bundle ingestor
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class IngestResult:
    collection_id:  str
    bundles_pulled:  int = 0
    bundles_valid:   int = 0
    bundles_invalid: int = 0
    events_created:  int = 0
    attrs_added:     int = 0
    attrs_skipped:   int = 0
    errors:          list[str] = field(default_factory=list)


class TaxiiIngester:
    """Pull STIX bundles from a TAXII collection and ingest into MISP."""

    def __init__(
        self,
        misp: Optional[PyMISP],
        dry_run: bool = False,
        run_schema: bool = False,
        max_workers: int = 8,
    ):
        self.misp        = misp
        self.dry_run     = dry_run
        self.run_schema  = run_schema
        self.max_workers = max_workers
        self.seen_ids    = _load_seen_ids()

    # ── Core poll ─────────────────────────────────────────────────────────────

    def poll_and_ingest(
        self,
        collection: TaxiiCollection,
        added_after: Optional[str] = None,
    ) -> IngestResult:
        result = IngestResult(collection_id=collection.id)

        log.info("Polling collection %s (added_after=%s)", collection.id, added_after or "all")

        # Fetch envelope from TAXII server
        try:
            kwargs: dict = {}
            if added_after:
                kwargs["added_after"] = added_after
            envelope = collection.get_objects(**kwargs)
        except Exception as exc:
            result.errors.append(f"TAXII fetch error: {exc}")
            log.error("TAXII fetch failed: %s", exc)
            return result

        # The envelope is a dict with "objects" list (TAXII 2.1 envelope format)
        raw_objects: list[dict] = envelope.get("objects", [])
        if not raw_objects:
            log.info("No new objects in collection %s.", collection.id)
            return result

        # Group objects into per-bundle lists by their bundle context.
        # TAXII returns objects, not bundles — re-wrap into synthetic bundles.
        bundles = self._group_into_bundles(raw_objects, collection.id)
        log.info("Grouped %d object(s) into %d bundle(s).", len(raw_objects), len(bundles))

        for bundle in bundles:
            result.bundles_pulled += 1
            self._process_bundle(bundle, result)

        # Persist seen IDs after successful run
        if not self.dry_run:
            _save_seen_ids(self.seen_ids)

        return result

    # ── Bundle grouping ────────────────────────────────────────────────────────

    def _group_into_bundles(
        self, objects: list[dict], collection_id: str
    ) -> list[dict]:
        """
        TAXII 2.1 servers return individual objects in an envelope.
        If the server sends full bundle objects (type==bundle), unwrap them.
        Otherwise, wrap all objects into a single synthetic bundle.
        """
        # Case 1: server sent pre-formed bundles
        bundles = [o for o in objects if o.get("type") == "bundle"]
        if bundles:
            return bundles

        # Case 2: raw SDO/SRO mix — wrap into one bundle
        import uuid as _uuid
        synthetic = {
            "type":         "bundle",
            "id":           f"bundle--{_uuid.uuid4()}",
            "spec_version": "2.1",
            "objects":      objects,
        }
        return [synthetic]

    # ── Single-bundle processing ───────────────────────────────────────────────

    def _process_bundle(self, bundle: dict, result: IngestResult) -> None:
        bundle_id = bundle.get("id", "unknown")

        # ── Validate ─────────────────────────────────────────────────────────
        vresult: ValidationResult = validate_bundle(bundle, run_schema=self.run_schema)
        if not vresult.valid:
            result.bundles_invalid += 1
            for err in vresult.errors:
                result.errors.append(f"[{bundle_id}] {err}")
                log.warning("Bundle %s validation error: %s", bundle_id, err)
            return
        result.bundles_valid += 1

        # ── Extract objects ───────────────────────────────────────────────────
        objects: list[dict] = bundle.get("objects", [])
        indicators = [o for o in objects if o.get("type") == "indicator"]

        if not indicators:
            log.debug("Bundle %s has no indicator objects — skipping.", bundle_id)
            return

        # Find the report title for the MISP event info field
        report_obj = next((o for o in objects if o.get("type") == "report"), None)
        event_info = (
            report_obj.get("name", f"TAXII bundle {bundle_id}")
            if report_obj
            else f"TAXII bundle {bundle_id}"
        )

        # Determine TLP from report or first indicator
        anchor = report_obj or (indicators[0] if indicators else {})
        tlp_tags = _tlp_tags_for_object(anchor)

        if self.dry_run:
            log.info(
                "[DRY-RUN] Would create MISP event '%s' with %d indicator(s).",
                event_info,
                len(indicators),
            )
            result.events_created += 1
            result.attrs_added    += len(indicators)
            return

        # ── Create MISP event ─────────────────────────────────────────────────
        misp_event = self._create_misp_event(event_info, tlp_tags, bundle_id)
        if misp_event is None:
            result.errors.append(f"Failed to create MISP event for bundle {bundle_id}")
            return
        result.events_created += 1

        # ── Submit attributes concurrently ────────────────────────────────────
        added, skipped = self._add_indicators_concurrent(misp_event, indicators, tlp_tags)
        result.attrs_added   += added
        result.attrs_skipped += skipped

        log.info(
            "Bundle %s → MISP event #%s | +%d attrs, %d skipped",
            bundle_id, misp_event.id, added, skipped,
        )

    # ── MISP event creation ────────────────────────────────────────────────────

    def _create_misp_event(
        self, info: str, tlp_tags: list[str], bundle_id: str
    ) -> Optional[MISPEvent]:
        assert self.misp is not None
        event = MISPEvent()
        event.info         = f"[TAXII] {info}"
        event.distribution = 0   # Organisation only — promote after review
        event.threat_level_id = 2
        event.analysis     = 1

        # Source tag
        event.add_tag("taxii:ingested")
        event.add_tag(f"taxii:bundle={bundle_id}")
        for tag in tlp_tags:
            event.add_tag(tag)

        try:
            created = self.misp.add_event(event)
            # PyMISP may return a raw dict instead of a MISPEvent object
            if isinstance(created, dict):
                if "errors" in created:
                    log.error("MISP event creation error: %s", created["errors"])
                    return None
                # Unwrap {"Event": {...}} envelope if present
                raw = created.get("Event", created)
                ev = MISPEvent()
                ev.from_dict(**raw)
                return ev
            return created
        except Exception as exc:
            log.error("MISP add_event failed: %s", exc)
            return None

    # ── Concurrent attribute submission ───────────────────────────────────────

    def _add_indicators_concurrent(
        self,
        misp_event: MISPEvent,
        indicators: list[dict],
        default_tlp_tags: list[str],
    ) -> tuple[int, int]:
        """
        Submit each STIX indicator as a MISP attribute.
        Returns (added, skipped) counts.
        """
        assert self.misp is not None
        added = skipped = 0

        def _submit(indicator: dict) -> Optional[str]:
            """Submit one indicator. Returns 'added'|'skipped'|'error'."""
            stix_id = indicator.get("id", "")

            # Dedup check
            if stix_id in self.seen_ids:
                return "skipped"

            parsed = parse_indicator(indicator)
            if parsed is None:
                return "skipped"  # unrecognised pattern

            misp_type, value = parsed
            attr = MISPAttribute()
            attr.type    = misp_type
            attr.value   = value
            attr.comment = indicator.get("name", "")[:250]
            attr.to_ids  = True

            # Per-attribute TLP tags
            obj_tags = _tlp_tags_for_object(indicator) or default_tlp_tags
            for tag in obj_tags:
                attr.add_tag(tag)

            try:
                resp = self.misp.add_attribute(misp_event, attr)
                if isinstance(resp, dict) and "errors" in resp:
                    log.warning("MISP add_attribute error: %s", resp["errors"])
                    return "error"
                self.seen_ids.add(stix_id)
                return "added"
            except Exception as exc:
                log.warning("add_attribute exception: %s", exc)
                return "error"

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(_submit, ind): ind for ind in indicators}
            for future in as_completed(futures):
                outcome = future.result()
                if outcome == "added":
                    added += 1
                else:
                    skipped += 1

        return added, skipped


# ═══════════════════════════════════════════════════════════════════════════════
# Main poll command
# ═══════════════════════════════════════════════════════════════════════════════

def cmd_poll(
    server_url:      str,
    api_root_name:   str,
    collection_id:   str,
    since:           Optional[str],
    token:           str,
    username:        str,
    password:        str,
    dry_run:         bool,
    run_schema:      bool,
    max_workers:     int,
    reset_state:     bool,
) -> int:
    """
    Connect to TAXII server, poll the specified collection, and ingest into MISP.
    Returns 0 on success, 1 on partial failure.
    """
    # ── Validate config ────────────────────────────────────────────────────────
    if not server_url:
        console.print("[red]Error:[/red] TAXII_SERVER_URL is not set. "
                      "Export it or pass --server.")
        return 2

    if not dry_run and not MISP_API_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY is not set.")
        return 2

    # ── Connect MISP ──────────────────────────────────────────────────────────
    misp: Optional[PyMISP] = None
    if not dry_run:
        try:
            misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False)
            log.info("Connected to MISP at %s", MISP_URL)
        except Exception as exc:
            console.print(f"[red]MISP connection failed:[/red] {exc}")
            return 2

    # ── Connect TAXII ─────────────────────────────────────────────────────────
    console.print(f"\n[bold cyan]Connecting to TAXII server:[/bold cyan] {server_url}")
    try:
        server    = _connect_server(server_url, token, username, password)
        api_root  = get_api_root(server, api_root_name)
    except Exception as exc:
        console.print(f"[red]TAXII connection failed:[/red] {exc}")
        return 2

    # ── Resolve collection ────────────────────────────────────────────────────
    try:
        collections = {c.id: c for c in api_root.collections}
    except Exception as exc:
        console.print(f"[red]Failed to fetch collections:[/red] {exc}")
        return 2

    if collection_id not in collections:
        console.print(
            f"[red]Collection '{collection_id}' not found.[/red] "
            f"Available: {', '.join(collections.keys()) or 'none'}"
        )
        return 2

    collection = collections[collection_id]

    # ── Determine added_after ─────────────────────────────────────────────────
    state = _load_state()
    if reset_state:
        state.pop(collection_id, None)

    added_after: Optional[str] = since or state.get(collection_id)
    if added_after:
        log.info("Polling for objects added after %s", added_after)
    else:
        log.info("No previous state — pulling all available objects.")

    # ── Poll & ingest ─────────────────────────────────────────────────────────
    poll_start = datetime.now(timezone.utc)

    ingester = TaxiiIngester(
        misp=misp,
        dry_run=dry_run,
        run_schema=run_schema,
        max_workers=max_workers,
    )
    result = ingester.poll_and_ingest(collection, added_after=added_after)

    # ── Persist state (only after successful fetch) ───────────────────────────
    if not dry_run and result.bundles_pulled > 0 and not result.errors:
        state[collection_id] = poll_start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        _save_state(state)

    # ── Report ────────────────────────────────────────────────────────────────
    _print_result(result, dry_run)

    return 1 if result.bundles_invalid > 0 or result.errors else 0


def _print_result(result: IngestResult, dry_run: bool) -> None:
    """Print a summary panel."""
    tag = "[DRY-RUN] " if dry_run else ""
    status_color = "red" if result.bundles_invalid or result.errors else "green"

    lines = [
        f"Collection:        [cyan]{result.collection_id}[/cyan]",
        f"Bundles pulled:    {result.bundles_pulled}",
        f"  [green]Valid[/green]:         {result.bundles_valid}",
        f"  [red]Invalid[/red]:       {result.bundles_invalid}",
        f"MISP events created: {result.events_created}",
        f"Attributes added:    {result.attrs_added}",
        f"Attributes skipped:  {result.attrs_skipped}",
    ]
    if result.errors:
        lines.append(f"\n[red]Errors ({len(result.errors)}):[/red]")
        for err in result.errors[:10]:
            lines.append(f"  • {err}")
        if len(result.errors) > 10:
            lines.append(f"  … and {len(result.errors) - 10} more")

    console.print(
        Panel(
            "\n".join(lines),
            title=f"{tag}TAXII Ingestion Result",
            border_style=status_color,
            box=box.ROUNDED,
        )
    )


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="taxii_client",
        description="TAXII 2.1 → MISP ingestion client for the TISP platform.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all collections
  python3 stix_taxii/taxii_client.py --list-collections

  # Poll a specific collection (incremental — remembers last run)
  python3 stix_taxii/taxii_client.py --collection 91a7b528-80eb-42ed-a74d-c6fbd5a26116

  # Pull everything since a date
  python3 stix_taxii/taxii_client.py \\
      --collection 91a7b528-80eb-42ed-a74d-c6fbd5a26116 \\
      --since 2026-01-01

  # Validate only — do not write to MISP
  python3 stix_taxii/taxii_client.py \\
      --collection 91a7b528-80eb-42ed-a74d-c6fbd5a26116 \\
      --dry-run

  # Override server URL from the command line
  python3 stix_taxii/taxii_client.py \\
      --server https://other.taxii.example/taxii/ \\
      --collection 91a7b528-80eb-42ed-a74d-c6fbd5a26116
""",
    )

    p.add_argument(
        "--server", default=TAXII_SERVER_URL,
        help="TAXII 2.1 server root URL (default: $TAXII_SERVER_URL)",
    )
    p.add_argument(
        "--api-root", default=TAXII_API_ROOT,
        help="API root path segment (default: $TAXII_API_ROOT or 'api-root')",
    )
    p.add_argument(
        "--collection", metavar="COLLECTION_ID",
        help="TAXII collection ID to poll",
    )
    p.add_argument(
        "--since", metavar="YYYY-MM-DD",
        help="Only pull objects added after this date (overrides saved state)",
    )
    p.add_argument(
        "--list-collections", action="store_true",
        help="List all available collections and exit",
    )
    p.add_argument(
        "--dry-run", action="store_true",
        help="Validate bundles but do not write to MISP",
    )
    p.add_argument(
        "--schema", action="store_true",
        help="Run stix2-validator schema check (slower, requires stix2-validator)",
    )
    p.add_argument(
        "--workers", type=int, default=8,
        help="Max concurrent MISP attribute submissions (default: 8)",
    )
    p.add_argument(
        "--reset-state", action="store_true",
        help="Ignore saved poll timestamp and re-poll all objects",
    )
    p.add_argument(
        "--username", default=TAXII_USERNAME,
        help="Basic auth username (default: $TAXII_USERNAME)",
    )
    p.add_argument(
        "--password", default=TAXII_PASSWORD,
        help="Basic auth password (default: $TAXII_PASSWORD)",
    )
    p.add_argument(
        "--token", default=TAXII_TOKEN,
        help="Bearer token (default: $TAXII_TOKEN)",
    )
    p.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable DEBUG logging",
    )
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── List collections ──────────────────────────────────────────────────────
    if args.list_collections:
        if not args.server:
            console.print("[red]Error:[/red] --server or $TAXII_SERVER_URL is required.")
            sys.exit(2)
        cmd_list_collections(
            server_url=args.server,
            api_root_name=args.api_root,
            token=args.token,
            username=args.username,
            password=args.password,
        )
        sys.exit(0)

    # ── Poll collection ───────────────────────────────────────────────────────
    if not args.collection:
        parser.print_help()
        console.print("\n[red]Error:[/red] --collection or --list-collections is required.")
        sys.exit(2)

    # Normalise --since to RFC 3339
    since: Optional[str] = None
    if args.since:
        try:
            dt = datetime.fromisoformat(args.since.replace("Z", "+00:00"))
            since = dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        except ValueError:
            console.print(f"[red]Invalid --since date:[/red] {args.since!r}  (expected YYYY-MM-DD or ISO 8601)")
            sys.exit(2)

    rc = cmd_poll(
        server_url=args.server,
        api_root_name=args.api_root,
        collection_id=args.collection,
        since=since,
        token=args.token,
        username=args.username,
        password=args.password,
        dry_run=args.dry_run,
        run_schema=args.schema,
        max_workers=args.workers,
        reset_state=args.reset_state,
    )
    sys.exit(rc)


if __name__ == "__main__":
    main()
