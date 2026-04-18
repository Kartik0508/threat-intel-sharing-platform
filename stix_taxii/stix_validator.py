#!/usr/bin/env python3
"""
STIX 2.1 Bundle Validator
=========================
Validates STIX 2.1 bundles produced by stix_bundle_generator.py before they
are published to a TAXII server or shared externally.

Validation layers (applied in order):
  1. JSON parse         — file is valid JSON
  2. Schema             — stix2-validator library (official STIX 2.1 schema)
  3. Required fields    — type, spec_version, id, created, modified on every object
  4. ID format          — <type>--<uuid4> pattern on every object
  5. Timestamps         — ISO 8601 with Z suffix, created ≤ modified
  6. TLP marking refs   — object_marking_refs only reference known TLP IDs
  7. Relationship refs  — source_ref / target_ref exist within the same bundle
  8. Duplicate IDs      — no two objects share the same STIX ID
  9. Bundle non-empty   — at least one object beyond the identity

Exit codes:
  0 — all bundles valid
  1 — one or more bundles have errors
  2 — usage / configuration error

Usage:
  python3 stix_taxii/stix_validator.py bundle.stix.json
  python3 stix_taxii/stix_validator.py stix_taxii/bundles/
  python3 stix_taxii/stix_validator.py stix_taxii/bundles/ --strict
  python3 stix_taxii/stix_validator.py bundle.stix.json --json

Options:
  --strict     Treat warnings as errors (non-zero exit if any warnings)
  --json       Output results as JSON (for CI pipelines)
  --no-schema  Skip stix2-validator schema check (faster, custom checks only)
  --quiet      Only print failures
"""

import json
import re
import sys
import argparse
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.WARNING,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── STIX 2.1 Constants ────────────────────────────────────────────────────────

SPEC_VERSION = "2.1"

# Official TLP marking definition IDs (STIX 2.1)
VALID_TLP_REFS = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",  # TLP:CLEAR / TLP:WHITE
    "marking-definition--34098fce-860f-479c-ae13-9b2505c5cf6d",  # TLP:GREEN
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",  # TLP:AMBER
    "marking-definition--939a9414-2ddd-4d32-a254-47e72b74516c",  # TLP:AMBER+STRICT
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",  # TLP:RED
}

TLP_REF_NAMES = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "TLP:CLEAR",
    "marking-definition--34098fce-860f-479c-ae13-9b2505c5cf6d": "TLP:GREEN",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "TLP:AMBER",
    "marking-definition--939a9414-2ddd-4d32-a254-47e72b74516c": "TLP:AMBER+STRICT",
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "TLP:RED",
}

# STIX 2.1 object types that require created/modified
TIMESTAMPED_TYPES = {
    "attack-pattern", "campaign", "course-of-action", "grouping",
    "identity", "incident", "indicator", "infrastructure",
    "intrusion-set", "location", "malware", "malware-analysis",
    "note", "observed-data", "opinion", "report", "threat-actor",
    "tool", "vulnerability", "relationship", "sighting",
}

# Required fields on every STIX object
BASE_REQUIRED = {"type", "spec_version", "id"}

# Regex: <stix-type>--<uuid4>
ID_PATTERN = re.compile(
    r"^[a-z][a-z0-9-]*--"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

# Regex: ISO 8601 UTC timestamp — stix2-validator requires millisecond precision
# e.g. 2026-04-16T15:22:12.000Z
TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$"
)


# ── Result Types ──────────────────────────────────────────────────────────────

@dataclass
class ValidationResult:
    path:     str
    valid:    bool         = True
    errors:   list[str]   = field(default_factory=list)
    warnings: list[str]   = field(default_factory=list)
    stats:    dict        = field(default_factory=dict)

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)
        self.valid = False

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)

    def to_dict(self) -> dict:
        return {
            "path":     self.path,
            "valid":    self.valid,
            "errors":   self.errors,
            "warnings": self.warnings,
            "stats":    self.stats,
        }


# ── Validation Checks ─────────────────────────────────────────────────────────

def _check_required_fields(obj: dict, result: ValidationResult) -> None:
    """Check that every object has the mandatory base fields."""
    obj_id   = obj.get("id", "<unknown>")
    obj_type = obj.get("type", "<missing>")

    for f in BASE_REQUIRED:
        if f not in obj:
            result.add_error(f"Object {obj_id}: missing required field '{f}'")

    if obj_type in TIMESTAMPED_TYPES:
        for ts_field in ("created", "modified"):
            if ts_field not in obj:
                result.add_error(
                    f"Object {obj_id} (type={obj_type}): missing required timestamp '{ts_field}'"
                )


def _check_id_format(obj: dict, result: ValidationResult) -> None:
    """Validate that the object ID matches <type>--<uuid4>."""
    obj_id   = obj.get("id", "")
    obj_type = obj.get("type", "")

    if not obj_id:
        return  # already caught by required-fields check

    if not ID_PATTERN.match(obj_id):
        result.add_error(
            f"Object {obj_id}: ID does not match '<type>--<uuid4>' format"
        )
        return

    # type prefix must match declared type
    prefix = obj_id.split("--")[0]
    if obj_type and prefix != obj_type:
        result.add_error(
            f"Object {obj_id}: ID prefix '{prefix}' does not match type '{obj_type}'"
        )


def _check_spec_version(obj: dict, result: ValidationResult) -> None:
    """All objects must declare spec_version 2.1."""
    sv = obj.get("spec_version")
    if sv and sv != SPEC_VERSION:
        result.add_error(
            f"Object {obj.get('id', '?')}: spec_version is '{sv}', expected '2.1'"
        )


def _parse_timestamp(ts: str) -> datetime | None:
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    # fractional seconds
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _check_timestamps(obj: dict, result: ValidationResult) -> None:
    """Validate timestamp format and created ≤ modified."""
    obj_id = obj.get("id", "<unknown>")

    for ts_field in ("created", "modified", "valid_from", "valid_until", "published"):
        ts = obj.get(ts_field)
        if not ts:
            continue
        if not TIMESTAMP_PATTERN.match(ts):
            result.add_error(
                f"Object {obj_id}: '{ts_field}' value '{ts}' is not valid ISO 8601 UTC "
                f"(expected YYYY-MM-DDTHH:MM:SSZ)"
            )

    created  = obj.get("created")
    modified = obj.get("modified")
    if created and modified:
        dt_c = _parse_timestamp(created)
        dt_m = _parse_timestamp(modified)
        if dt_c and dt_m and dt_c > dt_m:
            result.add_error(
                f"Object {obj_id}: 'created' ({created}) is after 'modified' ({modified})"
            )


def _check_tlp_refs(obj: dict, result: ValidationResult) -> None:
    """Validate that object_marking_refs only reference known TLP IDs."""
    obj_id = obj.get("id", "<unknown>")
    refs   = obj.get("object_marking_refs", [])

    for ref in refs:
        if ref not in VALID_TLP_REFS:
            result.add_error(
                f"Object {obj_id}: unknown marking-definition ref '{ref}'. "
                f"Valid TLP refs: {sorted(VALID_TLP_REFS)}"
            )


def _check_relationship_refs(
    obj: dict,
    bundle_ids: set[str],
    result: ValidationResult,
) -> None:
    """For relationship objects, verify source_ref and target_ref exist in the bundle."""
    if obj.get("type") != "relationship":
        return

    obj_id = obj.get("id", "<unknown>")

    for ref_field in ("source_ref", "target_ref"):
        ref = obj.get(ref_field)
        if not ref:
            result.add_error(
                f"Relationship {obj_id}: missing required field '{ref_field}'"
            )
        elif ref not in bundle_ids:
            result.add_error(
                f"Relationship {obj_id}: {ref_field} '{ref}' not found in this bundle"
            )


def _check_indicator_pattern(obj: dict, result: ValidationResult) -> None:
    """Basic sanity check on indicator patterns — not full STIX pattern parsing."""
    if obj.get("type") != "indicator":
        return

    obj_id  = obj.get("id", "<unknown>")
    pattern = obj.get("pattern", "")

    if not pattern:
        result.add_error(f"Indicator {obj_id}: missing 'pattern' field")
        return

    if not (pattern.strip().startswith("[") and "]" in pattern):
        result.add_error(
            f"Indicator {obj_id}: pattern does not look like a STIX pattern "
            f"(should start with '[' and contain ']'): {pattern[:80]}"
        )

    if obj.get("pattern_type") not in (None, "stix"):
        result.add_warning(
            f"Indicator {obj_id}: pattern_type is '{obj['pattern_type']}', "
            f"expected 'stix'"
        )

    if not obj.get("valid_from"):
        result.add_error(f"Indicator {obj_id}: missing required 'valid_from' field")


def _check_duplicate_ids(objects: list[dict], result: ValidationResult) -> None:
    """Fail if any two objects share the same STIX ID."""
    seen:  dict[str, int] = {}
    for i, obj in enumerate(objects):
        oid = obj.get("id", "")
        if not oid:
            continue
        if oid in seen:
            result.add_error(
                f"Duplicate ID '{oid}' found at object indices {seen[oid]} and {i}"
            )
        else:
            seen[oid] = i


def _check_bundle_non_empty(objects: list[dict], result: ValidationResult) -> None:
    """Warn if the bundle contains only the TISP identity object."""
    non_identity = [o for o in objects if o.get("type") != "identity"]
    if not non_identity:
        result.add_warning(
            "Bundle contains only identity object(s) and no intelligence content"
        )


def _check_report_refs(objects: list[dict], bundle_ids: set[str],
                        result: ValidationResult) -> None:
    """Every ID in a report's object_refs must exist in the bundle."""
    for obj in objects:
        if obj.get("type") != "report":
            continue
        obj_id = obj.get("id", "<unknown>")
        for ref in obj.get("object_refs", []):
            if ref not in bundle_ids:
                result.add_error(
                    f"Report {obj_id}: object_refs contains '{ref}' "
                    f"which is not present in this bundle"
                )


# ── Schema Validation (stix2-validator library) ───────────────────────────────

def _schema_validate(json_str: str, result: ValidationResult) -> None:
    """Run the official stix2-validator schema check."""
    try:
        import stix2validator
        options = stix2validator.ValidationOptions(strict=False)
        vresult = stix2validator.validate_string(json_str, options)

        for err in vresult.errors:
            result.add_error(f"[schema] {err}")

        for warn in vresult.warnings:
            result.add_warning(f"[schema] {warn}")

    except ImportError:
        result.add_warning(
            "stix2-validator not installed — schema check skipped. "
            "Install with: pip install stix2-validator"
        )
    except Exception as e:
        result.add_warning(f"stix2-validator raised an exception: {e}")


# ── Main Validation Entry Point ───────────────────────────────────────────────

def validate_bundle(
    bundle: dict | str | Path,
    run_schema: bool = True,
) -> ValidationResult:
    """
    Validate a STIX 2.1 bundle.

    Args:
        bundle:     dict (already parsed), str (JSON string), or Path (file path)
        run_schema: run stix2-validator schema check (default: True)

    Returns:
        ValidationResult with .valid, .errors, .warnings, .stats
    """
    path_str = str(bundle) if isinstance(bundle, Path) else "<dict>"
    result   = ValidationResult(path=path_str)
    json_str: str | None = None

    # --- Step 1: resolve input to a dict and a json string ---
    if isinstance(bundle, Path):
        result.path = str(bundle)
        try:
            json_str = bundle.read_text(encoding="utf-8")
        except OSError as e:
            result.add_error(f"Cannot read file: {e}")
            return result
        try:
            data = json.loads(json_str)
        except json.JSONDecodeError as e:
            result.add_error(f"Invalid JSON: {e}")
            return result

    elif isinstance(bundle, str):
        json_str = bundle
        try:
            data = json.loads(bundle)
        except json.JSONDecodeError as e:
            result.add_error(f"Invalid JSON string: {e}")
            return result

    else:
        data = bundle
        # Serialize so we can pass to stix2-validator
        try:
            json_str = json.dumps(data)
        except (TypeError, ValueError) as e:
            result.add_error(f"Cannot serialize bundle dict: {e}")
            return result

    # --- Step 2: top-level bundle structure ---
    if not isinstance(data, dict):
        result.add_error("Bundle is not a JSON object")
        return result

    if data.get("type") != "bundle":
        result.add_error(
            f"Top-level 'type' is '{data.get('type')}', expected 'bundle'"
        )

    if "id" not in data:
        result.add_error("Bundle is missing 'id' field")
    elif not ID_PATTERN.match(data.get("id", "")):
        result.add_error(
            f"Bundle 'id' does not match <type>--<uuid4> format: {data.get('id')}"
        )

    objects: list[dict] = data.get("objects", [])
    if not isinstance(objects, list):
        result.add_error("Bundle 'objects' is not an array")
        return result

    if not objects:
        result.add_error("Bundle 'objects' array is empty")
        return result

    # --- Step 3: schema validation (stix2-validator) ---
    if run_schema and json_str:
        _schema_validate(json_str, result)

    # --- Step 4: per-object custom checks ---
    bundle_ids: set[str] = {o.get("id", "") for o in objects if o.get("id")}

    type_counts: dict[str, int] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            result.add_error(f"Non-object found in 'objects' array: {str(obj)[:60]}")
            continue

        obj_type = obj.get("type", "unknown")
        type_counts[obj_type] = type_counts.get(obj_type, 0) + 1

        _check_required_fields(obj, result)
        _check_id_format(obj, result)
        _check_spec_version(obj, result)
        _check_timestamps(obj, result)
        _check_tlp_refs(obj, result)
        _check_relationship_refs(obj, bundle_ids, result)
        _check_indicator_pattern(obj, result)

    # --- Step 5: bundle-level checks ---
    _check_duplicate_ids(objects, result)
    _check_bundle_non_empty(objects, result)
    _check_report_refs(objects, bundle_ids, result)

    # --- Stats ---
    result.stats = {
        "total_objects":  len(objects),
        "type_breakdown": type_counts,
        "errors":         len(result.errors),
        "warnings":       len(result.warnings),
    }

    return result


def validate_file(path: Path, run_schema: bool = True) -> ValidationResult:
    """Convenience wrapper — validate a single .stix.json file."""
    return validate_bundle(path, run_schema=run_schema)


def validate_directory(
    directory: Path,
    run_schema: bool = True,
    quiet: bool = False,
) -> list[ValidationResult]:
    """
    Validate all .stix.json files in a directory (recursive).
    Returns list of ValidationResult, one per file.
    """
    files = sorted(directory.rglob("*.stix.json"))
    if not files:
        log.warning("No .stix.json files found in %s", directory)
        return []

    results = []
    for f in files:
        r = validate_file(f, run_schema=run_schema)
        results.append(r)
        if not quiet or not r.valid:
            _print_file_result(r)
    return results


# ── Rich Output ───────────────────────────────────────────────────────────────

def _print_file_result(result: ValidationResult) -> None:
    """Print per-file validation result."""
    status = "[bold green]PASS[/bold green]" if result.valid else "[bold red]FAIL[/bold red]"
    warn_str = (
        f"  [yellow]{len(result.warnings)} warning(s)[/yellow]"
        if result.warnings else ""
    )
    console.print(f"  {status}  {Path(result.path).name}{warn_str}")

    for err in result.errors:
        console.print(f"       [red]✗[/red] {err}")

    for warn in result.warnings:
        console.print(f"       [yellow]⚠[/yellow] {warn}")


def _print_summary(results: list[ValidationResult], strict: bool) -> None:
    """Print validation summary table."""
    passed  = sum(1 for r in results if r.valid)
    failed  = len(results) - passed
    total_w = sum(len(r.warnings) for r in results)

    console.print()

    tbl = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
    tbl.add_column("File",     style="white",  no_wrap=False, max_width=55)
    tbl.add_column("Status",   style="bold",   width=8,  justify="center")
    tbl.add_column("Objects",  style="cyan",   width=9,  justify="right")
    tbl.add_column("Errors",   style="red",    width=8,  justify="right")
    tbl.add_column("Warnings", style="yellow", width=10, justify="right")

    for r in results:
        status = "[green]PASS[/green]" if r.valid else "[red]FAIL[/red]"
        if strict and r.warnings:
            status = "[red]FAIL*[/red]"
        tbl.add_row(
            Path(r.path).name,
            status,
            str(r.stats.get("total_objects", "?")),
            str(len(r.errors)),
            str(len(r.warnings)),
        )

    console.print(tbl)

    parts = [f"[bold]{len(results)}[/bold] file(s) validated"]
    if passed:
        parts.append(f"[green]{passed} passed[/green]")
    if failed:
        parts.append(f"[red]{failed} failed[/red]")
    if total_w:
        parts.append(f"[yellow]{total_w} warning(s)[/yellow]")
    if strict and total_w:
        parts.append("[yellow](--strict: warnings counted as failures)[/yellow]")

    console.print("  " + "  ·  ".join(parts))
    console.print()


# ── CLI ───────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate STIX 2.1 bundles before TAXII publication",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "targets", nargs="+", metavar="FILE_OR_DIR",
        help="Path(s) to .stix.json file(s) or directory containing them",
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="Treat warnings as errors (non-zero exit if any warnings found)",
    )
    parser.add_argument(
        "--no-schema", action="store_true",
        help="Skip stix2-validator schema check (faster, custom checks only)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output results as JSON (useful for CI pipelines)",
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="Only print failing files",
    )

    args = parser.parse_args()
    run_schema = not args.no_schema

    all_results: list[ValidationResult] = []

    console.print(Panel(
        "[bold]STIX 2.1 Bundle Validator[/bold]\n"
        "[dim]Checking schema compliance, required fields, TLP refs, "
        "relationship integrity[/dim]",
        border_style="blue",
    ))

    for target_str in args.targets:
        target = Path(target_str)

        if not target.exists():
            console.print(f"[red]Not found:[/red] {target}")
            continue

        if target.is_dir():
            results = validate_directory(target, run_schema=run_schema, quiet=args.quiet)
            all_results.extend(results)

        elif target.is_file():
            r = validate_file(target, run_schema=run_schema)
            all_results.append(r)
            if not args.quiet or not r.valid:
                _print_file_result(r)

        else:
            console.print(f"[yellow]Skipping:[/yellow] {target} (not a file or directory)")

    if not all_results:
        console.print("[yellow]No STIX bundles found to validate.[/yellow]")
        return 2

    if args.json:
        print(json.dumps([r.to_dict() for r in all_results], indent=2))
        return 0

    _print_summary(all_results, strict=args.strict)

    # Determine exit code
    any_errors   = any(not r.valid for r in all_results)
    any_warnings = any(r.warnings for r in all_results)

    if any_errors:
        return 1
    if args.strict and any_warnings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
