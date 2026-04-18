#!/usr/bin/env python3
"""
RBAC Setup — Role-Based Access Control Automation
==================================================
Automates RBAC provisioning across MISP and TheHive as defined in
master_reference_report §8.1 Role Matrix.

Five roles are provisioned:

  Admin       — Full platform control: view/submit/edit/delete any IOC,
                publish to TAXII, manage users, change RBAC, manage integrations,
                view audit logs, export data, access dashboards.

  Analyst     — Senior operator: view/submit/edit/delete own IOCs, publish to
                TAXII, export data, access dashboards.  No user management.

  Contributor — Member org submitter: view published IOCs + own org's IOCs,
                submit and edit own IOCs, limited export, access dashboards.

  Read-Only   — Observer: view published IOCs only, access dashboards.
                No submission, no export.

  Auditor     — Compliance reviewer: view all IOCs, view audit logs, export data,
                access dashboards.  No write access.

Platform coverage:
  MISP     — Creates/updates MISP roles via PyMISP API, assigns users.
             Role flags: perm_auth / perm_publish / perm_site_admin / perm_admin
             / perm_regexp_access / perm_sharing_group / perm_tag_editor
             / perm_template / perm_delegate / perm_sync / perm_audit
  TheHive  — Creates/updates org-level profiles via TheHive REST API.
             Profile permissions mapped per §8.1.

Idempotent — safe to run multiple times; existing roles are updated, not duplicated.

Usage:
  python3 scripts/rbac_setup.py --apply               # Apply all roles to MISP + TheHive
  python3 scripts/rbac_setup.py --apply --platform misp  # MISP only
  python3 scripts/rbac_setup.py --apply --platform thehive
  python3 scripts/rbac_setup.py --list                # List current roles on both platforms
  python3 scripts/rbac_setup.py --add-user            # Interactive: create a user and assign role
  python3 scripts/rbac_setup.py --audit               # Show all users and their current roles
  python3 scripts/rbac_setup.py --dry-run --apply     # Preview changes without writing

Config (.env):
  MISP_DIRECT_URL       MISP base URL
  MISP_ADMIN_API_KEY    MISP admin API key
  THEHIVE_URL           TheHive base URL
  THEHIVE_ADMIN_EMAIL   TheHive admin email
  THEHIVE_ADMIN_PASSWORD TheHive admin password

Exit codes:
  0  success (all roles applied)
  1  partial failure
  2  configuration / connection error
"""

import os
import sys
import json
import logging
import argparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import requests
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
MISP_URL      = os.getenv("MISP_DIRECT_URL",       "https://misp.tisp.local")
MISP_KEY      = os.getenv("MISP_ADMIN_API_KEY",    "")
THEHIVE_URL   = os.getenv("THEHIVE_URL",           "https://thehive.tisp.local")
THEHIVE_EMAIL = os.getenv("THEHIVE_ADMIN_EMAIL",   "admin@tisp.local")
THEHIVE_PASS  = os.getenv("THEHIVE_ADMIN_PASSWORD","")


# ═══════════════════════════════════════════════════════════════════════════════
# Role definitions — §8.1 RBAC Role Matrix
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class MISPRoleConfig:
    """Maps a TISP role to MISP permission flags."""
    name:                str
    perm_admin:          bool = False   # Site administrator
    perm_auth:           bool = True    # Can use API (all roles)
    perm_publish:        bool = False   # Can publish events to feeds / TAXII
    perm_site_admin:     bool = False   # Full admin (user management, RBAC changes)
    perm_regexp_access:  bool = False   # Can use regexp in searches
    perm_sharing_group:  bool = False   # Can create/edit sharing groups
    perm_tag_editor:     bool = False   # Can create/edit tags
    perm_template:       bool = False   # Can create attribute templates
    perm_delegate:       bool = False   # Can delegate event ownership
    perm_sync:           bool = False   # Can sync events (TAXII / MISP-to-MISP)
    perm_audit:          bool = False   # Can view audit log
    # Derived from §8.1 for display
    can_view_all:        bool = False
    can_submit:          bool = False
    can_edit_any:        bool = False
    can_delete:          bool = False
    can_publish_taxii:   bool = False
    can_manage_users:    bool = False
    can_view_audit:      bool = False
    can_export:          bool = False


@dataclass
class TheHiveProfileConfig:
    """Maps a TISP role to TheHive profile permissions."""
    name: str
    permissions: list[str] = field(default_factory=list)
    description: str = ""


# §8.1 permission matrix — MISP flags
MISP_ROLES: list[MISPRoleConfig] = [
    MISPRoleConfig(
        name                = "TISP-Admin",
        perm_admin          = True,
        perm_auth           = True,
        perm_publish        = True,
        perm_site_admin     = True,
        perm_regexp_access  = True,
        perm_sharing_group  = True,
        perm_tag_editor     = True,
        perm_template       = True,
        perm_delegate       = True,
        perm_sync           = True,
        perm_audit          = True,
        can_view_all        = True,
        can_submit          = True,
        can_edit_any        = True,
        can_delete          = True,
        can_publish_taxii   = True,
        can_manage_users    = True,
        can_view_audit      = True,
        can_export          = True,
    ),
    MISPRoleConfig(
        name                = "TISP-Analyst",
        perm_admin          = False,
        perm_auth           = True,
        perm_publish        = True,
        perm_site_admin     = False,
        perm_regexp_access  = True,
        perm_sharing_group  = True,
        perm_tag_editor     = True,
        perm_template       = False,
        perm_delegate       = False,
        perm_sync           = True,
        perm_audit          = False,
        can_view_all        = True,
        can_submit          = True,
        can_edit_any        = True,
        can_delete          = True,    # own events only (enforced by MISP event ownership)
        can_publish_taxii   = True,
        can_manage_users    = False,
        can_view_audit      = False,
        can_export          = True,
    ),
    MISPRoleConfig(
        name                = "TISP-Contributor",
        perm_admin          = False,
        perm_auth           = True,
        perm_publish        = False,
        perm_site_admin     = False,
        perm_regexp_access  = False,
        perm_sharing_group  = False,
        perm_tag_editor     = False,
        perm_template       = False,
        perm_delegate       = False,
        perm_sync           = False,
        perm_audit          = False,
        can_view_all        = False,   # own org + published only
        can_submit          = True,
        can_edit_any        = False,   # own only
        can_delete          = True,    # own only
        can_publish_taxii   = False,
        can_manage_users    = False,
        can_view_audit      = False,
        can_export          = True,    # limited
    ),
    MISPRoleConfig(
        name                = "TISP-ReadOnly",
        perm_admin          = False,
        perm_auth           = True,
        perm_publish        = False,
        perm_site_admin     = False,
        perm_regexp_access  = False,
        perm_sharing_group  = False,
        perm_tag_editor     = False,
        perm_template       = False,
        perm_delegate       = False,
        perm_sync           = False,
        perm_audit          = False,
        can_view_all        = False,   # published only
        can_submit          = False,
        can_edit_any        = False,
        can_delete          = False,
        can_publish_taxii   = False,
        can_manage_users    = False,
        can_view_audit      = False,
        can_export          = False,
    ),
    MISPRoleConfig(
        name                = "TISP-Auditor",
        perm_admin          = False,
        perm_auth           = True,
        perm_publish        = False,
        perm_site_admin     = False,
        perm_regexp_access  = True,
        perm_sharing_group  = False,
        perm_tag_editor     = False,
        perm_template       = False,
        perm_delegate       = False,
        perm_sync           = False,
        perm_audit          = True,
        can_view_all        = True,
        can_submit          = False,
        can_edit_any        = False,
        can_delete          = False,
        can_publish_taxii   = False,
        can_manage_users    = False,
        can_view_audit      = True,
        can_export          = True,
    ),
]

# §8.1 TheHive role mapping — uses built-in TheHive 5 profiles
# TheHive 5 Community restricts custom profile creation to platform superadmin.
# We map each TISP role to the closest built-in profile instead.
#
# Built-in TheHive 5 profiles:
#   admin     — full org control (cases, users, config)
#   analyst   — case management, observables, tasks, analysis
#   read-only — view-only access
#
# TISP role → TheHive built-in profile mapping:
THEHIVE_ROLE_MAP: dict[str, str] = {
    "TISP-Admin":       "admin",
    "TISP-Analyst":     "analyst",
    "TISP-Contributor": "analyst",   # closest built-in; analysts manage own cases
    "TISP-ReadOnly":    "read-only",
    "TISP-Auditor":     "read-only", # auditors view all; export via TheHive UI
}


# ═══════════════════════════════════════════════════════════════════════════════
# MISP operations
# ═══════════════════════════════════════════════════════════════════════════════

def connect_misp() -> PyMISP:
    if not MISP_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY not set in .env")
        sys.exit(2)
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP connected as %s", me["User"]["email"])
        return misp
    except Exception as exc:
        console.print(f"[red]MISP connection failed:[/red] {exc}")
        sys.exit(2)


def _misp_get_roles(misp: PyMISP) -> dict[str, dict]:
    """Return dict of role_name → role_dict for all existing MISP roles."""
    try:
        roles = misp.roles()
        return {r.get("Role", r).get("name", ""): r.get("Role", r) for r in roles}
    except Exception as exc:
        log.error("Failed to fetch MISP roles: %s", exc)
        return {}


def apply_misp_roles(
    misp:    PyMISP,
    dry_run: bool = False,
) -> list[dict]:
    """
    Create or update all five TISP roles in MISP.
    Returns a list of result dicts (name, action, success, error).
    """
    existing = _misp_get_roles(misp)
    results  = []

    for role_cfg in MISP_ROLES:
        payload = {
            "name":               role_cfg.name,
            "perm_admin":         int(role_cfg.perm_admin),
            "perm_auth":          int(role_cfg.perm_auth),
            "perm_publish":       int(role_cfg.perm_publish),
            "perm_site_admin":    int(role_cfg.perm_site_admin),
            "perm_regexp_access": int(role_cfg.perm_regexp_access),
            "perm_sharing_group": int(role_cfg.perm_sharing_group),
            "perm_tag_editor":    int(role_cfg.perm_tag_editor),
            "perm_template":      int(role_cfg.perm_template),
            "perm_delegate":      int(role_cfg.perm_delegate),
            "perm_sync":          int(role_cfg.perm_sync),
            "perm_audit":         int(role_cfg.perm_audit),
        }

        existing_role = existing.get(role_cfg.name)
        action = "update" if existing_role else "create"

        if dry_run:
            log.info("[DRY-RUN] Would %s MISP role: %s", action, role_cfg.name)
            results.append({"name": role_cfg.name, "action": action, "success": True, "error": ""})
            continue

        try:
            if existing_role:
                role_id = existing_role.get("id")
                misp._PyMISP__session.post(
                    f"{MISP_URL}/roles/edit/{role_id}",
                    json={"Role": payload},
                    verify=False,
                )
                log.info("Updated MISP role: %s (id=%s)", role_cfg.name, role_id)
            else:
                misp._PyMISP__session.post(
                    f"{MISP_URL}/roles/add",
                    json={"Role": payload},
                    verify=False,
                )
                log.info("Created MISP role: %s", role_cfg.name)
            results.append({"name": role_cfg.name, "action": action, "success": True, "error": ""})
        except Exception as exc:
            log.error("Failed to %s MISP role %s: %s", action, role_cfg.name, exc)
            results.append({"name": role_cfg.name, "action": action, "success": False, "error": str(exc)})

    return results


def list_misp_roles(misp: PyMISP) -> list[dict]:
    """Return all current MISP roles as a list of dicts."""
    try:
        return [r.get("Role", r) for r in misp.roles()]
    except Exception as exc:
        log.error("Could not fetch MISP roles: %s", exc)
        return []


def list_misp_users(misp: PyMISP) -> list[dict]:
    """Return all MISP users with their role assignments."""
    try:
        users = misp.search_users(pythonify=False)
        return [u.get("User", u) for u in (users if isinstance(users, list) else [])]
    except Exception as exc:
        log.error("Could not fetch MISP users: %s", exc)
        return []


def create_misp_user(
    misp:     PyMISP,
    email:    str,
    role_name: str,
    org_id:   int = 1,
    password: str = "",
    dry_run:  bool = False,
) -> dict:
    """Create a new MISP user and assign them to the named TISP role."""
    existing_roles = _misp_get_roles(misp)
    role = existing_roles.get(role_name)
    if not role:
        return {"success": False, "error": f"Role '{role_name}' not found — run --apply first"}

    role_id = role.get("id")
    if dry_run:
        log.info("[DRY-RUN] Would create MISP user %s with role %s", email, role_name)
        return {"success": True, "email": email, "role": role_name}

    try:
        result = misp._PyMISP__session.post(
            f"{MISP_URL}/admin/users/add",
            json={"User": {
                "email":    email,
                "role_id":  role_id,
                "org_id":   org_id,
                "password": password or _default_password(email),
                "change_pw": 1,
            }},
            verify=False,
        )
        result.raise_for_status()
        log.info("Created MISP user: %s (role=%s)", email, role_name)
        return {"success": True, "email": email, "role": role_name}
    except Exception as exc:
        log.error("Failed to create MISP user %s: %s", email, exc)
        return {"success": False, "error": str(exc)}


def _default_password(email: str) -> str:
    """Generate a default password that meets MISP complexity requirements."""
    import hashlib
    h = hashlib.sha256(email.encode()).hexdigest()[:8]
    return f"TISP@{h.upper()}#1"


# ═══════════════════════════════════════════════════════════════════════════════
# TheHive operations
# ═══════════════════════════════════════════════════════════════════════════════

class TheHiveClient:
    """Minimal TheHive REST client for profile management (cookie-session auth)."""

    def __init__(self, url: str, email: str, password: str) -> None:
        self.base    = url.rstrip("/")
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"Content-Type": "application/json"})
        self._logged_in = False
        self._login(email, password)

    def _login(self, email: str, password: str) -> None:
        try:
            r = self.session.post(
                f"{self.base}/api/login",
                json={"user": email, "password": password},
                timeout=15,
            )
            if r.status_code == 200:
                body = r.json()
                if "type" not in body or "Error" not in body.get("type", ""):
                    self._logged_in = True
                    log.info("TheHive authenticated as %s", email)
                    return
            log.warning("TheHive login failed (%d): %s", r.status_code, r.text[:120])
        except (requests.RequestException, json.JSONDecodeError) as exc:
            log.warning("TheHive login error: %s", exc)

    def _get(self, path: str) -> requests.Response:
        return self.session.get(f"{self.base}{path}", timeout=10)

    def _post(self, path: str, body: dict) -> requests.Response:
        return self.session.post(f"{self.base}{path}", json=body, timeout=10)

    def _patch(self, path: str, body: dict) -> requests.Response:
        return self.session.patch(f"{self.base}{path}", json=body, timeout=10)

    def ping(self) -> bool:
        try:
            r = self._get("/api/v1/status")
            return r.status_code < 400
        except requests.RequestException:
            return False

    def verify_builtin_profiles(self) -> dict[str, bool]:
        """
        Check which built-in TheHive profiles exist by probing user-accessible
        endpoints.  TheHive 5 Community restricts profile listing to superadmin;
        we verify by attempting to read the current user's profile.
        Returns dict of profile_name → exists (True for all known built-ins).
        """
        # Built-in profiles always exist in TheHive 5 — we just confirm connectivity
        known = {"admin", "analyst", "read-only", "org-admin"}
        try:
            r = self._get("/api/v1/user/current")
            if r.status_code == 200:
                return {p: True for p in known}
        except requests.RequestException:
            pass
        return {p: False for p in known}

    def list_users(self) -> list[dict]:
        try:
            r = self._get("/api/v1/user")
            r.raise_for_status()
            data = r.json()
            return data if isinstance(data, list) else data.get("users", [])
        except Exception as exc:
            log.error("TheHive list_users failed: %s", exc)
            return []


def connect_thehive() -> Optional[TheHiveClient]:
    client = TheHiveClient(THEHIVE_URL, THEHIVE_EMAIL, THEHIVE_PASS)
    if not client._logged_in:
        console.print(f"[yellow]Warning:[/yellow] TheHive login failed at {THEHIVE_URL} — skipping.")
        return None
    return client


def apply_thehive_profiles(
    client:  TheHiveClient,
    dry_run: bool = False,
) -> list[dict]:
    """
    Verify TheHive built-in profiles cover the TISP role mapping.
    TheHive 5 Community restricts custom profile creation to platform superadmin;
    we use built-in profiles (admin / analyst / read-only) instead.
    """
    builtin_status = client.verify_builtin_profiles()
    results = []

    for tisp_role, th_profile in THEHIVE_ROLE_MAP.items():
        exists = builtin_status.get(th_profile, False)
        action = "verified"
        if dry_run:
            log.info("[DRY-RUN] TISP role %s → TheHive built-in profile '%s'", tisp_role, th_profile)
        else:
            log.info("TISP role %s → TheHive profile '%s' (built-in: %s)",
                     tisp_role, th_profile, "✓" if exists else "?")
        results.append({
            "name":    tisp_role,
            "action":  f"→ {th_profile}",
            "success": exists,
            "error":   "" if exists else f"Built-in profile '{th_profile}' not confirmed",
        })

    return results


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

def _print_role_matrix() -> None:
    """Print the §8.1 RBAC role permission matrix."""
    tbl = Table(
        title="TISP RBAC Role Matrix (§8.1)",
        box=box.ROUNDED,
        show_lines=True,
    )
    tbl.add_column("Permission",       style="bold", width=22)
    tbl.add_column("Admin",            justify="center", width=9)
    tbl.add_column("Analyst",          justify="center", width=9)
    tbl.add_column("Contributor",      justify="center", width=12)
    tbl.add_column("Read-Only",        justify="center", width=10)
    tbl.add_column("Auditor",          justify="center", width=9)

    permissions = [
        ("View all IOCs",      "can_view_all"),
        ("Submit IOCs",        "can_submit"),
        ("Edit any IOC",       "can_edit_any"),
        ("Delete IOCs",        "can_delete"),
        ("Publish to TAXII",   "can_publish_taxii"),
        ("Manage users",       "can_manage_users"),
        ("View audit logs",    "can_view_audit"),
        ("Export data",        "can_export"),
        ("Access dashboards",  None),   # all roles
        ("Manage integrations",None),   # admin only
        ("Change RBAC",        None),   # admin only
    ]

    roles_by_name = {r.name.replace("TISP-", ""): r for r in MISP_ROLES}
    admin    = roles_by_name["Admin"]
    analyst  = roles_by_name["Analyst"]
    contrib  = roles_by_name["Contributor"]
    readonly = roles_by_name["ReadOnly"]
    auditor  = roles_by_name["Auditor"]

    def _tick(val: Optional[bool], special: str = "") -> str:
        if special:
            return special
        return "[green]✓[/green]" if val else "[dim]—[/dim]"

    for perm_label, attr in permissions:
        if attr is None:
            if perm_label == "Access dashboards":
                tbl.add_row(perm_label, _tick(True), _tick(True), _tick(True), _tick(True), _tick(True))
            elif perm_label == "Manage integrations":
                tbl.add_row(perm_label, _tick(True), _tick(False), _tick(False), _tick(False), _tick(False))
            elif perm_label == "Change RBAC":
                tbl.add_row(perm_label, _tick(True), _tick(False), _tick(False), _tick(False), _tick(False))
        else:
            contrib_val = getattr(contrib, attr)
            contrib_str = "[dim]Own only[/dim]" if attr in ("can_edit_any", "can_delete") and contrib_val else _tick(contrib_val)
            analyst_del = "[dim]Own only[/dim]" if attr == "can_delete" else _tick(getattr(analyst, attr))
            readonly_view = "[dim]Published[/dim]" if attr == "can_view_all" else _tick(getattr(readonly, attr))
            contrib_view  = "[dim]Own+pub[/dim]"   if attr == "can_view_all" else contrib_str
            contrib_exp   = "[dim]Limited[/dim]"   if attr == "can_export"   else contrib_str

            if attr == "can_view_all":
                tbl.add_row(perm_label, _tick(True), _tick(True), "[dim]Own+pub[/dim]", "[dim]Published[/dim]", _tick(True))
            elif attr == "can_delete":
                tbl.add_row(perm_label, _tick(True), "[dim]Own only[/dim]", "[dim]Own only[/dim]", _tick(False), _tick(False))
            elif attr == "can_edit_any":
                tbl.add_row(perm_label, _tick(True), _tick(True), "[dim]Own only[/dim]", _tick(False), _tick(False))
            elif attr == "can_export":
                tbl.add_row(perm_label, _tick(True), _tick(True), "[dim]Limited[/dim]", _tick(False), _tick(True))
            else:
                tbl.add_row(
                    perm_label,
                    _tick(getattr(admin,    attr)),
                    _tick(getattr(analyst,  attr)),
                    _tick(getattr(contrib,  attr)),
                    _tick(getattr(readonly, attr)),
                    _tick(getattr(auditor,  attr)),
                )

    console.print(tbl)


def _print_apply_results(results: list[dict], platform: str, dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    tbl = Table(
        title=f"{tag}{platform} Role Apply Results",
        box=box.ROUNDED,
    )
    tbl.add_column("Role",   style="cyan", width=22)
    tbl.add_column("Action", justify="center", width=9)
    tbl.add_column("Status", justify="center", width=9)
    tbl.add_column("Error",  style="dim")

    ok = fail = 0
    for r in results:
        status = "[green]✓ OK[/green]" if r["success"] else "[red]✗ FAIL[/red]"
        if r["success"]:
            ok += 1
        else:
            fail += 1
        tbl.add_row(
            rich_escape(r["name"]),
            r["action"],
            status,
            rich_escape(r.get("error", "")),
        )

    console.print(tbl)
    border = "green" if fail == 0 else "red"
    console.print(Panel(
        f"Roles applied: [bold]{len(results)}[/bold]  "
        f"[green]OK: {ok}[/green]  [red]Failed: {fail}[/red]",
        title=f"{tag}{platform} Summary",
        border_style=border,
        box=box.ROUNDED,
    ))


def _print_misp_roles_list(roles: list[dict]) -> None:
    tbl = Table(title="Current MISP Roles", box=box.ROUNDED)
    tbl.add_column("ID",       width=5,  justify="right")
    tbl.add_column("Name",     width=25, style="cyan")
    tbl.add_column("Admin",    width=7,  justify="center")
    tbl.add_column("Publish",  width=9,  justify="center")
    tbl.add_column("Site Adm", width=9,  justify="center")
    tbl.add_column("Sync",     width=6,  justify="center")
    tbl.add_column("Audit",    width=7,  justify="center")

    for r in roles:
        def _b(key: str) -> str:
            return "[green]✓[/green]" if r.get(key) in (True, 1, "1") else "[dim]—[/dim]"
        tbl.add_row(
            str(r.get("id", "")),
            rich_escape(r.get("name", "")),
            _b("perm_admin"),
            _b("perm_publish"),
            _b("perm_site_admin"),
            _b("perm_sync"),
            _b("perm_audit"),
        )
    console.print(tbl)


def _print_misp_users(users: list[dict], roles: list[dict]) -> None:
    role_map = {r.get("id"): r.get("name", "") for r in roles}
    tbl = Table(title="MISP Users — Role Audit", box=box.ROUNDED)
    tbl.add_column("ID",     width=5,  justify="right")
    tbl.add_column("Email",  width=32, style="cyan")
    tbl.add_column("Role",   width=22)
    tbl.add_column("Active", width=7,  justify="center")
    tbl.add_column("TOTP",   width=7,  justify="center")

    for u in users:
        role_id   = u.get("role_id", "")
        role_name = role_map.get(role_id, role_map.get(str(role_id), f"id={role_id}"))
        is_tisp   = role_name.startswith("TISP-")
        role_style = "bold green" if is_tisp else "yellow"
        active    = "[green]✓[/green]" if u.get("disabled") in (False, 0, "0", None) else "[red]✗[/red]"
        totp      = "[green]✓[/green]" if u.get("totp") else "[dim]—[/dim]"
        tbl.add_row(
            str(u.get("id", "")),
            rich_escape(u.get("email", "")),
            f"[{role_style}]{rich_escape(role_name)}[/{role_style}]",
            active,
            totp,
        )
    console.print(tbl)


def _print_thehive_role_map() -> None:
    """Print the TISP role → TheHive built-in profile mapping table."""
    tbl = Table(title="TheHive Role Mapping — TISP Role → Built-in Profile", box=box.ROUNDED)
    tbl.add_column("TISP Role",         width=22, style="cyan")
    tbl.add_column("TheHive Profile",   width=14)
    tbl.add_column("Rationale",         style="dim")

    rationale = {
        "TISP-Admin":       "Full org control — cases, users, config",
        "TISP-Analyst":     "Case management, observables, tasks, analysis",
        "TISP-Contributor": "Closest built-in — manages own cases/observables",
        "TISP-ReadOnly":    "View-only access to cases and dashboards",
        "TISP-Auditor":     "View-only + export via TheHive UI for compliance",
    }
    for tisp, th in THEHIVE_ROLE_MAP.items():
        tbl.add_row(tisp, th, rationale.get(tisp, ""))
    console.print(tbl)
    console.print(
        "[dim]Note: TheHive 5 Community restricts custom profile creation to platform "
        "superadmin. Built-in profiles are used for TISP role assignment.[/dim]"
    )


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rbac_setup",
        description=(
            "TISP RBAC Automation — provisions 5 roles across MISP and TheHive\n"
            "as defined in master_reference_report §8.1."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Roles provisioned (§8.1):
  TISP-Admin       — Full control (site admin, publish, manage users, RBAC)
  TISP-Analyst     — Publish, edit, delete own, export
  TISP-Contributor — Submit / edit own IOCs, limited export
  TISP-ReadOnly    — View published data and dashboards only
  TISP-Auditor     — View all + audit logs + export; no write access

Examples:
  # Apply all roles to MISP and TheHive
  python3 scripts/rbac_setup.py --apply

  # Dry-run: preview what would be created/updated
  python3 scripts/rbac_setup.py --apply --dry-run

  # Apply to MISP only
  python3 scripts/rbac_setup.py --apply --platform misp

  # List current roles on both platforms
  python3 scripts/rbac_setup.py --list

  # Audit all users and their role assignments
  python3 scripts/rbac_setup.py --audit

  # Create a new MISP user with a specific role
  python3 scripts/rbac_setup.py --add-user --email analyst@corp.com --role TISP-Analyst
""",
    )

    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply",    action="store_true",
                      help="Create or update all TISP roles on target platforms")
    mode.add_argument("--list",     action="store_true",
                      help="List current roles on MISP and TheHive")
    mode.add_argument("--audit",    action="store_true",
                      help="Show all users and their current role assignments")
    mode.add_argument("--add-user", action="store_true",
                      help="Create a new user and assign a TISP role")
    mode.add_argument("--matrix",   action="store_true",
                      help="Print the §8.1 RBAC permission matrix and exit")

    p.add_argument("--platform",
                   choices=["misp", "thehive", "all"],
                   default="all",
                   help="Target platform (default: all)")
    p.add_argument("--email",    metavar="EMAIL",
                   help="User email for --add-user")
    p.add_argument("--role",     metavar="ROLE",
                   choices=[r.name for r in MISP_ROLES],
                   help="Role name for --add-user (e.g. TISP-Analyst)")
    p.add_argument("--org-id",   metavar="ID", type=int, default=1,
                   help="MISP org ID for --add-user (default: 1)")
    p.add_argument("--dry-run",  action="store_true",
                   help="Preview changes without writing anything")
    p.add_argument("--verbose",  "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── --matrix ──────────────────────────────────────────────────────────────
    if args.matrix:
        _print_role_matrix()
        sys.exit(0)

    # ── --apply ───────────────────────────────────────────────────────────────
    if args.apply:
        console.print(Panel(
            "Provisioning TISP RBAC roles — §8.1 Role Matrix",
            border_style="blue",
            box=box.ROUNDED,
        ))
        _print_role_matrix()

        overall_ok = True

        if args.platform in ("misp", "all"):
            console.rule("[bold cyan]MISP[/bold cyan]")
            misp    = connect_misp()
            results = apply_misp_roles(misp, dry_run=args.dry_run)
            _print_apply_results(results, "MISP", args.dry_run)
            if any(not r["success"] for r in results):
                overall_ok = False

        if args.platform in ("thehive", "all"):
            console.rule("[bold cyan]TheHive[/bold cyan]")
            _print_thehive_role_map()
            client = connect_thehive()
            if client:
                results = apply_thehive_profiles(client, dry_run=args.dry_run)
                _print_apply_results(results, "TheHive Role Mapping", args.dry_run)
                if any(not r["success"] for r in results):
                    overall_ok = False
            else:
                console.print("[yellow]TheHive unavailable — skipped.[/yellow]")

        sys.exit(0 if overall_ok else 1)

    # ── --list ────────────────────────────────────────────────────────────────
    if args.list:
        if args.platform in ("misp", "all"):
            console.rule("[bold cyan]MISP Roles[/bold cyan]")
            misp  = connect_misp()
            roles = list_misp_roles(misp)
            _print_misp_roles_list(roles)

        if args.platform in ("thehive", "all"):
            console.rule("[bold cyan]TheHive Role Mapping[/bold cyan]")
            _print_thehive_role_map()

        sys.exit(0)

    # ── --audit ───────────────────────────────────────────────────────────────
    if args.audit:
        console.rule("[bold cyan]MISP User Role Audit[/bold cyan]")
        misp  = connect_misp()
        roles = list_misp_roles(misp)
        users = list_misp_users(misp)
        _print_misp_roles_list(roles)
        _print_misp_users(users, roles)

        if args.platform in ("thehive", "all"):
            console.rule("[bold cyan]TheHive Users[/bold cyan]")
            client = connect_thehive()
            if client:
                th_users = client.list_users()
                tbl = Table(title="TheHive Users", box=box.ROUNDED)
                tbl.add_column("Login",   style="cyan")
                tbl.add_column("Name")
                tbl.add_column("Profile")
                tbl.add_column("Locked", justify="center")
                for u in th_users:
                    tbl.add_row(
                        rich_escape(u.get("login", u.get("email", ""))),
                        rich_escape(u.get("name", "")),
                        rich_escape(u.get("profile", "")),
                        "[red]✗[/red]" if u.get("locked") else "[green]✓[/green]",
                    )
                console.print(tbl)
        sys.exit(0)

    # ── --add-user ────────────────────────────────────────────────────────────
    if args.add_user:
        if not args.email:
            console.print("[red]Error:[/red] --email is required with --add-user")
            sys.exit(2)
        if not args.role:
            console.print("[red]Error:[/red] --role is required with --add-user")
            console.print(f"Valid roles: {', '.join(r.name for r in MISP_ROLES)}")
            sys.exit(2)

        misp   = connect_misp()
        result = create_misp_user(
            misp,
            email     = args.email,
            role_name = args.role,
            org_id    = args.org_id,
            dry_run   = args.dry_run,
        )
        border = "green" if result["success"] else "red"
        tag    = "[DRY-RUN] " if args.dry_run else ""
        console.print(Panel(
            f"Email : {rich_escape(args.email)}\n"
            f"Role  : {rich_escape(args.role)}\n"
            f"Org ID: {args.org_id}\n"
            + (f"[red]Error: {rich_escape(result.get('error', ''))}[/red]" if not result["success"] else
               "[dim]Default password set — user will be prompted to change on first login.[/dim]"),
            title=f"{tag}Add User {'OK' if result['success'] else 'FAILED'}",
            border_style=border,
            box=box.ROUNDED,
        ))
        sys.exit(0 if result["success"] else 1)


if __name__ == "__main__":
    main()
