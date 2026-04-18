# LDAP / Active Directory Integration Guide
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §8 Authentication & Authorization; §1.4 Scope  
**Version:** 1.0  
**Last Updated:** 2026-04-17  
**Status:** Documented — implementation deferred to production deployment phase

---

## Overview

LDAP/AD integration allows TISP to authenticate users against an existing enterprise directory, eliminating separate TISP-local accounts. This guide covers configuration for both MISP and TheHive.

**Note:** Per §1.4, Active Directory / enterprise SSO integration is documented only. Local MISP API key + TheHive session auth is used for the current simulation deployment.

**Supported directories:**
- Microsoft Active Directory (via LDAPS)
- OpenLDAP
- FreeIPA
- Any RFC 4511-compliant LDAP directory

---

## 1. Prerequisites

| Requirement | Detail |
|---|---|
| LDAP server accessible | LDAPS port 636 reachable from Docker host |
| Service account | Read-only bind DN with user/group read permission |
| TLS certificate | LDAP server cert trusted by TISP host |
| Group structure | AD groups mapped to TISP roles (see §4) |

---

## 2. MISP — LDAP Authentication

### 2.1 Enable LDAP Plugin in MISP

Navigate to **Administration → Server Settings → Plugin → Authentication**:

| Setting | Value | Description |
|---|---|---|
| `Plugin.LdapAuth_enabled` | `true` | Enable LDAP auth plugin |
| `Plugin.LdapAuth_server` | `ldaps://ad.corp.example:636` | LDAP server URI |
| `Plugin.LdapAuth_starttls` | `false` | Use LDAPS (not STARTTLS) |
| `Plugin.LdapAuth_basedn` | `DC=corp,DC=example` | Base DN for user search |
| `Plugin.LdapAuth_username_attribute` | `sAMAccountName` | AD: use sAMAccountName; OpenLDAP: uid |
| `Plugin.LdapAuth_email_attribute` | `mail` | Attribute containing email |
| `Plugin.LdapAuth_fullname_attribute` | `displayName` | Attribute for display name |
| `Plugin.LdapAuth_default_role` | `3` | Default MISP role (3=User) |
| `Plugin.LdapAuth_filter` | `(objectClass=person)` | LDAP user filter |
| `Plugin.LdapAuth_bind_dn` | `CN=tisp-svc,OU=ServiceAccounts,DC=corp,DC=example` | Bind DN |
| `Plugin.LdapAuth_bind_password` | `${LDAP_BIND_PASSWORD}` | Service account password |
| `Plugin.LdapAuth_search_filter` | `(&(objectClass=person)(memberOf=CN=TISP-Users,OU=Groups,DC=corp,DC=example))` | Restrict to TISP group members |

### 2.2 LDAP Role Mapping for MISP

MISP does not natively map LDAP groups to roles. Use a post-login hook or schedule:

```python
#!/usr/bin/env python3
"""
Map AD group membership to MISP roles after LDAP login.
Run as a scheduled job or triggered by audit log events.
"""
import os, ldap3
from pymisp import PyMISP

LDAP_SERVER   = os.getenv("LDAP_SERVER", "ldaps://ad.corp.example:636")
LDAP_BIND_DN  = os.getenv("LDAP_BIND_DN")
LDAP_BIND_PW  = os.getenv("LDAP_BIND_PASSWORD")
LDAP_BASE_DN  = os.getenv("LDAP_BASE_DN", "DC=corp,DC=example")

# AD Group DN → MISP role ID
GROUP_ROLE_MAP = {
    "CN=TISP-Admins,OU=Groups,DC=corp,DC=example":       1,   # Admin
    "CN=TISP-Analysts,OU=Groups,DC=corp,DC=example":     2,   # Analyst (User+Publish)
    "CN=TISP-Contributors,OU=Groups,DC=corp,DC=example": 3,   # User
    "CN=TISP-ReadOnly,OU=Groups,DC=corp,DC=example":     6,   # Read-only
    "CN=TISP-Auditors,OU=Groups,DC=corp,DC=example":     6,   # Read-only + audit
}

def sync_roles():
    server = ldap3.Server(LDAP_SERVER, use_ssl=True, get_info=ldap3.ALL)
    conn   = ldap3.Connection(server, LDAP_BIND_DN, LDAP_BIND_PW, auto_bind=True)
    misp   = PyMISP(os.getenv("MISP_URL"), os.getenv("MISP_KEY"), False)

    for group_dn, role_id in GROUP_ROLE_MAP.items():
        conn.search(
            search_base=group_dn,
            search_filter="(objectClass=group)",
            attributes=["member"]
        )
        for entry in conn.entries:
            for member_dn in entry.member.values:
                # Get user email from member DN
                conn.search(member_dn, "(objectClass=person)", attributes=["mail"])
                if conn.entries:
                    email = str(conn.entries[0].mail)
                    # Update MISP role for this user
                    users = misp.admin_get_users()
                    for u in users:
                        if u.get("User", {}).get("email") == email:
                            user_id = u["User"]["id"]
                            misp.update_user({"role_id": role_id}, user_id)
                            print(f"Synced {email} → role {role_id}")

if __name__ == "__main__":
    sync_roles()
```

### 2.3 Test LDAP Connection

```bash
# Test LDAP bind and search
python3 -c "
import ldap3, os
server = ldap3.Server('ldaps://ad.corp.example:636', use_ssl=True)
conn = ldap3.Connection(server, os.getenv('LDAP_BIND_DN'), os.getenv('LDAP_BIND_PASSWORD'), auto_bind=True)
conn.search('DC=corp,DC=example', '(sAMAccountName=testuser)', attributes=['mail','displayName','memberOf'])
print(conn.entries)
"
```

---

## 3. TheHive — LDAP Authentication

### 3.1 TheHive LDAP Configuration (`configs/thehive/application.conf`)

```hocon
auth {
  providers = [
    {name = session}
    {name = basic, realm = thehive}
    {
      name = ldap
      serverName = "ad.corp.example"
      useSSL = true
      port = 636
      bindDN = "CN=tisp-svc,OU=ServiceAccounts,DC=corp,DC=example"
      bindPW = ${?LDAP_BIND_PASSWORD}
      baseDN = "DC=corp,DC=example"
      filter = "(&(objectClass=person)(sAMAccountName={0}))"
      # Attribute containing the user's login name
      loginAttribute = "sAMAccountName"
      # Attribute containing the user's email
      emailAttribute = "mail"
      # Attribute containing the user's display name
      nameAttribute = "displayName"
    }
  ]
}
```

Restart TheHive:
```bash
docker-compose restart thehive
```

### 3.2 TheHive Group-to-Profile Mapping

TheHive reads user profile from the LDAP `memberOf` attribute. Configure in `application.conf`:

```hocon
auth {
  providers = [
    {
      name = ldap
      # ... (as above)
      groupsQuery = {
        baseDN = "OU=Groups,DC=corp,DC=example"
        filter = "(&(objectClass=group)(member={0}))"
        attribute = "cn"
      }
      # Map AD group names to TheHive profiles
      groups = {
        "TISP-Admins":       "admin"
        "TISP-Analysts":     "analyst"
        "TISP-Contributors": "analyst"
        "TISP-ReadOnly":     "read-only"
        "TISP-Auditors":     "read-only"
      }
      defaultProfile = "read-only"
    }
  ]
}
```

---

## 4. Active Directory Group Structure

Create the following AD security groups and populate with TISP users:

| AD Group Name | DN | Maps To |
|---|---|---|
| TISP-Admins | `CN=TISP-Admins,OU=Groups,DC=corp,DC=example` | TISP-Admin |
| TISP-Analysts | `CN=TISP-Analysts,OU=Groups,DC=corp,DC=example` | TISP-Analyst |
| TISP-Contributors | `CN=TISP-Contributors,OU=Groups,DC=corp,DC=example` | TISP-Contributor |
| TISP-ReadOnly | `CN=TISP-ReadOnly,OU=Groups,DC=corp,DC=example` | TISP-ReadOnly |
| TISP-Auditors | `CN=TISP-Auditors,OU=Groups,DC=corp,DC=example` | TISP-Auditor |
| TISP-Users | `CN=TISP-Users,OU=Groups,DC=corp,DC=example` | All TISP members (used as filter) |

**PowerShell to create groups (run on AD DC):**
```powershell
$groups = @("TISP-Admins","TISP-Analysts","TISP-Contributors","TISP-ReadOnly","TISP-Auditors","TISP-Users")
foreach ($g in $groups) {
    New-ADGroup -Name $g -GroupScope Global -GroupCategory Security `
        -Path "OU=Groups,DC=corp,DC=example" `
        -Description "TISP Platform role group"
}
```

---

## 5. Environment Variables Required

Add to `.env`:
```bash
# LDAP Integration
LDAP_SERVER=ldaps://ad.corp.example:636
LDAP_BIND_DN=CN=tisp-svc,OU=ServiceAccounts,DC=corp,DC=example
LDAP_BIND_PASSWORD=<service-account-password>
LDAP_BASE_DN=DC=corp,DC=example
LDAP_USER_FILTER=(&(objectClass=person)(memberOf=CN=TISP-Users,OU=Groups,DC=corp,DC=example))
LDAP_USERNAME_ATTR=sAMAccountName
LDAP_EMAIL_ATTR=mail
LDAP_NAME_ATTR=displayName
```

---

## 6. Service Account Hardening

The LDAP service account (`tisp-svc`) must be:
- **Read-only** — no write permissions to AD
- **Account cannot be delegated** — set in AD user properties
- **Password never expires** — or rotated via vault with automated update
- **Restricted to TISP hosts** — via AD fine-grained password policy or firewall rules
- **Audited** — bind events logged in AD audit log and TISP audit trail

---

## 7. Troubleshooting

| Issue | Cause | Resolution |
|---|---|---|
| LDAP bind fails | Wrong DN or password | Test with `ldapsearch -H ldaps://server -D "bind_dn" -W` |
| Users not found | Wrong `baseDN` or filter | Check search scope; verify user is in TISP-Users group |
| SSL certificate error | CA not trusted | Add LDAP CA cert to Docker host trust store |
| Role not assigned | Group mapping missing | Verify group DN matches exactly; check `memberOf` attribute |
| Login loop | Duplicate email in MISP | Check for existing local accounts with same email |

---

*LDAP Integration Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Status: Documented — activate for production deployment*
