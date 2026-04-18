# RBAC Policy
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Document Type:** Governance — Role-Based Access Control Policy  
**Section Reference:** §8.1 of Master Reference Report  
**Version:** 1.0  
**Last Updated:** 2026-04-17  
**Owner:** TISP Platform Administrator

---

## 1. Purpose

This policy defines the Role-Based Access Control (RBAC) framework for the TISP platform. It establishes the five platform roles, their permissions, and the operational rules governing role assignment, review, and revocation.

RBAC ensures:
- The principle of least privilege is enforced
- Users can only perform actions appropriate to their function
- Sensitive operations require appropriate role elevation
- All role changes are audited

---

## 2. RBAC Framework

TISP implements RBAC across two platforms — **MISP** and **TheHive** — with a unified logical role model:

| TISP Role | MISP Role Name | TheHive Profile | Description |
|---|---|---|---|
| TISP-Admin | TISP-Admin | admin | Full platform control; user management; configuration |
| TISP-Analyst | TISP-Analyst | analyst | Threat analysis; case management; IOC review |
| TISP-Contributor | TISP-Contributor | analyst | IOC submission; event creation; no admin access |
| TISP-ReadOnly | TISP-ReadOnly | read-only | Read-only access to published data; no submission |
| TISP-Auditor | TISP-Auditor | read-only | Read-only + audit log access; compliance monitoring |

---

## 3. Role Definitions and Permissions

### 3.1 TISP-Admin

**Purpose:** Platform operations, security administration, governance enforcement

**Assigned to:** Platform administrators only (maximum 2 individuals)

| Permission | Granted |
|---|---|
| Create/modify/delete user accounts | ✅ |
| Assign and change user roles | ✅ |
| Create/modify/delete MISP events and attributes | ✅ |
| Publish events to TAXII feed | ✅ |
| Manage sharing groups | ✅ |
| Edit MISP site configuration | ✅ |
| Access and export audit logs | ✅ |
| Manage trust scores (all operations) | ✅ |
| Onboard/offboard member organizations | ✅ |
| Suspend organizations | ✅ |
| Run encryption and key management tools | ✅ |
| Access TheHive admin panel | ✅ |
| Manage TheHive organizations and users | ✅ |
| View all cases and observables in TheHive | ✅ |

**MISP Permissions:**  
`perm_admin` `perm_auth` `perm_publish` `perm_site_admin` `perm_regexp_access` `perm_sharing_group` `perm_tag_editor` `perm_template` `perm_delegate` `perm_sync` `perm_audit`

---

### 3.2 TISP-Analyst

**Purpose:** Active threat analysis, IOC review, incident investigation

**Assigned to:** Trained security analysts within member organizations

| Permission | Granted |
|---|---|
| Create and modify MISP events | ✅ |
| Submit IOCs and attributes | ✅ |
| Publish events (after trust gate passes) | ✅ |
| View all TLP:GREEN and below events | ✅ |
| Access AMBER events in approved sharing groups | ✅ |
| Create and manage TheHive cases | ✅ |
| Assign observables to cases | ✅ |
| Run Cortex analyzers on observables | ✅ |
| Review and approve MEDIUM-band org submissions | ✅ |
| Flag IOCs as false positive | ✅ |
| Export data (≤ 500 records without approval) | ✅ |
| Access audit logs (own actions only) | ✅ |
| Create/edit/delete user accounts | ❌ |
| Site administration | ❌ |
| Manage trust scores | ❌ |

**MISP Permissions:**  
`perm_auth` `perm_publish` `perm_tag_editor` `perm_sharing_group`

---

### 3.3 TISP-Contributor

**Purpose:** IOC and threat data submission from member organizations

**Assigned to:** Designated submitters within member organizations

| Permission | Granted |
|---|---|
| Create MISP events within own organization | ✅ |
| Submit IOCs and attributes | ✅ |
| View own organization's events | ✅ |
| View TLP:GREEN and below shared events | ✅ |
| Create TheHive cases | ✅ |
| Add observables to own cases | ✅ |
| Publish events | ❌ (requires Analyst approval for MEDIUM band) |
| Access other organizations' events beyond TLP:GREEN | ❌ |
| Run Cortex analyzers | ❌ |
| Bulk export | ❌ |
| Access audit logs | ❌ |

**MISP Permissions:**  
`perm_auth` `perm_tag_editor`

---

### 3.4 TISP-ReadOnly

**Purpose:** Passive intelligence consumption; stakeholders who need visibility without submission rights

**Assigned to:** Management, threat intel consumers, partner observers

| Permission | Granted |
|---|---|
| View all TLP:GREEN and below published events | ✅ |
| Search and filter MISP events | ✅ |
| View TheHive cases (read-only) | ✅ |
| Download STIX bundles via TAXII (authenticated) | ✅ |
| Create MISP events | ❌ |
| Submit IOCs | ❌ |
| Publish events | ❌ |
| Create or modify TheHive cases | ❌ |
| Export data | ❌ |
| Access audit logs | ❌ |

**MISP Permissions:**  
`perm_auth`

---

### 3.5 TISP-Auditor

**Purpose:** Compliance monitoring, audit trail review, regulatory reporting

**Assigned to:** Internal auditors, compliance officers, Data Protection Officer (DPO)

| Permission | Granted |
|---|---|
| View all published events (read-only) | ✅ |
| Access complete audit trail (all categories) | ✅ |
| Export audit reports | ✅ |
| Run `audit_logger.py --query / --stats / --tail` | ✅ |
| View trust score history | ✅ |
| View RBAC assignments | ✅ |
| Generate compliance reports | ✅ |
| Create or modify any platform data | ❌ |
| Modify trust scores | ❌ |
| Modify user roles | ❌ |

**MISP Permissions:**  
`perm_auth` `perm_audit`

---

## 4. Role Assignment Rules

### 4.1 Onboarding

New users are provisioned by TISP-Admin only:

```
python3 scripts/rbac_setup.py --add-user \
  --email user@org.example \
  --role TISP-Analyst \
  --platform all
```

No self-registration is permitted. All accounts require:
1. Signed DSA from the user's member organization
2. Admin approval
3. Role assignment justified by job function

### 4.2 Role Assignment Principles

| Principle | Description |
|---|---|
| Least privilege | Assign the minimum role that allows the user to perform their job |
| Default to ReadOnly | New accounts default to TISP-ReadOnly unless a higher role is justified |
| One primary role | Each user holds exactly one TISP role |
| Role separation | Admin and Analyst roles may not be held by the same individual |
| Review on change | Role must be reviewed when the user changes function or organization |

### 4.3 Prohibited Assignments

| Assignment | Reason |
|---|---|
| Admin + Analyst same user | Segregation of duties violation |
| Auditor + Admin same user | Independence of audit function |
| Contributor publishing without analyst review | Trust gate bypass |
| ReadOnly exporting data | Data leakage risk |

---

## 5. Role Review and Recertification

| Review Type | Frequency | Performed By | Action |
|---|---|---|---|
| Access recertification | Quarterly | TISP-Admin | Review all role assignments; revoke inappropriate access |
| Off-boarding check | On departure | TISP-Admin | Immediate revocation on last day |
| Anomaly review | Per alert | TISP-Admin | Review after suspicious behavior alert on a user |
| Annual policy review | Annually | TISP-Admin + DPO | Review role definitions; update this policy |

**Recertification command:**
```
python3 scripts/rbac_setup.py --audit
```

---

## 6. Revocation

Access must be immediately revoked when:
- A user leaves their member organization
- A user's role changes to one without platform access
- A security incident implicates the user's account
- The member organization's DSA is terminated

**Revocation procedure:**
1. Disable user account in MISP (`Admin > Users > Disable`)
2. Invalidate API keys
3. Revoke TheHive access (`Organisation > Users > Disable`)
4. Log revocation event via `monitoring/audit_logger.py`
5. Notify DPO if the user had Auditor or Admin role

---

## 7. Privilege Escalation Procedure

If a user temporarily requires elevated permissions:
1. Submit written request to admin@tisp.local
2. TISP-Admin reviews and approves with justification
3. Temporary elevation logged as admin event in audit trail
4. Elevation expires after defined period (maximum 24 hours)
5. Role reverted and notification sent to DPO

Temporary privilege escalation is detected and alerted by `monitoring/suspicious_behavior_monitor.py` (rule: `priv_esc`).

---

## 8. Audit and Compliance

All role-related events are logged:

| Event | Logged By | Severity |
|---|---|---|
| User account created | `audit_logger.py` | HIGH |
| Role assigned / changed | `audit_logger.py` | CRITICAL |
| User account disabled | `audit_logger.py` | HIGH |
| Privilege escalation attempt | `suspicious_behavior_monitor.py` | CRITICAL |
| Unauthorized access attempt | `suspicious_behavior_monitor.py` | HIGH |
| RBAC audit run | `audit_logger.py` | LOW |

Logs are retained for 365 days. The RBAC matrix can be printed at any time:
```
python3 scripts/rbac_setup.py --matrix
```

---

## 9. Policy Exceptions

Exceptions to this policy require:
1. Written justification
2. TISP-Admin approval
3. DPO notification if the exception involves personal data access
4. Time-limited (maximum 90 days)
5. Logging in the audit trail with exception reference

---

## 10. ISO 27001 and NIST CSF Alignment

| Requirement | Standard | Met By |
|---|---|---|
| Least privilege | ISO 27001 A.8.2, A.8.3 | Role definitions limit to minimum necessary permissions |
| Segregation of duties | ISO 27001 A.5.3 | Admin and Analyst roles are mutually exclusive |
| Access review | ISO 27001 A.8.2 | Quarterly recertification |
| Identity management | NIST CSF PR.AA-01, PR.AA-05 | Role assignment + MISP/TheHive provisioning |
| Privileged access | NIST CSF PR.AA-06 | Admin role restricted to 2 individuals |
| Monitoring | NIST CSF DE.CM-03 | Audit logging of all role events |

---

*RBAC Policy v1.0 — TISP Threat Intelligence Sharing Platform*  
*Owner: TISP Platform Administrator*  
*Approved: 2026-04-17 | Next review: 2027-04-17*
