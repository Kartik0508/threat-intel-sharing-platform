# Audit Trail Policy
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Document Type:** Security Policy  
**Version:** 1.0  
**Last Reviewed:** 2026-04-17  
**Owner:** TISP Platform Administrator  
**Applies To:** All TISP services, users, and member organizations

---

## 1. Purpose

This policy defines the requirements for audit logging within TISP, including what must be logged, how long logs must be retained, who may access them, and what controls protect their integrity.

Audit trails provide the evidence base for:
- Security incident investigation
- Regulatory compliance (GDPR Art. 30, ISO 27001 A.8.15)
- Trust score calculations and accountability
- Legal proceedings or dispute resolution

---

## 2. Scope

This policy applies to:
- All TISP platform services (MISP, OpenCTI, TheHive, ELK, TAXII)
- All API interactions with TISP services
- All administrative actions on platform infrastructure
- All member organization data submissions and retrievals
- All automated scripts and scheduled jobs

---

## 3. Events That Must Be Logged

### 3.1 Authentication Events

| Event | Required Fields | Severity |
|---|---|---|
| Successful login | user, IP, service, timestamp | LOW |
| Failed login | user, IP, service, timestamp, reason | MEDIUM |
| MFA success / failure | user, IP, method, timestamp | MEDIUM |
| Session creation / expiry | session_id, user, timestamp | LOW |
| API key used | key_id, user, endpoint, timestamp | LOW |
| Account lockout | user, IP, failure_count, timestamp | HIGH |

### 3.2 Data Access Events

| Event | Required Fields | Severity |
|---|---|---|
| IOC search/query | user, query_params, result_count, timestamp | LOW |
| Event read | user, event_id, source_org, timestamp | LOW |
| TAXII collection pull | client_ip, collection, object_count, timestamp | LOW |
| Bulk export > 100 records | user, export_type, record_count, timestamp | HIGH |
| Report download | user, report_type, timestamp | MEDIUM |

### 3.3 Data Modification Events

| Event | Required Fields | Severity |
|---|---|---|
| IOC / event created | user, event_id, org, ioc_type, timestamp | MEDIUM |
| IOC / event modified | user, event_id, field_changed, old_value, new_value, timestamp | MEDIUM |
| IOC / event deleted | user, event_id, org, reason, timestamp | HIGH |
| False positive flagged | user, ioc_id, org, timestamp | MEDIUM |
| Tag added / removed | user, event_id, tag, timestamp | LOW |

### 3.4 Sharing Events

| Event | Required Fields | Severity |
|---|---|---|
| STIX bundle published to TAXII | user, bundle_id, object_count, tlp, timestamp | MEDIUM |
| Sharing group membership changed | admin, org, group, action, timestamp | HIGH |
| TLP classification changed | user, event_id, old_tlp, new_tlp, timestamp | HIGH |
| Cross-org alert triggered | source_org, target_orgs, event_id, timestamp | MEDIUM |

### 3.5 Administrative Events

| Event | Required Fields | Severity |
|---|---|---|
| User account created | admin, new_user, role, timestamp | HIGH |
| User account modified | admin, user, field_changed, timestamp | HIGH |
| User account deleted | admin, user, reason, timestamp | CRITICAL |
| Role / permission changed | admin, user, old_role, new_role, timestamp | CRITICAL |
| Trust score modified | admin, org, event_type, delta, new_score, timestamp | HIGH |
| Organisation onboarded | admin, org_name, timestamp | HIGH |
| Organisation suspended / removed | admin, org_name, reason, timestamp | CRITICAL |
| Configuration changed | admin, config_key, old_value, new_value, timestamp | HIGH |

### 3.6 System Events

| Event | Required Fields | Severity |
|---|---|---|
| Service startup / shutdown | service, timestamp | LOW |
| Failed health check | service, endpoint, error, timestamp | HIGH |
| Backup completed / failed | type, target, outcome, timestamp | MEDIUM |
| Certificate expiry warning | cert_name, expiry_date, days_remaining, timestamp | HIGH |
| ILM policy applied | index_pattern, action, timestamp | LOW |

---

## 4. Audit Record Format

All audit events MUST be emitted as structured JSON with the following mandatory fields:

```json
{
  "@timestamp":    "<ISO 8601 UTC — e.g. 2026-04-17T13:04:32Z>",
  "log_id":        "<UUID v4 — unique per event>",
  "category":      "<authentication|data_access|data_modification|sharing|admin|system>",
  "action":        "<verb describing the action — e.g. login_success>",
  "actor":         "<username or service account>",
  "actor_ip":      "<IPv4 or IPv6 of the actor>",
  "resource":      "<resource type — e.g. misp_event:42>",
  "outcome":       "<success|failure|error>",
  "severity":      "<LOW|MEDIUM|HIGH|CRITICAL>",
  "platform":      "<misp|thehive|opencti|elk|taxii|tisp>",
  "details":       {}
}
```

**Implementation:** `monitoring/audit_logger.py` — `AuditLogger` class

---

## 5. Log Storage and Retention

### 5.1 Dual-Sink Architecture

All audit events are written to TWO independent sinks simultaneously:

| Sink | Location | Purpose |
|---|---|---|
| Elasticsearch | `tisp-audit-*`, `tisp-access-*`, `tisp-system-*` indices | Searchable, queryable, dashboards |
| JSONL flat file | `logs/tisp_audit.jsonl` | Immutable backup; survives ES outages |

### 5.2 Retention Periods

| Index Pattern | Content | Hot Phase | Warm Phase | Cold Phase | Delete |
|---|---|---|---|---|---|
| `tisp-audit-*` | All audit events | 0–30 days | 30–90 days | 90–365 days | > 365 days |
| `tisp-access-*` | Authentication & access | 0–30 days | 30–60 days | 60–90 days | > 90 days |
| `tisp-system-*` | Service health, backups | 0–7 days | 7–20 days | 20–30 days | > 30 days |
| JSONL file | All events (flat backup) | — | — | — | Never (archive) |

Retention periods are enforced via Elasticsearch ILM policies deployed by `monitoring/audit_logger.py --setup-ilm`.

### 5.3 Minimum Retention Requirements

| Regulation / Standard | Minimum Retention |
|---|---|
| GDPR Art. 30 (ROPA) | Duration of processing + 3 years |
| ISO 27001 A.8.15 | As defined by risk assessment |
| NIST CSF DE.CM | Sufficient for incident investigation |
| TISP Policy | **365 days for audit events; 90 days for access events** |

---

## 6. Log Integrity Controls

| Control | Implementation |
|---|---|
| Append-only writes | JSONL file opened in append mode; ES index write-once per document |
| Immutable log IDs | Each event carries UUID v4 `log_id`; never reused or modified |
| Tamper detection | Dual-sink allows cross-verification; ES document `_id` = `log_id` |
| Timestamp integrity | All timestamps UTC; Docker host NTP synchronized |
| Access restriction | Kibana query access: Analyst+; Raw log file access: Admin only |
| No update/delete | Audit events are never modified after write; `_update_by_query` disabled on audit indices |

---

## 7. Access Control

| Role | Audit Log Access | Permitted Operations |
|---|---|---|
| TISP-Admin | Full | Read, query, export, setup ILM, view raw JSONL |
| TISP-Auditor | Full read | Read, query, export via CLI and Kibana |
| TISP-Analyst | Partial | Query own actions; no admin events visible |
| TISP-Contributor | None | Cannot access audit logs |
| TISP-ReadOnly | None | Cannot access audit logs |

Access enforced via:
- Elasticsearch role-based security (index-level permissions)
- Kibana space access controls
- `monitoring/audit_logger.py --query` CLI restricted to Admin/Auditor accounts

---

## 8. Alerting Thresholds

Audit events at HIGH or CRITICAL severity trigger automatic alerts via `integrations/slack_notifier.py`:

| Trigger | Severity | Alert Channel |
|---|---|---|
| Failed login > 20 in 5 minutes | CRITICAL | Slack #security + admin email |
| Bulk export > 500 records | HIGH | Slack #security |
| Role permission changed | CRITICAL | Slack #security + admin email |
| Organisation suspended | CRITICAL | Slack #security |
| Service health check failure | CRITICAL | Slack #alerts |
| Certificate expiry < 30 days | HIGH | Slack #alerts |

Detection rules are implemented in `monitoring/suspicious_behavior_monitor.py`.

---

## 9. Compliance Mapping

| Requirement | Article / Control | Met By |
|---|---|---|
| Records of processing activities | GDPR Art. 30 | `audit_logger.py` — all processing logged |
| Security event logging | ISO 27001 A.8.15 | Dual-sink, 365-day retention |
| Continuous monitoring | NIST CSF DE.CM-03 | Kibana dashboards + SBM alerting |
| Evidence collection | ISO 27001 A.5.28 | Immutable JSONL; ES snapshots |
| Audit log protection | ISO 27001 A.8.15 | Append-only; no delete API |
| Breach detection | GDPR Art. 33 | SBM rules trigger within minutes |

---

## 10. Audit Log Review Schedule

| Review Type | Frequency | Performer | Output |
|---|---|---|---|
| Daily spot check | Daily | TISP-Analyst | Flag anomalies to Auditor |
| Weekly automated report | Weekly | `report_generator.py` | Threat Digest includes audit summary |
| Monthly access review | Monthly | TISP-Auditor | Source Reliability + Compliance Audit report |
| Quarterly compliance review | Quarterly | TISP-Admin + DPO | Compliance Audit Report PDF |
| Incident-triggered review | Per incident | SOC + Auditor | Incident Summary report |

---

## 11. Policy Violations

Violations of this policy include:
- Disabling or bypassing audit logging
- Attempting to delete or modify audit records
- Accessing audit logs without authorisation
- Exporting audit data to unauthorised parties

**Consequence:** Immediate suspension of access; trust score violation recorded; escalated to platform governance committee.

---

*This policy must be reviewed annually and after any significant security incident.*  
*Owner: TISP Platform Administrator / Data Protection Officer*  
*Approved: 2026-04-17*  
*Next review: 2027-04-17*
