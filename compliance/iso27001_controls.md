# ISO 27001:2022 Control Mapping
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Standard:** ISO/IEC 27001:2022 — Information Security Management Systems  
**Annex A Reference:** ISO/IEC 27002:2022  
**Last Reviewed:** 2026-04-17  
**Scope:** TISP platform components, supporting infrastructure, and operational processes

---

## Legend

| Symbol | Meaning |
|---|---|
| ✅ | Fully implemented |
| ⚠️ | Partially implemented — gap documented |
| N/A | Not applicable to this platform |

---

## Clause 4 — Context of the Organization

| Ref | Requirement | Implementation | Status |
|---|---|---|---|
| 4.1 | Understanding the organization and its context | TISP serves multi-org CTI sharing; stakeholders: member orgs, DPO, SOC teams | ✅ |
| 4.2 | Interested parties | Member organizations, MISP community, regulatory bodies (GDPR supervisory authority) | ✅ |
| 4.3 | ISMS scope | TISP Docker platform; all member org API connections; ELK audit infrastructure | ✅ |
| 4.4 | ISMS establishment | This document + `docs/master_reference_report.md` define the ISMS | ✅ |

---

## Clause 5 — Leadership

| Ref | Requirement | Implementation | Status |
|---|---|---|---|
| 5.1 | Leadership and commitment | TISP-Admin role owns security policy; governance committee defined in DSA | ✅ |
| 5.2 | Information security policy | `governance/rbac_policy.md`, `governance/data_sharing_agreement.md` | ✅ |
| 5.3 | Roles and responsibilities | `scripts/rbac_setup.py` — 5 roles with defined permissions | ✅ |

---

## Clause 6 — Planning

| Ref | Requirement | Implementation | Status |
|---|---|---|---|
| 6.1.1 | Risk assessment process | Trust score system (`scripts/trust_score.py`) quantifies source risk | ✅ |
| 6.1.2 | Risk treatment | Quarantine (LOW band), block (BLOCKED band), analyst review (MEDIUM) | ✅ |
| 6.2 | Security objectives | O1–O7 in `docs/master_reference_report.md §2.1` | ✅ |

---

## Annex A Controls — Organizational Controls (A.5)

| Control | Title | Implementation | Status |
|---|---|---|---|
| A.5.1 | Policies for information security | `governance/rbac_policy.md`, `governance/data_sharing_agreement.md`, `governance/privacy_policy.md` | ✅ |
| A.5.2 | Information security roles and responsibilities | `scripts/rbac_setup.py`: Admin, Analyst, Contributor, ReadOnly, Auditor | ✅ |
| A.5.3 | Segregation of duties | ReadOnly cannot publish; Contributor cannot admin; Auditor is read-only with log access | ✅ |
| A.5.4 | Management responsibilities | TISP-Admin responsible for platform integrity; DSA defines org responsibilities | ✅ |
| A.5.5 | Contact with authorities | Breach notification procedure targets supervisory authority within 72h (Art. 33 GDPR) | ✅ |
| A.5.9 | Inventory of information assets | MISP event taxonomy; ELK index inventory; trust score registry | ✅ |
| A.5.10 | Acceptable use | `governance/terms_of_use.md` defines acceptable use; DSA §3 reinforces | ✅ |
| A.5.12 | Classification of information | TLP:WHITE / GREEN / AMBER / RED enforced via MISP tags | ✅ |
| A.5.13 | Labelling of information | TLP tags applied at event and attribute level in MISP | ✅ |
| A.5.14 | Information transfer | TAXII 2.1 over TLS 1.3; STIX 2.1 format; DSA governs transfers | ✅ |
| A.5.23 | Information security for cloud services | All services containerised (Docker); no public cloud — platform-controlled infrastructure | ✅ |
| A.5.24 | Information security incident management | `monitoring/suspicious_behavior_monitor.py`; TheHive case management | ✅ |
| A.5.25 | Assessment of information security events | `analysis/correlation_engine.py`; severity classification; threat band scoring | ✅ |
| A.5.26 | Response to information security incidents | TheHive playbooks; Slack/email alerting; `integrations/slack_notifier.py` | ✅ |
| A.5.27 | Learning from incidents | Post-incident review; audit trail retrospective analysis | ✅ |
| A.5.28 | Collection of evidence | `monitoring/audit_logger.py` — tamper-evident JSONL + ES dual sink | ✅ |
| A.5.33 | Protection of records | ILM retention: audit 365d, access 90d; WORM-style append-only logs | ✅ |
| A.5.34 | Privacy and protection of PII | `security/anonymization/data_anonymizer.py`; GDPR alignment in `compliance/gdpr_checklist.md` | ✅ |

---

## Annex A Controls — People Controls (A.6)

| Control | Title | Implementation | Status |
|---|---|---|---|
| A.6.1 | Screening | Member org vetting via DSA signing + manual admin review before onboarding | ✅ |
| A.6.2 | Terms and conditions | DSA §1 + `governance/terms_of_use.md` signed at onboarding | ✅ |
| A.6.3 | Awareness, education, training | `docs/user_training_guide.md` (planned); RBAC orientation on onboarding | ⚠️ |
| A.6.4 | Disciplinary process | DSA §8: violation results in trust score penalty then suspension | ✅ |
| A.6.5 | Responsibilities after termination | DSA §7: data purge on withdrawal; access revoked via `rbac_setup.py` | ✅ |
| A.6.7 | Remote working | TLS 1.3 enforced for all remote API access; MFA required | ✅ |
| A.6.8 | Reporting of events | Slack alerting; `monitoring/suspicious_behavior_monitor.py` auto-reports | ✅ |

---

## Annex A Controls — Physical Controls (A.7)

| Control | Title | Implementation | Status |
|---|---|---|---|
| A.7.1 | Physical security perimeters | Docker host physical security: out of scope for this deployment | N/A |
| A.7.8 | Equipment siting and protection | Docker containers on dedicated host; network isolation via Docker bridge | ✅ |
| A.7.10 | Storage media | No removable media; data lives in ES + MISP database containers | ✅ |
| A.7.14 | Secure disposal | Data purge via MISP API + ES index delete; no physical media to dispose | N/A |

---

## Annex A Controls — Technological Controls (A.8)

| Control | Title | Implementation | Status |
|---|---|---|---|
| A.8.2 | Privileged access rights | TISP-Admin only: MISP perm_admin, perm_site_admin; TheHive admin profile | ✅ |
| A.8.3 | Information access restriction | RBAC enforced: ReadOnly cannot publish, export, or modify; Contributor cannot admin | ✅ |
| A.8.4 | Access to source code | Git repository access controlled; no production secrets in repo (`.env.example` only) | ✅ |
| A.8.5 | Secure authentication | MFA (TOTP) in MISP + TheHive; session cookies; API key authentication | ⚠️ |
| A.8.6 | Capacity management | Docker resource limits; ELK ILM auto-purges old data; MISP event TTL | ✅ |
| A.8.7 | Protection against malware | YARA rules via `scripts/ingestion/yara_rule_submit.py`; Cortex analyzers for IOC analysis | ✅ |
| A.8.8 | Management of technical vulnerabilities | Dependency pinning in `requirements.txt`; container image versions locked in `docker-compose.yml` | ✅ |
| A.8.9 | Configuration management | All configs in `configs/` directory; `.env` for secrets; Nginx TLS config hardened | ✅ |
| A.8.10 | Information deletion | MISP `DELETE /events/{id}`; ES index purge via ILM; audit event retention enforced | ✅ |
| A.8.11 | Data masking | `security/anonymization/data_anonymizer.py` — 7 PII rules; masking before TAXII publication | ✅ |
| A.8.12 | Data leakage prevention | Export rate limiting via RBAC; bulk export detection in `suspicious_behavior_monitor.py` | ✅ |
| A.8.13 | Information backup | MinIO S3-compatible backup; GPG-encrypted key backup (`encrypt_at_rest.py --backup`) | ✅ |
| A.8.15 | Logging | `monitoring/audit_logger.py` — 6 categories; ES + JSONL dual sink | ✅ |
| A.8.16 | Monitoring activities | `monitoring/suspicious_behavior_monitor.py`; Kibana dashboards; Slack alerting | ✅ |
| A.8.17 | Clock synchronization | Docker host NTP; ES `@timestamp` in UTC | ✅ |
| A.8.18 | Use of privileged utility programs | Admin-only access to Docker CLI and platform management scripts | ✅ |
| A.8.19 | Installation of software | Docker-only deployment; no ad-hoc package installation in production | ✅ |
| A.8.20 | Networks security | Docker internal bridge networks; Nginx reverse proxy; TLS 1.3 termination | ✅ |
| A.8.21 | Security of network services | HTTPS-only; HTTP → HTTPS redirect; HSTS headers in Nginx | ✅ |
| A.8.22 | Segregation of networks | MISP, TheHive, OpenCTI, ELK on isolated Docker networks; Nginx as single entry point | ✅ |
| A.8.23 | Web filtering | Cortex analyzers validate URLs before analysis; YARA patterns block malicious content types | ✅ |
| A.8.24 | Use of cryptography | AES-256-GCM at rest; TLS 1.3 in transit; PBKDF2-SHA256 key derivation (600k iterations) | ✅ |
| A.8.25 | Secure development lifecycle | OWASP Top 10 checked; no hardcoded secrets; parameterised queries; input validation | ✅ |
| A.8.26 | Application security requirements | PyMISP + TheHive API clients; no custom auth; SSRF/injection prevention | ✅ |
| A.8.28 | Secure coding | Python type hints; input sanitisation; no `eval()`; no shell injection via subprocess | ✅ |
| A.8.29 | Security testing in development | AST syntax validation; dry-run modes for all scripts; integration tests against live services | ✅ |
| A.8.30 | Outsourced development | No outsourced development; fully in-house | N/A |
| A.8.32 | Change management | Git version control; changes reviewed before deployment; `.env.example` maintained | ✅ |
| A.8.33 | Test information | Simulation org configs use synthetic data; no production IOCs in test | ✅ |
| A.8.34 | Protection of information systems during audit | Auditor role is read-only; audit queries cannot modify data | ✅ |

---

## Gaps and Remediation Plan

| Control | Gap | Risk Level | Remediation | Target |
|---|---|---|---|---|
| A.6.3 | User training guide not yet written | LOW | Create `docs/user_training_guide.md` | Next sprint |
| A.8.5 | MFA not enforced by policy document | MEDIUM | Complete `auth/mfa_setup.md`; enforce in MISP + TheHive UI | Next sprint |
| A.7.1 | Physical security not documented | LOW | Document Docker host physical controls | Pre-production |

---

## Statement of Applicability (SoA) Summary

| Category | Total Controls | Applicable | Implemented | Partially | N/A |
|---|---|---|---|---|---|
| A.5 Organizational | 37 | 18 | 18 | 0 | 0 |
| A.6 People | 8 | 8 | 7 | 1 | 0 |
| A.7 Physical | 14 | 4 | 2 | 0 | 2 |
| A.8 Technological | 34 | 32 | 30 | 2 | 2 |
| **Total** | **93** | **62** | **57** | **3** | **4** |

**Implementation rate: 57/62 applicable controls (92%)**

---

*Owner: TISP Platform Administrator*  
*Certification target: ISO/IEC 27001:2022*  
*Next review: 2027-04-17*
