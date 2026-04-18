# NIST Cybersecurity Framework 2.0 Mapping
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Framework:** NIST Cybersecurity Framework (CSF) 2.0 — NIST.CSWP.29  
**Last Reviewed:** 2026-04-17

---

## Overview

The TISP platform is mapped against all six CSF 2.0 Functions: **GOVERN, IDENTIFY, PROTECT, DETECT, RESPOND, RECOVER**.  
Each function contains categories and subcategories. Implementation evidence is linked to specific TISP files and components.

---

## GV — GOVERN

The GOVERN function establishes the organization's cybersecurity risk management strategy, expectations, and policy.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| GV.OC — Organizational Context | GV.OC-01: Mission and stakeholder expectations | `docs/master_reference_report.md §2` — objectives O1–O7 | ✅ |
| GV.OC | GV.OC-02: Legal and regulatory requirements | `compliance/gdpr_checklist.md`, `compliance/iso27001_controls.md` | ✅ |
| GV.OC | GV.OC-03: Organizational roles and responsibilities | `scripts/rbac_setup.py` — 5 roles; `governance/rbac_policy.md` | ✅ |
| GV.RM — Risk Management Strategy | GV.RM-01: Risk management objectives | Trust scoring §7.4; quarantine/block thresholds | ✅ |
| GV.RM | GV.RM-02: Risk appetite and tolerance | Trust bands: HIGH(≥80), MEDIUM(50–79), LOW(20–49), BLOCKED(<20) | ✅ |
| GV.RM | GV.RM-06: Policies established | `governance/data_sharing_agreement.md`, `governance/rbac_policy.md`, `governance/trust_model.md` | ✅ |
| GV.SC — Supply Chain Risk | GV.SC-01: Security practices of suppliers | OSINT feed vetting; TAXII source validation via `stix_taxii/taxii_client.py` | ✅ |
| GV.SC | GV.SC-03: Contracts with suppliers | DSA template covers third-party data providers | ✅ |

---

## ID — IDENTIFY

The IDENTIFY function helps the organization understand its cybersecurity risks to systems, people, assets, data, and capabilities.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| ID.AM — Asset Management | ID.AM-01: Inventories of hardware | Docker `docker-compose.yml` — 16 services catalogued | ✅ |
| ID.AM | ID.AM-02: Inventories of software | `requirements.txt` — full dependency list; container image versions pinned | ✅ |
| ID.AM | ID.AM-07: Data flows documented | `docs/master_reference_report.md §3.4` — component interaction matrix | ✅ |
| ID.RA — Risk Assessment | ID.RA-01: Vulnerabilities identified | MISP CVE objects; Cortex analyzers (VirusTotal, Shodan, AbuseIPDB) | ✅ |
| ID.RA | ID.RA-02: CTI received from forums/sources | OSINT feeds via `scripts/ingestion/osint_feed_puller.py`; TAXII pull | ✅ |
| ID.RA | ID.RA-03: Threats identified | `analysis/emerging_threat_alert.py`; `analysis/pattern_detector.py` | ✅ |
| ID.RA | ID.RA-05: Threats and vulnerabilities are matched to assets | `analysis/correlation_engine.py`; ATT&CK mapping `analysis/attck_mapper.py` | ✅ |
| ID.RA | ID.RA-06: Risk responses prioritized | Trust score bands drive sharing priority; TheHive severity classification | ✅ |
| ID.IM — Improvement | ID.IM-01: Plans for improvements identified | Post-incident reviews; tracking report; backlog in `docs/tracking_report.md` | ✅ |
| ID.IM | ID.IM-04: Plan of action and milestones | `docs/tracking_report.md` — 76 deliverables tracked with status | ✅ |

---

## PR — PROTECT

The PROTECT function supports the ability to limit or contain the impact of cybersecurity events.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| PR.AA — Identity Management & Authentication | PR.AA-01: User identities managed | MISP + TheHive user accounts; org membership via DSA | ✅ |
| PR.AA | PR.AA-02: Identities proofed | Manual admin onboarding review before account creation | ✅ |
| PR.AA | PR.AA-03: Users authenticated | MISP: API key + session; TheHive: session cookie; MFA: TOTP (configured) | ⚠️ |
| PR.AA | PR.AA-05: Access permissions managed | `scripts/rbac_setup.py` — 5 roles provisioned in MISP and TheHive | ✅ |
| PR.AA | PR.AA-06: Least privilege enforced | ReadOnly: no publish/export; Contributor: no admin; Auditor: read + log only | ✅ |
| PR.AT — Awareness and Training | PR.AT-01: Personnel trained | `docs/user_training_guide.md` — planned | ⚠️ |
| PR.AT | PR.AT-02: Privileged users trained | Admin guide (`docs/admin_guide.md`) — planned | ⚠️ |
| PR.DS — Data Security | PR.DS-01: Data at rest protected | `security/encryption/encrypt_at_rest.py` — AES-256-GCM | ✅ |
| PR.DS | PR.DS-02: Data in transit protected | `security/tls/nginx.conf` — TLS 1.3; HSTS; cipher hardening | ✅ |
| PR.DS | PR.DS-10: Data deleted when no longer needed | ILM auto-purge; `DELETE /events/{id}`; org withdrawal purge | ✅ |
| PR.DS | PR.DS-11: Data backups conducted | `encrypt_at_rest.py --backup`; MinIO S3-compatible storage | ✅ |
| PR.IR — Technology Infrastructure Resilience | PR.IR-01: Networks and environments protected | Docker bridge isolation; Nginx reverse proxy; no direct service exposure | ✅ |
| PR.IR | PR.IR-02: Monitoring tools protect against tampering | Audit log append-only; ES index ILM; dual-sink (ES + JSONL) | ✅ |
| PR.PS — Platform Security | PR.PS-01: Policies established for configuration | `configs/` directory; hardened Nginx; ES security settings | ✅ |
| PR.PS | PR.PS-02: Removal of unneeded software | Minimal Docker images; no dev dependencies in production containers | ✅ |
| PR.PS | PR.PS-04: Log records written | `monitoring/audit_logger.py` — 6 categories; all actions logged | ✅ |
| PR.PS | PR.PS-06: Secure software development practices | Input validation; no hardcoded secrets; OWASP Top 10 mitigated | ✅ |

---

## DE — DETECT

The DETECT function enables timely discovery of cybersecurity events.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| DE.AE — Adverse Event Analysis | DE.AE-02: Potentially adverse events analyzed | `monitoring/suspicious_behavior_monitor.py` — 6 detection rules | ✅ |
| DE.AE | DE.AE-03: Information correlated from multiple sources | `analysis/correlation_engine.py` — cross-org IOC correlation | ✅ |
| DE.AE | DE.AE-04: Estimated impact and scope | Threat level classification (HIGH/MEDIUM/LOW); trust score impact | ✅ |
| DE.AE | DE.AE-06: Alerting and advisories provided | `integrations/slack_notifier.py` — Slack + Teams Block Kit alerts | ✅ |
| DE.AE | DE.AE-07: CTI shared with authorized parties | TAXII 2.1 feed; MISP sharing groups; STIX bundle push | ✅ |
| DE.CM — Continuous Monitoring | DE.CM-01: Networks monitored | Kibana dashboards; `monitoring/kibana_dashboards/` | ⚠️ |
| DE.CM | DE.CM-03: User activities monitored | `monitoring/audit_logger.py` — data_access, admin, authentication events | ✅ |
| DE.CM | DE.CM-06: External service provider activities monitored | OSINT feed health checks in `integrations/slack_notifier.py --alert-type service-health` | ✅ |
| DE.CM | DE.CM-09: Computing hardware/software monitored | Docker service health checks; ELK system logs | ✅ |

---

## RS — RESPOND

The RESPOND function supports the ability to contain the impact of a detected cybersecurity incident.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| RS.MA — Incident Management | RS.MA-01: Incidents contained | TheHive case management; org suspension via `trust_score.py --suspend` | ✅ |
| RS.MA | RS.MA-02: Incidents reported | `monitoring/suspicious_behavior_monitor.py` — Slack + audit log emission | ✅ |
| RS.MA | RS.MA-03: Incidents categorized | TheHive severity (Critical/High/Medium/Low); SBM alert severity | ✅ |
| RS.MA | RS.MA-04: Incidents escalated | Slack CRITICAL alerts; TheHive task assignment to SOC | ✅ |
| RS.MA | RS.MA-05: Incidents declared over | TheHive case closure; trust score restoration | ✅ |
| RS.AN — Incident Analysis | RS.AN-03: Analysis performed | `analysis/correlation_engine.py`; Cortex analyzer chain | ✅ |
| RS.AN | RS.AN-06: Actions taken documented | `monitoring/audit_logger.py` — admin and security_alert categories | ✅ |
| RS.AN | RS.AN-07: Incident root cause identified | ATT&CK mapper provides TTP attribution; correlation shows campaign links | ✅ |
| RS.AN | RS.AN-08: CTI used during investigation | MISP events + OpenCTI graph used for context during TheHive investigation | ✅ |
| RS.CO — Incident Response Reporting | RS.CO-02: Internal stakeholders notified | Slack/Teams notifications; TheHive task assignment | ✅ |
| RS.CO | RS.CO-03: Information shared with authorities | Breach notification procedure (Art. 33 GDPR); DPO alert within 24h | ✅ |
| RS.MI — Incident Mitigation | RS.MI-01: Incidents contained | IOC quarantine (LOW trust band); org suspension (BLOCKED band) | ✅ |
| RS.MI | RS.MI-02: Incidents eradicated | MISP event deletion; YARA rule deployment to block similar IOCs | ✅ |

---

## RC — RECOVER

The RECOVER function supports restoring assets and operations affected by a cybersecurity incident.

| Category | Subcategory | TISP Implementation | Status |
|---|---|---|---|
| RC.RP — Incident Recovery Plan | RC.RP-01: Recovery plan executed | MinIO backup restore; Docker container restart procedures | ⚠️ |
| RC.RP | RC.RP-02: Recovery plan updated | Post-incident review process; tracking report updated | ✅ |
| RC.RP | RC.RP-03: Recovery activities communicated | Slack notifications; TheHive case update | ✅ |
| RC.RP | RC.RP-05: Recovery time and point objectives met | RTO/RPO not formally defined — document for production | ⚠️ |
| RC.CO — Incident Recovery Communication | RC.CO-03: Recovery communicated to stakeholders | `monitoring/report_generator.py --report-type incident-summary` | ✅ |

---

## CSF 2.0 Coverage Summary

| Function | Total Subcategories Mapped | Fully Implemented | Partial | Not Started |
|---|---|---|---|---|
| GOVERN (GV) | 8 | 8 | 0 | 0 |
| IDENTIFY (ID) | 10 | 10 | 0 | 0 |
| PROTECT (PR) | 16 | 13 | 3 | 0 |
| DETECT (DE) | 9 | 8 | 1 | 0 |
| RESPOND (RS) | 13 | 13 | 0 | 0 |
| RECOVER (RC) | 5 | 3 | 2 | 0 |
| **Total** | **61** | **55** | **6** | **0** |

**Coverage: 55/61 subcategories fully implemented (90%)**  
**Partial items: Training guides, Kibana dashboards (in progress), recovery RTO/RPO documentation**

---

*Owner: TISP Platform Administrator*  
*Framework version: NIST CSF 2.0 (February 2024)*  
*Next review: 2027-04-17*
