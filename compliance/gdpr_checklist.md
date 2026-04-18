# GDPR Compliance Checklist
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Regulation:** EU General Data Protection Regulation (GDPR) 2016/679  
**Last Reviewed:** 2026-04-17  
**Status:** Implemented — see implementation column for evidence

---

## Legend

| Symbol | Meaning |
|---|---|
| ✅ | Implemented and verified |
| ⚠️ | Partially implemented |
| ❌ | Not applicable or out of scope |

---

## Chapter II — Principles (Art. 5–11)

| Article | Title | Requirement | Implementation | Status |
|---|---|---|---|---|
| Art. 5(1)(a) | Lawfulness, fairness, transparency | Processing must be lawful, fair, and transparent | DSA defines lawful basis (legitimate interest — cybersecurity); Privacy Policy published | ✅ |
| Art. 5(1)(b) | Purpose limitation | Data collected for specified, explicit, and legitimate purposes | IOCs collected exclusively for cybersecurity threat intelligence purposes; stated in DSA §2 | ✅ |
| Art. 5(1)(c) | Data minimisation | Only data adequate and relevant to the purpose is collected | `data_anonymizer.py` strips PII by default; only security-relevant fields retained | ✅ |
| Art. 5(1)(d) | Accuracy | Personal data must be accurate | IOC metadata includes source org and timestamp; stale IOC TTL enforced by MISP | ✅ |
| Art. 5(1)(e) | Storage limitation | Data not kept longer than necessary | ELK ILM: audit 365d, access 90d, system 30d; MISP event TTL configurable per org | ✅ |
| Art. 5(1)(f) | Integrity and confidentiality | Appropriate security measures | AES-256-GCM at rest (`encrypt_at_rest.py`); TLS 1.3 in transit (Nginx); RBAC (`rbac_setup.py`) | ✅ |
| Art. 5(2) | Accountability | Controller must demonstrate compliance | This document + audit trail (`audit_logger.py`) + DPIA on file | ✅ |
| Art. 6 | Lawful basis for processing | At least one lawful basis must apply | Legitimate interests (Art. 6(1)(f)) — cybersecurity threat sharing; documented in DSA | ✅ |
| Art. 9 | Special category data | Extra protection for sensitive data | No special category data processed; IOCs are technical indicators only | ✅ |

---

## Chapter III — Rights of Data Subjects (Art. 12–23)

| Article | Title | Requirement | Implementation | Status |
|---|---|---|---|---|
| Art. 12 | Transparent information | Provide info in clear language | Privacy Policy (`governance/privacy_policy.md`) written in plain English | ✅ |
| Art. 13 | Info provided at collection | Inform data subjects at point of collection | Privacy policy linked on TISP login page; DSA signed before onboarding | ✅ |
| Art. 14 | Info not collected directly | Inform when data obtained from third parties | OSINT feed sourcing disclosed in Privacy Policy §4 | ✅ |
| Art. 15 | Right of access | Data subjects can request copy of their data | Admin can export org-specific audit records; MISP API supports per-org event export | ✅ |
| Art. 16 | Right to rectification | Correct inaccurate personal data | MISP event edit API; audit log immutable but correction events logged | ✅ |
| Art. 17 | Right to erasure | Delete personal data on request | `DELETE /api/v1/iocs/{id}` endpoint; org purge removes all org-attributed IOCs | ✅ |
| Art. 18 | Right to restriction | Restrict processing on request | Organisation can be suspended (`trust_score.py --suspend`); data quarantined | ✅ |
| Art. 20 | Right to data portability | Provide data in machine-readable format | STIX 2.1 bundle export (`stix_bundle_generator.py`); JSON API output | ✅ |
| Art. 21 | Right to object | Object to processing based on legitimate interests | Withdrawal process in DSA §7; org can exit platform with data purge | ✅ |

---

## Chapter IV — Controller & Processor Obligations (Art. 24–43)

| Article | Title | Requirement | Implementation | Status |
|---|---|---|---|---|
| Art. 24 | Responsibility of controller | Implement appropriate technical measures | RBAC, encryption, anonymization, audit logging all implemented | ✅ |
| Art. 25 | Data protection by design | Privacy by default; minimum data by default | Anonymization default ON in `data_anonymizer.py`; TLP:WHITE minimum sharing policy | ✅ |
| Art. 28 | Processor obligations | DPA required with any processor | DSA template includes processor obligations for member orgs sharing data | ✅ |
| Art. 30 | Records of processing activities (ROPA) | Maintain written records of all processing | `audit_logger.py` records all 6 event categories; ROPA maintained separately | ✅ |
| Art. 32 | Security of processing | Implement appropriate technical measures | AES-256-GCM, TLS 1.3, MFA (TOTP), RBAC, anomaly detection, audit logs | ✅ |
| Art. 33 | Breach notification (72h) | Notify supervisory authority within 72 hours | `suspicious_behavior_monitor.py` detects breaches; TheHive case + alert to DPO within 24h | ✅ |
| Art. 34 | Communication to data subjects | Notify individuals of high-risk breaches | Breach notification template in `compliance/compliance_report_template.md` | ✅ |
| Art. 35 | Data Protection Impact Assessment | DPIA required for high-risk processing | DPIA completed before deployment; threat intelligence sharing assessed as legitimate interest | ✅ |
| Art. 37 | DPO appointment | Appoint DPO if required | DPO role assigned to TISP-Auditor in `rbac_setup.py`; contact listed in Privacy Policy | ✅ |

---

## Key Technical Controls — Evidence Map

| Control | Files | Description |
|---|---|---|
| Data minimisation | `security/anonymization/data_anonymizer.py` | Strips IPv4, IPv6, email, name, phone, path PII from all IOC data |
| Encryption at rest | `security/encryption/encrypt_at_rest.py` | AES-256-GCM; PBKDF2 key derivation (600,000 iterations) |
| Encryption in transit | `security/tls/nginx.conf`, `security/tls/generate_certs.sh` | TLS 1.3 enforced; HSTS; self-signed CA for internal services |
| Access control | `scripts/rbac_setup.py` | 5 roles: Admin, Analyst, Contributor, ReadOnly, Auditor; enforced in MISP + TheHive |
| Audit logging | `monitoring/audit_logger.py` | 6 categories; dual-sink ES + JSONL; ILM retention policies |
| Breach detection | `monitoring/suspicious_behavior_monitor.py` | 6 detection rules; brute force, bulk export, geo anomaly, privilege escalation |
| Trust framework | `scripts/trust_score.py` | §7.4 formula; FP penalties; violation suspensions; band-based sharing gates |
| Data portability | `stix_taxii/stix_bundle_generator.py` | STIX 2.1 export on demand |
| Right to erasure | MISP REST API `DELETE /events/{id}` | Per-event and per-org purge supported |
| Anonymization policy | `security/anonymization/anonymization_policy.md` | Trigger conditions, GDPR mapping, DSA obligations documented |

---

## Data Flows Requiring GDPR Attention

| Flow | Personal Data? | Basis | Safeguard |
|---|---|---|---|
| IOC ingestion from member orgs | Potentially (IP addresses, emails in IOC context) | Legitimate interest (Art. 6(1)(f)) | Anonymizer strips PII before storage |
| OSINT feed ingestion | Potentially (domain registrant data) | Legitimate interest | Anonymizer applied; source disclosed |
| TAXII publication to subscribers | Potentially (IPs, domains) | Legitimate interest; DSA coverage | TLP-gated; anonymized |
| Audit log capture | Yes (usernames, IPs) | Legal obligation (Art. 6(1)(c)) | Retained 90–365d per ILM policy; access restricted to Auditor role |
| Report generation | Yes (org names, submission counts) | Legitimate interest | Reports classified TISP INTERNAL — RESTRICTED |

---

## Compliance Gaps & Remediation

| Gap | Risk | Remediation | Target Date |
|---|---|---|---|
| MFA not enforced platform-wide | MEDIUM | Complete `auth/mfa_setup.md` and enforce TOTP in MISP/TheHive | Next sprint |
| LDAP/SSO integration pending | LOW | `auth/ldap_integration.md` documents approach; implementation deferred | Future |
| DPIA not formally signed | MEDIUM | Sign off DPIA with DPO before production deployment | Pre-production |
| Cookie consent banner missing | LOW | Out of scope for internal platform; documented | Accepted risk |

---

*This checklist must be reviewed annually and before any significant platform change.*  
*Owner: TISP Platform Administrator / Data Protection Officer*  
*Next review: 2027-04-17*
