# Privacy Policy
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Version:** 1.0  
**Effective Date:** 2026-04-17  
**Last Updated:** 2026-04-17  
**Contact:** admin@tisp.local | DPO: dpo@tisp.local

---

## 1. Introduction

The Threat Intelligence Sharing Platform (TISP) is a collaborative cybersecurity platform enabling member organizations to share, analyze, and act on threat intelligence data. This Privacy Policy explains how TISP processes personal data, the rights of individuals whose data may be processed, and the measures taken to protect that data.

TISP is operated by the TISP Governance Committee ("we", "us", "the Operator"). We are committed to processing personal data lawfully, fairly, and transparently in accordance with the EU General Data Protection Regulation (GDPR) 2016/679 and applicable national data protection law.

---

## 2. Who This Policy Applies To

This policy applies to:
- **Platform users** — individuals with TISP accounts (analysts, administrators, auditors)
- **Member organization representatives** — contacts named in Data Sharing Agreements
- **Incidental data subjects** — individuals whose personal data may appear incidentally in threat intelligence submissions (e.g., email addresses observed in phishing campaigns, IP addresses in attack traffic)

---

## 3. What Personal Data We Process

### 3.1 Account Data

When a user account is created on TISP, we process:

| Data Type | Purpose | Legal Basis |
|---|---|---|
| Full name | Account identification | Contract (Art. 6(1)(b)) |
| Email address | Authentication; notifications | Contract (Art. 6(1)(b)) |
| Organization affiliation | RBAC; sharing group membership | Contract (Art. 6(1)(b)) |
| Assigned role | Access control enforcement | Contract (Art. 6(1)(b)) |
| Login timestamps | Security audit trail | Legitimate interest (Art. 6(1)(f)) |
| Source IP addresses | Anomaly detection; audit | Legitimate interest (Art. 6(1)(f)) |
| MFA tokens | Authentication security | Contract (Art. 6(1)(b)) |

### 3.2 Threat Intelligence Data (Incidental Personal Data)

Threat intelligence submissions may contain personal data incidentally embedded in technical indicators:

| Data Type | Example | How We Handle It |
|---|---|---|
| IPv4/IPv6 addresses | Attacker or victim IP | Anonymized by default (last octet/48-bit zeroed) |
| Email addresses | Phishing sender address | SHA-256 hashed before storage |
| Usernames in paths | `/home/username/malware.exe` | Replaced with `[user]` placeholder |
| Phone numbers | In social engineering reports | Masked to `+X-XXX-XXX-XXXX` |
| Analyst names | In event descriptions | Replaced with role identifier |

**Anonymization is applied automatically by `security/anonymization/data_anonymizer.py` before data is stored or shared.** Analysts may opt out of anonymization for specific fields with documented justification.

### 3.3 Audit Log Data

All platform interactions are logged for security and compliance purposes:

| Data Type | Purpose | Retention |
|---|---|---|
| Username + action | Accountability; incident investigation | 365 days |
| IP address of actor | Anomaly detection; geo-analysis | 90 days |
| Event timestamps | Chronological reconstruction | 365 days |
| Resource accessed | Data access auditing | 365 days |

Audit logs are stored in Elasticsearch (`tisp-audit-*`) and as append-only JSONL files (`logs/tisp_audit.jsonl`).

---

## 4. Data Sources

TISP processes data from the following sources:

| Source | Data Type | GDPR Obligation |
|---|---|---|
| Member organizations (direct submission) | IOCs, YARA rules, threat reports | Art. 13 — notice at point of collection (via DSA) |
| OSINT feeds (automated ingestion) | Publicly available threat indicators | Art. 14 — this Privacy Policy |
| TAXII servers (federated pull) | STIX 2.1 bundles from partner platforms | Art. 14 — this Privacy Policy |

For OSINT data, the sources include:
- Abuse.ch URLhaus, ThreatFox, MalwareBazaar (public feeds)
- Emerging Threats (open ruleset)
- OpenPhish (phishing URL feed)

---

## 5. Data Sharing and Recipients

TISP shares data with:

| Recipient | Data Shared | Basis | Safeguard |
|---|---|---|---|
| Member organizations | IOCs within their TLP authorization | DSA; legitimate interest | TLP access controls; RBAC |
| TAXII subscribers | TLP:WHITE and TLP:GREEN IOCs only | DSA; legitimate interest | Subscriber authentication; STIX format |
| Elasticsearch (internal) | All audit and event data | Contract | Encrypted at rest; access-controlled |
| Slack / Teams (alerts) | Alert summaries (no IOC content) | Legitimate interest | Webhook over HTTPS; no PII in alerts |

**We do NOT:**
- Sell data to third parties
- Share data with law enforcement except under legal obligation
- Transfer data outside the EEA without adequate safeguards

---

## 6. International Data Transfers

TISP is operated on infrastructure within [JURISDICTION]. Where data is processed outside the EEA (e.g., if OSINT feeds are hosted externally), we rely on:
- Adequacy decisions under GDPR Art. 45
- Standard Contractual Clauses (SCCs) under GDPR Art. 46
- The feed provider's own GDPR compliance commitment

---

## 7. Data Retention

| Data Category | Retention Period | Basis |
|---|---|---|
| User account data | Duration of active membership + 90 days | DSA; GDPR Art. 5(1)(e) |
| IOC / threat event data | 365 days (configurable per event) | Cybersecurity necessity |
| Authentication audit logs | 90 days | GDPR Art. 5(1)(e); ISO 27001 A.8.15 |
| Security audit logs | 365 days | GDPR Art. 30; ISO 27001 A.8.15 |
| System logs | 30 days | Operational necessity |
| Trust score records | 3 years from last event | Accountability; dispute resolution |
| Post-withdrawal data | Per §7 of DSA | GDPR Art. 17; Art. 30 |

---

## 8. Your Rights as a Data Subject

Under GDPR Chapter III, individuals have the following rights:

| Right | Description | How to Exercise |
|---|---|---|
| **Right of access (Art. 15)** | Request a copy of personal data held about you | Email dpo@tisp.local with subject "Data Access Request" |
| **Right to rectification (Art. 16)** | Correct inaccurate personal data | Email dpo@tisp.local or contact your org admin |
| **Right to erasure (Art. 17)** | Request deletion of personal data | Email dpo@tisp.local — processed within 30 days |
| **Right to restriction (Art. 18)** | Restrict how your data is processed | Email dpo@tisp.local |
| **Right to portability (Art. 20)** | Receive your data in machine-readable format | Submit via API: STIX export available on request |
| **Right to object (Art. 21)** | Object to processing based on legitimate interests | Email dpo@tisp.local — we will cease processing unless compelling legitimate grounds exist |
| **Right to complain** | Lodge complaint with supervisory authority | Contact your national data protection authority |

**Response time:** We will respond to all rights requests within **30 days**. Complex requests may be extended by a further 60 days with notification.

---

## 9. Security Measures

We implement the following technical and organisational measures to protect personal data:

| Measure | Implementation |
|---|---|
| Encryption at rest | AES-256-GCM via `security/encryption/encrypt_at_rest.py` |
| Encryption in transit | TLS 1.3; HSTS; self-signed CA for internal services |
| Access control | RBAC — 5 roles; need-to-know principle |
| Authentication | API keys + session cookies; MFA (TOTP) |
| Anonymization | 7-rule PII anonymizer applied by default |
| Audit logging | Dual-sink; 365-day retention; access-controlled |
| Anomaly detection | Suspicious behavior monitor — 6 detection rules |
| Breach response | Automated alert + TheHive case within 1 hour of detection |

---

## 10. Cookies and Tracking

TISP is an internal platform with no public web interface. Session cookies are used for authentication purposes only:

| Cookie | Purpose | Lifetime |
|---|---|---|
| `MISP_SESS` | MISP authentication session | Session (closes on browser exit) |
| `TheHive_SESS` | TheHive authentication session | 24 hours |
| `Kibana_AUTH` | Kibana session | 24 hours |

No tracking, analytics, or advertising cookies are used.

---

## 11. Data Breach Notification

In the event of a personal data breach:

1. The Operator will assess the breach within **4 hours** of detection
2. The supervisory authority will be notified within **72 hours** where the breach poses a risk to individuals (GDPR Art. 33)
3. Affected individuals will be notified **without undue delay** where the breach poses a high risk (GDPR Art. 34)
4. All breaches are documented in the audit trail and TheHive incident case

Detection is automated via `monitoring/suspicious_behavior_monitor.py`.

---

## 12. Data Protection Officer

TISP has designated a Data Protection Officer (DPO):

**DPO Contact:**  
Email: dpo@tisp.local  
Role: TISP-Auditor (access to all audit logs; read-only)

The DPO is responsible for:
- Monitoring compliance with this policy and GDPR
- Acting as point of contact for data subjects
- Cooperating with supervisory authorities
- Conducting DPIAs for high-risk processing

---

## 13. Changes to This Policy

This Privacy Policy may be updated to reflect changes in platform functionality, legal requirements, or operational practices. Material changes will be communicated to all Member organization representatives via email at least 30 days before taking effect.

The current version is always available at `governance/privacy_policy.md` in the platform repository.

---

## 14. Contact

For any questions about this Privacy Policy or data protection practices:

- **General enquiries:** admin@tisp.local
- **Data subject rights requests:** dpo@tisp.local
- **Security incidents:** security@tisp.local

---

*Privacy Policy v1.0 — TISP Threat Intelligence Sharing Platform*  
*Effective: 2026-04-17 | Next review: 2027-04-17*
