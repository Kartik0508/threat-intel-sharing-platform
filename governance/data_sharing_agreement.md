# Data Sharing Agreement (DSA)
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Document Type:** Governance — Binding Agreement Template  
**Version:** 1.0  
**Effective Date:** [DATE OF SIGNING]  
**Classification:** TISP INTERNAL — RESTRICTED

---

## Parties

**Party A (Platform Operator):**  
TISP Governance Committee ("the Operator")  
Contact: admin@tisp.local  

**Party B (Member Organization):**  
Organization Name: ___________________________  
Primary Contact: ___________________________  
Email: ___________________________  
Organization Type: ☐ CSIRT ☐ ISAC ☐ Commercial ☐ Government ☐ Academic  
Sector: ___________________________  
Jurisdiction: ___________________________  

---

## Recitals

WHEREAS:

(A) The Operator maintains a Threat Intelligence Sharing Platform (TISP) for the purpose of sharing cybersecurity threat intelligence among trusted member organizations.

(B) The Member Organization ("Member") wishes to join TISP as a data contributor and/or consumer.

(C) Both parties wish to define the terms under which threat intelligence data shall be shared.

NOW THEREFORE, the parties agree as follows:

---

## §1 — Definitions

| Term | Definition |
|---|---|
| **IOC** | Indicator of Compromise — technical artefact indicating a potential security threat (IP address, domain, file hash, URL, email address) |
| **STIX Bundle** | A STIX 2.1 formatted collection of threat intelligence objects |
| **TLP** | Traffic Light Protocol — data sensitivity classification (WHITE/GREEN/AMBER/RED) |
| **Trust Score** | Numeric score (0–100) representing a Member's reliability and compliance |
| **Trust Band** | Score bracket: HIGH(≥80), MEDIUM(50–79), LOW(20–49), BLOCKED(<20) |
| **DSA** | This Data Sharing Agreement |
| **DPO** | Data Protection Officer designated by the Operator |
| **PII** | Personally Identifiable Information as defined under GDPR Art. 4(1) |
| **False Positive** | An IOC submitted by a Member that is subsequently verified as non-malicious |

---

## §2 — Purpose and Legal Basis

### 2.1 Purpose

Data shared under this DSA is used exclusively for:
- Cybersecurity threat detection and prevention
- Incident investigation and response
- Collective defense through correlated threat intelligence
- Compliance with information security obligations

Data may NOT be used for:
- Commercial purposes beyond cybersecurity defense
- Surveillance of individuals
- Profiling or marketing activities
- Sharing outside the TISP platform without explicit consent

### 2.2 Lawful Basis

Processing under this DSA is based on:
- **Legitimate interests** (GDPR Art. 6(1)(f)) — collective cybersecurity defense
- **Legal obligation** (GDPR Art. 6(1)(c)) — where incident reporting is legally required
- **Contractual necessity** (GDPR Art. 6(1)(b)) — as defined in this DSA

---

## §3 — Data Types and Classification

### 3.1 Data Types Covered

| Category | Examples | Default TLP |
|---|---|---|
| Network indicators | Malicious IPs, domains, URLs, ports | GREEN |
| File indicators | MD5/SHA1/SHA256 hashes, YARA rules | GREEN |
| Email indicators | Phishing sender addresses, subject patterns | AMBER |
| Infrastructure indicators | C2 server details, hosting ASNs | GREEN |
| Malware metadata | Family name, behavior, capabilities | GREEN |
| TTP information | MITRE ATT&CK techniques, campaign data | AMBER |
| Vulnerability information | CVE identifiers, exploit details | AMBER |

### 3.2 Data NOT Covered

The following data types are **prohibited** from submission unless explicitly approved:
- Personal data of victims (names, addresses, account details)
- National security classified information
- Data subject to attorney-client privilege
- Data covered by non-disclosure agreements with third parties

### 3.3 TLP Handling Requirements

| TLP | Who May Receive | Redistribution |
|---|---|---|
| WHITE | Public; any TISP member | Freely redistributable |
| GREEN | TISP members only | Community redistribution permitted |
| AMBER | Named recipients only | No redistribution; need-to-know only |
| RED | Explicit recipients only | No redistribution; direct action only |

---

## §4 — Member Obligations

### 4.1 Data Quality

Members MUST:
- Submit only IOCs that have been verified or assessed with reasonable confidence
- Include threat level classification (HIGH/MEDIUM/LOW) for each submission
- Retract submissions found to be false positives within 24 hours of discovery
- Apply appropriate TLP classification reflecting actual sensitivity

### 4.2 Privacy and Anonymization

Members MUST:
- Anonymize PII before submission — the TISP anonymizer (`data_anonymizer.py`) MUST be applied to free-text fields
- NOT submit personally identifiable information unless covered by a separate processing agreement
- Apply GDPR data minimisation principles — submit only security-relevant data

### 4.3 Security Requirements

Members MUST:
- Use HTTPS/TLS 1.3 for all API connections
- Protect API keys and session credentials
- Notify the Operator within 24 hours of any credential compromise
- Implement MFA for all TISP user accounts
- Comply with the TISP session policy (`auth/session_policy.md`)

### 4.4 Acceptable Use

Members MUST NOT:
- Attempt to access data beyond their TLP authorization level
- Perform bulk exports exceeding 500 records without prior approval
- Attempt to identify individual users or data subjects from submitted IOCs
- Reverse-engineer or circumvent platform security controls
- Share platform credentials with unauthorized parties

---

## §5 — Operator Obligations

The Operator MUST:
- Maintain platform availability at ≥99% uptime (excluding scheduled maintenance)
- Notify Members of scheduled downtime ≥24 hours in advance
- Protect all submitted data with AES-256-GCM encryption at rest and TLS 1.3 in transit
- Enforce RBAC ensuring Members can access only their authorized data
- Maintain audit logs for a minimum of 365 days
- Notify Members of a data breach within 72 hours of detection
- Process data subject rights requests (erasure, access, portability) within 30 days
- Not share Member data with third parties without explicit written consent

---

## §6 — Trust Score Framework

### 6.1 Initial Score

All new Members receive an initial trust score of **50 (MEDIUM band)**, subject to manual review by the Operator.

### 6.2 Score Components

| Component | Points | Condition |
|---|---|---|
| Base score | 50 | All members |
| Verified organization | +10 | DSA signed + admin-verified |
| DSA signed | +10 | This agreement |
| Submission history | 0–20 | Based on clean submission rate |
| Peer endorsements | 0–10 | Up to 2 endorsements (5 pts each) |
| False positive penalty | 0–30 | Per FP rate |
| Policy violation | −20 | Per confirmed violation |

### 6.3 Trust Bands and Consequences

| Band | Score Range | Sharing Access | Review Required |
|---|---|---|---|
| HIGH | ≥ 80 | Auto-share; full TAXII access | Annual |
| MEDIUM | 50–79 | Analyst review before publish | Quarterly |
| LOW | 20–49 | Quarantine; admin review only | Immediate |
| BLOCKED | < 20 | No access; suspension pending | Immediate |

### 6.4 Appeals

A Member may appeal a trust score change by submitting a written request to admin@tisp.local within 14 days. The Governance Committee will review within 30 days.

---

## §7 — Withdrawal and Termination

### 7.1 Voluntary Withdrawal

A Member may withdraw from TISP at any time by providing 30 days written notice to admin@tisp.local.

Upon withdrawal:
- All Member-attributed IOCs are removed from active sharing within 24 hours
- Historical data retained in audit logs for the minimum retention period (365 days) unless erasure is requested
- Trust score record archived for regulatory purposes
- API keys and session credentials revoked immediately upon notice

### 7.2 Operator-Initiated Termination

The Operator may immediately suspend or terminate a Member's access for:
- Trust score falling below 20 (BLOCKED band)
- Three or more confirmed policy violations
- Submission of intentionally malicious or false data
- Non-compliance with this DSA
- Legal requirement or regulatory order

### 7.3 Data Retention After Exit

| Data Type | Retention After Exit |
|---|---|
| IOC data attributed to Member | Retained for active sharing; accessible to remaining members per TLP |
| Audit logs | 365 days minimum (GDPR Art. 30) |
| Trust score history | 3 years |
| Member contact details | Deleted within 30 days unless legal requirement applies |

---

## §8 — Liability and Indemnification

### 8.1 Limitation of Liability

The Operator provides the TISP platform "as-is" for cybersecurity collaboration purposes. The Operator shall not be liable for:
- Inaccurate threat intelligence submitted by Member organizations
- Actions taken by Members based on platform data
- Service interruptions lasting less than 4 hours per month
- Consequences of acting on IOC data without independent verification

### 8.2 Member Liability

The Member shall indemnify the Operator against claims arising from:
- Submission of false, inaccurate, or malicious data
- Unauthorized use of the platform or platform data
- Breach of this DSA
- Violation of applicable data protection law

---

## §9 — Governing Law and Dispute Resolution

- **Governing Law:** The laws of [JURISDICTION]
- **Dispute Resolution:** Good-faith negotiation first (30 days); then binding arbitration
- **Arbitration:** [ARBITRATION BODY], [LOCATION]
- **Language:** English

---

## §10 — Amendments

This DSA may be amended by the Operator with 30 days written notice to all Members. Continued use of the platform after the notice period constitutes acceptance. Members who do not accept amendments must withdraw within the notice period.

---

## §11 — Signatures

By signing below, both parties agree to be bound by the terms of this Data Sharing Agreement.

**Platform Operator — TISP Governance Committee**

Signed: ___________________________ Date: _______________  
Name: ___________________________  
Title: ___________________________  

**Member Organization**

Signed: ___________________________ Date: _______________  
Name: ___________________________  
Title: ___________________________  
Organization: ___________________________  

---

*DSA Version 1.0 — TISP Threat Intelligence Sharing Platform*  
*Template maintained by TISP Platform Administrator*  
*Legal review recommended before production use*
