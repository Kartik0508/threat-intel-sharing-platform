# Terms of Use
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Version:** 1.0  
**Effective Date:** 2026-04-17  
**Applies To:** All TISP platform users and member organizations

---

## 1. Acceptance of Terms

By accessing or using the TISP platform ("the Platform"), you agree to be bound by these Terms of Use. If you do not agree to these terms, you must not use the Platform.

Use of the Platform is also subject to the **Data Sharing Agreement (DSA)** signed by your member organization. In the event of conflict between these Terms and the DSA, the DSA takes precedence.

---

## 2. Platform Purpose

TISP is a restricted-access cybersecurity platform for sharing threat intelligence among member organizations. The Platform may only be used for:

- Submitting, sharing, and consuming cybersecurity threat intelligence
- Analyzing indicators of compromise (IOCs) and malware artefacts
- Collaborating on incident investigation and response
- Accessing STIX/TAXII feeds for defensive cybersecurity purposes

---

## 3. Authorized Use

You may use the Platform only if you are:

1. An employee or authorized representative of a member organization with a current signed DSA
2. Assigned a valid TISP user account by a TISP-Admin
3. Using the Platform exclusively for the cybersecurity purposes described in §2

---

## 4. Prohibited Activities

The following activities are strictly prohibited and constitute grounds for immediate account suspension and legal action:

### 4.1 Data Integrity Violations

- Submitting knowingly false, fabricated, or misleading threat indicators
- Deliberately flagging legitimate IOCs as false positives to harm another organization's trust score
- Tampering with, deleting, or attempting to modify audit logs
- Circumventing the STIX/TAXII validation pipeline

### 4.2 Unauthorized Access

- Accessing data beyond your TLP authorization level
- Attempting to exploit platform vulnerabilities to escalate privileges
- Sharing your API keys, session credentials, or account access with unauthorized parties
- Using automated tools to scrape or bulk-download data beyond the 500-record approved limit

### 4.3 Misuse of Platform Data

- Using threat intelligence data for purposes other than cybersecurity defense
- Sharing TLP:AMBER or TLP:RED data outside the authorized recipient group
- Selling, licensing, or commercializing Platform data
- Using data to surveil, profile, or target individuals

### 4.4 Platform Abuse

- Attempting denial of service attacks against the Platform or its services
- Injecting malicious code, YARA rules, or STIX objects designed to harm the Platform
- Performing unauthorized penetration testing against Platform services
- Creating multiple accounts or accessing the Platform with revoked credentials

---

## 5. Data Quality Obligations

All users who submit data to the Platform are responsible for:

- Verifying IOCs with reasonable confidence before submission
- Applying appropriate TLP classifications
- Retracting false positive submissions within 24 hours of discovery
- Anonymizing personally identifiable information (PII) before submission

Failure to maintain data quality will result in trust score penalties as defined in `governance/trust_model.md`.

---

## 6. Account Security

You are responsible for:

- Protecting your TISP credentials (API keys, passwords, session tokens)
- Enabling multi-factor authentication (MFA) where required by your organization's policy
- Reporting compromised credentials to admin@tisp.local immediately
- Logging out of platform interfaces when access is complete

You must NOT:
- Share credentials with colleagues — each user must have their own account
- Store API keys in unencrypted files or public repositories
- Use the Platform from untrusted networks without VPN protection

---

## 7. Intellectual Property

- Threat intelligence data submitted by member organizations remains the intellectual property of the submitting organization
- By submitting data to TISP, you grant other member organizations a license to use that data for cybersecurity defense purposes, consistent with the applied TLP marking
- Platform software, configurations, and documentation are made available under the project's open-source license
- MISP, TheHive, OpenCTI, and ELK are third-party open-source software governed by their respective licenses

---

## 8. Privacy

Use of the Platform is governed by the **TISP Privacy Policy** (`governance/privacy_policy.md`). By using the Platform, you acknowledge that:

- Your actions on the Platform are logged in the audit trail
- Your username, IP address, and session data are recorded for security purposes
- Audit logs are retained for a minimum of 365 days
- Your data subject rights are described in the Privacy Policy

---

## 9. Platform Availability

The Platform is provided on a best-efforts basis. We do not guarantee:

- Uninterrupted access to all services
- Real-time availability of all STIX/TAXII feeds
- Zero data loss (though backups are maintained)

Planned maintenance windows will be communicated at least 24 hours in advance via admin@tisp.local.

---

## 10. Disclaimer of Warranties

THE PLATFORM IS PROVIDED "AS-IS" FOR CYBERSECURITY COLLABORATION PURPOSES. THE OPERATOR MAKES NO WARRANTIES, EXPRESS OR IMPLIED, INCLUDING:

- That threat intelligence data is accurate, complete, or timely
- That use of the data will prevent security incidents
- That the Platform will be free from errors or vulnerabilities

Member organizations are responsible for independently verifying threat intelligence before acting on it operationally.

---

## 11. Suspension and Termination

### 11.1 Grounds for Suspension

The Operator may immediately suspend or permanently revoke access for:

- Violation of any provision of these Terms
- Trust score falling below 20 (BLOCKED band)
- Three or more confirmed DSA violations
- Submission of intentionally malicious data
- Legal requirement or court order

### 11.2 Effect of Suspension

Upon suspension:
- All API keys and session credentials are immediately invalidated
- Submitted data remains on the Platform per the DSA retention terms
- The suspended organization may not create new accounts
- The Operator will provide written notice of the reason for suspension within 24 hours

### 11.3 Reinstatement

Reinstatement after suspension requires:
1. Written appeal to admin@tisp.local
2. Governance Committee review (within 30 days)
3. Remediation plan submitted and accepted
4. New DSA countersigned

---

## 12. Governing Law

These Terms are governed by the laws of [JURISDICTION]. Disputes shall be resolved as specified in the DSA §9.

---

## 13. Amendments

These Terms may be updated by the Operator with 30 days notice. Material changes will be communicated to all active users via email. Continued use of the Platform after the notice period constitutes acceptance.

---

## 14. Contact

- **Platform Administrator:** admin@tisp.local
- **Abuse / Incident Reports:** security@tisp.local
- **Data Protection:** dpo@tisp.local
- **Appeals:** admin@tisp.local (subject: "Terms of Use Appeal")

---

*Terms of Use v1.0 — TISP Threat Intelligence Sharing Platform*  
*Effective: 2026-04-17 | Next review: 2027-04-17*
