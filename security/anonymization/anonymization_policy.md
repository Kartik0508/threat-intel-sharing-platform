# TISP — Data Anonymization Policy
**Document:** Anonymization Policy  
**Version:** 1.0  
**Date:** 2026-04-17  
**Reference:** master_reference_report §7.3, GDPR Art. 5 & Art. 25  

---

## 1. Purpose

This policy defines the rules and procedures for anonymizing personally identifiable
information (PII) within threat intelligence data before it is stored, shared, or
published on the TISP platform.

Anonymization is a core privacy-by-design control (GDPR Art. 25) and is mandatory
for any data submission that may contain PII.

---

## 2. Scope

This policy applies to:

- All MISP events submitted by member organizations
- All STIX 2.1 bundles generated for TAXII publication
- All threat reports imported from external OSINT feeds
- Any data containing free-text fields where PII may appear

---

## 3. Anonymization Trigger Conditions

Anonymization is applied automatically when **any** of the following conditions is met:

| Condition | Trigger |
|---|---|
| TLP tag is AMBER, AMBER+STRICT, or RED | Automatically triggered |
| `ANONYMIZER_FORCE=true` in `.env` | Always anonymize regardless of TLP |
| `--force` CLI flag | Always anonymize regardless of TLP |

Data tagged TLP:GREEN or TLP:CLEAR/WHITE is not automatically anonymized unless
`--force` is specified.  Organizations MAY opt in to anonymize lower-TLP data.

---

## 4. Anonymization Rules (§7.3)

All seven rules are implemented in `security/anonymization/data_anonymizer.py`.

| # | Data Type | Method | Input Example | Output Example |
|---|---|---|---|---|
| R1 | IPv4 Address | Zero last octet | `192.168.1.55` | `192.168.1.0` |
| R2 | IPv6 Address | Truncate to /48 prefix | `2001:db8::1` | `2001:db8::/48` |
| R3 | Email address | SHA-256 hash of local part (first 6 hex chars) | `user@corp.com` | `a3f4b2@corp.com` |
| R4 | Personal name | Deterministic role label | `John Smith` | `Analyst-047` |
| R5 | Organization name | Deterministic sector label | `ACME Corp` | `Finance-Org-03` |
| R6 | Phone number | Replace every digit with `X` | `+1-555-123-4567` | `+X-XXX-XXX-XXXX` |
| R7 | File path | Strip username from home directory path | `/home/jsmith/file` | `/home/[user]/file` |

### 4.1 Consistency Guarantee

- **Personal names (R4):** The same name always maps to the same role label within
  a session.  Cross-run consistency is achieved by loading a saved consistency map
  with `--load-map`.
- **Organization names (R5):** Same guarantee as names.  Labels are deterministic
  (derived from SHA-256 hash), so the same org always maps to the same sector label
  even without a saved map.
- **Hashed emails (R3):** Deterministic by construction — same email always produces
  the same anonymized address.

### 4.2 Scope of Application per Data Type

| Field | Rule Applied |
|---|---|
| MISP `Attribute.value` (ip-dst/src) | R1 or R2 (direct) |
| MISP `Attribute.value` (email-*) | R3 (direct) |
| MISP `Attribute.value` (phone-number) | R6 (direct) |
| MISP `Attribute.value` (filename) | R7 (direct) |
| MISP `Attribute.value` (text/comment/other) | R1–R7 (free-text scan) |
| MISP `Attribute.comment` | R1–R7 (free-text scan) |
| MISP `Event.info` | R1–R7 (free-text scan) |
| STIX SDO text fields (name, description, aliases) | R1–R7 (free-text scan) |
| STIX `indicator.pattern` | R1, R2, R3 (direct from pattern) |

---

## 5. Data Fields NOT Anonymized

The following fields are preserved in full:

- Cryptographic hashes (MD5, SHA-1, SHA-256, SHA-512) — these are IOC values, not PII
- Domain names and URLs — these are IOC values
- MISP attribute `type` and `category` metadata
- STIX object `id`, `type`, `spec_version`, `created`, `modified`
- TLP marking definition references
- MITRE ATT&CK technique IDs (T1059, etc.)

---

## 6. Obligations on Member Organizations (DSA Clause 6)

Per the Data Sharing Agreement (governance/data_sharing_agreement.md), all member
organizations **must**:

1. Anonymize PII before submission where operationally feasible.
2. Tag submissions containing potential PII with TLP:AMBER or higher.
3. Report any accidental PII submission to the platform administrator within 24 hours.
4. Not attempt to re-identify anonymized data.

---

## 7. GDPR Alignment

| GDPR Article | Requirement | Implementation |
|---|---|---|
| Art. 5(1)(b) | Purpose limitation | PII stripped before sharing; used only for defensive security |
| Art. 5(1)(c) | Data minimisation | Only security-relevant fields retained; personal details removed |
| Art. 5(1)(e) | Storage limitation | Anonymized data no longer constitutes personal data under GDPR |
| Art. 25 | Privacy by design | Anonymization default ON for AMBER+ data; encryption always enabled |
| Art. 32 | Security of processing | AES-256 at rest + TLS 1.3 in transit applied after anonymization |

---

## 8. Implementation Reference

| Component | File |
|---|---|
| PII stripping engine | `security/anonymization/data_anonymizer.py` |
| Called from ingestion pipeline | `scripts/ingestion/feed_normalizer.py` |
| Applied before STIX publication | `stix_taxii/stix_bundle_generator.py` |
| Policy document (this file) | `security/anonymization/anonymization_policy.md` |

---

## 9. Audit Trail

Every anonymization run is logged with:
- Timestamp and operator identity
- Number of attributes/objects processed
- Count of PII items replaced per type (IPv4, email, name, etc.)
- Whether dry-run mode was used

Logs are written to the standard TISP audit trail (ELK index `tisp-audit-*`).

---

*Policy last reviewed: 2026-04-17*  
*Next review: 2026-10-17 (6-month cycle)*
