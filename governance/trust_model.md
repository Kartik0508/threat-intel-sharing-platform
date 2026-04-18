# Trust Model
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Document Type:** Governance — Trust Framework  
**Section Reference:** §7.4 of Master Reference Report  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## 1. Purpose

The TISP Trust Model defines how member organizations are assessed, scored, and classified to determine their data sharing privileges. The model ensures that:

- High-quality, reliable contributors receive broader sharing access
- Organizations submitting inaccurate or malicious data are progressively restricted
- Trust is earned over time through demonstrated reliability
- The platform maintains data quality through accountability

---

## 2. Trust Score Formula

Each member organization is assigned a numeric trust score in the range **0–100**, calculated as:

```
Score = Base
      + verified_bonus
      + dsa_bonus
      + history_bonus
      + endorsement_bonus
      - fp_penalty
      - violation_penalty
```

### 2.1 Component Breakdown

| Component | Points | Condition |
|---|---|---|
| **Base score** | 50 | All member organizations start here |
| **Verified organization** | +10 | Admin-verified identity (government registry, CERT membership, etc.) |
| **DSA signed** | +10 | Current, signed Data Sharing Agreement on file |
| **Submission history** | 0–20 | Proportional to clean submission rate (see §2.2) |
| **Peer endorsements** | 0–10 | Up to 2 endorsements from HIGH-band orgs (5 pts each) |
| **False positive penalty** | 0–30 | Applied per FP rate (see §2.3) |
| **Violation penalty** | −20 per | Per confirmed policy violation |

### 2.2 History Bonus Calculation

The history bonus rewards consistent, accurate IOC submissions:

```
history_bonus = (clean_submissions / total_submissions) × 20
```

- **clean_submissions**: IOCs not subsequently flagged as false positive or disputed
- **total_submissions**: All IOCs submitted by the organization
- Capped at 20 points maximum
- Only calculated after ≥ 10 total submissions (below this threshold: 0 bonus)

### 2.3 False Positive Penalty

```
fp_rate = false_positives / total_submissions
fp_penalty = fp_rate × 30
```

- Capped at 30 points maximum penalty
- Applied proportionally — a 100% FP rate results in −30
- FP flags must be confirmed by a TISP-Analyst or TISP-Admin before penalty is applied

### 2.4 Violation Penalty

Each confirmed policy violation deducts **20 points**:

| Violation Type | Examples |
|---|---|
| Intentional false positive submission | Submitting known-good IPs as malicious |
| DSA breach | Unauthorized data export; sharing outside platform |
| Unauthorized access attempt | Attempting to access data beyond TLP authorization |
| API abuse | Rate limit violations; bulk export without approval |
| Credential compromise | Sharing or losing API keys |

Violations are recorded by TISP-Admin via `scripts/trust_score.py --violation --org [ORG]`.

---

## 3. Trust Bands and Sharing Privileges

Organizations are classified into four trust bands based on their score:

| Band | Score Range | Color | Sharing Access | Review Cycle |
|---|---|---|---|---|
| **HIGH** | ≥ 80 | Green | Full auto-share; TAXII access; all TLP levels (per DSA) | Annual |
| **MEDIUM** | 50–79 | Amber | Submissions require analyst review before publication | Quarterly |
| **LOW** | 20–49 | Orange | Quarantine — submissions held; admin review only | Immediate |
| **BLOCKED** | < 20 | Red | No platform access; suspension pending | Immediate |

### 3.1 Auto-Share (HIGH band)

Organizations in the HIGH band have their IOC submissions automatically published to the TAXII feed after basic validation (STIX format check, duplicate check). No analyst review is required.

### 3.2 Analyst Review (MEDIUM band)

Submissions from MEDIUM-band organizations enter a review queue. A TISP-Analyst must:
1. Verify the IOC is plausibly malicious (sanity check)
2. Confirm TLP classification is appropriate
3. Approve or reject the submission

Approved submissions proceed to TAXII publication. Rejected submissions are returned to the submitting org with a reason.

### 3.3 Quarantine (LOW band)

Submissions from LOW-band organizations are quarantined:
- Not visible to other member organizations
- Not published to TAXII feed
- Accessible only to TISP-Admin for investigation
- Admin may escalate to manual review or return to submitter

### 3.4 Blocked

BLOCKED organizations cannot log in to the platform. All API access is rejected with HTTP 403. Admin is notified immediately. A suspension decision is made within 5 business days.

---

## 4. Trust Events

### 4.1 Event Types

All trust score changes are logged as trust events in `.trust_scores.json` history:

| Event Type | Trigger | Delta |
|---|---|---|
| `bootstrap` | Initial onboarding | Score set to calculated value |
| `false_positive` | Analyst flags an IOC as FP | Recalculated (FP rate update) |
| `endorsement` | HIGH-band org endorses this org | +5 (max 2 endorsements) |
| `violation` | Admin confirms DSA breach | −20 |
| `recalculate` | Manual recalculation by admin | Delta varies |
| `suspend` | Admin suspends organization | Score set to 0; band = BLOCKED |

### 4.2 Event Log Format

```json
{
  "timestamp": "2026-04-17T08:01:27Z",
  "event_type": "false_positive",
  "delta": -5,
  "note": "Flagged IOC 198.51.100.47 as FP by OrgBeta"
}
```

---

## 5. Simulation Organization Reference Scores (§11)

The following organizations are provisioned in the simulation environment with reference trust scores:

| Organization | Sector | Score | Band | Configuration |
|---|---|---|---|---|
| OrgAlpha | Finance | 85–90 | HIGH | Verified, DSA signed, high history bonus, 1 endorsement |
| OrgBeta | Healthcare | 60 | MEDIUM | Verified, DSA signed, FP penalty applied |
| OrgGamma | Energy | 80 | HIGH | Verified, DSA signed, clean history |
| OrgDelta | Government | 90 | HIGH | Verified, DSA signed, excellent history, 2 endorsements |
| OrgEpsilon | Academic | 30 | LOW / BLOCKED | Verified, DSA signed, multiple violations |

These are bootstrapped using `scripts/trust_score.py --bootstrap`.

---

## 6. Score Lifecycle

```
Onboarding
    │
    ▼
Initial Score = 50 (Base) + verified_bonus + dsa_bonus
    │
    ▼
Score increases:
  ├── High clean submission rate → +history_bonus (max 20)
  └── Peer endorsements → +5 each (max 2)
    │
    ▼
Score decreases:
  ├── False positives → FP penalty recalculated
  └── Policy violations → −20 each
    │
    ▼
Score crosses threshold → Band changes
  ├── Drops below 50 → MEDIUM → analyst review required
  ├── Drops below 20 → LOW → quarantine
  └── Drops below 20 → BLOCKED → suspension
    │
    ▼
Recovery (if applicable):
  ├── Clean submissions restore history bonus
  ├── New endorsements
  └── Admin discretion: manual score restoration
```

---

## 7. Endorsement Rules

- Only organizations in the **HIGH band** may endorse others
- Each organization may receive a maximum of **2 endorsements** (10 points total)
- An endorsement is not revocable once given
- Organizations may NOT endorse themselves or subsidiaries
- Endorsements are logged in the trust history and visible to admins

---

## 8. Appeals and Disputes

### 8.1 Score Appeal

An organization may appeal a score change within **14 days** by emailing admin@tisp.local with:
- The event being disputed
- Evidence supporting the appeal
- Proposed corrective action

The Governance Committee reviews appeals within **30 days**.

### 8.2 False Positive Disputes

If an organization disputes a false positive flag applied to their submission:
1. Submit evidence that the IOC is genuinely malicious
2. A TISP-Admin reviews the evidence
3. If upheld, the FP record is removed and score recalculated
4. If rejected, the FP stands and may be escalated to the Governance Committee

---

## 9. Privacy Considerations

- Trust scores are visible to TISP-Admin and TISP-Auditor
- Individual scores are NOT visible to other member organizations (only aggregate band is shared)
- Score history is retained for **3 years** for accountability purposes
- Score data is pseudonymous — org names only; no individual personal data
- Automated score changes are logged in `monitoring/audit_logger.py` under the `admin` category

---

## 10. Technical Implementation

| Component | File | Description |
|---|---|---|
| Trust score engine | `scripts/trust_score.py` | Formula calculation; event logging; state management |
| State file | `.trust_scores.json` | Per-org records: score, band, history, counts |
| CLI operations | `trust_score.py --list/--org/--false-positive/--endorse/--violation/--suspend/--bootstrap` | Admin operations |
| Audit integration | `monitoring/audit_logger.py` | All score changes logged as admin events |
| Report integration | `monitoring/report_generator.py` | Source Reliability Report includes trust data |

---

*Trust Model v1.0 — TISP Threat Intelligence Sharing Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
