# User Training Guide
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §14 User Training & Onboarding  
**Audience:** TISP Members — Analysts, Contributors, Read-Only Users  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## Overview

This guide covers everything a TISP member needs to get started: accessing the platform, submitting threat intelligence, consuming IOC feeds, and interpreting dashboards. No prior MISP or TheHive experience is required.

**Quick navigation:**

| Task | Section |
|---|---|
| Log in for the first time | §1 |
| Set up MFA | §1.3 |
| Submit IOCs | §2 |
| View and search threat intelligence | §3 |
| Consume the TAXII feed | §4 |
| Investigate a case in TheHive | §5 |
| Read Kibana dashboards | §6 |
| Understand TLP markings | §7 |
| Understand your trust score | §8 |
| Get help | §9 |

---

## 1. Accessing TISP

### 1.1 Platform URLs

| Service | URL | Purpose |
|---|---|---|
| MISP | `https://misp.tisp.local` | Threat intelligence repository, IOC submission |
| TheHive | `https://thehive.tisp.local` | Case management, incident response |
| Kibana | `https://kibana.tisp.local` | Dashboards, search, trend analysis |
| OpenCTI | `https://opencti.tisp.local` | ATT&CK graph, campaign visualization |
| TAXII | `https://taxii.tisp.local` | Machine-to-machine IOC feed |

> **Note:** All URLs use HTTPS with a self-signed certificate. Your browser will show a security warning — accept the exception or import the TISP CA certificate (provided by your admin).

### 1.2 First Login

1. Navigate to `https://misp.tisp.local`
2. Enter the username and temporary password provided by your TISP administrator
3. You will be prompted to change your password on first login
4. Password requirements: ≥ 12 characters, mix of uppercase, lowercase, numbers, and symbols

### 1.3 Setting Up MFA (Required)

TISP requires TOTP (Time-based One-Time Password) MFA for all accounts.

**MISP MFA setup:**

1. After login, click your username (top-right) → **My Profile**
2. Scroll to **Authentication** → click **Enable TOTP**
3. Scan the QR code with your authenticator app:
   - Recommended: **Google Authenticator**, **Authy**, or **Aegis** (Android)
4. Enter the 6-digit code shown in the app to confirm
5. **Save your backup codes** — these are shown once. Store them securely offline.

**TheHive MFA setup:**

1. Log in to `https://thehive.tisp.local`
2. Click your avatar (top-right) → **Profile**
3. Under **Security** → **Two-Factor Authentication** → **Enable**
4. Scan QR code and confirm with a 6-digit code

> If you lose your authenticator app, contact your TISP administrator to reset MFA. Do not share your TOTP codes or backup codes.

---

## 2. Submitting Threat Intelligence

### 2.1 Understanding MISP Events

All threat intelligence in TISP is organized into **events**. An event represents a threat report and contains:
- **Attributes** — the actual IOCs (IPs, domains, hashes, URLs, email addresses)
- **Tags** — TLP classification, MITRE ATT&CK tags, threat actors
- **Objects** — structured groupings (network activity, file objects, malware samples)

### 2.2 Creating an Event via the MISP Web UI

1. Log in to `https://misp.tisp.local`
2. Click **Event Actions** → **Add Event**
3. Fill in the form:

   | Field | Guidance |
   |---|---|
   | **Date** | Date the threat was observed (not today's date unless it happened today) |
   | **Distribution** | How widely to share — see TLP guide in §7 |
   | **Threat Level** | HIGH / MEDIUM / LOW / UNDEFINED |
   | **Analysis** | Initial / Ongoing / Complete |
   | **Event Info** | One-line description: e.g., `Cobalt Strike C2 — April 2026` |

4. Click **Submit**

### 2.3 Adding Attributes (IOCs)

After creating the event:

1. Click **Add Attribute** (or the **+** button)
2. Select the **Category** and **Type**:

   | IOC Type | Category | Type |
   |---|---|---|
   | IP address (destination) | Network activity | `ip-dst` |
   | Domain name | Network activity | `domain` |
   | URL | Network activity | `url` |
   | MD5 hash | Payload delivery | `md5` |
   | SHA-256 hash | Payload delivery | `sha256` |
   | Email sender | Payload delivery | `email-src` |
   | Filename | Payload delivery | `filename` |
   | YARA rule | Antivirus detection | `yara` |

3. Enter the **Value** (e.g., `45.142.212.55`)
4. Set **IDS flag** to ✅ if the IOC should generate IDS/SIEM alerts
5. Add a **Comment** to explain context: `C2 server seen in Cobalt Strike campaign, April 2026`
6. Click **Submit**

### 2.4 Adding Tags (TLP + ATT&CK)

Tags are critical for controlling who can see your data.

**Apply TLP tag:**
1. In the event view, click the tag icon next to the event title
2. Search for `tlp:` → select the appropriate TLP level (see §7)
3. Click **Apply**

**Apply ATT&CK tag:**
1. Search for the technique: e.g., `mitre-attack:T1071` (Application Layer Protocol)
2. Click **Apply**

### 2.5 Bulk IOC Import (Contributors)

For submitting large lists of IOCs:

```bash
# Prepare a CSV file: type,value,comment
# Example: ip-dst,45.142.212.55,Cobalt Strike C2

# Run the bulk import script
python3 scripts/ingestion/misp_ioc_ingest.py \
  --file /path/to/your_iocs.csv \
  --event-title "April 2026 Campaign IOCs" \
  --threat-level HIGH \
  --tlp green
```

Or use the MISP UI import: **Event Actions** → **Import from...** → **Freetext Import** (paste a list of IPs/domains/hashes).

### 2.6 Submission Quality Standards

Before submitting, ensure:

- [ ] At least one TLP tag is applied
- [ ] Threat level is set appropriately
- [ ] All IOCs have context comments explaining where/when observed
- [ ] No personal data (PII) is included — the platform will anonymize it, but pre-anonymizing improves accuracy
- [ ] False positives are not submitted (impacts your trust score — see §8)

---

## 3. Viewing and Searching Threat Intelligence

### 3.1 Browsing Events

1. Go to `https://misp.tisp.local`
2. Click **List Events** in the top menu
3. Use filters:
   - **Date range** — filter by submission date
   - **Organization** — filter by contributing member org
   - **Tags** — filter by TLP, ATT&CK, or threat actor
   - **Search** — full-text search across event info and attributes

### 3.2 Searching for a Specific IOC

**Quick search:**
1. Click **Attributes** → **Search Attributes**
2. Enter the value (IP, domain, hash, etc.)
3. Results show all events containing that IOC

**Global search:**
- Use the search bar at the top of any page — searches across events, attributes, and objects

### 3.3 Exporting IOCs

From any event:
- Click **Download** → choose format:
  - **CSV** — spreadsheet-compatible list of all attributes
  - **STIX 2** — machine-readable STIX 2.1 bundle
  - **OpenIOC** — XML format for some SIEMs
  - **Suricata** — ready-to-deploy IDS rules

### 3.4 MISP Feeds

Pre-configured threat feeds are available:

1. Click **Sync Actions** → **Feeds**
2. Enabled feeds include CIRCL OSINT, Abuse.ch URLhaus, ESET Malware Hashes, and others
3. Click **Fetch and Store All** to pull the latest feed data

---

## 4. Consuming the TAXII Feed

External tools (SIEMs, firewalls, other MISP instances) can subscribe to TISP's TAXII 2.1 feed.

### 4.1 Available Collections

| Collection | Contents | TLP Levels |
|---|---|---|
| `iocs` | Curated IOCs: IP, domain, hash, URL | WHITE, GREEN |
| `threat-reports` | Full STIX bundles with reports, TTPs | WHITE, GREEN, AMBER |
| `yara-rules` | YARA detection rules as STIX indicators | WHITE, GREEN |

### 4.2 TAXII Credentials

Request TAXII credentials from your TISP administrator by providing:
- Organization name
- Primary contact email
- Intended use case
- Signed DSA (Data Sharing Agreement)

### 4.3 Using the TAXII Client

```bash
# List available collections
python3 stix_taxii/taxii_client.py --list-collections

# Pull all IOCs since a specific date
python3 stix_taxii/taxii_client.py \
  --ingest --collection iocs \
  --since 2026-04-01

# Dry run — validate bundles without writing to MISP
python3 stix_taxii/taxii_client.py \
  --ingest --collection iocs --dry-run
```

### 4.4 Direct API Access

```bash
# Discovery
curl -sk -u taxii-readonly:<password> \
  -H "Accept: application/taxii+json;version=2.1" \
  https://taxii.tisp.local/taxii2/

# Get IOCs updated after a specific time
curl -sk -u taxii-readonly:<password> \
  -H "Accept: application/stix+json;version=2.1" \
  "https://taxii.tisp.local/taxii2/tisp/collections/iocs/objects/?added_after=2026-04-01T00:00:00Z"
```

---

## 5. TheHive — Case Management

TheHive is used for incident response when a TISP event triggers a high-severity alert.

### 5.1 Viewing Cases

1. Navigate to `https://thehive.tisp.local`
2. Click **Cases** in the left sidebar
3. Cases are auto-created from MISP events with threat level HIGH or MEDIUM (see integration rules)

### 5.2 Working a Case

**Case fields:**

| Field | Meaning |
|---|---|
| **Title** | Derived from MISP event info |
| **Severity** | Critical / High / Medium / Low |
| **Status** | Open / In Progress / Resolved / Closed |
| **Assignee** | The analyst responsible |
| **Observables** | The IOCs attached to this case (auto-imported from MISP) |
| **Tasks** | Checklist of investigation steps |

**Typical workflow:**

1. Open the case → click **Assign to me**
2. Review the **Observables** tab — check Cortex analyzer results (VT, AbuseIPDB, Shodan)
3. Add **Tasks**: `Verify IOC`, `Check internal logs`, `Block IP`, `Notify stakeholders`
4. Complete tasks as you work through the investigation
5. Add **Timeline** entries: record when each action was taken
6. When resolved: change Status to **Resolved** → add **Summary** → **Close**

### 5.3 Adding Observables Manually

1. Open a case → **Observables** tab → **+**
2. Enter the data type (ip, domain, hash, url, email, filename)
3. Enter the value
4. Optionally check **Run all analyzers** — Cortex will automatically enrich the observable

### 5.4 Cortex Analyzer Results

When an observable is analyzed by Cortex, results appear in the **Observables** tab under each IOC:

| Analyzer | What it tells you |
|---|---|
| VirusTotal | Detection count (e.g., 45/70 engines), malware family name |
| AbuseIPDB | Abuse confidence score (0–100), number of reports, country |
| Shodan | Open ports, organization, known vulnerabilities |
| MaxMind GeoIP | Country, city, ASN |
| URLScan.io | Screenshot of the page, detected technologies, malicious verdict |

A **Malicious** verdict from VirusTotal (>10 detections) or AbuseIPDB confidence >80 is strong evidence for blocking.

---

## 6. Kibana Dashboards

Kibana provides real-time visibility into the TISP platform.

### 6.1 Accessing Dashboards

1. Navigate to `https://kibana.tisp.local`
2. Click **Dashboards** in the left sidebar

### 6.2 Available Dashboards

| Dashboard | Purpose |
|---|---|
| **Threat Overview** | Platform-wide IOC counts, threat levels, top contributing orgs |
| **Source Reliability** | Trust scores by organization, false positive rates, trend |
| **Sharing Trends** | IOC submission volume over time, by type and TLP level |
| **Incident Heatmap** | Attack patterns by hour-of-day and day-of-week |
| **Compliance Audit** | Audit event breakdown, access patterns, anomaly indicators |

### 6.3 Key Panels Explained

**Threat Overview:**
- **IOC Count by Type** — bar chart showing relative volume of IPs, domains, hashes, URLs
- **Threat Level Distribution** — pie chart; a large "HIGH" slice means active incidents
- **Top Contributing Organizations** — leaderboard by submission count

**Source Reliability:**
- **Trust Score Gauge** — your organization's current trust score (0–100)
- **False Positive Rate** — percentage of your IOCs later flagged as false positives
- **Band Distribution** — how many orgs are HIGH/MEDIUM/LOW/BLOCKED

**Sharing Trends:**
- **Daily IOC Volume** — line chart over the selected time range
- **IOC Spike Indicator** — alert marker when volume exceeds 2× the daily average

### 6.4 Filtering Dashboards

All dashboards support:
- **Time picker** (top right): Last 24h / 7d / 30d / custom range
- **Search bar**: Kibana Query Language (KQL) — e.g., `threat_level: HIGH and org: OrgAlpha`
- **Click-through**: Click any bar, slice, or data point to filter all panels by that value

---

## 7. TLP Traffic Light Protocol

TLP controls how far threat intelligence can be shared.

| Label | Color | Meaning | TISP Behavior |
|---|---|---|---|
| **TLP:WHITE** | ⬜ White | Unlimited distribution, public | Published to TAXII public feed; all members |
| **TLP:GREEN** | 🟢 Green | Community-wide, not public web | Shared with all authenticated TISP members |
| **TLP:AMBER** | 🟡 Amber | Limited to named organizations | Shared only with orgs in the event's sharing group |
| **TLP:RED** | 🔴 Red | Recipient-only, no further sharing | Not published to TAXII; visible only to explicit recipients |

**Rules:**
- Always apply the most restrictive TLP level that still allows useful sharing
- Never re-share TLP:AMBER or TLP:RED data outside the stated recipients
- If unsure, start with TLP:GREEN — it can be downgraded later if appropriate

---

## 8. Your Trust Score

TISP calculates a trust score for every member organization. This score determines how your contributions are treated.

### 8.1 Trust Bands

| Band | Score Range | Effect |
|---|---|---|
| **HIGH** | 80–100 | Contributions auto-shared with all members |
| **MEDIUM** | 50–79 | Analyst review required before sharing |
| **LOW** | 20–49 | Quarantined; administrator review only |
| **BLOCKED** | 0–19 | Submissions rejected; access restricted |

### 8.2 Score Components

Your score starts at **50** and is adjusted by:

| Factor | Effect |
|---|---|
| Identity verified by TISP admin | +10 |
| Data Sharing Agreement signed | +10 |
| Submission history (accuracy) | Up to +20 |
| Peer endorsements from other members | Up to +10 |
| False positive rate | Up to −30 |
| Policy violations | −20 per violation |

### 8.3 Improving Your Score

- Submit accurate, contextual, well-tagged IOCs
- Avoid submitting IOCs that turn out to be false positives
- Respond promptly to analyst review requests
- Get endorsements from other HIGH-trust members
- Ensure your DSA is signed and your identity is verified

### 8.4 Checking Your Score

```bash
# View your organization's current score and band
python3 scripts/trust_score.py --scores

# View score history for your org
python3 scripts/trust_score.py --scores | grep "OrgName"
```

Or ask your TISP administrator to show you the current score report.

---

## 9. Getting Help

### 9.1 Common Issues

| Problem | Solution |
|---|---|
| Can't log in | Check Caps Lock; wait 15 minutes if locked out after 5 attempts; contact admin |
| MFA not working | Ensure your phone's clock is synchronized (TOTP is time-sensitive) |
| Can't see events from another org | Check TLP level and your role permissions |
| TAXII client errors | Verify `.env` has correct `TAXII_*` credentials; check `taxii.tisp.local` is reachable |
| Cortex analyzer shows "Failure" | API key may be expired; contact admin to check Cortex configuration |
| Low trust score | Review §8.3; contact admin if you believe score is incorrect |

### 9.2 Contact

| Role | Contact |
|---|---|
| TISP Platform Administrator | admin@tisp.local |
| Data Protection Officer | dpo@tisp.local |
| Security incidents (urgent) | security@tisp.local |

### 9.3 Further Reading

- **Integration Manual** (`docs/integration_manual.md`) — Elastic, Suricata, Splunk, QRadar integration
- **Trust Model** (`governance/trust_model.md`) — Full formula and event types
- **Data Sharing Agreement** (`governance/data_sharing_agreement.md`) — Member obligations
- **MISP User Guide** — https://www.misp-project.org/documentation/
- **TheHive Documentation** — https://docs.thehive-project.org/

---

*User Training Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
