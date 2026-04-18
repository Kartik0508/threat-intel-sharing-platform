# Cortex Analyzer Setup Guide
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §4 Tools & Technologies; §12 Integration with External Security Tools  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## Overview

Cortex 3.x is the automated observable analysis engine integrated with TheHive. When a TheHive case is created (triggered by `integrations/thehive_misp_connector.py` or `analysis/emerging_threat_alert.py`), Cortex automatically runs analyzers on observables to enrich them with threat intelligence from external sources.

**Access:** `https://cortex.tisp.local`  
**Default credentials:** Set in `.env` (`CORTEX_KEY`)

**Analyzers integrated (§4):**
1. VirusTotal v3 — file hash and URL reputation
2. AbuseIPDB — IP address abuse reports
3. Shodan — internet-facing asset intelligence
4. MaxMind GeoIP — geographic context
5. URLScan.io — URL behavior analysis

---

## 1. Initial Cortex Setup

### 1.1 Access Cortex Admin UI

1. Navigate to `https://cortex.tisp.local`
2. Log in as Cortex superAdmin (credentials in `.env`: `CORTEX_KEY`)
3. Navigate to **Organization** → create organization `TISP`
4. Create Cortex user for TheHive integration:
   - Login: `thehive@tisp.local`
   - Role: `analyst`
   - Generate API key → copy to `.env` as `CORTEX_KEY`

### 1.2 Link Cortex to TheHive

In `configs/thehive/application.conf`, the Cortex integration is already configured:

```hocon
cortex {
  servers = [
    {
      name = "TISP-Cortex"
      url = "http://cortex:9001"
      auth {
        type = "bearer"
        key = ${?CORTEX_KEY}
      }
      wsConfig {}
    }
  ]
  # Auto-run analyzers on case creation
  auto = true
}
```

Restart TheHive after confirming Cortex is up:
```bash
docker-compose restart thehive
```

---

## 2. Installing and Enabling Analyzers

### 2.1 Analyzer Installation (via Cortex UI)

1. Navigate to **Organization → Analyzers**
2. For each analyzer below, click **Enable** and fill in API keys

### 2.2 VirusTotal v3 Analyzer

**Purpose:** Hash, URL, IP, and domain reputation  
**Supports:** `hash`, `url`, `ip`, `domain`, `fqdn`

```
Analyzer: VirusTotal_GetReport_3_1
Configuration:
  key: ${VT_API_KEY}           # set in .env
  polling_interval: 60         # seconds between status checks
  max_tlp: 2                   # 0=WHITE, 1=GREEN, 2=AMBER, 3=RED
  max_pap: 2
  artifact_datatypes:
    - hash
    - url
    - ip
    - domain
    - fqdn
```

**Get free API key:** https://www.virustotal.com/gui/join-us

**Expected output for a malicious hash:**
```json
{
  "summary": {
    "Detections": "45/70",
    "Threat": "Trojan.GenericKD",
    "Verdict": "MALICIOUS"
  }
}
```

### 2.3 AbuseIPDB Analyzer

**Purpose:** IP address abuse reputation  
**Supports:** `ip`

```
Analyzer: AbuseIPDB_1_0
Configuration:
  key: ${ABUSEIPDB_API_KEY}    # set in .env
  max_tlp: 2
  days: 90                     # look back 90 days
  artifact_datatypes:
    - ip
```

**Get free API key:** https://www.abuseipdb.com/register

**Expected output:**
```json
{
  "abuseConfidenceScore": 97,
  "totalReports": 1247,
  "countryCode": "RU",
  "isp": "JSC Mediasoft ekspluatatsiya",
  "usageType": "Data Center/Web Hosting/Transit"
}
```

### 2.4 Shodan Analyzer

**Purpose:** Internet-facing asset intelligence  
**Supports:** `ip`

```
Analyzer: Shodan_Host_1_0
Configuration:
  key: ${SHODAN_API_KEY}       # set in .env
  max_tlp: 2
  artifact_datatypes:
    - ip
```

**Get free API key:** https://account.shodan.io/

**Expected output:**
```json
{
  "ip_str": "45.142.212.55",
  "org": "Hosting company name",
  "country_name": "Netherlands",
  "ports": [22, 80, 443, 8443],
  "vulns": ["CVE-2022-22965"],
  "tags": ["cloud"]
}
```

### 2.5 MaxMind GeoIP Analyzer

**Purpose:** Geographic context for IP addresses  
**Supports:** `ip`

```
Analyzer: MaxMind_GeoIP_4_0
Configuration:
  # Free GeoLite2 database (no API key required)
  # Download from: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
  geoip_country_path: /opt/cortex/geoip/GeoLite2-Country.mmdb
  geoip_city_path: /opt/cortex/geoip/GeoLite2-City.mmdb
  geoip_asn_path: /opt/cortex/geoip/GeoLite2-ASN.mmdb
  max_tlp: 3
  artifact_datatypes:
    - ip
```

**Download GeoIP databases:**
```bash
# Register at maxmind.com for free GeoLite2 license
wget -O /opt/cortex/geoip/GeoLite2-City.tar.gz \
  "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz"
tar -xzf GeoLite2-City.tar.gz -C /opt/cortex/geoip/ --strip-components=1
```

### 2.6 URLScan.io Analyzer

**Purpose:** URL behavior analysis and screenshot  
**Supports:** `url`, `domain`, `fqdn`

```
Analyzer: URLScan_io_Scan_1_0
Configuration:
  key: ${URLSCAN_API_KEY}      # set in .env (free tier available)
  visibility: "private"        # private | public | unlisted
  max_tlp: 2
  artifact_datatypes:
    - url
    - domain
    - fqdn
```

**Get free API key:** https://urlscan.io/user/signup

---

## 3. Responders

Cortex Responders perform actions based on analyzer findings. Configure these for automated response:

### 3.1 MISP Responder — Add to Sighting

```
Responder: MISP_2_0
Configuration:
  misp_url: ${MISP_URL}
  misp_key: ${MISP_KEY}
  ssl: false
  action: "sighting"           # add sighting when observable confirmed malicious
```

### 3.2 Firewall Block Responder (optional)

For production deployments, configure a responder to block malicious IPs:

```
Responder: Palo_Alto_NGFW_Respond_1_0   # or equivalent for your firewall
Configuration:
  # Site-specific firewall API credentials
```

---

## 4. Auto-Run Configuration

Configure analyzers to run automatically when TheHive cases are created:

### 4.1 TheHive Auto-Analyzer Rules

In TheHive → **Organisation → Analyzers**:

| Observable Type | Auto-Run Analyzers | Condition |
|---|---|---|
| `ip` | AbuseIPDB, Shodan, MaxMind GeoIP, VirusTotal | Always |
| `hash` (MD5/SHA1/SHA256) | VirusTotal | Always |
| `url` | VirusTotal, URLScan.io | Always |
| `domain` / `fqdn` | VirusTotal, URLScan.io | Always |
| `email` | VirusTotal | TLP ≤ AMBER |

### 4.2 Trigger via `emerging_threat_alert.py`

The emerging threat alerter submits observables to TheHive cases, which triggers Cortex automatically:

```bash
python3 analysis/emerging_threat_alert.py --min-score 5
```

Each observable attached to a case → Cortex auto-analyzes → results returned to TheHive case.

---

## 5. Environment Variables

Add to `.env`:

```bash
# Cortex connection
CORTEX_URL=http://cortex:9001
CORTEX_KEY=<cortex-api-key-from-step-1.1>

# Analyzer API keys
VT_API_KEY=<virustotal-api-key>
ABUSEIPDB_API_KEY=<abuseipdb-api-key>
SHODAN_API_KEY=<shodan-api-key>
URLSCAN_API_KEY=<urlscan-api-key>
MAXMIND_LICENSE_KEY=<maxmind-license-key>
```

---

## 6. Testing Analyzers

### 6.1 Test via Cortex UI

1. Navigate to `https://cortex.tisp.local`
2. **New Analysis** → enter observable value → select analyzer → **Run**

### 6.2 Test via TheHive API

```bash
# Trigger analyzer on a case observable
curl -s -k -X POST \
  -H "Authorization: Bearer ${CORTEX_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "data": "45.142.212.55",
    "dataType": "ip",
    "tlp": 2,
    "analyzerId": "AbuseIPDB_1_0"
  }' \
  https://cortex.tisp.local/api/analyzer/AbuseIPDB_1_0/run
```

### 6.3 Test via `ioc_enricher.py`

```bash
# Uses VT + AbuseIPDB if API keys are set
python3 analysis/ioc_enricher.py --limit 5
```

---

## 7. Analyzer Rate Limits

| Analyzer | Free Tier Limit | Paid Tier |
|---|---|---|
| VirusTotal | 4 req/min; 500/day | 1,000+ req/min |
| AbuseIPDB | 1,000 req/day | Unlimited |
| Shodan | 1 req/sec; 100/month | Unlimited |
| URLScan.io | 5 req/min; 200/day | Unlimited |
| MaxMind GeoIP | Local database — no limit | — |

Configure Cortex throttling in the analyzer settings to stay within free tier limits for simulation/testing.

---

## 8. Troubleshooting

| Issue | Cause | Resolution |
|---|---|---|
| Cortex unreachable from TheHive | Docker network issue | Verify `cortex` service name resolves: `docker exec thehive ping cortex` |
| Analyzer not appearing | Not enabled in Cortex org | Enable via Cortex UI → Organization → Analyzers |
| API key rejected | Incorrect or expired key | Regenerate key and update `.env`; restart affected containers |
| VirusTotal rate limit | Free tier: 4/min | Add `polling_interval: 60` to analyzer config |
| GeoIP database missing | File not downloaded | Run MaxMind download command in §2.5 |
| Auto-analysis not triggering | TheHive ↔ Cortex not linked | Verify `CORTEX_KEY` in `.env` and `application.conf` |

---

*Cortex Analyzer Setup Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
