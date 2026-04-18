# Integration Manual
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §12 Integration with External Security Tools  
**Audience:** Security Engineers, SIEM Administrators, SOC Teams  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## Overview

This manual covers integrating TISP with external security infrastructure — SIEMs, IDSes, SOARs, and log management systems.

| Integration | Script | Status |
|---|---|---|
| Elastic SIEM | `integrations/elastic_siem_connector.py` | Live ✅ |
| Suricata IDS | `integrations/suricata_rule_exporter.py` | Live ✅ |
| Syslog / Splunk / QRadar | `integrations/syslog_forwarder.py` | Live ✅ |
| Slack / Teams | `integrations/slack_notifier.py` | Live ✅ |
| TheHive ↔ MISP | `integrations/thehive_misp_connector.py` | Live ✅ |
| Cortex Analyzers | `integrations/cortex_analyzer_setup.md` | Configured |
| TAXII Feed | `stix_taxii/taxii_client.py` | Live ✅ |

---

## 1. Elastic SIEM Integration

**Script:** `integrations/elastic_siem_connector.py`  
**Purpose:** Push MISP events and attributes into Elasticsearch for SIEM correlation and detection.

### 1.1 Configuration

```bash
# Required .env variables:
ES_HOST=https://localhost:9200
ES_USERNAME=elastic
ES_PASSWORD=<elastic-password>
MISP_URL=https://misp.tisp.local
MISP_KEY=<misp-api-key>
```

### 1.2 Running the Connector

```bash
# Full sync (first run — indexes all events)
python3 integrations/elastic_siem_connector.py

# Incremental sync (subsequent runs — only new events)
python3 integrations/elastic_siem_connector.py
# State saved in .elastic_siem_state.json

# Dry run
python3 integrations/elastic_siem_connector.py --dry-run

# Force full re-index
python3 integrations/elastic_siem_connector.py --full
```

### 1.3 Elasticsearch Indices Created

| Index Pattern | Contents |
|---|---|
| `misp-events-YYYY.MM.DD` | MISP event metadata |
| `misp-attributes-YYYY.MM.DD` | Individual IOC attributes |
| `tisp-audit-YYYY.MM.DD` | TISP audit trail events |

### 1.4 Kibana Detection Rules

The connector creates 4 detection rules in Kibana SIEM:

| Rule | Condition | Severity |
|---|---|---|
| Malicious IP connection | `destination.ip` matches MISP `ip-dst` | HIGH |
| Malicious domain DNS query | `dns.question.name` matches MISP `domain` | HIGH |
| Malicious file hash | `file.hash.*` matches MISP hash IOCs | CRITICAL |
| Malicious URL request | `url.full` matches MISP `url` IOCs | HIGH |

### 1.5 Scheduled Sync (Cron)

```bash
# Add to crontab: sync every 5 minutes
*/5 * * * * cd /path/to/threat_system && \
  python3 integrations/elastic_siem_connector.py >> logs/elastic_sync.log 2>&1
```

---

## 2. Suricata IDS Integration

**Script:** `integrations/suricata_rule_exporter.py`  
**Purpose:** Export MISP IOCs as Suricata detection rules for network-level blocking.

### 2.1 Running the Exporter

```bash
# Export all IOCs as Suricata rules
python3 integrations/suricata_rule_exporter.py

# Output: integrations/tisp_ioc.rules (default)
# Outputs: ~30,000 rules (IP, domain, URL, hash comments)

# Custom output path
python3 integrations/suricata_rule_exporter.py --output /etc/suricata/rules/tisp.rules

# Dry run (count only)
python3 integrations/suricata_rule_exporter.py --dry-run
```

### 2.2 Deploy to Suricata

```bash
# Copy rules to Suricata
cp integrations/tisp_ioc.rules /etc/suricata/rules/

# Add to /etc/suricata/suricata.yaml:
rule-files:
  - tisp_ioc.rules

# Reload Suricata rules (no restart needed)
suricatasc -c ruleset-reload-rules

# Or full restart
systemctl restart suricata
```

### 2.3 Rule Format Examples

```
# IP block rule
drop ip $HOME_NET any -> 45.142.212.55 any \
  (msg:"TISP IOC - ip-dst: 45.142.212.55"; sid:9000001; rev:1;)

# Domain DNS rule
alert dns $HOME_NET any -> any 53 \
  (msg:"TISP IOC - domain: shadownet-c2.tisp.test"; \
   dns.query; content:"shadownet-c2.tisp.test"; \
   nocase; sid:9100001; rev:1;)

# URL rule
alert http $HOME_NET any -> any any \
  (msg:"TISP IOC - url match"; \
   http.uri; content:"/gate.php"; \
   http.host; content:"shadownet-c2.tisp.test"; \
   sid:9200001; rev:1;)
```

### 2.4 Automated Rule Updates

```bash
# Cron: update rules every hour
0 * * * * cd /path/to/threat_system && \
  python3 integrations/suricata_rule_exporter.py \
  --output /etc/suricata/rules/tisp.rules && \
  suricatasc -c ruleset-reload-rules
```

---

## 3. Syslog / Splunk / QRadar Integration

**Script:** `integrations/syslog_forwarder.py`  
**Purpose:** Forward MISP events to SIEM via syslog UDP, Splunk HEC, or TCP/TLS.

### 3.1 Syslog UDP (default)

```bash
# Forward to syslog receiver
SYSLOG_HOST=192.168.1.100
SYSLOG_PORT=514
python3 integrations/syslog_forwarder.py
```

### 3.2 Splunk HEC Integration

```bash
# Required .env:
SPLUNK_HEC_URL=https://splunk.corp.example:8088
SPLUNK_HEC_TOKEN=<hec-token>
SPLUNK_INDEX=tisp_ioc

python3 integrations/syslog_forwarder.py --mode splunk
```

**Splunk HEC configuration:**
```
# In Splunk: Settings → Data Inputs → HTTP Event Collector
Token: <generate in Splunk>
Index: tisp_ioc
Source type: tisp:ioc
```

### 3.3 QRadar Integration

```bash
# Required .env:
QRADAR_HOST=qradar.corp.example
QRADAR_PORT=514
QRADAR_PROTOCOL=tcp_tls

python3 integrations/syslog_forwarder.py --mode qradar
```

**QRadar log source configuration:**
```
Log Source Type: Universal DSM
Protocol: Syslog (TCP TLS)
Listen Port: 514
Log Source Extension: Custom (LEEF format)
```

### 3.4 Syslog Message Format

```
<14>Apr 17 13:04:32 tisp misp_ioc[1234]: \
  TISP IOC|src=misp|type=ip-dst|value=45.142.212.55|\
  threat_level=HIGH|tlp=green|org=OrgAlpha|\
  event_id=42|timestamp=2026-04-17T13:04:32Z
```

### 3.5 Deduplication

The forwarder tracks sent event IDs in `.syslog_state.json`:
```bash
# Reset dedup state (re-send all)
rm .syslog_state.json && python3 integrations/syslog_forwarder.py
```

---

## 4. Slack / Microsoft Teams Integration

**Script:** `integrations/slack_notifier.py`

### 4.1 Configuration

```bash
# Required .env:
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T.../B.../...
TEAMS_WEBHOOK_URL=https://outlook.office.com/webhook/...   # optional
SLACK_MIN_SEVERITY=MEDIUM   # LOW | MEDIUM | HIGH | CRITICAL
SLACK_PLATFORM_URL=https://misp.tisp.local
```

### 4.2 Alert Types

```bash
# High-severity MISP events
python3 integrations/slack_notifier.py --alert-type misp-events

# IOC volume spike detection (> 2× hourly average)
python3 integrations/slack_notifier.py --alert-type ioc-spike

# New malware family detection
python3 integrations/slack_notifier.py --alert-type threat-family

# Service health check
python3 integrations/slack_notifier.py --alert-type service-health

# Test connectivity
python3 integrations/slack_notifier.py --alert-type test
```

### 4.3 Slack App Setup

1. Create Slack app at https://api.slack.com/apps
2. Enable **Incoming Webhooks**
3. Add to workspace → select `#security` channel
4. Copy webhook URL to `.env`

### 4.4 Scheduled Alerts (Cron)

```bash
# Every 15 minutes: check for new high-severity events
*/15 * * * * python3 /path/to/threat_system/integrations/slack_notifier.py \
  --alert-type misp-events >> logs/slack.log 2>&1

# Every hour: service health check
0 * * * * python3 /path/to/threat_system/integrations/slack_notifier.py \
  --alert-type service-health >> logs/slack.log 2>&1
```

---

## 5. TheHive ↔ MISP Connector

**Script:** `integrations/thehive_misp_connector.py`  
**Purpose:** Bidirectional sync — MISP events → TheHive cases; TheHive observables → MISP attributes.

### 5.1 Running the Connector

```bash
# Sync MISP → TheHive (create cases from high-severity events)
python3 integrations/thehive_misp_connector.py --sync

# Dry run
python3 integrations/thehive_misp_connector.py --sync --dry-run

# Bidirectional sync
python3 integrations/thehive_misp_connector.py --sync --bidirectional
```

### 5.2 Sync Rules

| MISP threat_level | TheHive Severity | Auto-creates case? |
|---|---|---|
| 1 (HIGH) | Critical | Yes |
| 2 (MEDIUM) | High | Yes |
| 3 (LOW) | Medium | Yes, if ≥ 5 attributes |
| 4 (UNDEFINED) | Low | No (manual only) |

### 5.3 Deduplication

Cases are deduplicated by MISP event UUID. Running the connector twice does not create duplicate cases:
```bash
# State tracked in .thehive_state.json
cat .thehive_state.json | python3 -m json.tool | grep processed_events
```

---

## 6. TAXII Feed Integration (External Consumers)

For external organizations to subscribe to TISP's TAXII feed:

### 6.1 Discovery Endpoint

```bash
curl -s -k \
  -u taxii-readonly:<password> \
  -H "Accept: application/taxii+json;version=2.1" \
  https://taxii.tisp.local/taxii2/
```

### 6.2 List Collections

```bash
python3 stix_taxii/taxii_client.py --list-collections
# Or:
curl -s -k \
  -u taxii-readonly:<password> \
  -H "Accept: application/taxii+json;version=2.1" \
  https://taxii.tisp.local/taxii2/tisp/collections/
```

### 6.3 Pull IOCs

```bash
# Pull all IOCs since a date
python3 stix_taxii/taxii_client.py \
  --ingest --collection iocs \
  --since 2026-04-01

# Pull with dry-run (validate only, no MISP write)
python3 stix_taxii/taxii_client.py \
  --ingest --collection iocs --dry-run
```

### 6.4 TAXII Credentials

Contact admin@tisp.local to request TAXII credentials. Provide:
- Organization name
- Primary contact email
- Intended use case
- Signed DSA

---

## 7. Logstash Pipeline

**Config:** `configs/elk/logstash.conf`  
**Purpose:** Normalize and route log data from MISP, TheHive, and TISP scripts to Elasticsearch.

### 7.1 Pipeline Summary

```
Input: Beats (5044) + Syslog (5140) + HTTP (8080)
Filter: Grok parsing → JSON normalization → field enrichment
Output: Elasticsearch (per-index routing) + stdout (debug)
```

### 7.2 Restart Logstash

```bash
docker-compose restart logstash
# Verify pipeline loaded:
docker-compose logs logstash | tail -20
```

---

## 8. Integration Health Check

```bash
# Check all service endpoints
python3 integrations/slack_notifier.py --alert-type service-health --dry-run

# Check ES index sizes
curl -k -u elastic:<password> \
  https://localhost:9200/_cat/indices/misp-*?v&s=index

# Check TAXII server
curl -sk -u taxii-admin:<password> \
  https://taxii.tisp.local/taxii2/ | python3 -m json.tool

# Check Logstash pipeline
curl -s http://localhost:9600/_node/stats/pipelines | python3 -m json.tool
```

---

*Integration Manual v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
