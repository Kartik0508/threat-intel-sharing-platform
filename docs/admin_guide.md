# Administrator Guide
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §1–§15 Master Reference Report  
**Audience:** TISP Platform Administrators, Security Engineers  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## Table of Contents

1. [Initial Deployment](#1-initial-deployment)
2. [Service Management](#2-service-management)
3. [User & Role Management](#3-user--role-management)
4. [MISP Administration](#4-misp-administration)
5. [TheHive Administration](#5-thehive-administration)
6. [Trust Score Management](#6-trust-score-management)
7. [Encryption & Key Management](#7-encryption--key-management)
8. [Integration Management](#8-integration-management)
9. [Monitoring & Alerting](#9-monitoring--alerting)
10. [Backup & Recovery](#10-backup--recovery)
11. [Incident Response Procedures](#11-incident-response-procedures)
12. [Scheduled Maintenance Tasks](#12-scheduled-maintenance-tasks)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Initial Deployment

### 1.1 Prerequisites

```bash
# Minimum system requirements:
# CPU: 8 cores
# RAM: 32 GB
# Disk: 500 GB SSD
# OS: Ubuntu 22.04 LTS or Debian 12

# Required software
docker --version       # Docker 24+
docker compose version # Docker Compose v2.20+
python3 --version      # Python 3.11+
openssl version        # OpenSSL 3+
```

### 1.2 Deployment Steps

```bash
# Clone repository
git clone <repo-url> /opt/threat_system
cd /opt/threat_system

# Copy environment template and fill in secrets
cp .env.example .env
nano .env    # fill all <CHANGE_ME> values

# Run setup script (creates TLS certs, /etc/hosts entries, venv)
chmod +x setup.sh
./setup.sh

# Start all services
docker compose up -d

# Verify all 16 services are running
docker compose ps
```

### 1.3 Post-Deployment Checks

```bash
# Check all service health
python3 integrations/slack_notifier.py --alert-type service-health --dry-run

# Verify Elasticsearch indices
curl -sk -u elastic:${ES_PASSWORD} https://localhost:9200/_cat/indices?v

# Verify MISP API
curl -sk -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  https://misp.tisp.local/users/view/me.json

# Verify TAXII server
curl -sk -u ${TAXII_ADMIN_USER}:${TAXII_ADMIN_PASSWORD} \
  -H "Accept: application/taxii+json;version=2.1" \
  https://taxii.tisp.local/taxii2/

# Bootstrap trust scores for simulation orgs
python3 scripts/trust_score.py --bootstrap

# Bootstrap RBAC roles
python3 scripts/rbac_setup.py --setup
```

### 1.4 Required `.env` Variables

| Variable | Purpose | Example |
|---|---|---|
| `MISP_URL` | MISP base URL | `https://misp.tisp.local` |
| `MISP_KEY` | MISP admin API key | 40-char hex |
| `MISP_DIRECT_URL` | Internal Docker URL | `http://misp:80` |
| `MISP_ADMIN_API_KEY` | Admin API key (same as MISP_KEY) | 40-char hex |
| `ES_HOST` | Elasticsearch URL | `https://localhost:9200` |
| `ES_USERNAME` | ES username | `elastic` |
| `ES_PASSWORD` | ES password | generated |
| `THEHIVE_URL` | TheHive URL | `https://thehive.tisp.local` |
| `THEHIVE_API_KEY` | TheHive API key | generated |
| `CORTEX_URL` | Cortex URL | `http://cortex:9001` |
| `CORTEX_KEY` | Cortex API key | generated |
| `ENCRYPT_KEY_HEX` | AES-256 key (hex) | 64-char hex |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook | `https://hooks.slack.com/...` |
| `TAXII_ADMIN_USER` | TAXII admin username | `taxii-admin` |
| `TAXII_ADMIN_PASSWORD` | TAXII admin password | `openssl rand -base64 24` |

---

## 2. Service Management

### 2.1 Starting and Stopping Services

```bash
# Start all services
docker compose up -d

# Stop all services (preserves data)
docker compose down

# Stop and remove volumes (DESTRUCTIVE — deletes all data)
docker compose down -v

# Restart a specific service
docker compose restart misp
docker compose restart thehive
docker compose restart elasticsearch

# View logs for a service
docker compose logs -f misp
docker compose logs -f thehive --tail 100
```

### 2.2 Service Status Check

```bash
# Overview of all 16 services
docker compose ps

# Resource usage
docker stats --no-stream

# Check specific service health
docker compose exec elasticsearch curl -s localhost:9200/_cluster/health | python3 -m json.tool
```

### 2.3 Updating Services

```bash
# Pull latest images
docker compose pull

# Recreate containers with new images (zero-downtime for stateless services)
docker compose up -d --no-deps --build misp

# Full platform update (requires brief downtime)
docker compose down
docker compose pull
docker compose up -d
```

---

## 3. User & Role Management

### 3.1 RBAC Roles

| Role | Description | Typical User |
|---|---|---|
| `TISP-Admin` | Full platform access | Platform administrators |
| `TISP-Analyst` | Read/write events, manage cases | SOC analysts |
| `TISP-Contributor` | Submit IOCs, read shared intel | Member org security teams |
| `TISP-ReadOnly` | Read published events only | Management, auditors |
| `TISP-Auditor` | Read audit logs only | Compliance, DPO |

### 3.2 Creating a New User

```bash
# Create user with RBAC role assignment
python3 scripts/rbac_setup.py \
  --add-user \
  --email user@org.example \
  --role TISP-Contributor \
  --org "Organization Name"

# Verify user was created
python3 scripts/rbac_setup.py --audit
```

**Manual MISP user creation:**
1. Log in to `https://misp.tisp.local` as admin
2. **Administration** → **Add User**
3. Set email, role (`TISP-Contributor`), organization
4. Send invitation email

### 3.3 Modifying User Roles

```bash
# Promote a user
python3 scripts/rbac_setup.py \
  --add-user \
  --email analyst@org.example \
  --role TISP-Analyst \
  --org "Org Name"
```

In MISP UI: **Administration** → **List Users** → click user → **Edit** → change **Role**

### 3.4 Disabling / Removing Users

```bash
# In MISP API — disable user (preserves their events)
curl -sk -X POST \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"User": {"disabled": true}}' \
  https://misp.tisp.local/admin/users/edit/<user_id>.json
```

Or in MISP UI: **Administration** → **List Users** → **Disable**

> Never delete users who have submitted events — disable them instead to preserve data integrity.

### 3.5 Resetting MFA

```python
# Reset a user's TOTP (forces re-enrollment on next login)
import pymisp
m = pymisp.PyMISP("https://misp.tisp.local", "${MISP_KEY}", ssl=False)
m.update_user(user_id, {"totp": ""})
```

---

## 4. MISP Administration

### 4.1 MISP API Key Management

```bash
# View current admin API key
docker compose exec misp cat /var/www/MISP/app/Config/config.php | grep authkey

# Generate new API key for a user (MISP UI)
# Administration → List Users → user → Reset Auth Key
```

### 4.2 Managing Organizations

```bash
# List all organizations
curl -sk -H "Authorization: ${MISP_KEY}" \
  https://misp.tisp.local/organisations/index.json | python3 -m json.tool

# Add new member organization
curl -sk -X POST \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"Organisation": {"name": "NewOrg", "type": "Member", "nationality": "GB"}}' \
  https://misp.tisp.local/organisations/add.json
```

### 4.3 Managing Feeds

```bash
# Enable a new feed in MISP
# Sync Actions → Feeds → + Add Feed → enter feed URL
# Set: Input Source = Network, Format = MISP, Distribution = All Communities

# Pull all enabled feeds
curl -sk -X POST \
  -H "Authorization: ${MISP_KEY}" \
  https://misp.tisp.local/feeds/fetchFromAllFeeds.json
```

### 4.4 MISP Background Workers

```bash
# Check worker status
docker compose exec misp supervisorctl status

# Restart workers if stalled
docker compose exec misp supervisorctl restart all

# View worker logs
docker compose exec misp tail -100 /var/www/MISP/app/tmp/logs/resque-worker-error.log
```

### 4.5 MISP Database Backup

```bash
# Backup MISP MariaDB database
docker compose exec misp-db mysqldump \
  -u misp -p${MYSQL_PASSWORD} misp > backups/misp_$(date +%Y%m%d).sql

# Restore from backup
docker compose exec -T misp-db mysql \
  -u misp -p${MYSQL_PASSWORD} misp < backups/misp_20260417.sql
```

---

## 5. TheHive Administration

### 5.1 Case Management Settings

In TheHive UI: **Organisation** → **Settings**:
- **Default case severity**: Medium
- **Case number prefix**: TISP-
- **Auto-close resolved cases after**: 30 days

### 5.2 Managing Profiles (Roles)

TheHive uses built-in profiles:
- `admin` → TISP-Admin
- `analyst` → TISP-Analyst
- `read-only` → TISP-ReadOnly

Custom profiles: **Organisation** → **Profiles** → **+**

### 5.3 Cortex Integration Health

```bash
# Verify Cortex is reachable from TheHive
docker compose exec thehive curl -s http://cortex:9001/api/status

# Re-link Cortex if disconnected:
# TheHive UI: Organisation → Connectors → Cortex → Edit → Test
```

### 5.4 TheHive Database Backup (Elasticsearch)

```bash
# Snapshot TheHive Elasticsearch indices
curl -sk -X PUT \
  -H "Content-Type: application/json" \
  -u elastic:${ES_PASSWORD} \
  "https://localhost:9200/_snapshot/tisp_backup/thehive_$(date +%Y%m%d)" \
  -d '{"indices": "thehive*", "ignore_unavailable": true}'
```

---

## 6. Trust Score Management

### 6.1 Viewing Scores

```bash
# All organizations with current scores and bands
python3 scripts/trust_score.py --scores

# Detailed score history for one org
python3 scripts/trust_score.py --scores | python3 -c "
import json, sys
data = json.load(sys.stdin)
print(json.dumps(data.get('OrgAlpha'), indent=2))
"
```

### 6.2 Adjusting Scores

```bash
# Record a false positive (reduces score)
python3 scripts/trust_score.py \
  --event false_positive \
  --org OrgBeta \
  --detail "IOC 192.168.1.1 flagged as malicious by OrgBeta was internal infrastructure"

# Record a policy violation
python3 scripts/trust_score.py \
  --event violation \
  --org OrgBeta \
  --detail "Shared TLP:RED indicator outside permitted recipients"

# Grant endorsement from a HIGH-trust org
python3 scripts/trust_score.py \
  --event endorsement \
  --org OrgGamma \
  --detail "Endorsed by OrgAlpha after 6 months accurate submissions"

# Verify org identity
python3 scripts/trust_score.py \
  --event verified \
  --org NewOrg

# Suspend an org (BLOCKED band)
python3 scripts/trust_score.py \
  --event suspend \
  --org SuspiciousOrg \
  --detail "Suspected data exfiltration via TAXII feed — under investigation"
```

### 6.3 Score Review Schedule

| Action | Frequency | Responsible |
|---|---|---|
| Review BLOCKED orgs | Weekly | TISP-Admin |
| Review LOW-band orgs | Monthly | TISP-Admin |
| Generate source reliability report | Monthly | TISP-Admin |
| Annual score audit | Yearly | TISP-Admin + DPO |

---

## 7. Encryption & Key Management

### 7.1 Generating and Storing Keys

```bash
# Generate new AES-256-GCM key
python3 security/encryption/encrypt_at_rest.py --gen-key
# → copy output to ENCRYPT_KEY_HEX in .env

# Secure the .env file
chmod 600 .env
```

### 7.2 Key Rotation (Every 90 Days)

```bash
# Step 1: Backup current key
python3 security/encryption/encrypt_at_rest.py \
  --backup /secure/backups \
  --gpg-recipient admin@tisp.local

# Step 2: Generate new key
python3 security/encryption/encrypt_at_rest.py --gen-key

# Step 3: Update .env with new key
nano .env   # replace ENCRYPT_KEY_HEX

# Step 4: Re-encrypt any files encrypted with old key
# For each .tisp encrypted file:
python3 security/encryption/encrypt_at_rest.py --decrypt old_file.tisp
python3 security/encryption/encrypt_at_rest.py --encrypt old_file_dec.json
rm old_file.tisp old_file_dec.json
mv old_file_enc.tisp old_file.tisp

# Step 5: Verify
python3 security/encryption/encrypt_at_rest.py --verify-es

# Step 6: Log rotation event
python3 -c "
import sys; sys.path.insert(0, '.')
from monitoring.audit_logger import AuditLogger
AuditLogger().log_admin(
    action='key_rotation', actor='tisp-admin',
    resource='encryption_key', outcome='success',
    details={'rotation_type': 'planned', 'algorithm': 'AES-256-GCM'}
)
"
```

**Rotation schedule:** January, April, July, October (quarterly)

### 7.3 TLS Certificate Renewal

```bash
# Self-signed certs (simulation/dev)
./security/tls/generate_certs.sh

# Restart Nginx to pick up new certs
docker compose restart nginx
```

---

## 8. Integration Management

### 8.1 Elastic SIEM Sync

```bash
# Manual sync (incremental — only new events)
python3 integrations/elastic_siem_connector.py

# Force full re-index
python3 integrations/elastic_siem_connector.py --full

# Cron: every 5 minutes
*/5 * * * * cd /opt/threat_system && python3 integrations/elastic_siem_connector.py >> logs/elastic_sync.log 2>&1
```

### 8.2 Suricata Rule Updates

```bash
# Export current IOCs as Suricata rules
python3 integrations/suricata_rule_exporter.py \
  --output /etc/suricata/rules/tisp.rules

# Reload Suricata without restart
suricatasc -c ruleset-reload-rules

# Cron: every hour
0 * * * * cd /opt/threat_system && \
  python3 integrations/suricata_rule_exporter.py --output /etc/suricata/rules/tisp.rules && \
  suricatasc -c ruleset-reload-rules
```

### 8.3 Syslog Forwarding

```bash
# Forward to Splunk HEC
python3 integrations/syslog_forwarder.py --mode splunk

# Forward to QRadar
python3 integrations/syslog_forwarder.py --mode qradar

# Reset deduplication state (re-send all)
rm .syslog_state.json && python3 integrations/syslog_forwarder.py
```

### 8.4 TheHive ↔ MISP Sync

```bash
# Sync MISP events → TheHive cases
python3 integrations/thehive_misp_connector.py --sync

# Bidirectional sync
python3 integrations/thehive_misp_connector.py --sync --bidirectional

# Dry run
python3 integrations/thehive_misp_connector.py --sync --dry-run
```

### 8.5 TAXII Feed Administration

```bash
# List TAXII collections
python3 stix_taxii/taxii_client.py --list-collections

# Generate fresh STIX bundles
python3 stix_taxii/stix_bundle_generator.py

# Validate all bundles
python3 stix_taxii/stix_validator.py scripts/ingestion/stix_output/
```

### 8.6 Cortex Analyzer API Keys

When an analyzer API key expires:
1. Regenerate the key at the provider (VirusTotal, AbuseIPDB, Shodan, URLScan)
2. Update `.env`: `VT_API_KEY=<new-key>`
3. Restart Cortex: `docker compose restart cortex`
4. Verify: navigate to `https://cortex.tisp.local` → Organization → Analyzers → test run

---

## 9. Monitoring & Alerting

### 9.1 Audit Logging

```bash
# View recent audit events
python3 monitoring/audit_logger.py --tail 50

# Query by category
python3 monitoring/audit_logger.py --query --category authentication --hours 24

# Statistics
python3 monitoring/audit_logger.py --stats

# All audit events written to:
# - Elasticsearch: tisp-audit-YYYY.MM.DD index
# - File: logs/audit/audit_YYYY-MM-DD.jsonl
```

### 9.2 Suspicious Behavior Monitor

```bash
# Run all 6 detection rules
python3 monitoring/suspicious_behavior_monitor.py --run-all

# Specific rule
python3 monitoring/suspicious_behavior_monitor.py --rule brute_force

# Dry run (no alerts sent)
python3 monitoring/suspicious_behavior_monitor.py --run-all --dry-run

# Detection rules:
# brute_force       — >5 failed logins in 15 minutes
# excessive_access  — >1000 API calls/hour from single source
# off_hours_access  — admin access outside 08:00–20:00
# bulk_download     — >500 IOCs exported in one session
# privilege_change  — role escalation events
# impossible_travel — login from geographically distant IPs
```

### 9.3 Report Generation

```bash
# Threat digest (daily)
python3 monitoring/report_generator.py --type threat-digest --format all

# Source reliability (weekly)
python3 monitoring/report_generator.py --type source-reliability --format all

# Compliance audit (quarterly)
python3 monitoring/report_generator.py --type compliance-audit --format pdf

# All reports written to reports/ directory
ls -lt reports/
```

### 9.4 Slack Alerts

```bash
# Test Slack connectivity
python3 integrations/slack_notifier.py --alert-type test

# Manual check for new high-severity events
python3 integrations/slack_notifier.py --alert-type misp-events

# Service health check
python3 integrations/slack_notifier.py --alert-type service-health

# Cron for automated alerting:
# Every 15 minutes — new high-severity events
*/15 * * * * python3 /opt/threat_system/integrations/slack_notifier.py \
  --alert-type misp-events >> logs/slack.log 2>&1

# Every hour — service health
0 * * * * python3 /opt/threat_system/integrations/slack_notifier.py \
  --alert-type service-health >> logs/slack.log 2>&1
```

### 9.5 Elasticsearch Index Management

```bash
# Check index sizes
curl -sk -u elastic:${ES_PASSWORD} \
  https://localhost:9200/_cat/indices/misp-*?v&s=store.size:desc

# Check ILM policy status
curl -sk -u elastic:${ES_PASSWORD} \
  https://localhost:9200/_ilm/policy/tisp-ioc-policy | python3 -m json.tool

# Indices and retention:
# misp-events-YYYY.MM.DD    → 90 days
# misp-attributes-YYYY.MM.DD → 90 days
# tisp-audit-YYYY.MM.DD     → 365 days
# tisp-alerts-YYYY.MM.DD    → 180 days
```

---

## 10. Backup & Recovery

### 10.1 Backup Schedule

| Component | Method | Frequency | Retention |
|---|---|---|---|
| MISP MariaDB | `mysqldump` | Daily | 30 days |
| TheHive ES indices | ES snapshot | Daily | 30 days |
| Encryption keys | GPG to MinIO | On rotation | Indefinitely |
| STIX bundles | MinIO sync | On generation | 1 year |
| Audit logs (file) | `rsync` to backup server | Daily | 1 year |
| Docker volumes | Volume snapshot | Weekly | 4 weeks |

### 10.2 Backing Up MISP

```bash
# Database
docker compose exec misp-db mysqldump \
  -u misp -p${MYSQL_PASSWORD} misp \
  | gzip > backups/misp_db_$(date +%Y%m%d).sql.gz

# MISP files (attachments, config)
tar czf backups/misp_files_$(date +%Y%m%d).tar.gz \
  configs/misp/ \
  $(docker inspect misp --format '{{.Mounts}}' | grep -oP '/var/lib/docker/volumes/[^:]+')
```

### 10.3 Elasticsearch Snapshot

```bash
# Register snapshot repository (run once)
curl -sk -X PUT \
  -H "Content-Type: application/json" \
  -u elastic:${ES_PASSWORD} \
  "https://localhost:9200/_snapshot/tisp_backup" \
  -d '{"type": "fs", "settings": {"location": "/backups/elasticsearch"}}'

# Create daily snapshot
curl -sk -X PUT \
  -u elastic:${ES_PASSWORD} \
  "https://localhost:9200/_snapshot/tisp_backup/snapshot_$(date +%Y%m%d)?wait_for_completion=true"
```

### 10.4 Restoring from Backup

```bash
# Restore MISP database
docker compose exec -T misp-db mysql \
  -u misp -p${MYSQL_PASSWORD} misp < backups/misp_db_20260417.sql.gz

# Restore Elasticsearch snapshot
curl -sk -X POST \
  -H "Content-Type: application/json" \
  -u elastic:${ES_PASSWORD} \
  "https://localhost:9200/_snapshot/tisp_backup/snapshot_20260417/_restore" \
  -d '{"indices": "misp-*,tisp-*"}'
```

---

## 11. Incident Response Procedures

### 11.1 Suspected Account Compromise

1. Immediately disable the affected user account (MISP UI: Administration → List Users → Disable)
2. Revoke all active API keys for the user
3. Reset their MFA: `m.update_user(user_id, {"totp": ""})`
4. Review audit logs for actions taken under the compromised account:
   ```bash
   python3 monitoring/audit_logger.py --query \
     --category authentication --hours 72 | grep <username>
   ```
5. Open a TheHive case: severity HIGH, type Security Incident
6. Notify the DPO if personal data may have been accessed (GDPR Art. 33: 72-hour notification window)

### 11.2 Suspected Key Compromise

See `security/encryption/key_management.md` §4.2 Emergency Rotation:

1. Generate new key immediately: `python3 security/encryption/encrypt_at_rest.py --gen-key`
2. Update `.env`: replace `ENCRYPT_KEY_HEX`
3. Restart MISP and TheHive containers
4. Re-encrypt all data files with new key
5. Log in audit trail (category: `security_alert`, severity: CRITICAL)
6. Notify DPO within 24 hours

### 11.3 Data Breach

1. Activate TheHive incident case: severity CRITICAL
2. Isolate affected systems if necessary: `docker compose stop <service>`
3. Preserve evidence: snapshot Elasticsearch, copy audit logs
4. Notify DPO — GDPR Art. 33 requires supervisory authority notification within 72 hours
5. Follow GDPR Art. 34 for affected data subject notification if applicable
6. Document in audit trail:
   ```bash
   python3 monitoring/audit_logger.py --log \
     --category security_alert --severity CRITICAL \
     --action data_breach --detail "Description of incident"
   ```

### 11.4 Service Unavailability

```bash
# Identify which service is down
docker compose ps
python3 integrations/slack_notifier.py --alert-type service-health --dry-run

# Restart failed service
docker compose restart <service_name>

# If container crash loop — check logs
docker compose logs --tail 50 <service_name>

# If disk full
df -h
# Clean old logs: find logs/ -name "*.log" -mtime +30 -delete

# If ES cluster red
curl -sk -u elastic:${ES_PASSWORD} \
  https://localhost:9200/_cluster/health?level=shards | python3 -m json.tool
```

---

## 12. Scheduled Maintenance Tasks

### 12.1 Daily Tasks (Automated via Cron)

```bash
# /etc/cron.d/tisp

# Elastic SIEM sync every 5 minutes
*/5 * * * * tisp cd /opt/threat_system && python3 integrations/elastic_siem_connector.py >> logs/elastic_sync.log 2>&1

# Suricata rule update every hour
0 * * * * tisp cd /opt/threat_system && python3 integrations/suricata_rule_exporter.py --output /etc/suricata/rules/tisp.rules && suricatasc -c ruleset-reload-rules

# Slack high-severity alerts every 15 minutes
*/15 * * * * tisp python3 /opt/threat_system/integrations/slack_notifier.py --alert-type misp-events >> logs/slack.log 2>&1

# Service health check every hour
0 * * * * tisp python3 /opt/threat_system/integrations/slack_notifier.py --alert-type service-health >> logs/slack.log 2>&1

# Suspicious behavior monitor every 15 minutes
*/15 * * * * tisp cd /opt/threat_system && python3 monitoring/suspicious_behavior_monitor.py --run-all >> logs/sbm.log 2>&1

# Daily threat digest report
0 8 * * * tisp cd /opt/threat_system && python3 monitoring/report_generator.py --type threat-digest --format pdf >> logs/reports.log 2>&1

# Daily MISP database backup
0 2 * * * tisp docker compose -f /opt/threat_system/docker-compose.yml exec misp-db mysqldump -u misp -p${MYSQL_PASSWORD} misp | gzip > /opt/threat_system/backups/misp_db_$(date +\%Y\%m\%d).sql.gz
```

### 12.2 Weekly Tasks

```bash
# Source reliability report
python3 monitoring/report_generator.py --type source-reliability --format all

# Review LOW-band and BLOCKED organizations
python3 scripts/trust_score.py --scores | grep -E "LOW|BLOCKED"

# Check for expiring TLS certificates
openssl x509 -enddate -noout -in security/tls/certs/tisp.crt
```

### 12.3 Monthly Tasks

```bash
# Compliance audit report
python3 monitoring/report_generator.py --type compliance-audit --format pdf

# Review RBAC assignments
python3 scripts/rbac_setup.py --audit

# Rotate Elasticsearch ILM — verify old indices are deleted
curl -sk -u elastic:${ES_PASSWORD} https://localhost:9200/_cat/indices?v&s=index | head -30
```

### 12.4 Quarterly Tasks

```bash
# AES-256-GCM key rotation (January, April, July, October)
python3 security/encryption/encrypt_at_rest.py --gen-key
# → update .env → re-encrypt files → verify → log event

# RBAC quarterly review — verify all user roles are still appropriate
python3 scripts/rbac_setup.py --audit > reports/rbac_review_$(date +%Y%m).txt

# Trust score audit with DPO
python3 scripts/trust_score.py --scores > reports/trust_audit_$(date +%Y%m).json
```

---

## 13. Troubleshooting

### 13.1 Common Issues

| Symptom | Likely Cause | Resolution |
|---|---|---|
| MISP returns 403 | Invalid API key | Check `MISP_KEY` in `.env`; regenerate if needed |
| TheHive cases not creating | Connector dedup state | Check `.thehive_state.json`; reset if stale |
| ES index not receiving data | ES password changed | Update `ES_PASSWORD` in `.env`; restart connector |
| TAXII returns 401 | Wrong credentials | Check `TAXII_*` vars in `.env` |
| Cortex analyzers not running | Cortex ↔ TheHive link broken | `docker compose restart cortex thehive`; verify `CORTEX_KEY` |
| Slack alerts not sending | Webhook URL expired | Regenerate webhook in Slack app settings; update `.env` |
| Suricata rules outdated | Cron not running | Check `crontab -l`; verify cron daemon: `systemctl status cron` |
| Docker containers not starting | Port conflicts | `ss -tlnp | grep <port>`; stop conflicting process |
| ES cluster status RED | Unassigned shards | `curl .../cluster/allocation/explain`; check disk space |
| Report generation fails | Missing Python packages | `pip install -r requirements.txt` |

### 13.2 Log Locations

| Service | Log Location |
|---|---|
| MISP application | `docker compose logs misp` |
| MISP workers | `docker compose exec misp tail /var/www/MISP/app/tmp/logs/resque-worker.log` |
| TheHive | `docker compose logs thehive` |
| Elasticsearch | `docker compose logs elasticsearch` |
| Logstash pipeline | `docker compose logs logstash` |
| Nginx access | `docker compose logs nginx` |
| Elastic sync | `logs/elastic_sync.log` |
| Syslog forwarder | `logs/syslog_forward.log` |
| Slack notifier | `logs/slack.log` |
| Suspicious behavior | `logs/sbm.log` |
| Audit log (file) | `logs/audit/audit_YYYY-MM-DD.jsonl` |
| TAXII server | `/var/log/taxii/access.log` (inside container) |

### 13.3 Checking Elasticsearch Cluster

```bash
# Cluster health
curl -sk -u elastic:${ES_PASSWORD} https://localhost:9200/_cluster/health?pretty

# Node stats
curl -sk -u elastic:${ES_PASSWORD} https://localhost:9200/_nodes/stats?pretty | python3 -m json.tool | head -100

# Index list with sizes
curl -sk -u elastic:${ES_PASSWORD} \
  "https://localhost:9200/_cat/indices/misp-*,tisp-*?v&s=store.size:desc"

# Pending tasks
curl -sk -u elastic:${ES_PASSWORD} https://localhost:9200/_cluster/pending_tasks
```

### 13.4 MISP PyMISP Diagnostic

```python
import pymisp
m = pymisp.PyMISP("https://misp.tisp.local", "YOUR_KEY", ssl=False)
print(m.get_version())    # verify connection
print(len(m.events()))    # count events
```

---

*Administrator Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
