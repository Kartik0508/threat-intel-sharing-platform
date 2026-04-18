# Threat Intelligence Sharing Platform (TISP)

A collaborative, open-source Cyber Threat Intelligence (CTI) sharing platform that enables multiple organizations to ingest, analyze, enrich, and share threat intelligence using industry standards (STIX 2.1 / TAXII 2.1). Built entirely with free and open-source tools orchestrated via Docker Compose.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Services](#services)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Project Structure](#project-structure)
- [Scripts & Modules](#scripts--modules)
- [Security](#security)
- [Compliance](#compliance)
- [Documentation](#documentation)

---

## Overview

TISP simulates a multi-organization threat intelligence sharing environment where:

- Analysts submit IOCs, YARA rules, and malware samples to a central MISP instance
- Intelligence is normalized to STIX 2.1 and distributed via a TAXII 2.1 server
- Source organizations are assigned quantitative **trust scores** (0–100) that gate sharing
- All events flow into the ELK stack for SIEM correlation and Kibana dashboards
- Incidents are escalated to TheHive for case management and Cortex for automated analysis (SOAR)
- PII is anonymized before cross-organization sharing per a defined anonymization policy
- RBAC enforces 5 roles across all platform components

**Trust Score Bands:**

| Band | Score Range | Effect |
|------|-------------|--------|
| HIGH | 80–100 | Full sharing, TAXII distribution |
| MEDIUM | 60–79 | Tagged `tisp:review-required`, withheld from TAXII |
| LOW | 30–59 | Quarantined in restricted sharing group |
| BLOCKED | 0–29 | API-level rejection, admin alert |

---

## Architecture

```
                        ┌─────────────────────────────┐
  Analysts / Orgs ──────►  Nginx (TLS 1.3 / port 443) │
                        └────────────┬────────────────┘
                                     │
                        ┌────────────▼────────────────┐
                        │   MISP  (source of truth)    │
                        └──┬──────┬──────┬─────────────┘
                           │      │      │
              ┌────────────▼─┐  ┌─▼──────▼──┐  ┌───────────┐
              │  ELK Stack   │  │  TheHive   │  │  OpenCTI  │
              │  (SIEM)      │  │  + Cortex  │  │  (graph)  │
              └──────────────┘  │  (SOAR)    │  └───────────┘
                                └────────────┘
                        ┌────────────────────────────┐
                        │  TAXII Server  (STIX 2.1)  │
                        └────────────────────────────┘
                        ┌────────────────────────────┐
                        │  Yeti  (IOC graph store)   │
                        └────────────────────────────┘
```

**Network Zones:**

| Zone | Services |
|------|----------|
| DMZ | Nginx reverse proxy only |
| Application Zone | MISP, OpenCTI, TheHive, Cortex, Yeti, Kibana |
| Data Zone | Elasticsearch, MySQL, PostgreSQL, Redis, ArangoDB, MinIO |

---

## Services

18 Docker services total:

| Service | Image | External Port | Purpose |
|---------|-------|---------------|---------|
| nginx | nginx:1.25-alpine | 80, 443 | TLS termination & reverse proxy |
| misp | ghcr.io/misp/misp-docker/misp-core:latest | 8888 | IOC hub & source of truth |
| misp-modules | ghcr.io/misp/misp-docker/misp-modules:latest | — | MISP enrichment modules |
| misp-db | mysql:8.0 | — | MISP database |
| misp-redis | redis:7.2-alpine | — | MISP cache |
| opencti | opencti/platform:6.2.18 | 8080 | Graph-based STIX 2.1 platform |
| opencti-worker | opencti/worker:6.2.18 | — | Background task processing |
| opencti-db | postgres:15-alpine | — | OpenCTI database |
| opencti-redis | redis:7.2-alpine | — | OpenCTI sessions |
| opencti-minio | minio/minio:latest | 9001 | Object storage |
| opencti-rabbitmq | rabbitmq:3.12-management-alpine | 15672 | Message broker |
| elasticsearch | elasticsearch:8.13.4 | 9200 | Search & analytics engine |
| kibana | kibana:8.13.4 | 5601 | Dashboards & SIEM UI |
| logstash | logstash:8.13.4 | 9600 | Log ingestion pipeline |
| thehive | strangebee/thehive:5.3 | 9000 | Incident case management (SOAR) |
| cortex | thehiveproject/cortex:latest | 9001 | Automated analysis (SOAR) |
| yeti | yetiplatform/yeti:latest | 8000 | IOC graph repository |
| yeti-arangodb | arangodb:3.11 | — | Yeti graph database |

**Virtual Hosts (add to `/etc/hosts` — done automatically by `setup.sh`):**

```
https://misp.tisp.local
https://opencti.tisp.local
https://thehive.tisp.local
https://kibana.tisp.local
https://cortex.tisp.local
https://yeti.tisp.local
```

---

## Prerequisites

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| RAM | 8 GB | 16 GB |
| Disk | 20 GB free | 50 GB free |
| Docker | 24.x | latest |
| Docker Compose | v2.x | latest |
| Python | 3.10+ | 3.11+ |
| OpenSSL | 1.1.1+ | 3.x |

**System libraries** (installed automatically by `setup.sh`):
```
libfuzzy-dev  libyara-dev  python3-dev  build-essential  pkg-config
```

---

## Quick Start

```bash
# 1. Clone the repository
git clone <repo-url> threat_system
cd threat_system

# 2. Run first-time setup (generates TLS certs, .env, venv, /etc/hosts entries)
bash setup.sh

# 3. Start all services
docker compose up -d

# 4. Watch initialization (takes ~5 minutes on first run)
docker compose logs -f

# 5. Run MISP post-initialization
bash configs/misp/post-init.sh

# 6. Activate the virtual environment
source .venv/bin/activate

# 7. Initialize RBAC roles across all services
python scripts/rbac_setup.py --apply

# 8. Import Kibana dashboards
python monitoring/kibana_dashboards/setup_kibana.py
```

After startup all web UIs are available at their respective virtual hosts over HTTPS.

---

## Configuration

All secrets and environment-specific values live in `.env` (never committed — see `.gitignore`).

```bash
cp .env.example .env
# Edit .env with your API keys, passwords, and tokens
```

Key variables:

| Variable | Description |
|----------|-------------|
| `MISP_URL` | MISP base URL |
| `MISP_KEY` | MISP automation API key |
| `THEHIVE_URL` | TheHive base URL |
| `THEHIVE_API_KEY` | TheHive API key |
| `OPENCTI_TOKEN` | OpenCTI admin token (auto-generated by setup.sh) |
| `ELASTIC_PASSWORD` | Elasticsearch password |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook for alerts |
| `VT_API_KEY` | VirusTotal v3 API key (optional, for enrichment) |
| `SHODAN_API_KEY` | Shodan API key (optional, for enrichment) |

---

## Project Structure

```
threat_system/
├── analysis/               # Threat analysis engines
├── auth/                   # Authentication configs & policies
├── compliance/             # GDPR, ISO 27001, NIST CSF mapping
├── configs/                # Per-service configuration files
│   ├── elk/                # Elasticsearch, Kibana, Logstash
│   ├── misp/               # MISP environment & post-init
│   ├── thehive/            # TheHive application config
│   ├── cortex/             # Cortex application config
│   └── yeti/               # Yeti platform config
├── docs/                   # Project documentation
├── governance/             # Data sharing agreements, trust model, RBAC policy
├── integrations/           # Connectors to external tools
├── logs/                   # Runtime audit logs (git-ignored)
├── monitoring/             # Dashboards, reports, behavioral monitoring
│   └── kibana_dashboards/  # Kibana .ndjson dashboard definitions
├── reports/                # Generated reports (git-ignored)
├── scripts/                # Utility & maintenance scripts
│   └── ingestion/          # IOC/feed ingestion scripts
├── security/               # Encryption, anonymization, TLS
│   ├── anonymization/      # PII anonymization engine
│   ├── encryption/         # AES-256-GCM at-rest encryption
│   └── tls/                # TLS certificates & Nginx config
├── simulation/             # Multi-org test scenarios
├── stix_taxii/             # STIX 2.1 bundle generation & TAXII 2.1 client
├── docker-compose.yml
├── requirements.txt
└── setup.sh
```

---

## Scripts & Modules

### Ingestion

| Script | Purpose |
|--------|---------|
| `scripts/ingestion/misp_ioc_ingest.py` | Bulk-ingest IOCs (IP, domain, URL, hash, email, YARA, malware sample) into MISP |
| `scripts/ingestion/osint_feed_puller.py` | Pull from 5 OSINT feeds, deduplicate (23,376 raw → ~1,572 new per run) |
| `scripts/ingestion/feed_normalizer.py` | Normalize MISP JSON exports to STIX 2.1 bundles |
| `scripts/ingestion/yara_rule_submit.py` | Validate and submit YARA rules to MISP |

### Analysis

| Script | Purpose |
|--------|---------|
| `analysis/pattern_detector.py` | Frequency analysis, subnet clustering, event correlation |
| `analysis/correlation_engine.py` | Network, code-similarity, WHOIS, and temporal correlation |
| `analysis/emerging_threat_alert.py` | Cluster-based emerging threat detection (ThreadPoolExecutor, 6× speedup) |
| `analysis/attck_mapper.py` | Map IOCs/events to MITRE ATT&CK techniques, export Navigator layer |
| `analysis/ioc_enricher.py` | Enrich IOCs via VirusTotal, Shodan, WHOIS with rate limiting |

### Integrations

| Script | Purpose |
|--------|---------|
| `integrations/thehive_misp_connector.py` | Bidirectional MISP ↔ TheHive case sync |
| `integrations/misp_yeti_connector.py` | Sync MISP observables to Yeti graph store |
| `integrations/elastic_siem_connector.py` | Index MISP events into Elasticsearch, create detection rules |
| `integrations/suricata_rule_exporter.py` | Export IOCs as Suricata IDS/IPS rules |
| `integrations/syslog_forwarder.py` | Forward MISP audit events via RFC 5424 syslog |
| `integrations/slack_notifier.py` | Send threat alerts to Slack (5 alert types) |

### Monitoring & Reporting

| Script | Purpose |
|--------|---------|
| `monitoring/suspicious_behavior_monitor.py` | 6-rule behavioral anomaly detection (brute force, bulk export, off-hours, etc.) |
| `monitoring/audit_logger.py` | Structured JSONL audit trail for all platform events |
| `monitoring/report_generator.py` | Generate PDF/HTML/CSV reports (Source Reliability, Threat Digest, Compliance Audit, etc.) |
| `monitoring/kibana_dashboards/setup_kibana.py` | Provision all 5 Kibana dashboards |

### Platform Management

| Script | Purpose |
|--------|---------|
| `scripts/rbac_setup.py` | Create and audit 5 RBAC roles across MISP, TheHive, and Kibana |
| `scripts/trust_score.py` | Calculate and update source trust scores |
| `stix_taxii/stix_bundle_generator.py` | Generate STIX 2.1 bundles from MISP events |
| `stix_taxii/stix_validator.py` | Validate bundles against STIX 2.1 spec |
| `stix_taxii/taxii_client.py` | TAXII 2.1 subscription client for consuming feeds |
| `simulation/run_simulation.py` | Run 5 end-to-end multi-org test scenarios |

---

## Security

### Encryption
- **At rest:** AES-256-GCM (`security/encryption/encrypt_at_rest.py`)
- **In transit:** TLS 1.3 enforced at Nginx for all service traffic

### Authentication
- TOTP MFA (RFC 6238) on MISP and TheHive
- OAuth2 / LDAP integration available (see `auth/`)
- Session timeout and re-authentication policies in `auth/session_policy.md`

### PII Anonymization
7 rules applied before cross-organization sharing (`security/anonymization/data_anonymizer.py`):

| Rule | Transformation |
|------|---------------|
| IPv4 | Last octet zeroed (`192.168.1.x → 192.168.1.0`) |
| IPv6 | Truncated to /48 prefix |
| Email | SHA-256 hashed |
| Name | Replaced with role label |
| Organization | Replaced with sector label |
| Phone | Masked (`+1-XXX-XXX-1234`) |
| File path | Stripped to filename only |

### RBAC Roles

| Role | Access Level |
|------|-------------|
| TISP-Admin | Full platform administration |
| TISP-Analyst | Read/write IOCs, create cases |
| TISP-Contributor | Submit IOCs, limited analysis |
| TISP-ReadOnly | Read-only access to shared intel |
| TISP-Auditor | Read-only access to audit logs and compliance reports |

---

## Compliance

| Framework | Coverage |
|-----------|----------|
| GDPR | 9 articles implemented |
| ISO 27001:2022 | 92% (57/62 controls) |
| NIST CSF 2.0 | 90% (55/61 subcategories) |

Detailed mappings in `compliance/`.

---

## Documentation

| Document | Location |
|----------|----------|
| Final Project Report | `docs/final_project_report.md` |
| Architecture Diagram | `docs/architecture_diagram.md` |
| Admin Guide | `docs/admin_guide.md` |
| User Training Guide | `docs/user_training_guide.md` |
| Integration Manual | `docs/integration_manual.md` |
| Trust Model | `governance/trust_model.md` |
| RBAC Policy | `governance/rbac_policy.md` |
| Data Sharing Agreement | `governance/data_sharing_agreement.md` |
| Key Management | `security/encryption/key_management.md` |
| Anonymization Policy | `security/anonymization/anonymization_policy.md` |
| Test Scenarios | `simulation/test_scenarios.md` |
