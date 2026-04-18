# Architecture Diagrams
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §3 System Architecture  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## 1. High-Level Platform Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         TISP PLATFORM BOUNDARY                              │
│                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                      NGINX REVERSE PROXY (TLS 1.3)                   │  │
│  │   misp.tisp.local  │  thehive.tisp.local  │  kibana.tisp.local      │  │
│  │   taxii.tisp.local │  opencti.tisp.local  │  cortex.tisp.local      │  │
│  └──────────────┬───────────────┬────────────────────┬───────────────────┘  │
│                 │               │                    │                      │
│     ┌───────────▼──────┐ ┌─────▼──────────┐ ┌──────▼──────────────────┐   │
│     │      MISP 2.4    │ │  TheHive 5.x   │ │     Kibana / ELK 8.x    │   │
│     │  IOC Repository  │ │  Case Mgmt/IR  │ │  Search & Dashboards    │   │
│     │  Feed Publisher  │ │  Observables   │ │  Alerting & Reports     │   │
│     └───────┬──────────┘ └──────┬─────────┘ └──────────┬──────────────┘   │
│             │                   │                       │                   │
│     ┌───────▼──────┐    ┌───────▼─────────┐   ┌────────▼───────────────┐  │
│     │ OpenCTI 5.x  │    │   Cortex 3.x    │   │  Elasticsearch 8.x     │  │
│     │ STIX Graph   │    │ Auto Analysis   │   │  Index / Search Engine │  │
│     │ ATT&CK Mapper│    │ VT/Shodan/IPDB  │   │  Audit Log Storage     │  │
│     └───────┬──────┘    └───────┬─────────┘   └────────┬───────────────┘  │
│             │                   │                       │                   │
│     ┌───────▼───────────────────▼───────────────────────▼───────────────┐  │
│     │                    TAXII 2.1 SERVER                                │  │
│     │    Collections: iocs | threat-reports | yara-rules | ingest        │  │
│     └───────────────────────────────────────────────────────────────────┘  │
│                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │                    SUPPORTING INFRASTRUCTURE                          │  │
│  │  PostgreSQL (MISP/TheHive data)  │  Redis (cache/queue)              │  │
│  │  MinIO S3 (object storage)       │  RabbitMQ (async messaging)       │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
                                    ▲
                    External member organizations
                    connect via HTTPS / TAXII 2.1
```

---

## 2. Intelligence Pipeline Data Flow

```
[1] SUBMISSION
    ┌─────────────────────────────────┐
    │  Member Org / OSINT Feed        │
    │  • MISP API (PyMISP)            │
    │  • TAXII ingest collection      │
    │  • Web UI upload                │
    └──────────────────┬──────────────┘
                       │
                       ▼
[2] INGESTION SCRIPTS
    ┌─────────────────────────────────┐
    │  misp_ioc_ingest.py             │ ← bulk IOC import
    │  osint_feed_puller.py           │ ← OSINT automation
    │  yara_rule_submit.py            │ ← YARA rules
    │  feed_normalizer.py             │ ← STIX normalization
    └──────────────────┬──────────────┘
                       │
                       ▼
[3] ANONYMIZATION & VALIDATION
    ┌─────────────────────────────────┐
    │  data_anonymizer.py             │ ← strip PII (7 rules)
    │  stix_validator.py              │ ← 9-layer validation
    │  trust_score.py                 │ ← source reliability gate
    └──────────────────┬──────────────┘
                       │
                       ▼
[4] ANALYSIS
    ┌─────────────────────────────────┐
    │  pattern_detector.py            │ ← IOC pattern clustering
    │  correlation_engine.py          │ ← cross-org correlation
    │  attck_mapper.py                │ ← MITRE ATT&CK mapping
    │  ioc_enricher.py                │ ← VT/Shodan/AbuseIPDB
    └──────────────────┬──────────────┘
                       │
                       ▼
[5] RESPONSE TRIGGER (high severity)
    ┌─────────────────────────────────┐
    │  emerging_threat_alert.py       │ ← confidence threshold
    │  thehive_misp_connector.py      │ ← auto-create case
    │  Cortex analyzers (auto-run)    │ ← enrich observables
    └──────────────────┬──────────────┘
                       │
                       ▼
[6] SHARING
    ┌─────────────────────────────────┐
    │  stix_bundle_generator.py       │ ← STIX 2.1 packaging
    │  TAXII server                   │ ← publish to feed
    │  syslog_forwarder.py            │ ← SIEM/Splunk
    │  suricata_rule_exporter.py      │ ← IDS rules
    │  slack_notifier.py              │ ← Slack/Teams alerts
    └──────────────────┬──────────────┘
                       │
                       ▼
[7] MONITORING & AUDIT
    ┌─────────────────────────────────┐
    │  audit_logger.py                │ ← dual-sink logging
    │  suspicious_behavior_monitor.py │ ← anomaly detection
    │  report_generator.py            │ ← automated reports
    │  Kibana dashboards              │ ← real-time visualization
    └─────────────────────────────────┘
```

---

## 3. Network Topology

```
Internet / External Networks
         │
         │ HTTPS (443)
         ▼
┌────────────────────────────────────────────────────────┐
│                 NGINX REVERSE PROXY                     │
│  tisp.tisp.local:443  (TLS 1.3 termination)            │
│  Virtual hosts → internal services on Docker bridge    │
└───────┬───────────┬───────────┬──────────┬─────────────┘
        │           │           │          │
        ▼           ▼           ▼          ▼
   misp:80     thehive:9000  kibana:5601  taxii:5000
   (HTTP)       (HTTP)        (HTTP)      (HTTP)
                                │
                                ▼
                          cortex:9001  opencti:4000
                          (HTTP)       (HTTP)
        │
        ▼
Platform Internal Network (docker bridge: tisp-net)
┌──────────────────────────────────────────────────────┐
│  postgres:5432  redis:6379  minio:9000  rabbit:5672  │
│  elasticsearch:9200  logstash:5044  mariadb:3306     │
└──────────────────────────────────────────────────────┘

Simulation Networks (isolated):
  org-alpha-net:  192.168.10.0/24
  org-beta-net:   192.168.20.0/24
  org-gamma-net:  192.168.30.0/24
  platform-net:   10.0.0.0/24
```

---

## 4. Security Layer Architecture

```
Layer 1: Perimeter
  Nginx TLS 1.3 ──► HSTS ──► Rate limiting ──► IP allowlist (optional)

Layer 2: Authentication
  MISP API key / Session ──► TheHive Session ──► MFA (TOTP) ──► RBAC

Layer 3: Data Protection
  AES-256-GCM (at rest) ──► TLS 1.3 (in transit) ──► PII Anonymizer ──► TLP gates

Layer 4: Monitoring
  Audit Logger ──► SBM (6 detection rules) ──► Kibana dashboards ──► Slack alerts

Layer 5: Governance
  DSA ──► Trust scores ──► RBAC policy ──► Compliance docs (GDPR/ISO/NIST)
```

---

## 5. Component Interaction Matrix

| From → To | Protocol | Trigger | Data |
|---|---|---|---|
| MISP → OpenCTI | REST HTTPS | Every 5 min | Events, attributes, tags |
| MISP → TAXII | TAXII 2.1 | On event publish | STIX bundles |
| MISP → TheHive | REST HTTPS | Via connector | Alerts → cases |
| MISP → ELK | REST HTTPS | Via tisp_to_es.py | Events, attributes |
| TheHive → Cortex | REST HTTPS | On case creation | Observables |
| ELK → Kibana | Native | Real-time | All indexed data |
| Scripts → MISP | PyMISP | On demand | IOCs, events, tags |
| Audit Logger → ES | REST | Per event | Audit records |
| Audit Logger → File | File I/O | Per event | JSONL backup |
| SBM → Slack | HTTPS Webhook | On alert | Block Kit message |

---

## 6. Docker Compose Service Map

```
docker-compose.yml (16 services)
│
├── misp               — MISP 2.4 (port 8888 internal, 443 via Nginx)
├── misp-modules       — MISP enrichment modules
├── misp-db            — MariaDB for MISP
│
├── thehive            — TheHive 5.x (port 9000 internal)
├── thehive-db         — Cassandra / Elasticsearch for TheHive
│
├── cortex             — Cortex 3.x (port 9001 internal)
│
├── opencti            — OpenCTI 5.x (port 4000 internal)
├── opencti-worker     — OpenCTI import/export worker
│
├── elasticsearch      — ELK Elasticsearch (port 9200)
├── logstash           — Logstash pipeline (port 5044)
├── kibana             — Kibana (port 5601 internal)
│
├── taxii              — cti-taxii-server (port 5000 internal)
│
├── nginx              — Reverse proxy (port 443 external)
│
├── postgres           — PostgreSQL (OpenCTI + TheHive v5)
├── redis              — Redis cache
├── minio              — MinIO S3 storage (port 9000)
└── rabbitmq           — RabbitMQ (OpenCTI messaging)
```

---

## 7. Data Classification Flow

```
IOC Submitted
     │
     ▼
TLP Classification Applied
┌────────────────────────────────────────────────┐
│  TLP:WHITE  → TAXII public + all members       │
│  TLP:GREEN  → TAXII authenticated + all members│
│  TLP:AMBER  → Named sharing group only         │
│  TLP:RED    → Explicit recipients only         │
│               BLOCKED from TAXII publication   │
└────────────────────────────────────────────────┘
     │
     ▼
Trust Gate (based on submitter's trust band)
┌────────────────────────────────────────────────┐
│  HIGH (≥80)   → Auto-share                     │
│  MEDIUM (50+) → Analyst review required        │
│  LOW (20+)    → Quarantine; admin review only  │
│  BLOCKED (<20)→ Rejected                       │
└────────────────────────────────────────────────┘
     │
     ▼
Anonymization Gate
┌────────────────────────────────────────────────┐
│  PII detected → data_anonymizer.py strips:     │
│    IPv4 last octet zeroed                      │
│    Email SHA-256 hashed                        │
│    Names → role labels                         │
│    Phone → masked                              │
│    Paths → [user] placeholder                  │
└────────────────────────────────────────────────┘
     │
     ▼
Publish to TAXII / Share with members
```

---

*Architecture Diagrams v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
