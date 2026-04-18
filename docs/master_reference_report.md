# Master Reference Report
# Implementing Security Measures within a Threat Intelligence Sharing Platform (TISP)

**Document Type:** Comprehensive Project Reference
**Version:** 1.0
**Date:** 2026-04-14
**Status:** Active Development
**Classification:** Internal Project Documentation

---

## Table of Contents

1. [Introduction & Problem Statement](#1-introduction--problem-statement)
2. [Project Objectives & Success Criteria](#2-project-objectives--success-criteria)
3. [System Architecture](#3-system-architecture)
4. [Tools, Technologies & Justification](#4-tools-technologies--justification)
5. [Data Standards & Formats](#5-data-standards--formats)
6. [Implementation Plan — 12 Phases](#6-implementation-plan--12-phases)
7. [Security Architecture](#7-security-architecture)
8. [Authentication & Authorization](#8-authentication--authorization)
9. [Data Governance & Sharing Agreements](#9-data-governance--sharing-agreements)
10. [Automated Analysis & Intelligence Pipeline](#10-automated-analysis--intelligence-pipeline)
11. [STIX/TAXII Integration](#11-stixtaxii-integration)
12. [Integration with External Security Tools](#12-integration-with-external-security-tools)
13. [Monitoring, Logging & Reporting](#13-monitoring-logging--reporting)
14. [Compliance & Regulatory Alignment](#14-compliance--regulatory-alignment)
15. [Multi-Organization Simulation & Testing](#15-multi-organization-simulation--testing)
16. [Complete File & Directory Structure](#16-complete-file--directory-structure)
17. [Deliverables Checklist](#17-deliverables-checklist)
18. [Risk Assessment & Mitigation](#18-risk-assessment--mitigation)
19. [Future Enhancements](#19-future-enhancements)
20. [Glossary](#20-glossary)

---

## 1. Introduction & Problem Statement

### 1.1 Background

The modern cybersecurity landscape is defined by rapidly evolving, highly organized, and well-resourced threat actors. Ransomware groups, nation-state actors, and cybercriminal syndicates operate with increasing sophistication, making it impossible for any single organization to maintain complete visibility over the threat environment.

Traditional, siloed security approaches — where each organization independently monitors and responds to threats — are fundamentally inadequate. Threats observed by one organization are frequently seen by others, yet without a mechanism for sharing this knowledge, each victim organization responds in isolation, often too late.

**Threat Intelligence Sharing** addresses this gap. When organizations pool their observations — Indicators of Compromise (IOCs), malware signatures, attacker TTPs, and contextual reports — the entire community benefits from collective visibility that no individual member could achieve alone.

### 1.2 The Problem

- Organizations lack a trusted, structured platform for sharing threat data with peers.
- Shared data often lacks standardization, making integration with existing tools difficult.
- Sensitive data sharing requires governance, privacy controls, and trust frameworks.
- Manual analysis cannot scale to the volume of modern threat intelligence.
- Compliance requirements (GDPR, ISO 27001, NIST) add complexity to data sharing.

### 1.3 The Solution

This project delivers a **Threat Intelligence Sharing Platform (TISP)** — a fully open-source, containerized, modular platform that:

- Provides a trusted environment for multi-organization CTI sharing.
- Enforces governance through data sharing agreements and RBAC.
- Automates ingestion, analysis, normalization, and distribution of threat data.
- Ensures full interoperability via STIX 2.1 and TAXII 2.1 standards.
- Applies enterprise-grade security controls (AES-256, TLS, MFA, anonymization).
- Aligns with GDPR, ISO 27001, and the NIST Cybersecurity Framework.

### 1.4 Scope

| In Scope | Out of Scope |
|---|---|
| Deploying MISP, OpenCTI, TheHive, ELK via Docker | Managed cloud hosting |
| STIX/TAXII feed configuration | Commercial CTI feed subscriptions |
| RBAC, MFA, encryption implementation | Active Directory / enterprise SSO (documented only) |
| Multi-org simulation testing | Live production deployment |
| GDPR/ISO 27001/NIST compliance mapping | Legal review of DSA |
| Python scripts for ingestion and analysis | Mobile applications |

---

## 2. Project Objectives & Success Criteria

### 2.1 Primary Objectives

| # | Objective | Measurable Success Criterion |
|---|---|---|
| O1 | Deploy scalable, modular CTI platform | All services running, accessible via HTTPS |
| O2 | Implement secure data sharing with governance | RBAC enforced, DSA templates in place |
| O3 | Enable automated threat analysis | Pattern detection script processing >100 IOCs/min |
| O4 | Ensure STIX/TAXII interoperability | TAXII feed readable by external STIX client |
| O5 | Enforce security and privacy controls | AES-256 at rest, TLS in transit, MFA active |
| O6 | Provide monitoring and reporting | Kibana dashboards live, weekly reports automated |
| O7 | Achieve regulatory compliance | GDPR/ISO 27001/NIST mapping docs complete |

### 2.2 Key Performance Indicators (KPIs)

- IOC ingestion throughput: ≥ 1,000 IOCs per hour
- TAXII feed latency: < 5 minutes from submission to publication
- Dashboard refresh interval: ≤ 5 minutes
- Audit log retention: 365 days minimum
- System uptime target: 99.5% during simulation phase
- Mean time from IOC submission to TheHive case creation: < 10 minutes

---

## 3. System Architecture

### 3.1 High-Level Architecture Diagram

```
╔═════════════════════════════════════════════════════════════════════╗
║                     EXTERNAL DATA SOURCES                           ║
║  ┌──────────────┐  ┌─────────────┐  ┌──────────────┐  ┌──────────┐  ║
║  │  OSINT Feeds │  │ Partner Orgs│  │Manual Uploads│  │TAXII Feed│  ║
║  └──────┬───────┘  └──────┬──────┘  └──────┬───────┘  └────┬─────┘  ║
╚═════════╪════════════════╪════════════════╪═══════════════╪═════════╝
          │                │                │               │
          └────────────────┴────────────────┴───────────────┘
                                    │
                            [Nginx TLS Proxy]
                                    │
          ┌─────────────────────────▼───────────────────────────┐
          │                  CORE CTI LAYER                     │
          │                                                     │
          │  ┌──────────────┐      ┌──────────────┐             │
          │  │     MISP     │◄────►│   OpenCTI    │             │
          │  │  IOC Sharing │      │ Graph Intel  │             │
          │  │  Event Mgmt  │      │ STIX Objects │             │
          │  └──────┬───────┘      └──────┬───────┘             │
          │         │                     │                     │
          │         └──────────┬──────────┘                     │
          │                    │                                │
          │            ┌───────▼──────┐                         │
          │            │ TAXII Server │                         │
          │            │ STIX Exchange│                         │
          │            └──────────────┘                         │
          └─────────────────────────────────────────────────────┘
                                    │
          ┌─────────────────────────▼───────────────────────────┐
          │              COLLABORATION & RESPONSE               │
          │                                                     │
          │  ┌──────────────────────┐   ┌────────────────────┐  │
          │  │       TheHive        │◄──►│      Cortex       │  │
          │  │ Case Management / IR │   │ Automated Analysis │  │
          │  └──────────────────────┘   └────────────────────┘  │
          └─────────────────────────────────────────────────────┘
                                    │
          ┌─────────────────────────▼───────────────────────────┐
          │            MONITORING & VISUALIZATION               │
          │                                                     │
          │  ┌───────────────┐  ┌──────────┐  ┌─────────────┐   │
          │  │ Elasticsearch │─►│ Logstash │─►│   Kibana    │   │
          │  │   Indexing    │  │ Pipeline │  │  Dashboards │   │
          │  └───────────────┘  └──────────┘  └─────────────┘   │
          └─────────────────────────────────────────────────────┘
                                    │
          ┌─────────────────────────▼───────────────────────────┐
          │              SOC TOOL INTEGRATIONS                  │
          │                                                     │
          │   Elastic SIEM │ Suricata IDS │ Splunk │ QRadar     │
          └─────────────────────────────────────────────────────┘
```

### 3.2 Component Descriptions

| Component | Tool | Version | Core Function |
|---|---|---|---|
| Core CTI Platform | MISP | 2.4.x | Event management, IOC sharing, feed publication |
| Graph Intelligence | OpenCTI | 5.x | STIX 2.1 object graph, threat actor profiling, correlation |
| TAXII Exchange | cti-taxii-server | 2.1 | Standard feed publication and subscription |
| Incident Response | TheHive | 5.x | Case management, team collaboration, IR workflows |
| Automated Analysis | Cortex | 3.x | Pluggable analyzers (VirusTotal, Shodan, AbuseIPDB) |
| Visualization | Kibana | 8.x | Dashboards, search, reporting |
| Indexing | Elasticsearch | 8.x | Full-text search and data indexing |
| Log Processing | Logstash | 8.x | Data normalization pipeline |
| Reverse Proxy | Nginx | latest | TLS termination, service routing |
| Container Orchestration | Docker Compose | v2 | Service lifecycle management |
| Backend API | FastAPI | 0.100+ | Custom API endpoints for ingestion and analysis |
| Intelligence Repository | Yeti | latest | Threat artifact storage and enrichment |

### 3.3 Network Architecture

```
Internet
    │
    ▼
┌──────────────────────────────────┐
│          DMZ / Public Zone       │
│  Nginx Reverse Proxy (443/TCP)   │
└──────────────────┬───────────────┘
                   │ (Internal routing)
    ┌──────────────▼───────────────┐
    │        Application Zone      │
    │  MISP  OpenCTI  TheHive      │
    │  Kibana  FastAPI  Yeti       │
    └──────────────┬───────────────┘
                   │ (DB calls only)
    ┌──────────────▼───────────────┐
    │          Data Zone           │
    │  Elasticsearch  MySQL        │
    │  Redis  MinIO (file storage) │
    └──────────────────────────────┘
```

### 3.4 Data Flow (Detailed)

```
[1] SUBMISSION
    User / external feed submits IOC, YARA rule, or threat report
    via MISP API or web UI
        │
        ▼
[2] VALIDATION
    Trust scoring engine checks:
    - Source organization credibility
    - Submission history / false positive rate
    - Data completeness and formatting
        │
        ▼
[3] NORMALIZATION
    feed_normalizer.py converts all data to STIX 2.1 format
    PII stripped by data_anonymizer.py if sensitivity flag set
        │
        ▼
[4] STORAGE
    Normalized data written to:
    - MISP database (operational store)
    - Elasticsearch index (search + analytics)
        │
        ▼
[5] ANALYSIS
    pattern_detector.py runs frequency and clustering analysis
    correlation_engine.py links related IOCs across sources
    ioc_enricher.py queries VirusTotal / AbuseIPDB for context
        │
        ▼
[6] SHARING
    High-confidence data packaged as STIX bundle
    Published to TAXII server collection
    Subscriber organizations pull via TAXII client
        │
        ▼
[7] RESPONSE TRIGGER
    High-severity findings (confidence > 70, severity = HIGH)
    automatically create TheHive case via thehive_misp_connector.py
    Cortex analyzers run automatically on observables
        │
        ▼
[8] VISUALIZATION
    All events indexed in ELK
    Kibana dashboards updated in real time
    Weekly digest report auto-generated
```

### 3.5 Component Interaction Matrix

| Source | Target | Protocol | Trigger | Data Exchanged |
|---|---|---|---|---|
| MISP | OpenCTI | REST API (HTTPS) | Every 5 min (poll) | Events, attributes, tags |
| MISP | TAXII Server | TAXII 2.1 | On event publish | STIX bundles |
| OpenCTI | TheHive | REST API (HTTPS) | On high-severity alert | Observable, context, severity |
| OpenCTI | ELK | Logstash pipeline | Real-time stream | Events, relationships |
| TheHive | Cortex | REST API (HTTPS) | On case creation | Observables for analysis |
| ELK | SIEM | Beats / API | Real-time | Alerts, log events |
| FastAPI | MISP | PyMISP (REST) | On API call | IOCs, YARA, reports |

---

## 4. Tools, Technologies & Justification

### 4.1 Core Platform Tools

#### MISP — Malware Information Sharing Platform
- **Version:** 2.4.x
- **Role:** Primary CTI sharing hub for IOCs, events, and threat reports
- **Why chosen:**
  - Industry standard with 6,000+ active organizations worldwide
  - Native STIX/TAXII support
  - Rich REST API via PyMISP library
  - Built-in taxonomy and galaxy (MITRE ATT&CK, threat actors)
  - Feed management for ingesting external threat feeds
  - Free, open-source, actively maintained
- **Key capabilities used:** Event management, attribute tagging, feed publication, RBAC, MFA

#### OpenCTI — Open Cyber Threat Intelligence Platform
- **Version:** 5.x
- **Role:** Graph-based threat intelligence correlation and STIX 2.1 management
- **Why chosen:**
  - Best-in-class STIX 2.1 native support
  - Visual relationship graph for connecting IOCs, actors, campaigns
  - MISP connector available out-of-box
  - Supports MITRE ATT&CK integration natively
  - Strong for threat actor profiling and campaign analysis
- **Key capabilities used:** STIX SDO management, relationship graphs, OpenCTI connectors

#### TheHive — Security Incident Response Platform
- **Version:** 5.x
- **Role:** Case management and incident response collaboration
- **Why chosen:**
  - Deep MISP integration (alerts auto-created from MISP events)
  - Cortex integration for automated observable analysis
  - Multi-team collaboration with task assignments
  - Custom templates for playbook-driven response
- **Key capabilities used:** Case creation, observable analysis, Cortex responders

#### Cortex — Observable Analysis Engine
- **Version:** 3.x
- **Role:** Automated enrichment and analysis of observables
- **Analyzers integrated:**
  - VirusTotal — file hash and URL reputation
  - AbuseIPDB — IP address abuse reports
  - Shodan — internet-facing asset intelligence
  - MaxMind GeoIP — geographic context
  - URLScan.io — URL behavior analysis
- **Why chosen:** Extensible plugin architecture; free analyzers available; native TheHive integration

#### Elastic Stack (ELK)
- **Version:** 8.x
- **Role:** Log indexing, search, dashboards, and SIEM
- **Components:**
  - **Elasticsearch** — distributed search and analytics engine
  - **Logstash** — data processing pipeline
  - **Kibana** — visualization and dashboard UI
- **Why chosen:**
  - Handles high-volume event data efficiently
  - Kibana provides powerful, customizable dashboards
  - Built-in SIEM capabilities in Kibana 8.x
  - Wide SIEM/SOAR integration ecosystem

#### Yeti — Threat Intelligence Repository
- **Version:** latest
- **Role:** Structured storage of threat artifacts, observables, and TTPs
- **Why chosen:** Lightweight, API-driven, good for organizing threat data enrichment alongside MISP

### 4.2 Supporting Technologies

| Technology | Version | Purpose |
|---|---|---|
| **FastAPI** | 0.100+ | Custom backend REST API for ingestion and analysis endpoints |
| **PyMISP** | latest | Python library for MISP API interaction |
| **python-stix2** | 3.x | STIX 2.1 bundle generation and parsing |
| **taxii2-client** | latest | TAXII 2.1 client for feed subscription |
| **Docker** | 24.x | Container runtime |
| **Docker Compose** | v2 | Multi-container service orchestration |
| **Nginx** | latest | Reverse proxy, TLS termination, load balancing |
| **Python** | 3.11+ | All custom scripting and analysis tools |
| **PostgreSQL** | 15.x | Backend database for TheHive and OpenCTI |
| **Redis** | 7.x | Cache and message broker for OpenCTI |
| **MinIO** | latest | S3-compatible object storage for file attachments |

---

## 5. Data Standards & Formats

### 5.1 STIX 2.1 (Structured Threat Information eXpression)

STIX 2.1 is the primary data format for all intelligence objects on this platform. All ingested data is normalized to STIX 2.1 before storage and sharing.

#### STIX Domain Objects (SDOs) Used

| STIX Object | Description | Source in Platform |
|---|---|---|
| `indicator` | Observable patterns (IPs, domains, hashes, URLs) | MISP attributes |
| `malware` | Malware family classification and metadata | MISP malware samples |
| `threat-actor` | Attribution — individuals, groups, nation states | OpenCTI actors |
| `attack-pattern` | TTPs mapped to MITRE ATT&CK | OpenCTI ATT&CK integration |
| `campaign` | Coordinated activity clusters | OpenCTI campaigns |
| `course-of-action` | Recommended defensive responses | TheHive playbooks |
| `report` | Finished threat intelligence reports | MISP events |
| `identity` | Organizations, individuals, systems | MISP organizations |
| `relationship` | Links between any two SDOs | OpenCTI graph edges |
| `observed-data` | Raw observations from sensors | MISP events |

#### STIX Indicator Pattern Examples

```
# IP Address Indicator
[ipv4-addr:value = '198.51.100.0']

# Malicious Domain
[domain-name:value = 'malicious-c2.example.com']

# File Hash (SHA-256)
[file:hashes.'SHA-256' = 'aec070645fe53ee3b3763059376134f058cc337247c978add178b6ccdfb0019f']

# URL
[url:value = 'http://malicious-site.example.com/payload.exe']
```

### 5.2 TAXII 2.1 (Trusted Automated eXchange of Intelligence Information)

TAXII 2.1 is the transport protocol for distributing STIX bundles between organizations.

#### TAXII Server Endpoint Structure

```
https://taxii.tisp.local/
├── /taxii/                          → Discovery endpoint
└── /taxii/api-root/
    ├── /collections/                → List available collections
    │   ├── iocs/objects/            → IP, domain, hash, URL indicators
    │   ├── malware/objects/         → Malware sample metadata
    │   ├── yara-rules/objects/      → YARA rule bundles
    │   ├── campaigns/objects/       → Campaign intelligence
    │   └── reports/objects/         → Full threat reports
    └── /status/{status-id}/         → Operation status
```

#### TAXII Access Control

| Collection | Admin | Analyst | Contributor | Read-Only |
|---|---|---|---|---|
| iocs | R/W | R/W | R (own org) | R |
| malware | R/W | R/W | — | R |
| yara-rules | R/W | R/W | R/W | R |
| campaigns | R/W | R | — | — |
| reports | R/W | R/W | R | — |

### 5.3 TLP (Traffic Light Protocol)

All shared intelligence is tagged with TLP to control distribution:

| TLP Level | Color | Meaning | Sharing Scope |
|---|---|---|---|
| TLP:CLEAR | White | No restriction | Public, unrestricted |
| TLP:GREEN | Green | Community only | Partner organizations only |
| TLP:AMBER | Amber | Limited sharing | Need-to-know within org |
| TLP:AMBER+STRICT | Amber+S | Restricted | Recipients only, no forwarding |
| TLP:RED | Red | No sharing | Named recipients only |

---

## 6. Implementation Plan — 12 Phases

### Phase 1: Environment Setup

**Objective:** Prepare the host system for deployment.

**Prerequisites:**
- Ubuntu 22.04 LTS or equivalent
- Minimum 16 GB RAM, 4 CPU cores, 100 GB disk
- Internet access for pulling Docker images

**Steps:**
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install Docker
sudo apt install -y docker.io docker-compose-v2

# Add user to docker group
sudo usermod -aG docker $USER

# Install Python 3.11+
sudo apt install -y python3.11 python3-pip python3-venv

# Install Python dependencies
pip install pymisp python-stix2 taxii2-client fastapi uvicorn
```

**Files created:**
- `.env` — all environment variables and secrets
- `docker-compose.yml` — base service definitions

**Outcome:** System ready for containerized deployment.

---

### Phase 2: Platform Deployment

**Objective:** Deploy all core services via Docker Compose.

**Services deployed:**
- MISP + MySQL + Redis
- OpenCTI + PostgreSQL + Redis + Elasticsearch + MinIO
- TheHive + Cortex + Elasticsearch
- ELK Stack (Elasticsearch, Logstash, Kibana)
- Nginx reverse proxy with TLS

**Post-deployment verification checklist:**
- [ ] MISP accessible at `https://misp.tisp.local`
- [ ] OpenCTI accessible at `https://opencti.tisp.local`
- [ ] TheHive accessible at `https://thehive.tisp.local`
- [ ] Kibana accessible at `https://kibana.tisp.local`
- [ ] All services show healthy in `docker ps`
- [ ] TLS certificates valid (no browser warnings)

**Outcome:** Full platform running, all UIs accessible via HTTPS.

---

### Phase 3: Data Ingestion Setup

**Objective:** Enable structured intake of threat intelligence from multiple sources.

**IOC types supported:**
| Type | Format | STIX Mapping |
|---|---|---|
| IP Address (v4/v6) | String | `ipv4-addr`, `ipv6-addr` |
| Domain Name | String | `domain-name` |
| URL | String | `url` |
| File Hash | MD5/SHA1/SHA256 | `file:hashes` |
| Email Address | RFC 5322 | `email-addr` |
| Malware Sample | Binary/hash | `malware` |
| YARA Rule | YARA syntax | `indicator` with YARA pattern |

**Ingestion methods:**
1. **Manual:** MISP web UI form submission
2. **API:** FastAPI endpoint → PyMISP → MISP
3. **Feed pull:** Scheduled OSINT feed ingestion via `osint_feed_puller.py`
4. **TAXII subscription:** External org pushes via TAXII 2.1

**External OSINT feeds to configure:**
- CIRCL MISP feed
- AlienVault OTX
- Abuse.ch URLhaus
- EmergingThreats IP blocklist
- PhishTank phishing URLs

**Outcome:** Continuous, multi-source threat intelligence intake.

---

### Phase 4: Automated Analysis

**Objective:** Process ingested data to surface patterns, correlations, and emerging threats.

**Analysis modules:**

| Module | File | Function |
|---|---|---|
| Pattern Detector | `analysis/pattern_detector.py` | Frequency analysis — detect IOC spikes |
| Correlation Engine | `analysis/correlation_engine.py` | Link related IOCs across events/sources |
| Emerging Threat Alert | `analysis/emerging_threat_alert.py` | Threshold alerts for new threat families |
| IOC Enricher | `analysis/ioc_enricher.py` | Query VirusTotal, AbuseIPDB, Shodan |
| MITRE ATT&CK Mapper | `analysis/attck_mapper.py` | Map TTPs to ATT&CK techniques |

**Pattern detection logic:**
```
IF same IP seen > 5 times in 24h from different orgs
  → Flag as high-confidence IOC
  → Increase trust score
  → Trigger enrichment pipeline
  → If confidence > 70 + severity = HIGH → create TheHive case
```

**Outcome:** Intelligent, automated threat detection without manual intervention.

---

### Phase 5: Data Normalization

**Objective:** Ensure all data conforms to STIX 2.1 for consistency and interoperability.

**Normalization pipeline:**
```
Raw Input (MISP event / CSV / JSON / TAXII bundle)
        │
        ▼
  Input Parser (detect format)
        │
        ▼
  Field Mapper (map to STIX 2.1 schema)
        │
        ▼
  Validator (stix_validator.py — check schema compliance)
        │
        ▼
  Anonymizer (strip PII if sensitivity flag)
        │
        ▼
  STIX Bundle Output → stored + ready for sharing
```

**Normalization rules:**
- All timestamps converted to UTC ISO 8601
- All hashes normalized to lowercase hex
- IP addresses validated against RFC 5737
- Domains lowercased and stripped of trailing dots
- TLP tag applied based on source organization policy

**Outcome:** Consistent, schema-valid STIX 2.1 data across all sources.

---

### Phase 6: Data Sharing Implementation

**Objective:** Enable secure, policy-governed intelligence sharing between organizations.

**Sharing mechanisms:**
1. **TAXII 2.1 Server** — push STIX bundles to subscribers
2. **MISP feed** — expose MISP events as JSON feed for pull-based sharing
3. **Direct API** — authenticated REST API for org-to-org sharing
4. **Manual export** — downloadable STIX bundles from UI

**Sharing policy enforcement:**
```
On publish:
  → Check TLP tag → apply distribution restriction
  → Check source org sharing agreement status
  → Check recipient org trust level
  → Apply RBAC — does user role allow publishing?
  → Log sharing event to audit trail
  → Encrypt bundle if TLP:AMBER or higher
```

**Sharing agreement states:**
- `PENDING` — agreement submitted, awaiting approval
- `ACTIVE` — approved, sharing enabled
- `SUSPENDED` — temporarily blocked (e.g., false positive incident)
- `REVOKED` — permanently terminated

**Outcome:** Controlled, auditable, policy-compliant data exchange.

---

### Phase 7: Security Implementation

**Objective:** Apply comprehensive security controls across all platform layers.

#### 7.1 Encryption

| Layer | Standard | Tool/Config |
|---|---|---|
| Data in transit | TLS 1.3 | Nginx with strong cipher suites |
| Data at rest | AES-256-GCM | Elasticsearch encrypted indices |
| Database | AES-256 | MySQL + PostgreSQL encrypted tablespaces |
| File storage | AES-256 | MinIO server-side encryption |
| API tokens | SHA-256 HMAC | Hashed before storage |
| Backups | GPG AES-256 | Encrypted archive exports |

**Nginx TLS configuration (key directives):**
```nginx
ssl_protocols TLSv1.3;
ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_prefer_server_ciphers off;
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:50m;
add_header Strict-Transport-Security "max-age=63072000" always;
```

#### 7.2 Authentication — MFA

- **Protocol:** TOTP (RFC 6238) — compatible with Google Authenticator, Authy, 1Password
- **Enforcement:** Mandatory for Admin and Analyst; optional for Read-Only
- **Backup:** Recovery codes generated at enrollment (stored hashed)
- **MISP:** Native TOTP MFA enabled in settings
- **OpenCTI:** OIDC provider with MFA enforced at IDP level
- **TheHive:** TOTP plugin enabled

#### 7.3 Data Anonymization Rules

| Data Type | Anonymization Method | Example |
|---|---|---|
| IPv4 Address | Zero last octet | `192.168.1.55` → `192.168.1.0` |
| IPv6 Address | Truncate to /48 prefix | `2001:db8::1` → `2001:db8::/48` |
| Email address | Hash local part | `user@corp.com` → `a3f4b2@corp.com` |
| Personal name | Replace with role label | `John Smith` → `Analyst-047` |
| Organization name | Replace with sector | `ACME Corp` → `Finance-Org-03` |
| Phone number | Mask all digits | `+1-555-123-4567` → `+X-XXX-XXX-XXXX` |
| File path | Strip username segment | `/home/jsmith/file` → `/home/[user]/file` |

#### 7.4 Trust Model

Each data source is assigned a trust score (0–100):

```
Trust Score Calculation:
  Base score:       50
  + Org verified:  +10
  + DSA signed:    +10
  + History (clean submissions per 100): +0 to +20
  + Peer reviews (endorsements):         +0 to +10
  - False positives (per 100):           -0 to -30
  - Policy violations:                   -20

Score bands:
  80–100: HIGH TRUST   — data shared automatically
  50–79:  MEDIUM TRUST — data requires analyst review
  20–49:  LOW TRUST    — data quarantined, manual review
  0–19:   BLOCKED      — organization suspended
```

**Outcome:** Defense-in-depth security across every layer of the platform.

---

### Phase 8: Integration with Security Tools

**Objective:** Connect TISP with existing SOC infrastructure for automated response.

#### SIEM Integration (Elastic SIEM)
- Logstash pipeline pulls MISP events every 5 minutes
- Events indexed under `misp-events-*`
- Kibana SIEM detection rules created for high-severity IOC matches
- Alerts forwarded to SOC analyst queue

#### Suricata IDS Integration
- `suricata_rule_exporter.py` converts MISP IOCs to Suricata rules
- IP and domain indicators → `alert` rules
- URL indicators → `http.uri` content match rules
- Output: `/etc/suricata/rules/tisp-iocs.rules`
- Reload triggered via Suricata reload API

#### Splunk Integration
- HTTP Event Collector (HEC) endpoint configured in Splunk
- `syslog_forwarder.py` sends normalized events via HEC
- STIX bundles sent as structured JSON events
- Splunk MISP app available for direct feed consumption

#### SOAR Integration (Cortex + TheHive)
- Cortex analyzers run on every new observable in TheHive cases
- Cortex responders automate: firewall block, DNS sinkhole, email takedown
- Playbook templates created for: ransomware, phishing, C2 communication

**Integration architecture:**
```
MISP (source)
    │
    ├──► Logstash ──► Elasticsearch ──► Kibana SIEM
    │
    ├──► suricata_rule_exporter.py ──► Suricata IDS
    │
    ├──► syslog_forwarder.py ──► Splunk / QRadar
    │
    └──► thehive_misp_connector.py ──► TheHive
                                           │
                                       Cortex
                                    (Analyzers/Responders)
```

**Outcome:** End-to-end automated threat response workflow.

---

### Phase 9: Monitoring and Logging

**Objective:** Maintain full visibility over platform activity and user behavior.

#### Audit Log Events Captured

| Event Category | Events Logged |
|---|---|
| Authentication | Login success/failure, MFA events, password changes |
| Data Access | IOC views, exports, searches, downloads |
| Data Modification | Submissions, edits, deletions, tag changes |
| Sharing Events | TAXII publish, feed pull, API data export |
| Admin Actions | User creation, RBAC changes, config modifications |
| System Events | Service start/stop, backup completion, errors |

#### Suspicious Behavior Detection Rules

| Rule | Threshold | Action |
|---|---|---|
| Bulk export | > 500 records in 10 min | Alert + rate limit |
| Geo anomaly | Login from new country for privileged role | Alert + require re-auth |
| Brute force | 5 failed logins in 5 min | Account lockout (15 min) |
| Off-hours access | Non-SOC role accessing at 00:00–06:00 local | Alert to admin |
| Privilege escalation | Role change without admin approval | Immediate alert |
| Data deletion spike | > 50 records deleted in 1 min | Alert + auto-suspend |

#### Log Retention Policy

| Log Type | Retention | Storage |
|---|---|---|
| Audit logs | 365 days | Elasticsearch (ILM policy) |
| Access logs | 90 days | Elasticsearch |
| System logs | 30 days | Local + Elasticsearch |
| Security alerts | 365 days | Elasticsearch |
| Backup logs | 90 days | Local |

**Outcome:** Complete accountability, traceability, and anomaly detection.

---

### Phase 10: Visualization and Reporting

**Objective:** Surface actionable intelligence through dashboards and automated reports.

#### Kibana Dashboards

**Dashboard 1: Threat Overview**
- Total IOCs (24h / 7d / 30d)
- IOC type breakdown (IP / domain / hash / URL)
- Severity distribution heatmap
- Top 10 submitting organizations
- New threat families detected

**Dashboard 2: Source Reliability**
- Trust score per organization (bar chart)
- Submission volume vs false positive rate (scatter)
- Historical score trend per source
- Organizations with declining trust scores

**Dashboard 3: Sharing Trends**
- TAXII pull frequency by subscriber
- Data volume shared per day (line chart)
- TLP distribution of published data
- Top collections by access frequency

**Dashboard 4: Incident Heatmap**
- Geographic distribution of threat actor origins
- Targeted sector breakdown (finance, healthcare, energy, etc.)
- Campaign activity timeline

**Dashboard 5: Compliance Audit**
- User activity by role
- Data access events per day
- Export events log
- Failed authentication attempts

#### Automated Reports

| Report | Frequency | Recipients | Format |
|---|---|---|---|
| Threat Digest | Weekly | All analysts | HTML email + PDF |
| Trend Report | Monthly | Management | PDF |
| Source Reliability Report | Monthly | Admins | CSV + PDF |
| Compliance Audit Report | Quarterly | Compliance team | PDF |
| Incident Summary | Per incident | SOC + management | PDF |

**Outcome:** Real-time and scheduled intelligence delivery to all stakeholders.

---

### Phase 11: Multi-Organization Simulation

**Objective:** Validate the platform in a realistic multi-org environment before production.

#### Simulated Organizations

| Org Name | Sector | Role | Trust Level |
|---|---|---|---|
| OrgAlpha | Finance | Data contributor + consumer | HIGH (85) |
| OrgBeta | Healthcare | Data consumer | MEDIUM (60) |
| OrgGamma | Energy | Data contributor | HIGH (80) |
| OrgDelta | Government | Observer only | HIGH (90) |
| OrgEpsilon | Technology | New / unverified | LOW (30) |

#### Test Scenarios

1. **IOC Submission Flow** — OrgAlpha submits IP IOC → trust scored → normalized → shared to OrgBeta and OrgGamma via TAXII
2. **False Positive Handling** — OrgBeta reports OrgAlpha IOC as false positive → trust score reduced → workflow triggered
3. **High-Severity Alert** — IOC matches active campaign → TheHive case auto-created → Cortex analyzers run → responder blocks IP
4. **New Org Onboarding** — OrgEpsilon submits DSA → Admin reviews → RBAC provisioned → limited access granted
5. **Data Anonymization** — OrgGamma submits IOC with PII → anonymizer strips PII → clean IOC shared externally
6. **Compliance Audit** — Auditor account reviews 30-day audit log → verifies all access events recorded
7. **TAXII Feed Pull** — External SIEM subscribes to TAXII iocs collection → pulls last 24h bundle → verifies STIX format
8. **Suspicious Behavior** — Simulated bulk export > 500 records → alert fires → session terminated

**Outcome:** Full confidence in platform behavior before production rollout.

---

### Phase 12: Compliance and Governance

**Objective:** Ensure the platform meets all relevant regulatory and governance requirements.

#### Documents to produce:
- GDPR compliance checklist (Article-by-article)
- ISO 27001 Annex A control mapping
- NIST CSF function mapping
- Data sharing agreement template (legally reviewed)
- Privacy policy
- Audit trail policy
- Incident response procedure aligned to ISO 27035

**Outcome:** Platform is audit-ready and compliant before any production data is processed.

---

## 7. Security Architecture

### 7.1 Defense in Depth Model

```
Layer 1: Network
  └── Nginx TLS termination, network segmentation, firewall rules

Layer 2: Application
  └── MFA, RBAC, session management, API rate limiting

Layer 3: Data
  └── AES-256 at rest, TLS in transit, anonymization

Layer 4: Monitoring
  └── Audit logging, anomaly detection, alerting

Layer 5: Governance
  └── DSAs, trust model, RBAC policies, compliance docs
```

### 7.2 Certificate Management

- **Internal CA:** Self-signed CA for development/simulation
- **Production:** Let's Encrypt or organizational PKI
- **Certificate rotation:** Every 90 days (automated via cron)
- **Services covered:** Nginx, Elasticsearch, TAXII server, inter-service comms

### 7.3 API Security

- All API endpoints require Bearer token authentication
- Token expiry: 24 hours
- Token rotation: forced every 90 days
- Rate limiting: 1,000 requests/hour per token
- IP allowlisting available for high-privilege roles
- All API calls logged with source IP, user, endpoint, timestamp

---

## 8. Authentication & Authorization

### 8.1 RBAC Role Matrix

| Permission | Admin | Analyst | Contributor | Read-Only | Auditor |
|---|---|---|---|---|---|
| View all IOCs | ✓ | ✓ | Own org only | Published only | ✓ |
| Submit IOCs | ✓ | ✓ | ✓ | — | — |
| Edit any IOC | ✓ | ✓ | Own only | — | — |
| Delete IOCs | ✓ | Own only | Own only | — | — |
| Publish to TAXII | ✓ | ✓ | — | — | — |
| Manage users | ✓ | — | — | — | — |
| View audit logs | ✓ | — | — | — | ✓ |
| Change RBAC | ✓ | — | — | — | — |
| Export data | ✓ | ✓ | Limited | — | ✓ |
| Access dashboards | ✓ | ✓ | ✓ | ✓ | ✓ |
| Manage integrations | ✓ | — | — | — | — |

### 8.2 Session Policy

| Parameter | Value |
|---|---|
| Session timeout (inactivity) | 30 minutes |
| Maximum session duration | 8 hours |
| Concurrent sessions allowed | 2 |
| API token validity | 24 hours |
| API token rotation | Every 90 days |
| Failed login lockout | 5 attempts → 15-minute lockout |
| Password policy | Min 12 chars, upper+lower+digit+special |
| Password rotation | Every 90 days |

---

## 9. Data Governance & Sharing Agreements

### 9.1 Data Sharing Agreement (DSA) — Key Clauses

Every participating organization must sign a DSA covering:

1. **Permitted Uses** — Intelligence may only be used for defensive security purposes
2. **Data Quality** — Submissions must be validated before submission; false positives must be reported
3. **TLP Compliance** — Recipient organizations must honor TLP distribution restrictions
4. **Retention Limits** — Organizations must delete shared data upon withdrawal or agreement expiry
5. **Breach Notification** — Notify platform admin within 24 hours of any data breach involving shared intelligence
6. **Anonymization Obligations** — Organizations must anonymize PII before submission
7. **Audit Rights** — Platform admin may audit compliance with this agreement
8. **Suspension Terms** — Non-compliance may result in immediate feed suspension

### 9.2 Governance Committee

For a production deployment, a governance committee should be established with:
- One representative per member organization
- Quarterly review of trust scores and sharing statistics
- Annual DSA renewal process
- Dispute resolution process for false positive reports
- Voting process for adding/removing organizations

### 9.3 Data Lifecycle

```
Submission → Review → Approval → Active → Expired → Deletion
   (day 0)   (day 0-1) (day 1)  (months) (after TTL) (purged)

Default TTL by type:
  - IP addresses: 90 days
  - Domains: 180 days
  - File hashes: 365 days
  - YARA rules: 365 days
  - Reports: 730 days (2 years)
```

---

## 10. Automated Analysis & Intelligence Pipeline

### 10.1 Pipeline Architecture

```
[Ingestion] → [Validation] → [Normalization] → [Enrichment] → [Analysis] → [Output]
```

### 10.2 Pattern Detection Logic

```python
# Pseudo-code for pattern_detector.py

def detect_patterns(ioc_store, window_hours=24):
    """
    Identify IOCs appearing across multiple organizations
    within a time window — indicator of active campaign.
    """
    for ioc in ioc_store.get_recent(window_hours):
        org_count = ioc_store.count_unique_orgs(ioc.value)
        frequency  = ioc_store.count_occurrences(ioc.value, window_hours)

        if org_count >= 3:
            ioc.confidence += 20   # Seen by 3+ orgs
        if frequency >= 5:
            ioc.confidence += 15   # High frequency

        if ioc.confidence >= 70 and ioc.severity == 'HIGH':
            trigger_thehive_case(ioc)
            publish_to_taxii(ioc)
```

### 10.3 Correlation Engine

Cross-source correlation identifies relationships such as:
- Same IP appearing in both phishing reports and C2 activity
- Domain registered near known malicious registrar with similar naming pattern
- File hashes sharing code sections (fuzzy hash comparison via ssdeep)
- Same WHOIS registration data across multiple malicious domains

### 10.4 MITRE ATT&CK Mapping

All TTPs extracted from threat reports are automatically mapped to MITRE ATT&CK:
- Technique IDs (e.g., T1059 — Command and Scripting Interpreter)
- Tactic categories (Initial Access, Execution, Persistence, etc.)
- Sub-techniques where applicable
- Mapped relationships visible in OpenCTI graph

---

## 11. STIX/TAXII Integration

### 11.1 STIX Bundle Generation Flow

```
MISP Event
    │
    ▼
stix_bundle_generator.py
    │
    ├── Extract attributes → create indicator SDOs
    ├── Map tags → create threat-actor / malware SDOs
    ├── Create relationship SROs between objects
    ├── Apply TLP marking definitions
    ├── Validate bundle with stix_validator.py
    │
    ▼
STIX 2.1 Bundle (JSON)
    │
    ▼
TAXII Server collection
```

### 11.2 TAXII Client Configuration

```yaml
# taxii_client_config.yml
taxii_server:
  url: https://taxii.tisp.local/taxii/
  api_root: api-root
  username: org_subscriber
  password: ${TAXII_PASSWORD}

collections:
  - name: iocs
    poll_interval: 300        # seconds
    filter_by_tlp: [CLEAR, GREEN]
    save_to: misp             # auto-import to MISP

  - name: yara-rules
    poll_interval: 3600
    save_to: file             # save to local directory
```

### 11.3 Feed Validation

Every STIX bundle published to TAXII is validated against:
- STIX 2.1 JSON schema
- Required fields presence check
- TLP marking definition validity
- Timestamp format compliance
- Relationship target existence check

---

## 12. Integration with External Security Tools

### 12.1 Integration Summary

| Tool | Method | Direction | Frequency | Data |
|---|---|---|---|---|
| Elastic SIEM | Logstash pipeline | MISP → ELK | Every 5 min | IOCs, events, alerts |
| Suricata IDS | Rule file export | MISP → Suricata | Every hour | IP/domain/URL rules |
| Splunk | HTTP Event Collector | MISP → Splunk | Real-time | STIX bundles |
| QRadar | Syslog + STIX feed | MISP → QRadar | Every 15 min | Structured events |
| TheHive | REST API | MISP → TheHive | On trigger | High-severity alerts |
| Cortex | TheHive-Cortex API | TheHive → Cortex | On case creation | Observables |
| Slack/Teams | Webhook | Platform → Slack | On alert | Summary notifications |

### 12.2 Elastic SIEM Detection Rules

Custom Kibana detection rules created for:
- Inbound connection to known malicious IP (from MISP feed)
- DNS query for known malicious domain
- File creation matching known malicious hash
- HTTP request to known malicious URL pattern

---

## 13. Monitoring, Logging & Reporting

### 13.1 ELK Index Structure

| Index Pattern | Contents | Retention |
|---|---|---|
| `misp-events-*` | MISP event data | 365 days |
| `misp-attributes-*` | Individual IOC attributes | 365 days |
| `tisp-audit-*` | All audit trail events | 365 days |
| `tisp-auth-*` | Authentication events | 365 days |
| `tisp-sharing-*` | TAXII sharing events | 365 days |
| `nginx-access-*` | Web access logs | 90 days |
| `system-logs-*` | Docker/system logs | 30 days |

### 13.2 Index Lifecycle Management (ILM)

```
Hot phase (0–30 days):   Active write, 1 replica
Warm phase (30–90 days): Read-only, compressed
Cold phase (90–365 days): Read-only, frozen
Delete phase (> 365 days): Purged automatically
```

### 13.3 Alerting Rules (Kibana)

| Alert | Condition | Severity | Notification |
|---|---|---|---|
| High IOC volume spike | > 2× average submissions in 1h | HIGH | Slack + email |
| New threat family | Unrecognized malware family detected | MEDIUM | Slack |
| Low trust source submission | Source trust < 30 submits data | LOW | Admin email |
| Bulk export | User exports > 500 records | HIGH | Admin email + audit |
| Failed auth spike | > 20 failures in 5 min | CRITICAL | Immediate SMS |
| Service down | Health check fails | CRITICAL | PagerDuty / Slack |

---

## 14. Compliance & Regulatory Alignment

### 14.1 GDPR Compliance

| Article | Requirement | Platform Implementation |
|---|---|---|
| Art. 5 | Lawfulness, data minimization | Collect only security-relevant fields; anonymize PII |
| Art. 13/14 | Transparency | Privacy policy published; data subjects notified |
| Art. 17 | Right to erasure | `DELETE /api/v1/iocs/{id}` endpoint; org data purge on withdrawal |
| Art. 20 | Data portability | Export as STIX bundle on request |
| Art. 25 | Privacy by design | Anonymization default ON; encryption always enabled |
| Art. 30 | Records of processing activities | Audit log captures all processing events |
| Art. 32 | Security of processing | AES-256, TLS 1.3, MFA, RBAC, audit logging |
| Art. 33 | Breach notification (72h) | Automated TheHive case + alert to DPO within 24h |
| Art. 35 | DPIA required | Completed before processing personal data |

### 14.2 ISO 27001:2022 Control Mapping

| Domain | Controls | Implementation |
|---|---|---|
| A.5 — Organizational Controls | Policies, roles, responsibilities | Governance docs, RBAC policy |
| A.6 — People Controls | Screening, training, offboarding | User training guide, access revocation process |
| A.7 — Physical Controls | Physical access | Out of scope (documented) |
| A.8 — Technological Controls | Access control, crypto, logging | MFA, RBAC, AES-256, audit logs |
| A.8.12 — Data leakage prevention | DLP controls | Export rate limiting, audit alerts |
| A.8.15 — Logging | Security event logging | ELK audit trail |
| A.8.24 — Use of cryptography | Encryption standards | AES-256, TLS 1.3 |
| A.8.28 — Secure coding | SDLC security | OWASP Top 10 checks in FastAPI |

### 14.3 NIST Cybersecurity Framework 2.0 Mapping

| CSF Function | Category | Platform Component |
|---|---|---|
| **GOVERN** | Organizational context | DSAs, governance committee, RBAC policy |
| **IDENTIFY** | Asset management | MISP org taxonomy, OpenCTI asset graph |
| **IDENTIFY** | Risk assessment | Trust scoring, threat severity levels |
| **PROTECT** | Identity management | MFA, RBAC, session policy |
| **PROTECT** | Data security | AES-256, TLS, anonymization |
| **PROTECT** | Awareness & training | User training guide |
| **DETECT** | Anomaly detection | Suspicious behavior monitor, Kibana alerts |
| **DETECT** | Continuous monitoring | ELK real-time dashboards |
| **RESPOND** | Incident management | TheHive case management |
| **RESPOND** | Communication | Slack/email alerting, collaboration tools |
| **RECOVER** | Recovery planning | Backup scripts, recovery runbook |
| **RECOVER** | Improvements | Post-incident review process |

---

## 15. Multi-Organization Simulation & Testing

### 15.1 Test Environment Design

```
Simulation Network (Docker internal bridge)
├── org-alpha-net    (Finance org — 192.168.10.0/24)
├── org-beta-net     (Healthcare org — 192.168.20.0/24)
├── org-gamma-net    (Energy org — 192.168.30.0/24)
└── platform-net     (Core TISP services — 10.0.0.0/24)
```

### 15.2 Test Scenarios & Expected Results

| Test | Steps | Expected Result |
|---|---|---|
| T01: IOC submission | OrgAlpha submits malicious IP | IOC appears in MISP, scored, normalized to STIX |
| T02: TAXII pull | OrgBeta pulls iocs collection | Receives STIX bundle with OrgAlpha's IOC |
| T03: Alert trigger | Same IP submitted by 3 orgs | Confidence spikes, TheHive case auto-created |
| T04: False positive | OrgBeta marks IOC as FP | OrgAlpha trust score decremented, admin notified |
| T05: RBAC test | Read-Only user attempts publish | 403 Forbidden returned |
| T06: MFA bypass attempt | Valid creds, no MFA token | Authentication denied |
| T07: TLP enforcement | TLP:RED IOC submitted | Blocked from TAXII publication |
| T08: Anomaly detection | Bulk export > 500 records | Alert fires, session rate-limited |
| T09: Encryption verify | Elasticsearch data at rest | Data unreadable without key |
| T10: Compliance audit | Auditor reviews logs | All events present in audit trail |

### 15.3 Acceptance Criteria

All test scenarios T01–T10 must pass before any production deployment is authorized.

---

## 16. Complete File & Directory Structure

```
threat_system/
│
├── docker-compose.yml                    # Full platform orchestration
├── .env                                  # Environment variables & secrets
├── .env.example                          # Template for .env (safe to commit)
│
├── configs/
│   ├── misp/
│   │   ├── misp-config.env               # MISP environment variables
│   │   └── misp-init.sh                  # Post-startup initialization
│   ├── opencti/
│   │   └── opencti-config.yml            # OpenCTI connector config
│   ├── thehive/
│   │   └── application.conf              # TheHive app config
│   └── elk/
│       ├── elasticsearch.yml             # ES cluster settings
│       ├── logstash.conf                 # Logstash pipeline
│       └── kibana.yml                    # Kibana settings
│
├── security/
│   ├── tls/
│   │   ├── generate_certs.sh             # Self-signed cert generation
│   │   ├── nginx.conf                    # Nginx reverse proxy + TLS
│   │   └── ssl_config.md                 # TLS configuration guide
│   ├── encryption/
│   │   ├── encrypt_at_rest.py            # AES-256 encryption utility
│   │   └── key_management.md             # Key rotation procedures
│   └── anonymization/
│       ├── data_anonymizer.py            # PII stripping engine
│       └── anonymization_policy.md       # Anonymization rules
│
├── auth/
│   ├── mfa_setup.md                      # TOTP MFA setup guide
│   ├── oauth2_config.yml                 # OIDC / OAuth2 config
│   ├── ldap_integration.md               # LDAP/AD integration guide
│   └── session_policy.md                 # Session + token policy
│
├── governance/
│   ├── data_sharing_agreement.md         # DSA template
│   ├── privacy_policy.md                 # Platform privacy policy
│   ├── terms_of_use.md                   # Terms of use
│   ├── trust_model.md                    # Trust scoring framework
│   └── rbac_policy.md                    # RBAC role definitions
│
├── scripts/
│   ├── rbac_setup.py                     # Automates RBAC in MISP
│   ├── trust_score.py                    # Source credibility scoring
│   └── ingestion/
│       ├── misp_ioc_ingest.py            # Bulk IOC import via PyMISP
│       ├── yara_rule_submit.py           # YARA rule submission
│       ├── feed_normalizer.py            # Normalize to STIX 2.1
│       └── osint_feed_puller.py          # Pull public OSINT feeds
│
├── analysis/
│   ├── pattern_detector.py               # IOC frequency & spike detection
│   ├── correlation_engine.py             # Cross-source event correlation
│   ├── emerging_threat_alert.py          # Threshold-based alerting
│   ├── ioc_enricher.py                   # Enrich via VT/Shodan/AbuseIPDB
│   └── attck_mapper.py                   # Map TTPs to MITRE ATT&CK
│
├── stix_taxii/
│   ├── taxii_server_config.yml           # TAXII 2.1 server config
│   ├── stix_bundle_generator.py          # Generate STIX bundles from MISP
│   ├── taxii_client.py                   # Subscribe to external TAXII feeds
│   └── stix_validator.py                 # Validate STIX bundle schema
│
├── integrations/
│   ├── elastic_siem_connector.py         # Push IOCs to Elastic SIEM
│   ├── suricata_rule_exporter.py         # Export IOCs as Suricata rules
│   ├── syslog_forwarder.py               # Forward to Splunk/QRadar
│   ├── thehive_misp_connector.py         # Sync MISP events → TheHive cases
│   ├── slack_notifier.py                 # Alert notifications via webhook
│   └── cortex_analyzer_setup.md          # Cortex analyzer config guide
│
├── monitoring/
│   ├── kibana_dashboards/
│   │   ├── threat_overview.ndjson        # Kibana dashboard export
│   │   ├── source_reliability.ndjson     # Source scoring dashboard
│   │   ├── sharing_trends.ndjson         # Feed activity dashboard
│   │   ├── incident_heatmap.ndjson       # Geographic threat map
│   │   └── compliance_audit.ndjson       # Audit trail dashboard
│   ├── audit_logger.py                   # Structured audit event logger
│   ├── suspicious_behavior_monitor.py    # Anomaly detection on user actions
│   └── report_generator.py               # Auto-generate PDF/HTML reports
│
├── compliance/
│   ├── gdpr_checklist.md                 # GDPR article-by-article mapping
│   ├── iso27001_controls.md              # ISO 27001 Annex A mapping
│   ├── nist_csf_mapping.md               # NIST CSF function mapping
│   ├── audit_trail_policy.md             # Log retention + audit policy
│   └── compliance_report_template.md     # Quarterly compliance report
│
├── simulation/
│   ├── org_configs/
│   │   ├── org_alpha.yml                 # OrgAlpha simulation config
│   │   ├── org_beta.yml                  # OrgBeta simulation config
│   │   └── org_gamma.yml                 # OrgGamma simulation config
│   ├── test_scenarios.md                 # All test cases and steps
│   └── simulation_runner.py              # Automated test scenario runner
│
└── docs/
    ├── master_reference_report.md        ← this file
    ├── formal_project_report.md          # Academic/stakeholder report
    ├── project_report.md                 # Technical implementation report
    ├── architecture_diagram.md           # Extended architecture diagrams
    ├── integration_manual.md             # SIEM/SOAR/IDS guide
    ├── user_training_guide.md            # End-user guide
    └── admin_guide.md                    # Administrator reference
```

---

## 17. Deliverables Checklist

### Phase 1 — Foundation
- [ ] `docker-compose.yml` — all services defined and deployable
- [ ] `.env` / `.env.example` — environment configuration
- [ ] `configs/` — all service configuration files
- [ ] `security/tls/nginx.conf` — HTTPS reverse proxy
- [ ] `security/tls/generate_certs.sh` — certificate generation

### Phase 2 — Governance & Security
- [ ] `governance/data_sharing_agreement.md`
- [ ] `governance/privacy_policy.md`
- [ ] `governance/terms_of_use.md`
- [ ] `governance/trust_model.md`
- [ ] `governance/rbac_policy.md`
- [ ] `scripts/rbac_setup.py`
- [ ] `scripts/trust_score.py`
- [ ] `auth/mfa_setup.md`
- [ ] `security/encryption/encrypt_at_rest.py`
- [ ] `security/anonymization/data_anonymizer.py`

### Phase 3 — Intelligence Pipeline
- [ ] `scripts/ingestion/misp_ioc_ingest.py`
- [ ] `scripts/ingestion/yara_rule_submit.py`
- [ ] `scripts/ingestion/feed_normalizer.py`
- [ ] `scripts/ingestion/osint_feed_puller.py`
- [ ] `analysis/pattern_detector.py`
- [ ] `analysis/correlation_engine.py`
- [ ] `analysis/emerging_threat_alert.py`
- [ ] `analysis/ioc_enricher.py`
- [ ] `analysis/attck_mapper.py`
- [ ] `stix_taxii/stix_bundle_generator.py`
- [ ] `stix_taxii/stix_validator.py`
- [ ] `stix_taxii/taxii_client.py`
- [ ] `integrations/thehive_misp_connector.py`
- [ ] `integrations/elastic_siem_connector.py`
- [ ] `integrations/suricata_rule_exporter.py`

### Phase 4 — Monitoring & Compliance
- [ ] `monitoring/kibana_dashboards/` (5 dashboards)
- [ ] `monitoring/audit_logger.py`
- [ ] `monitoring/suspicious_behavior_monitor.py`
- [ ] `monitoring/report_generator.py`
- [ ] `compliance/gdpr_checklist.md`
- [ ] `compliance/iso27001_controls.md`
- [ ] `compliance/nist_csf_mapping.md`
- [ ] `docs/user_training_guide.md`
- [ ] `docs/admin_guide.md`
- [ ] `docs/integration_manual.md`
- [ ] `simulation/test_scenarios.md`
- [ ] All T01–T10 test scenarios passing

---

## 18. Risk Assessment & Mitigation

| # | Risk | Likelihood | Impact | Mitigation Strategy |
|---|---|---|---|---|
| R01 | Sensitive IOC data leaked externally | Medium | Critical | TLP enforcement, RBAC, TLS 1.3, anonymization pipeline |
| R02 | Malicious actor submits false IOCs (poisoning) | Medium | High | Trust scoring, peer review workflow, false positive reporting |
| R03 | Platform downtime during active incident | Low | High | Docker restart policies, health checks, backup restore procedure |
| R04 | API token compromise | Medium | High | 90-day rotation, IP allowlisting, audit alerts on unusual usage |
| R05 | GDPR breach via PII in IOC submissions | Medium | Critical | Automated PII detection at ingestion, anonymizer mandatory for org data |
| R06 | ELK index disk exhaustion | High | Medium | ILM policy enforced, 365-day max retention, disk usage alerts |
| R07 | Inter-org trust breakdown (DSA violation) | Low | Medium | Clear suspension process, dispute resolution, audit trail |
| R08 | Dependency CVE in MISP/OpenCTI/TheHive | Medium | High | Weekly Docker image pulls, CVE monitoring via Trivy scans |
| R09 | Insider threat — data exfiltration | Low | Critical | Bulk export rate limiting, anomaly detection, audit logging |
| R10 | TAXII feed subscription abuse | Low | Medium | Rate limiting, per-org API token, access log monitoring |
| R11 | MFA bypass via SIM swap | Very Low | High | Hardware key option (FIDO2) for admin accounts |
| R12 | Configuration drift between environments | Medium | Medium | Infrastructure as Code (docker-compose), version-controlled configs |

---

## 19. Future Enhancements

### 19.1 AI/ML Threat Prediction
- Train ML models on historical IOC data to predict emerging threat patterns
- Anomaly detection on network traffic correlated with TISP intelligence
- NLP-based extraction of IOCs from unstructured threat reports
- Tools: scikit-learn, TensorFlow, spaCy for NLP extraction

### 19.2 Real-Time Alerting
- WebSocket-based push notifications to analyst browsers
- Mobile push alerts via Firebase Cloud Messaging
- Webhook integrations to PagerDuty, OpsGenie for on-call escalation

### 19.3 Blockchain-Based Trust Model
- Immutable ledger for recording trust score changes
- Smart contracts for enforcing DSA terms automatically
- Prevents tampering with source reputation history
- Platforms: Hyperledger Fabric (permissioned blockchain)

### 19.4 Global Intelligence Network
- Connect to FIRST (Forum of Incident Response and Security Teams) feeds
- Integration with ISACs (Information Sharing and Analysis Centers)
- NATO MISP federation for government sector sharing
- FS-ISAC, H-ISAC, E-ISAC sector-specific feeds

### 19.5 Advanced Analytics
- Threat actor attribution scoring using graph neural networks
- Automated campaign clustering using ML similarity scoring
- Predictive vulnerability exploitation timeline modeling

### 19.6 Platform-as-a-Service (PaaS) Mode
- Multi-tenant architecture for hosting multiple isolated communities
- Self-service onboarding portal for new organizations
- Usage-based billing model for commercial deployment

---

## 20. Glossary

| Term | Definition |
|---|---|
| **ATT&CK** | MITRE Adversarial Tactics, Techniques & Common Knowledge framework |
| **AES-256** | Advanced Encryption Standard with 256-bit key — symmetric encryption |
| **CTI** | Cyber Threat Intelligence — evidence-based knowledge about threats |
| **Cortex** | TheHive's observable analysis engine with pluggable analyzers |
| **DSA** | Data Sharing Agreement — legal contract governing intelligence sharing |
| **ELK** | Elasticsearch, Logstash, Kibana — open-source data platform |
| **GDPR** | General Data Protection Regulation — EU data privacy law |
| **IDS/IPS** | Intrusion Detection/Prevention System |
| **IOC** | Indicator of Compromise — observable evidence of a security breach |
| **ISO 27001** | International standard for information security management systems |
| **ILM** | Index Lifecycle Management — Elasticsearch data retention policy |
| **MFA** | Multi-Factor Authentication — requires 2+ verification factors |
| **MISP** | Malware Information Sharing Platform — open-source CTI platform |
| **MTTD** | Mean Time to Detect — average time to identify a threat |
| **NIST CSF** | NIST Cybersecurity Framework — risk management guidelines |
| **OpenCTI** | Open-source graph-based cyber threat intelligence platform |
| **OSINT** | Open Source Intelligence — publicly available threat data |
| **RBAC** | Role-Based Access Control — permission management by role |
| **SIEM** | Security Information and Event Management system |
| **SOAR** | Security Orchestration, Automation and Response platform |
| **STIX** | Structured Threat Information eXpression — CTI data standard |
| **TAXII** | Trusted Automated eXchange of Intelligence Information — CTI transport protocol |
| **TheHive** | Open-source Security Incident Response Platform |
| **TISP** | Threat Intelligence Sharing Platform — this project |
| **TLP** | Traffic Light Protocol — data sharing restriction labels |
| **TLS** | Transport Layer Security — cryptographic protocol for secure communication |
| **TOTP** | Time-based One-Time Password — MFA standard (RFC 6238) |
| **TTP** | Tactics, Techniques, and Procedures — attacker behavior patterns |
| **YARA** | Pattern matching language for malware identification |

---

*Document: Master Reference Report v1.0*
*Project: Threat Intelligence Sharing Platform (TISP)*
*Date: 2026-04-14*
*All tools referenced are free and open-source.*
