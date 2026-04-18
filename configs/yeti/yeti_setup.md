# Yeti — Setup & Integration Guide

## What is Yeti?

Yeti (Your Everyday Threat Intelligence) is an open-source platform for storing,
organising, and correlating IOCs (observables), threat actors, malware families,
and TTPs. It complements MISP by providing a structured, graph-linked repository
with built-in enrichment feeds.

In TISP, Yeti serves as:
- A **secondary IOC repository** receiving data from MISP
- A **correlation layer** linking observables to entities (malware families, threat actors)
- An **enrichment hub** queryable by analysts and automated tools

---

## Access

| Item | Value |
|------|-------|
| URL | https://yeti.tisp.local |
| Admin user | `admin` (set via `YETI_ADMIN_USER` in `.env`) |
| Admin password | set via `YETI_ADMIN_PASSWORD` in `.env` |
| API base | `https://yeti.tisp.local/api/v2/` |
| API docs | `https://yeti.tisp.local/api/v2/docs` |

Add to `/etc/hosts`:
```
127.0.0.1  yeti.tisp.local
```

---

## Starting Yeti

```bash
# Start only Yeti + its ArangoDB
docker compose up -d yeti-arangodb yeti

# Check health
docker compose ps yeti yeti-arangodb
curl -sk https://yeti.tisp.local/api/v2/system/status
```

---

## MISP → Yeti Sync

The connector `integrations/misp_yeti_connector.py` pulls all published MISP
events and pushes their IOCs into Yeti as typed observables.

```bash
# Full sync
python3 integrations/misp_yeti_connector.py

# Only last 7 days
python3 integrations/misp_yeti_connector.py --days 7

# Dry run (no writes)
python3 integrations/misp_yeti_connector.py --dry-run
```

### What gets synced

| MISP attribute type | Yeti observable type |
|--------------------|----------------------|
| `ip-dst`, `ip-src` | `ip` |
| `domain` | `domain` |
| `hostname` | `hostname` |
| `url` | `url` |
| `md5`, `sha1`, `sha256`, `sha512` | `md5`, `sha1`, `sha256`, `sha512` |
| `email-src`, `email-dst` | `email` |
| `mac-address` | `mac-address` |
| `AS` | `asn` |
| `cidr` | `cidr` |
| `user-agent` | `user-agent` |

Each observable is tagged with:
- `source:misp`
- `tlp:green` / `tlp:amber` / `tlp:red` (from MISP event tags)
- `threat:high` / `threat:medium` / `threat:low`
- `misp:category:<category>`

Each MISP event becomes a **Malware entity** in Yeti with all its observables
linked via `indicates` relationships.

---

## Yeti REST API — Quick Reference

```bash
BASE=https://yeti.tisp.local/api/v2
TOKEN=$(curl -sk -X POST $BASE/auth/token \
  -d "username=admin&password=Y3ti@Admin#2024!" | python3 -c \
  "import json,sys; print(json.load(sys.stdin)['access_token'])")

# Search observables
curl -sk -H "Authorization: Bearer $TOKEN" \
  "$BASE/observables/?type=ip&count=10"

# Add an observable
curl -sk -X POST $BASE/observables/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value":"198.51.100.10","type":"ip","tags":["tlp:green","source:misp"]}'

# List entities
curl -sk -H "Authorization: Bearer $TOKEN" "$BASE/entities/?type=malware"
```

---

## Integration Architecture

```
MISP (events/attributes)
        │
        │  misp_yeti_connector.py
        ▼
Yeti (observables + entities)
        │
        ├── REST API queries from analysts
        ├── Cortex analyzers (query Yeti before calling VT/AbuseIPDB)
        └── OpenCTI connector (future: bidirectional sync via STIX)
```

---

## Environment Variables (.env)

| Variable | Default | Description |
|----------|---------|-------------|
| `YETI_ARANGODB_PASSWORD` | `Y3ti@Ar@ng0#2024` | ArangoDB root password |
| `YETI_SECRET_KEY` | `Y3t1#S3cr3t@TISP2024!SecureKey32` | JWT signing key (32+ chars) |
| `YETI_ADMIN_USER` | `admin` | Initial admin username |
| `YETI_ADMIN_PASSWORD` | `Y3ti@Admin#2024!` | Initial admin password |
| `YETI_URL` | `http://yeti:8000` | Internal URL (for connectors) |

---

## Compliance Notes

- Yeti stores only **indicators** (IOCs), not raw samples — no GDPR special category data
- All observables are tagged with TLP level; analysts query only within their clearance
- API authentication uses JWT (short-lived tokens) — no long-lived credentials in API calls
- Data at rest: ArangoDB volume is encrypted at the host level via LUKS (see `security/encryption/`)
