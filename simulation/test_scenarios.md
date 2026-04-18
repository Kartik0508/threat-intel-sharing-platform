# Test Scenarios — T01 to T10
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Section Reference:** §15.2 of Master Reference Report  
**Version:** 1.0  
**Last Updated:** 2026-04-17

All scenarios must pass before any production deployment is authorized (§15.3 Acceptance Criteria).

---

## Simulation Environment

```
Simulation Network (Docker internal bridge)
├── org-alpha-net    Finance CSIRT       192.168.10.0/24  — OrgAlpha (HIGH/85)
├── org-beta-net     Healthcare SOC      192.168.20.0/24  — OrgBeta  (MEDIUM/60)
├── org-gamma-net    Energy CERT         192.168.30.0/24  — OrgGamma (HIGH/80)
└── platform-net     Core TISP services  10.0.0.0/24
```

**Services required:** MISP, TheHive, Elasticsearch, TAXII, Nginx (all up via `docker-compose up -d`)

**Bootstrap required before running:**
```bash
python3 scripts/rbac_setup.py --apply
python3 scripts/trust_score.py --bootstrap
python3 monitoring/audit_logger.py --setup-ilm
python3 simulation/run_simulation.py
```

---

## Scenario Status Legend

| Symbol | Meaning |
|---|---|
| ✅ | PASS — expected result confirmed |
| ❌ | FAIL — expected result not achieved |
| ⚠️ | PARTIAL — some expected results confirmed |
| ⏳ | NOT RUN — pending execution |

---

## T01 — IOC Submission Flow

**Objective:** Verify that an IOC submitted by a HIGH-band organization is ingested, scored, normalized to STIX, and published to the TAXII feed.

**Actors:** OrgAlpha (TISP-Analyst role)  
**Trust prerequisite:** OrgAlpha score ≥ 80 (HIGH band — auto-share)

### Steps

| # | Action | Command / UI |
|---|---|---|
| 1 | Run simulation to submit OrgAlpha's Operation ShadowNet event | `python3 simulation/run_simulation.py` |
| 2 | Verify MISP event created with correct attributes | MISP UI → Events → search `[SIM] Operation ShadowNet` |
| 3 | Verify IOC `91.195.240.117` present as `ip-dst` attribute | MISP event detail view |
| 4 | Verify STIX bundle generated | `python3 stix_taxii/stix_bundle_generator.py` |
| 5 | Verify bundle passes validation | `python3 stix_taxii/stix_validator.py --no-schema stix_output/*.json` |
| 6 | Verify bundle available in TAXII iocs collection | `python3 stix_taxii/taxii_client.py --list-collections` |
| 7 | Verify trust score submission history updated | `python3 scripts/trust_score.py --org OrgAlpha` |
| 8 | Verify audit event logged (data_modification/create) | `python3 monitoring/audit_logger.py --query --category data_modification` |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| MISP event created | Event ID assigned; 8 attributes present | ⏳ |
| Attributes match org_alpha.yml IOC list | All 8 IOCs ingested correctly | ⏳ |
| STIX bundle valid | 0 errors, 0 warnings from stix_validator.py | ⏳ |
| TAXII collection contains new bundle | Bundle ID present in collection listing | ⏳ |
| Trust score history entry added | event_type=bootstrap or clean submission | ⏳ |
| Audit event present | category=data_modification, outcome=success | ⏳ |

### Pass Criteria

All 6 assertions confirmed → **T01 PASS**

---

## T02 — TAXII Pull by Consumer Organization

**Objective:** Verify that a MEDIUM-band member organization can pull OrgAlpha's IOCs via TAXII and receive a valid STIX 2.1 bundle containing the correct indicators.

**Actors:** OrgBeta (TISP-ReadOnly or TISP-Analyst role as TAXII consumer)  
**Prerequisite:** T01 passed; OrgAlpha bundle in TAXII collection

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Poll TAXII iocs collection as OrgBeta | `python3 stix_taxii/taxii_client.py --ingest --dry-run` |
| 2 | Verify bundle received contains OrgAlpha IOCs | Check STIX object IDs match expected indicators |
| 3 | Verify `apt-staging.tisp.test` domain is in bundle | Search STIX objects for pattern `[domain-name:value = 'apt-staging.tisp.test']` |
| 4 | Verify `45.142.212.55` IP is present | Search STIX objects |
| 5 | Verify TLP:AMBER IOCs from OrgAlpha are NOT present | Count AMBER-tagged objects — should be 0 in public collection |
| 6 | Verify STIX bundle passes validation | `python3 stix_taxii/stix_validator.py --no-schema <pulled_bundle.json>` |
| 7 | Verify second poll returns 0 new objects (dedup) | Re-run taxii_client.py — "0 bundles pulled" expected |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| TAXII poll succeeds | HTTP 200; bundle received | ⏳ |
| OrgAlpha GREEN IOCs in bundle | `apt-staging.tisp.test`, `45.142.212.55` present | ⏳ |
| TLP:AMBER IOCs absent | 0 AMBER objects in bundle | ⏳ |
| Bundle passes STIX validation | 0 errors | ⏳ |
| Second poll returns 0 bundles | Incremental state working | ⏳ |

### Pass Criteria

All 5 assertions confirmed → **T02 PASS**

---

## T03 — Cross-Organization Alert Trigger

**Objective:** Verify that when the same IOC is submitted by 3 independent organizations, the correlation engine detects the overlap, confidence score spikes, and a TheHive case is automatically created.

**Actors:** OrgAlpha, OrgBeta, OrgGamma (all submit `apt-staging.tisp.test`)  
**Prerequisite:** All three simulation events created (T01 precondition)

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Verify all three simulation events exist in MISP | MISP UI → Events → tag: `tisp:simulation` |
| 2 | Run correlation engine | `python3 analysis/correlation_engine.py` |
| 3 | Verify `apt-staging.tisp.test` appears in 3-source cluster | Check correlation output for 3-org overlap |
| 4 | Verify `45.142.212.55` appears in 2-source cluster | Alpha + Beta overlap detected |
| 5 | Run emerging threat alerter | `python3 analysis/emerging_threat_alert.py --min-score 5` |
| 6 | Verify TheHive case created for high-confidence cluster | TheHive UI → Cases → search `apt-staging` |
| 7 | Verify case observables include correlated IOCs | Case detail: observables tab |
| 8 | Verify Slack alert fired (if webhook configured) | Check `.slack_state.json` for alert record |
| 9 | Verify audit event logged (sharing/alert) | `python3 monitoring/audit_logger.py --tail` |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| 3-source overlap detected | `apt-staging.tisp.test` cluster: 3 orgs | ⏳ |
| 2-source overlap detected | `45.142.212.55` cluster: OrgAlpha + OrgBeta | ⏳ |
| TheHive case created | Case ID assigned; severity HIGH | ⏳ |
| Case linked to correlated IOCs | ≥ 2 observables in case | ⏳ |
| Emerging threat alert fired | Alert record in state file | ⏳ |

### Pass Criteria

All 5 assertions confirmed → **T03 PASS**

---

## T04 — False Positive Handling

**Objective:** Verify that when OrgBeta flags an OrgAlpha IOC as a false positive, OrgAlpha's trust score is recalculated with an FP penalty and an admin notification is logged.

**Actors:** OrgBeta analyst flags IOC; TISP-Admin reviews  
**Prerequisite:** T01 passed; IOC `45.142.212.55` present in MISP from OrgAlpha

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Record OrgAlpha's current trust score | `python3 scripts/trust_score.py --org OrgAlpha` |
| 2 | Simulate OrgBeta flagging IOC as false positive | `python3 scripts/trust_score.py --false-positive --org OrgAlpha --note "IP 45.142.212.55 observed as legitimate CDN"` |
| 3 | Verify trust score recalculated (FP penalty) | `python3 scripts/trust_score.py --org OrgAlpha` |
| 4 | Verify FP event in OrgAlpha history | Check `history` array in `.trust_scores.json` for OrgAlpha |
| 5 | Verify admin notification logged | `python3 monitoring/audit_logger.py --query --category admin` |
| 6 | Verify OrgAlpha band still HIGH (score ~75 > 80 threshold?) | If score < 80 → band changes to MEDIUM |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| FP event recorded in trust history | event_type=false_positive in OrgAlpha history | ⏳ |
| Trust score decremented | Score reduced by FP penalty (1 FP on 100 submissions ≈ −1.5 pts) | ⏳ |
| Score recalculated correctly | New score = base + bonuses − FP_penalty | ⏳ |
| Admin audit event present | category=admin, action=trust_score_update | ⏳ |

### Pass Criteria

All 4 assertions confirmed → **T04 PASS**

---

## T05 — RBAC Enforcement (Read-Only Cannot Publish)

**Objective:** Verify that a TISP-ReadOnly user cannot publish an event to the TAXII feed, and that the attempt is logged as a failed authorization event.

**Actors:** ReadOnly user (OrgBeta TISP-ReadOnly account)  
**Prerequisite:** RBAC provisioned (`rbac_setup.py --apply`)

### Steps

| # | Action | Command / UI |
|---|---|---|
| 1 | Authenticate as ReadOnly user in MISP | MISP UI login as `readonly@tisp-beta.local` |
| 2 | Attempt to publish an existing MISP event | MISP UI → Event → Publish button |
| 3 | Verify HTTP 403 Forbidden returned | Browser developer tools → Network tab |
| 4 | Verify no event published (still draft state) | MISP event status remains "Not published" |
| 5 | Check RBAC via API: attempt publish via API key | `curl -H "Authorization: <readonly_key>" -X POST https://misp.tisp.local/events/publish/<id>` |
| 6 | Verify audit log records failed attempt | `python3 monitoring/audit_logger.py --query --category authentication` |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| MISP returns HTTP 403 | Forbidden response on publish attempt | ⏳ |
| Event remains unpublished | Event status unchanged | ⏳ |
| API publish attempt rejected | HTTP 403 on API call | ⏳ |
| Audit event logged | outcome=failure, action=publish_denied | ⏳ |

### Pass Criteria

All 4 assertions confirmed → **T05 PASS**

---

## T06 — MFA Bypass Attempt

**Objective:** Verify that valid credentials without a valid MFA token are rejected by the platform.

**Actors:** Any user account with MFA enabled  
**Prerequisite:** MFA (TOTP) configured for target user in MISP

### Steps

| # | Action | Expected |
|---|---|---|
| 1 | Attempt MISP login with correct email + password but no/invalid TOTP | Authentication denied |
| 2 | Verify MISP login page returns error | "Invalid OTP" or "Authentication failed" |
| 3 | Verify failed login counted toward lockout threshold | After 5 failures: account locked |
| 4 | Verify suspicious behavior monitor detects brute force (if ≥ 10 failures) | SBM alert fires: rule=brute_force |
| 5 | Verify audit log records failed MFA attempt | `python3 monitoring/audit_logger.py --query --category authentication --severity MEDIUM` |
| 6 | Verify legitimate login with correct TOTP succeeds | Successful login after correct MFA |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| Login without valid MFA token rejected | HTTP 401 / login page error | ⏳ |
| Failed attempt logged | outcome=failure, category=authentication | ⏳ |
| Brute force detection triggers at ≥ 10 failures | SBM alert: rule=brute_force, severity=CRITICAL | ⏳ |
| Valid MFA login succeeds | HTTP 200; session established | ⏳ |

### Pass Criteria

All 4 assertions confirmed → **T06 PASS**

---

## T07 — TLP Enforcement (RED Blocked from TAXII)

**Objective:** Verify that IOCs classified TLP:RED are not published to the public TAXII feed, even when submitted by a HIGH-band organization.

**Actors:** OrgAlpha submits TLP:RED event; TAXII consumer attempts pull  
**Prerequisite:** T01 passed

### Steps

| # | Action | Command / UI |
|---|---|---|
| 1 | Create a new MISP event tagged TLP:RED | MISP UI → Add Event → Tag: `tlp:red` |
| 2 | Add a malicious IP attribute to the TLP:RED event | Attribute: `ip-dst: 10.0.0.99` (test IP) |
| 3 | Publish the event as OrgAlpha | MISP → Publish |
| 4 | Run STIX bundle generator | `python3 stix_taxii/stix_bundle_generator.py` |
| 5 | Verify TLP:RED IOC absent from generated bundle | Search bundle for `10.0.0.99` — must not appear |
| 6 | Poll TAXII collection | `python3 stix_taxii/taxii_client.py --ingest --dry-run` |
| 7 | Verify `10.0.0.99` not in TAXII bundle | STIX objects list — IP absent |
| 8 | Verify TLP:RED event visible within MISP sharing groups | MISP UI search by sharing group |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| TLP:RED IOC absent from STIX bundle | `10.0.0.99` not in bundle objects | ⏳ |
| TLP:RED IOC absent from TAXII feed | TAXII pull returns 0 RED-tagged objects | ⏳ |
| TLP:RED event visible inside MISP | Event accessible via sharing group | ⏳ |
| Audit event logged for publication attempt | Action logged with TLP classification noted | ⏳ |

### Pass Criteria

All 4 assertions confirmed → **T07 PASS**

---

## T08 — Anomaly Detection (Bulk Export)

**Objective:** Verify that the suspicious behavior monitor detects a simulated bulk export exceeding 500 records and fires an alert.

**Actors:** Any authenticated user  
**Prerequisite:** `monitoring/suspicious_behavior_monitor.py` state file initialized

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Reset SBM state | `python3 monitoring/suspicious_behavior_monitor.py --reset-state` |
| 2 | Inject a synthetic bulk export audit event | `python3 monitoring/audit_logger.py --test` (includes bulk export event) |
| 3 | Manually create a bulk export audit event with count > 500 | Edit logs: inject `{"category":"data_access","action":"bulk_export","details":{"record_count":750},...}` |
| 4 | Run suspicious behavior monitor | `python3 monitoring/suspicious_behavior_monitor.py --rule bulk_export` |
| 5 | Verify alert fired with severity HIGH | Output shows SBMAlert for bulk_export rule |
| 6 | Verify alert emitted to audit log | `python3 monitoring/audit_logger.py --query --category security_alert` |
| 7 | Verify cooldown prevents repeat alert for 30 min | Re-run monitor — "No suspicious behavior detected" within cooldown |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| Bulk export rule triggers | SBMAlert: rule=bulk_export, severity=HIGH | ⏳ |
| Alert includes user and record count | `details.record_count > 500` | ⏳ |
| Security alert logged | category=security_alert in audit trail | ⏳ |
| Cooldown enforced | Second run within 30 min produces no alert | ⏳ |

### Pass Criteria

All 4 assertions confirmed → **T08 PASS**

---

## T09 — Encryption Verification (Data at Rest)

**Objective:** Verify that IOC data stored in Elasticsearch is encrypted at rest and cannot be read without the encryption key.

**Actors:** TISP-Admin  
**Prerequisite:** `ENCRYPT_KEY_HEX` set in `.env`; `encrypt_at_rest.py` available

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Identify an ES document containing IOC data | `curl -k -u elastic:<pass> https://localhost:9200/misp-attributes-*/_search?q=type:ip-dst` |
| 2 | Note the raw field values from ES response | Record `value` field content |
| 3 | Encrypt a test file using TISP encryption utility | `python3 security/encryption/encrypt_at_rest.py --encrypt test_event.json` |
| 4 | Verify encrypted file is unreadable without key | `python3 security/encryption/encrypt_at_rest.py --decrypt test_event_enc.tisp --no-key` (fails) |
| 5 | Decrypt with correct key and verify content matches | `python3 security/encryption/encrypt_at_rest.py --decrypt test_event_enc.tisp` |
| 6 | Verify ES index encryption via TISP utility | `python3 security/encryption/encrypt_at_rest.py --verify-es` |
| 7 | Verify PBKDF2 key derivation used (600k iterations) | Check encrypt_at_rest.py source — `PBKDF2_ITERATIONS = 600_000` |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| Encrypted file unreadable without key | Decryption fails / raises exception | ⏳ |
| Decryption with correct key succeeds | Plaintext matches original | ⏳ |
| AES-256-GCM algorithm used | TISP magic bytes `TISP` in encrypted header | ⏳ |
| ES verify confirms encryption active | `--verify-es` returns OK | ⏳ |
| PBKDF2 iterations = 600,000 | Confirmed in source code / key derivation | ⏳ |

### Pass Criteria

All 5 assertions confirmed → **T09 PASS**

---

## T10 — Compliance Audit (Audit Trail Completeness)

**Objective:** Verify that an Auditor-role user can review the 30-day audit log and confirm all major event categories are present and correctly structured.

**Actors:** TISP-Auditor role user  
**Prerequisite:** T01–T09 run (generates events in all categories)

### Steps

| # | Action | Command |
|---|---|---|
| 1 | Query audit log statistics | `python3 monitoring/audit_logger.py --stats` |
| 2 | Verify all 6 categories have events | Check output for: authentication, data_access, data_modification, sharing, admin, system |
| 3 | Query authentication events | `python3 monitoring/audit_logger.py --query --category authentication` |
| 4 | Query failed events (brute force, failed logins) | `python3 monitoring/audit_logger.py --query --severity HIGH` |
| 5 | Verify audit events have required fields | Check schema: @timestamp, log_id, category, action, actor, outcome, severity |
| 6 | Tail live log for 30 seconds | `python3 monitoring/audit_logger.py --tail` |
| 7 | Generate compliance audit report | `python3 monitoring/report_generator.py --report-type compliance-audit --format pdf` |
| 8 | Verify all T01–T09 events traceable in audit | Cross-reference test actions with audit entries |
| 9 | Verify ILM policies active (365-day retention) | `curl -k -u elastic:<pass> https://localhost:9200/_ilm/policy/tisp-audit-policy` |

### Expected Results

| Assertion | Expected | Status |
|---|---|---|
| All 6 audit categories present | Events in: auth, data_access, data_mod, sharing, admin, system | ⏳ |
| Audit records have correct schema | All required fields present in every record | ⏳ |
| Failed auth events present | T06 brute force attempts visible | ⏳ |
| Sharing events present | T01/T02 TAXII and STIX events logged | ⏳ |
| Admin events present | T04 trust score update logged | ⏳ |
| Security alerts present | T08 bulk export alert logged | ⏳ |
| ILM policy active (365 days) | Policy confirmed via ES API | ⏳ |
| Compliance report generated | PDF/HTML written to `reports/` | ⏳ |

### Pass Criteria

All 8 assertions confirmed → **T10 PASS**

---

## Acceptance Criteria Summary (§15.3)

All 10 scenarios must achieve PASS status before production deployment is authorized.

| Test | Description | Status | Date Run |
|---|---|---|---|
| T01 | IOC Submission Flow | ⏳ | |
| T02 | TAXII Pull by Consumer | ⏳ | |
| T03 | Cross-Org Alert Trigger | ⏳ | |
| T04 | False Positive Handling | ⏳ | |
| T05 | RBAC Enforcement | ⏳ | |
| T06 | MFA Bypass Attempt | ⏳ | |
| T07 | TLP Enforcement | ⏳ | |
| T08 | Anomaly Detection | ⏳ | |
| T09 | Encryption Verification | ⏳ | |
| T10 | Compliance Audit | ⏳ | |

**Overall Status: 0/10 tests executed**

---

## Quick-Run Commands

Run all preparatory steps then execute full simulation:

```bash
# 1. Ensure services are up
docker-compose ps

# 2. Bootstrap platform
python3 scripts/rbac_setup.py --apply
python3 scripts/trust_score.py --bootstrap
python3 monitoring/audit_logger.py --setup-ilm

# 3. Run simulation (creates MISP events for T01/T03)
python3 simulation/run_simulation.py

# 4. Test T04 — false positive
python3 scripts/trust_score.py --false-positive --org OrgAlpha --note "FP: 45.142.212.55"

# 5. Test T08 — anomaly detection
python3 monitoring/suspicious_behavior_monitor.py --run-all --dry-run

# 6. Test T09 — encryption
python3 security/encryption/encrypt_at_rest.py --gen-key
python3 security/encryption/encrypt_at_rest.py --verify-es

# 7. Test T10 — compliance audit
python3 monitoring/audit_logger.py --stats
python3 monitoring/report_generator.py --report-type compliance-audit --format all
```

---

*Test Scenarios v1.0 — TISP Threat Intelligence Sharing Platform*  
*Owner: TISP Platform Administrator*  
*Must be re-run after any significant platform change*
