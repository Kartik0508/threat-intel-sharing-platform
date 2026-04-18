# Session Policy
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §8.2 Session Policy  
**Version:** 1.0  
**Last Updated:** 2026-04-17  
**Owner:** TISP Platform Administrator

---

## 1. Policy Parameters

All TISP sessions must comply with the following parameters:

| Parameter | Value | Enforcement |
|---|---|---|
| Session timeout (inactivity) | **30 minutes** | MISP: `MISP.session_timeout`; TheHive: `session.inactivity` |
| Maximum session duration | **8 hours** | MISP: `MISP.max_session_duration`; TheHive: `session.maxAge` |
| Concurrent sessions allowed | **2** | Enforced by platform; 3rd session invalidates oldest |
| API token validity | **24 hours** | MISP API key with expiry; TheHive bearer token |
| API token rotation | **Every 90 days** | Admin enforces via MISP user management |
| Failed login lockout | **5 attempts → 15-minute lockout** | MISP brute force protection + SBM detection |
| Password minimum length | **12 characters** | MISP password policy |
| Password complexity | **Upper + lower + digit + special** | MISP password policy |
| Password rotation | **Every 90 days** | Policy enforced; admin reminder sent at 80 days |
| MFA requirement | **Mandatory for Admin, Analyst, Auditor** | TOTP — see `auth/mfa_setup.md` |

---

## 2. Session Configuration per Service

### 2.1 MISP Session Settings

Configure via **Administration → Server Settings → Security**:

```ini
# Session timeout (seconds)
MISP.session_timeout = 1800           # 30 minutes inactivity
MISP.max_session_duration = 28800     # 8 hours absolute maximum

# Brute force protection
MISP.log_auth_fail = true
MISP.block_login_on_brute_force = true
MISP.failed_login_threshold = 5
MISP.failed_login_cooldown = 900      # 15-minute lockout (seconds)

# Password policy
MISP.require_password_confirmation = true
MISP.password_policy_length = 12
MISP.password_policy_complexity = "((?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*\W))"

# Secure cookies
MISP.force_https = true
MISP.sslca = /etc/ssl/certs/tisp-ca.crt
```

### 2.2 TheHive Session Settings

In `configs/thehive/application.conf`:

```hocon
play.http.session {
  cookieName = "PLAY_SESSION"
  secure = true               # HTTPS-only cookie
  httpOnly = true             # No JavaScript access
  sameSite = "strict"         # CSRF protection
  maxAge = 28800s             # 8 hours maximum
}

# Inactivity timeout handled via auth.providers session config
auth {
  providers = [
    {
      name = session
      inactivityTimeout = 30 minutes
      maxSessionDuration = 8 hours
    }
  ]
}
```

### 2.3 Kibana Session Settings

In `configs/elk/kibana.yml`:

```yaml
xpack.security.session:
  idleTimeout: "30m"          # 30-minute inactivity timeout
  lifespan: "8h"              # 8-hour maximum session
  cleanupInterval: "1h"       # Clean expired sessions hourly

# Secure cookie
xpack.security.secureCookies: true
server.ssl.enabled: true
```

### 2.4 Nginx Session Headers

In `security/tls/nginx.conf` — already configured:

```nginx
# Session-related security headers
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
add_header X-Frame-Options DENY always;
add_header X-Content-Type-Options nosniff always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;

# TLS session cache (not user session)
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:50m;
ssl_session_tickets off;
```

---

## 3. API Token Policy

### 3.1 MISP API Keys

| Parameter | Value |
|---|---|
| Key format | 40-character hexadecimal string |
| Key lifetime | 24 hours (auto-expired); permanent keys for automation |
| Key rotation | Every 90 days mandatory; automated reminder at 80 days |
| Key storage | Encrypted in `.env`; never in code or logs |
| Key scope | Per-user; inherits user's RBAC role permissions |
| Rate limit | 1,000 requests/hour per key |

**Rotate API key:**
```bash
# MISP UI: My Profile → API Key → Reset
# Or via API:
python3 -c "
from pymisp import PyMISP; import os
m = PyMISP(os.getenv('MISP_URL'), os.getenv('MISP_KEY'), False)
result = m._PyMISP__session.post(f'{os.getenv(\"MISP_URL\")}/users/resetapikey/me')
print('New key:', result.json().get('message',''))
"
```

### 3.2 TheHive API Keys

| Parameter | Value |
|---|---|
| Key format | UUID v4 bearer token |
| Key lifetime | Configurable per user; default 24h |
| Key rotation | Every 90 days |
| Rate limit | 1,000 requests/hour per key |

**Generate TheHive API key:**
```bash
curl -s -k -X POST https://thehive.tisp.local/api/v1/user/me/apikey \
  -H "Cookie: <session_cookie>"
```

---

## 4. Concurrent Session Handling

TISP allows a maximum of **2 concurrent sessions** per user:

| Scenario | Behavior |
|---|---|
| User opens 1st session | Session created normally |
| User opens 2nd session from different browser/IP | Both sessions active |
| User opens 3rd session | Oldest session invalidated; user notified |
| Admin opens session for investigation | Does NOT count toward user's limit |

Detection of concurrent sessions from unusual locations triggers the **geo_anomaly** rule in `monitoring/suspicious_behavior_monitor.py`.

---

## 5. Session Security Events

All session events are logged by `monitoring/audit_logger.py`:

| Event | Category | Severity | Logged Fields |
|---|---|---|---|
| Login success | `authentication` | LOW | user, ip, service, session_id |
| Login failure | `authentication` | MEDIUM | user, ip, service, reason |
| MFA success | `authentication` | LOW | user, ip, method |
| MFA failure | `authentication` | MEDIUM | user, ip, method, attempt_count |
| Session timeout (inactivity) | `authentication` | LOW | user, session_id, duration |
| Session expired (max duration) | `authentication` | LOW | user, session_id |
| Account lockout | `authentication` | HIGH | user, ip, failure_count |
| API key used | `data_access` | LOW | key_id, user, endpoint |
| Concurrent session violation | `authentication` | MEDIUM | user, ip, session_count |

---

## 6. Suspicious Behavior Detection

The following session-related behaviors trigger automated alerts:

| Rule | Threshold | Severity | Response |
|---|---|---|---|
| Brute force | ≥ 10 failed logins / 5 min | CRITICAL | Slack alert + account lock |
| Off-hours access | Login 00:00–06:00 local time | MEDIUM | Slack alert; logged |
| Geo anomaly | Login from new country/region | MEDIUM | Slack alert; logged |
| Privilege escalation | Role change + immediate admin action | CRITICAL | Slack alert; admin review |

Managed by `monitoring/suspicious_behavior_monitor.py --run-all`

---

## 7. Password Reset Procedure

### 7.1 User-Initiated Reset

1. Navigate to `https://misp.tisp.local/users/password_reset`
2. Enter registered email address
3. Reset link emailed (valid 1 hour)
4. New password must meet complexity policy
5. MFA re-verified after password change

### 7.2 Admin-Initiated Reset

```bash
# MISP: Administration → List Users → [User] → Reset Password
# Or via PyMISP:
python3 -c "
from pymisp import PyMISP; import os
m = PyMISP(os.getenv('MISP_URL'), os.getenv('MISP_KEY'), False)
m.reset_password(<user_id>, new_password='TempP@ss1234!')
"
```

Audit event logged: `admin` category, action `password_reset`.

---

## 8. Compliance Alignment

| Requirement | Standard | Implementation |
|---|---|---|
| Session management | OWASP A07:2021 — Identification & Authentication Failures | 30-min timeout, 8-hour max, secure cookies |
| Credential storage | OWASP A02:2021 | Passwords hashed (bcrypt); never stored plaintext |
| Brute force protection | ISO 27001 A.8.5 | 5-attempt lockout; SBM detection |
| Secure transmission | ISO 27001 A.8.24 | HTTPS-only; HSTS; TLS 1.3 |
| Session logging | GDPR Art. 30; ISO 27001 A.8.15 | All session events logged with retention |
| MFA | NIST CSF PR.AA-03 | TOTP mandatory for Admin/Analyst/Auditor |

---

*Session Policy v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Approved: 2026-04-17 | Next review: 2027-04-17*
