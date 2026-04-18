# MFA Setup Guide — TOTP Multi-Factor Authentication
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §7.2 Authentication — MFA; §8.2 Session Policy  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## Overview

TISP enforces Time-based One-Time Password (TOTP) MFA on all user accounts in MISP and TheHive. MFA is mandatory for:
- All TISP-Admin accounts
- All TISP-Analyst accounts
- All TISP-Auditor accounts
- TISP-Contributor and TISP-ReadOnly accounts (enforced by policy; configurable per org)

**TOTP Standard:** RFC 6238 — 6-digit code, 30-second window, SHA-1 HMAC  
**Compatible apps:** Google Authenticator, Authy, Microsoft Authenticator, FreeOTP, 1Password

---

## 1. MISP — Enable and Configure TOTP

### 1.1 Site-Wide MFA Enforcement (Admin)

1. Log in to MISP as site admin: `https://misp.tisp.local`
2. Navigate to **Administration → Server Settings → Security**
3. Set the following:

| Setting | Value |
|---|---|
| `MISP.require_password_confirmation` | `true` |
| `Plugin.Authentication_requireOTP` | `true` |
| `Plugin.Authentication_totpAdminOverride` | `false` |

4. Click **Save** — MFA is now enforced for all new logins

### 1.2 User Self-Enrollment (First Login)

After MFA is enforced, each user must enroll on their next login:

1. Log in with email + password at `https://misp.tisp.local`
2. MISP presents a QR code for TOTP enrollment
3. Open your authenticator app → **Add account** → **Scan QR code**
4. Enter the 6-digit code shown in your app to verify
5. Save the backup codes in a secure password manager
6. Future logins: email → password → TOTP code

### 1.3 Admin: Force MFA Re-enrollment for a User

```bash
# Via MISP admin UI:
# Administration → List Users → [User] → Force OTP re-enrollment

# Via PyMISP:
python3 - <<'EOF'
from pymisp import PyMISP
import os
m = PyMISP(os.getenv("MISP_URL"), os.getenv("MISP_KEY"), False)
# Get user by email
users = m.admin_get_users()
for u in users:
    if u.get("User", {}).get("email") == "target@org.example":
        user_id = u["User"]["id"]
        m._PyMISP__session.post(
            f"{os.getenv('MISP_URL')}/users/resetOTP/{user_id}"
        )
        print(f"OTP reset for user {user_id}")
EOF
```

### 1.4 Admin: Verify MFA Status for All Users

```bash
python3 - <<'EOF'
from pymisp import PyMISP
import os, json
m = PyMISP(os.getenv("MISP_URL"), os.getenv("MISP_KEY"), False)
users = m.admin_get_users()
print(f"{'Email':<40} {'Role':<20} {'OTP Enabled'}")
print("-" * 70)
for u in users:
    user = u.get("User", u)
    email = user.get("email", "")
    role_id = user.get("role_id", "")
    otp = user.get("totp", "") or user.get("otp_required", "")
    print(f"{email:<40} {role_id:<20} {bool(otp)}")
EOF
```

---

## 2. TheHive — Enable and Configure TOTP

### 2.1 TheHive TOTP Configuration

TheHive 5 supports TOTP via the application configuration. Ensure `configs/thehive/application.conf` contains:

```hocon
auth {
  providers = [
    {name = session}
    {name = basic, realm = thehive}
    {name = local}
    {name = key}
  ]
  
  # TOTP / MFA settings
  multifactor {
    enabled = true
    mode = TOTP
    issuer = "TISP Platform"
    digits = 6
    period = 30
    algorithm = "HmacSHA1"
  }
}
```

Restart TheHive after config change:
```bash
docker-compose restart thehive
```

### 2.2 User TOTP Enrollment in TheHive

1. Log in to TheHive: `https://thehive.tisp.local`
2. Click the user avatar (top right) → **My Profile**
3. Navigate to **Multi-Factor Authentication** tab
4. Click **Enable MFA** → scan QR code with authenticator app
5. Enter verification code to confirm enrollment
6. Store backup codes securely

### 2.3 Admin: Verify MFA Enrollment

```bash
# Query TheHive users via API
curl -s -k \
  -H "Cookie: $(curl -s -k -c - -X POST https://thehive.tisp.local/api/login \
    -H 'Content-Type: application/json' \
    -d '{"user":"admin@tisp.local","password":"Admin@TISP#2024!"}' | \
    grep -o 'PLAY_SESSION=[^;]*')" \
  https://thehive.tisp.local/api/v1/user?range=all | \
  python3 -c "import sys,json; users=json.load(sys.stdin); \
  [print(u.get('login',''), u.get('mfa',False)) for u in users]"
```

---

## 3. Backup Codes and Recovery

### 3.1 Backup Code Policy

- Each user receives **10 single-use backup codes** at enrollment
- Backup codes must be stored in an encrypted password manager
- Backup codes may only be used if the authenticator device is unavailable
- Each backup code is invalidated after single use

### 3.2 Lost Authenticator Recovery (Admin Process)

If a user loses their MFA device:

1. User contacts TISP admin at admin@tisp.local with identity verification
2. Admin verifies user identity via organizational email + manager confirmation
3. Admin resets MFA enrollment for that user:

```bash
# MISP: Reset OTP
# Administration → List Users → [User] → Reset OTP
# User must re-enroll on next login

# TheHive: Reset MFA via admin API
curl -s -k -X PUT \
  -H "Authorization: Bearer <ADMIN_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"mfa": false}' \
  https://thehive.tisp.local/api/v1/user/<user_login>
```

4. Audit event logged: `admin` category, action `mfa_reset`, actor = admin user
5. User re-enrolls MFA within 24 hours or account is locked

---

## 4. MFA Bypass Attempt Detection

The suspicious behavior monitor (`monitoring/suspicious_behavior_monitor.py`) detects brute force attacks:

- **Rule:** `brute_force` — triggers when ≥ 10 failed logins in 5 minutes
- **Severity:** CRITICAL
- **Action:** Alert fires to Slack #security; account lockout after 5 failures

```bash
# Test detection (after injecting failed auth events):
python3 monitoring/suspicious_behavior_monitor.py --rule brute_force
```

Corresponding audit events:
```bash
python3 monitoring/audit_logger.py --query --category authentication --severity HIGH
```

---

## 5. Session Policy Integration

MFA is part of the broader session security policy defined in `auth/session_policy.md`:

| Parameter | Value |
|---|---|
| Session timeout (inactivity) | 30 minutes |
| Maximum session duration | 8 hours |
| Failed login lockout | 5 attempts → 15-minute lockout |
| MFA required | All Admin, Analyst, Auditor accounts |
| MFA enrollment deadline | 24 hours after account creation |

---

## 6. Compliance Alignment

| Requirement | Standard | Met By |
|---|---|---|
| Multi-factor authentication | ISO 27001 A.8.5 | TOTP enforced in MISP + TheHive |
| Strong authentication | NIST CSF PR.AA-03 | TOTP + password (two factors) |
| Authentication event logging | GDPR Art. 30; ISO 27001 A.8.15 | `audit_logger.py` authentication category |
| Brute force protection | ISO 27001 A.8.5 | 5-attempt lockout + SBM detection |

---

*MFA Setup Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
