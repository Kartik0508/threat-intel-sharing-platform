# Key Management Guide
**Platform:** Threat Intelligence Sharing Platform (TISP)  
**Reference:** §7.1 Security Architecture — Encryption  
**Implementation:** `security/encryption/encrypt_at_rest.py`  
**Version:** 1.0  
**Last Updated:** 2026-04-17

---

## 1. Overview

TISP uses AES-256-GCM authenticated encryption for all data at rest. This document covers:
- Key generation and storage
- Key rotation procedures
- Key backup and recovery
- Compliance requirements

**Algorithm:** AES-256-GCM  
**Key size:** 256 bits (32 bytes)  
**Key derivation:** PBKDF2-HMAC-SHA256, 600,000 iterations  
**Wire format:** `TISP` (4B) + version (1B) + nonce (12B) + ciphertext_len (4B) + ciphertext+tag

---

## 2. Key Generation

### 2.1 Generate a New Encryption Key

```bash
python3 security/encryption/encrypt_at_rest.py --gen-key
```

Output:
```
Generated key (copy to ENCRYPT_KEY_HEX in .env):
  9d01df5505f32d76c22f76f822bee13c77d86d5ed0026e77fce55b44ed8c7b77
```

### 2.2 Key Properties

| Property | Value |
|---|---|
| Algorithm | AES-256-GCM |
| Key length | 256 bits / 32 bytes |
| Format stored | Hex-encoded string (64 characters) |
| Nonce | 96-bit random per encryption operation |
| Authentication | GCM tag (128 bits) — integrity guaranteed |
| Key derivation (from passphrase) | PBKDF2-HMAC-SHA256, 600,000 iterations, random 16B salt |

### 2.3 Store Key in Environment

```bash
# Add to .env (never commit to git)
ENCRYPT_KEY_HEX=<64-character-hex-key>

# Verify .gitignore contains:
# .env
# *.key
# *.pem
```

---

## 3. Key Storage Rules

| Rule | Requirement |
|---|---|
| Storage location | `.env` file only; never in source code |
| File permissions | `chmod 600 .env` — owner read/write only |
| Git exclusion | `.env` in `.gitignore`; `.env.example` has placeholder |
| Plaintext exposure | Key must never appear in logs, error messages, or API responses |
| In-memory handling | Key loaded once at startup; not logged |
| Access control | Only TISP-Admin may read/modify `.env` |
| Key length | Minimum 32 bytes (256 bits); reject shorter keys |

---

## 4. Key Rotation Procedure

**Rotation frequency:** Every **90 days** (mandatory); immediately on suspected compromise.

### 4.1 Planned Rotation

```bash
# Step 1: Backup current key before rotation
python3 security/encryption/encrypt_at_rest.py \
  --backup /secure/backup/tisp_keys_$(date +%Y%m%d) \
  --gpg-recipient admin@tisp.local

# Step 2: Generate new key
python3 security/encryption/encrypt_at_rest.py --gen-key
# → copy the new key

# Step 3: Re-encrypt critical files with new key
# (Update ENCRYPT_KEY_HEX in .env first)
nano .env   # replace ENCRYPT_KEY_HEX value

# Step 4: Re-encrypt any files encrypted with old key
# For each encrypted file:
python3 security/encryption/encrypt_at_rest.py --decrypt old_file.tisp
python3 security/encryption/encrypt_at_rest.py --encrypt old_file_dec.json
rm old_file.tisp old_file_dec.json
mv old_file_enc.tisp old_file.tisp

# Step 5: Verify encryption works with new key
python3 security/encryption/encrypt_at_rest.py --verify-es

# Step 6: Log key rotation event
python3 -c "
import sys; sys.path.insert(0, '.')
from monitoring.audit_logger import AuditLogger
AuditLogger().log_admin(
    action='key_rotation',
    actor='tisp-admin',
    resource='encryption_key',
    outcome='success',
    details={'rotation_type': 'planned', 'algorithm': 'AES-256-GCM'}
)
"
```

### 4.2 Emergency Rotation (Suspected Compromise)

1. **Immediately** generate a new key and update `.env`
2. Revoke all active sessions (restart MISP + TheHive containers)
3. Re-encrypt all data with the new key (see §4.1 Step 4)
4. Notify DPO within 24 hours (potential data breach — GDPR Art. 33)
5. Open a TheHive incident case: severity CRITICAL
6. Audit trail entry: `security_alert` category, severity CRITICAL

---

## 5. Key Backup and Recovery

### 5.1 GPG-Encrypted Backup

```bash
# Backup key to GPG-encrypted file
python3 security/encryption/encrypt_at_rest.py \
  --backup /secure/backups \
  --gpg-recipient admin@tisp.local

# Output: /secure/backups/tisp_key_backup_YYYYMMDD_HHMMSS.gpg
```

Requirements for backup recipient GPG key:
- 4096-bit RSA or Ed25519
- Key is trusted (signed by at least one trusted key)
- Private key stored offline (USB hardware token preferred)

### 5.2 MinIO Backup Storage

Encrypted key backups are also stored in MinIO (S3-compatible):

```bash
# Configure MinIO client
mc alias set tisp-minio https://localhost:9000 \
  ${MINIO_ROOT_USER} ${MINIO_ROOT_PASSWORD}

# Upload backup
mc cp /secure/backups/tisp_key_backup_*.gpg tisp-minio/tisp-backups/keys/

# Verify
mc ls tisp-minio/tisp-backups/keys/
```

### 5.3 Recovery Procedure

If the primary key is lost:

1. Retrieve GPG-encrypted backup from MinIO or offline storage
2. Decrypt with admin GPG private key:
   ```bash
   gpg --decrypt tisp_key_backup_YYYYMMDD.gpg
   ```
3. Extract key value and restore to `.env`
4. Verify decryption works:
   ```bash
   python3 security/encryption/encrypt_at_rest.py --verify-es
   ```
5. Log recovery event in audit trail

---

## 6. Key Usage Reference

| Use Case | Command | Notes |
|---|---|---|
| Generate new key | `--gen-key` | Outputs hex key to stdout |
| Encrypt a file | `--encrypt <file>` | Produces `<file>_enc.tisp` |
| Decrypt a file | `--decrypt <file>` | Produces `<file>_dec.<ext>` |
| Encrypt JSON fields | `--encrypt-fields <file> --fields f1,f2` | ENC: prefix on field values |
| Decrypt JSON fields | `--decrypt-fields <file> --fields f1,f2` | Restores plaintext values |
| Verify ES encryption | `--verify-es` | Checks ES index data is encrypted |
| Backup key (GPG) | `--backup <dir> --gpg-recipient <email>` | GPG-encrypted backup |

---

## 7. Key Management for Multiple Environments

| Environment | Key Source | Storage | Rotation |
|---|---|---|---|
| Development | `--gen-key` | `.env` (gitignored) | On demand |
| Simulation | `--gen-key` | `.env` (gitignored) | Every 90 days |
| Staging | Key vault (e.g., HashiCorp Vault) | Injected at runtime | Every 90 days |
| Production | HSM or cloud KMS | Never stored in `.env` | Every 90 days |

**Production recommendation:** Use HashiCorp Vault or AWS KMS to inject the key at container startup via environment injection, rather than storing in `.env`:

```yaml
# docker-compose.yml production override
services:
  tisp-app:
    environment:
      ENCRYPT_KEY_HEX: "${ENCRYPT_KEY_HEX}"   # injected by Vault agent
```

---

## 8. Compliance Requirements

| Requirement | Standard | Implementation |
|---|---|---|
| AES-256 encryption | ISO 27001 A.8.24; GDPR Art. 32 | AES-256-GCM enforced |
| Key length ≥ 256 bits | NIST SP 800-57 | 32-byte keys generated |
| Key rotation ≤ 90 days | ISO 27001 A.8.24; PCI DSS | Rotation procedure documented |
| Key backup | ISO 27001 A.8.13 | GPG-encrypted backup to MinIO |
| Key access restriction | ISO 27001 A.8.2 | TISP-Admin only via RBAC |
| Key rotation logging | ISO 27001 A.8.15; GDPR Art. 30 | Audit event on every rotation |
| PBKDF2 iterations ≥ 310,000 | NIST SP 800-132 | 600,000 iterations used |

---

## 9. Rotation Schedule

| Month | Action | Responsible |
|---|---|---|
| January | Planned key rotation | TISP-Admin |
| April | Planned key rotation | TISP-Admin |
| July | Planned key rotation | TISP-Admin |
| October | Planned key rotation + annual backup audit | TISP-Admin + DPO |
| Any month | Emergency rotation on suspected compromise | TISP-Admin |

---

*Key Management Guide v1.0 — TISP Platform*  
*Owner: TISP Platform Administrator*  
*Next review: 2027-04-17*
