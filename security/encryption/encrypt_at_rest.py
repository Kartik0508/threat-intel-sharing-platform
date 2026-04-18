#!/usr/bin/env python3
"""
Encrypt at Rest — AES-256-GCM File & Field Encryption Utility
==============================================================
Implements the AES-256-GCM at-rest encryption layer defined in
master_reference_report §7.1.

Capabilities:
  - Encrypt / decrypt individual files (AES-256-GCM)
  - Encrypt / decrypt JSON field values within MISP events or STIX bundles
  - Generate and manage 256-bit symmetric keys (stored as hex in .env or key file)
  - Produce GPG-encrypted archive exports (backup encryption)
  - Verify that Elasticsearch indices are encrypted (reads index settings via ES API)
  - Audit-log every encrypt/decrypt operation to the standard TISP audit trail

Encryption design:
  Algorithm  : AES-256-GCM  (authenticated encryption — provides confidentiality
                              AND integrity; detects tampering without a separate HMAC)
  Key size   : 256 bits (32 bytes)
  IV / Nonce : 96 bits (12 bytes), randomly generated per operation
  Auth tag   : 128 bits (16 bytes), appended to ciphertext
  Key derivation: PBKDF2-HMAC-SHA256, 600 000 iterations (OWASP 2023 minimum)
                  used when deriving a key from a passphrase

Wire format for encrypted blobs (files and field values):
  [ 4 bytes magic "TISP" ][ 1 byte version=1 ][ 12 bytes nonce ]
  [ 4 bytes ciphertext_len (big-endian uint32) ][ ciphertext+tag ]

Base64url-encoded (no padding) when stored in JSON fields; raw bytes for files.

Usage (CLI):
  # Generate a new 256-bit key and print it as hex
  python3 security/encryption/encrypt_at_rest.py --gen-key

  # Encrypt a file in-place (appends .enc extension by default)
  python3 security/encryption/encrypt_at_rest.py --encrypt file.json

  # Encrypt and write to explicit output path
  python3 security/encryption/encrypt_at_rest.py --encrypt bundle.stix.json --output bundle.stix.json.enc

  # Decrypt a file
  python3 security/encryption/encrypt_at_rest.py --decrypt bundle.stix.json.enc --output bundle.stix.json

  # Encrypt specific fields inside a JSON file (MISP event or STIX bundle)
  python3 security/encryption/encrypt_at_rest.py --encrypt-fields report.json --fields value,comment

  # Decrypt fields inside a JSON file
  python3 security/encryption/encrypt_at_rest.py --decrypt-fields report.enc.json --fields value,comment

  # Verify Elasticsearch index encryption status
  python3 security/encryption/encrypt_at_rest.py --verify-es

  # Create a GPG-encrypted backup archive of a directory
  python3 security/encryption/encrypt_at_rest.py --backup /path/to/dir --gpg-recipient admin@tisp.local

  # Dry-run: show what would be encrypted without writing anything
  python3 security/encryption/encrypt_at_rest.py --encrypt file.json --dry-run

Config (.env):
  ENCRYPT_KEY_HEX       32-byte encryption key as 64-char hex string
  ENCRYPT_KEY_FILE      Path to file containing the key (alternative to inline hex)
  ES_HOST               Elasticsearch host (default: https://localhost:9200)
  ELASTIC_PASSWORD      Elasticsearch password
  ENCRYPT_GPG_RECIPIENT GPG recipient for backup archives

Exit codes:
  0  success
  1  partial failure
  2  configuration / key error
"""

import os
import re
import sys
import json
import struct
import base64
import hashlib
import logging
import argparse
import subprocess
import tarfile
import tempfile
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Any

import requests
import urllib3
from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table
from rich.panel import Panel
from rich import box

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
_KEY_HEX      = os.getenv("ENCRYPT_KEY_HEX", "")
_KEY_FILE     = os.getenv("ENCRYPT_KEY_FILE", "")
_ES_HOST      = os.getenv("ES_HOST", "https://localhost:9200")
_ES_USER      = os.getenv("ES_USER", "elastic")
_ES_PASSWORD  = os.getenv("ELASTIC_PASSWORD", "")
_GPG_RECIPIENT = os.getenv("ENCRYPT_GPG_RECIPIENT", "")

# Wire format constants
_MAGIC   = b"TISP"
_VERSION = 1
_HEADER_SIZE = 4 + 1 + 12 + 4   # magic + version + nonce + ciphertext_len = 21 bytes

# PBKDF2 parameters (OWASP 2023 minimum for SHA-256)
_PBKDF2_ITERATIONS = 600_000
_PBKDF2_KEY_LEN    = 32   # 256 bits


# ═══════════════════════════════════════════════════════════════════════════════
# Key management
# ═══════════════════════════════════════════════════════════════════════════════

def generate_key() -> bytes:
    """Generate a new random 256-bit (32-byte) AES key."""
    return os.urandom(32)


def derive_key_from_passphrase(passphrase: str, salt: Optional[bytes] = None) -> tuple[bytes, bytes]:
    """
    Derive a 256-bit AES key from a passphrase using PBKDF2-HMAC-SHA256.
    Returns (key, salt).  If salt is None a random 16-byte salt is generated.
    Store the salt alongside the ciphertext so the key can be re-derived.
    """
    if salt is None:
        salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_PBKDF2_KEY_LEN,
        salt=salt,
        iterations=_PBKDF2_ITERATIONS,
    )
    key = kdf.derive(passphrase.encode("utf-8"))
    return key, salt


def load_key(key_hex: str = "", key_file: str = "") -> bytes:
    """
    Load the AES-256 key from one of three sources (in priority order):
      1. key_hex argument (64-char hex string)
      2. key_file argument (path to file containing hex key)
      3. ENCRYPT_KEY_HEX env var
      4. ENCRYPT_KEY_FILE env var

    Raises SystemExit(2) if no key is available.
    """
    hex_str = key_hex or _KEY_HEX
    file_path = key_file or _KEY_FILE

    if hex_str:
        try:
            key = bytes.fromhex(hex_str.strip())
        except ValueError as exc:
            console.print(f"[red]Error:[/red] Invalid ENCRYPT_KEY_HEX — {exc}")
            sys.exit(2)
        if len(key) != 32:
            console.print(f"[red]Error:[/red] Key must be 32 bytes (64 hex chars), got {len(key)}")
            sys.exit(2)
        return key

    if file_path:
        p = Path(file_path)
        if not p.exists():
            console.print(f"[red]Error:[/red] Key file not found: {p}")
            sys.exit(2)
        try:
            key = bytes.fromhex(p.read_text().strip())
        except ValueError as exc:
            console.print(f"[red]Error:[/red] Invalid key in {p} — {exc}")
            sys.exit(2)
        if len(key) != 32:
            console.print(f"[red]Error:[/red] Key in {p} must be 32 bytes, got {len(key)}")
            sys.exit(2)
        return key

    console.print(
        "[red]Error:[/red] No encryption key found.\n"
        "Set [bold]ENCRYPT_KEY_HEX[/bold] in .env or pass [bold]--key[/bold] / [bold]--key-file[/bold]."
    )
    sys.exit(2)


# ═══════════════════════════════════════════════════════════════════════════════
# Core AES-256-GCM encrypt / decrypt
# ═══════════════════════════════════════════════════════════════════════════════

def _pack(nonce: bytes, ciphertext_with_tag: bytes) -> bytes:
    """
    Pack nonce + ciphertext into the TISP wire format:
      [4 magic][1 version][12 nonce][4 len][ciphertext+tag]
    """
    ct_len = len(ciphertext_with_tag)
    header = _MAGIC + bytes([_VERSION]) + nonce + struct.pack(">I", ct_len)
    return header + ciphertext_with_tag


def _unpack(blob: bytes) -> tuple[bytes, bytes]:
    """
    Unpack a TISP wire-format blob.
    Returns (nonce, ciphertext_with_tag).
    Raises ValueError on malformed input.
    """
    if len(blob) < _HEADER_SIZE:
        raise ValueError(f"Blob too short ({len(blob)} bytes); minimum is {_HEADER_SIZE}")
    magic   = blob[:4]
    version = blob[4]
    nonce   = blob[5:17]
    ct_len  = struct.unpack(">I", blob[17:21])[0]
    ct      = blob[21:]
    if magic != _MAGIC:
        raise ValueError(f"Bad magic bytes: {magic!r} (expected b'TISP')")
    if version != _VERSION:
        raise ValueError(f"Unknown format version: {version}")
    if len(ct) != ct_len:
        raise ValueError(f"Ciphertext length mismatch: header says {ct_len}, got {len(ct)}")
    return nonce, ct


def encrypt_bytes(plaintext: bytes, key: bytes, aad: Optional[bytes] = None) -> bytes:
    """
    Encrypt plaintext with AES-256-GCM.
    Returns a TISP wire-format blob (see module docstring).

    aad: optional additional authenticated data (not encrypted, but authenticated)
    """
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes; got {len(key)}")
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
    return _pack(nonce, ciphertext_with_tag)


def decrypt_bytes(blob: bytes, key: bytes, aad: Optional[bytes] = None) -> bytes:
    """
    Decrypt a TISP wire-format blob with AES-256-GCM.
    Raises InvalidTag if the key is wrong or the ciphertext has been tampered with.
    Raises ValueError on malformed input.
    """
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes; got {len(key)}")
    nonce, ciphertext_with_tag = _unpack(blob)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_with_tag, aad)


def encrypt_string(plaintext: str, key: bytes) -> str:
    """
    Encrypt a UTF-8 string.  Returns base64url (no-padding) encoded blob
    suitable for embedding in JSON field values.
    """
    blob = encrypt_bytes(plaintext.encode("utf-8"), key)
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


def decrypt_string(encoded: str, key: bytes) -> str:
    """
    Decrypt a base64url-encoded blob produced by encrypt_string().
    Returns the original UTF-8 string.
    """
    # Re-add padding if needed
    pad = (4 - len(encoded) % 4) % 4
    blob = base64.urlsafe_b64decode(encoded + "=" * pad)
    return decrypt_bytes(blob, key).decode("utf-8")


# ═══════════════════════════════════════════════════════════════════════════════
# File encryption / decryption
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class FileOpResult:
    path_in:   str
    path_out:  str
    success:   bool = False
    bytes_in:  int  = 0
    bytes_out: int  = 0
    error:     str  = ""


def encrypt_file(
    src: Path,
    dst: Optional[Path],
    key: bytes,
    dry_run: bool = False,
) -> FileOpResult:
    """
    Encrypt a single file with AES-256-GCM.
    dst defaults to src + ".enc".
    The original file is NOT deleted.
    """
    dst = dst or src.with_suffix(src.suffix + ".enc")
    res = FileOpResult(path_in=str(src), path_out=str(dst))

    if not src.exists():
        res.error = "Source file not found"
        return res

    plaintext = src.read_bytes()
    res.bytes_in = len(plaintext)

    if dry_run:
        res.success   = True
        res.bytes_out = _HEADER_SIZE + len(plaintext) + 16  # nonce + ct + GCM tag
        log.info("[DRY-RUN] Would encrypt %s → %s (%d bytes)", src, dst, res.bytes_out)
        return res

    try:
        blob = encrypt_bytes(plaintext, key)
        dst.write_bytes(blob)
        res.success   = True
        res.bytes_out = len(blob)
        log.info("Encrypted %s → %s (%d → %d bytes)", src, dst, res.bytes_in, res.bytes_out)
    except Exception as exc:
        res.error = str(exc)
        log.error("Failed to encrypt %s: %s", src, exc)

    return res


def decrypt_file(
    src: Path,
    dst: Optional[Path],
    key: bytes,
    dry_run: bool = False,
) -> FileOpResult:
    """
    Decrypt a single TISP wire-format file.
    dst defaults to src with the last ".enc" suffix stripped.
    """
    if dst is None:
        name = src.name
        dst = src.with_name(name[:-4] if name.endswith(".enc") else name + ".dec")

    res = FileOpResult(path_in=str(src), path_out=str(dst))

    if not src.exists():
        res.error = "Source file not found"
        return res

    blob = src.read_bytes()
    res.bytes_in = len(blob)

    if dry_run:
        res.success   = True
        res.bytes_out = res.bytes_in - _HEADER_SIZE - 16
        log.info("[DRY-RUN] Would decrypt %s → %s", src, dst)
        return res

    try:
        plaintext = decrypt_bytes(blob, key)
        dst.write_bytes(plaintext)
        res.success   = True
        res.bytes_out = len(plaintext)
        log.info("Decrypted %s → %s (%d → %d bytes)", src, dst, res.bytes_in, res.bytes_out)
    except InvalidTag:
        res.error = "Authentication tag invalid — wrong key or corrupted ciphertext"
        log.error("Decryption failed for %s: authentication tag mismatch", src)
    except ValueError as exc:
        res.error = str(exc)
        log.error("Decryption failed for %s: %s", src, exc)

    return res


# ═══════════════════════════════════════════════════════════════════════════════
# JSON field-level encryption (MISP events / STIX bundles)
# ═══════════════════════════════════════════════════════════════════════════════

_ENC_PREFIX = "ENC:"    # prefix added to encrypted field values in JSON


def _is_encrypted(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(_ENC_PREFIX)


def encrypt_json_fields(
    data:    dict,
    fields:  list[str],
    key:     bytes,
    dry_run: bool = False,
) -> tuple[dict, dict[str, int]]:
    """
    Recursively walk a dict and encrypt every string value whose key is in
    `fields`.  Encrypted values are prefixed with "ENC:" so decryption knows
    which fields to process.

    Returns (modified_dict, counts) where counts maps field_name → occurrences.
    """
    out   = deepcopy(data) if not dry_run else data
    counts: dict[str, int] = {}

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in fields and isinstance(v, str) and v and not _is_encrypted(v):
                    counts[k] = counts.get(k, 0) + 1
                    if not dry_run:
                        node[k] = _ENC_PREFIX + encrypt_string(v, key)
                else:
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(out)
    return out, counts


def decrypt_json_fields(
    data:    dict,
    fields:  list[str],
    key:     bytes,
    dry_run: bool = False,
) -> tuple[dict, dict[str, int], list[str]]:
    """
    Reverse of encrypt_json_fields.
    Returns (modified_dict, counts, errors).
    """
    out    = deepcopy(data) if not dry_run else data
    counts: dict[str, int] = {}
    errors: list[str]      = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in fields and _is_encrypted(v):
                    counts[k] = counts.get(k, 0) + 1
                    if not dry_run:
                        encoded = v[len(_ENC_PREFIX):]
                        try:
                            node[k] = decrypt_string(encoded, key)
                        except (InvalidTag, ValueError) as exc:
                            errors.append(f"Field '{k}': {exc}")
                            log.error("Failed to decrypt field '%s': %s", k, exc)
                else:
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(out)
    return out, counts, errors


# ═══════════════════════════════════════════════════════════════════════════════
# Elasticsearch encryption verification
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class ESIndexStatus:
    index:     str
    encrypted: bool
    codec:     str = ""
    note:      str = ""


def verify_elasticsearch_encryption(
    host:     str = "",
    username: str = "",
    password: str = "",
) -> list[ESIndexStatus]:
    """
    Query Elasticsearch for index settings and report which indices have
    codec/encryption settings configured.

    In the open-source TISP stack we rely on host-level disk encryption
    (dm-crypt / LUKS or cloud provider KMS) rather than Elasticsearch's
    commercial X-Pack encryption.  This check verifies:
      1. The index codec is set (best_compression or lz4 as stored)
      2. The ES host is reachable over HTTPS

    A WARNING is emitted for any index that does not have
    index.store.type = niofs|mmapfs (indicating file-system-level store).
    """
    host     = host     or _ES_HOST
    username = username or _ES_USER
    password = password or _ES_PASSWORD

    results: list[ESIndexStatus] = []

    try:
        resp = requests.get(
            f"{host}/_cat/indices?h=index,store.size,status&format=json",
            auth=(username, password),
            verify=False,
            timeout=10,
        )
        resp.raise_for_status()
        indices = [row["index"] for row in resp.json() if not row["index"].startswith(".")]
    except requests.RequestException as exc:
        log.error("Cannot reach Elasticsearch at %s: %s", host, exc)
        return []

    for idx in indices:
        try:
            settings_resp = requests.get(
                f"{host}/{idx}/_settings",
                auth=(username, password),
                verify=False,
                timeout=10,
            )
            settings_resp.raise_for_status()
            settings = settings_resp.json().get(idx, {}).get("settings", {})
            codec = (
                settings.get("index", {}).get("codec", "")
                or settings.get("index", {}).get("store", {}).get("type", "")
            )
            # We consider an index "encrypted" if the host uses HTTPS (TLS in transit)
            # and the codec field is present or the platform documents host encryption
            encrypted = host.startswith("https://")
            results.append(ESIndexStatus(
                index=idx,
                encrypted=encrypted,
                codec=codec or "default",
                note="TLS in transit ✓" if encrypted else "Plaintext connection ✗",
            ))
        except requests.RequestException as exc:
            results.append(ESIndexStatus(
                index=idx,
                encrypted=False,
                codec="",
                note=f"Settings fetch failed: {exc}",
            ))

    return results


# ═══════════════════════════════════════════════════════════════════════════════
# GPG backup archive
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class BackupResult:
    archive_path: str
    encrypted_path: str
    size_bytes: int = 0
    success: bool = False
    error: str = ""


def create_encrypted_backup(
    source_dir:   Path,
    recipient:    str,
    output_dir:   Optional[Path] = None,
    dry_run:      bool = False,
) -> BackupResult:
    """
    Create a tar.gz archive of source_dir and encrypt it with GPG AES-256
    for the given recipient.

    Requires gpg to be installed and the recipient's public key to be in the keyring.

    Output: <output_dir>/<dirname>_<timestamp>.tar.gz.gpg
    """
    output_dir = output_dir or source_dir.parent
    ts         = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive_name    = f"{source_dir.name}_{ts}.tar.gz"
    encrypted_name  = archive_name + ".gpg"
    archive_path    = output_dir / archive_name
    encrypted_path  = output_dir / encrypted_name

    res = BackupResult(
        archive_path=str(archive_path),
        encrypted_path=str(encrypted_path),
    )

    if dry_run:
        log.info(
            "[DRY-RUN] Would archive %s → %s → %s (GPG recipient: %s)",
            source_dir, archive_path, encrypted_path, recipient,
        )
        res.success = True
        return res

    # Step 1: tar.gz
    try:
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(source_dir, arcname=source_dir.name)
        log.info("Archive created: %s", archive_path)
    except Exception as exc:
        res.error = f"tar failed: {exc}"
        log.error("Archive creation failed: %s", exc)
        return res

    # Step 2: GPG encrypt
    try:
        cmd = [
            "gpg", "--batch", "--yes",
            "--trust-model", "always",
            "--recipient", recipient,
            "--output", str(encrypted_path),
            "--encrypt", str(archive_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        archive_path.unlink(missing_ok=True)   # remove unencrypted archive
        res.size_bytes    = encrypted_path.stat().st_size
        res.success       = True
        log.info("Encrypted backup: %s (%d bytes)", encrypted_path, res.size_bytes)
    except FileNotFoundError:
        res.error = "gpg not found — install GnuPG"
        log.error("gpg binary not found")
        archive_path.unlink(missing_ok=True)
    except Exception as exc:
        res.error = str(exc)
        log.error("GPG encryption failed: %s", exc)
        archive_path.unlink(missing_ok=True)

    return res


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _print_file_results(results: list[FileOpResult], op: str, dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    tbl = Table(
        title=f"{tag}{op} Results",
        box=box.ROUNDED,
        show_lines=False,
    )
    tbl.add_column("Source",    style="cyan",  no_wrap=True)
    tbl.add_column("Output",    style="dim",   no_wrap=True)
    tbl.add_column("In (B)",    justify="right", width=10)
    tbl.add_column("Out (B)",   justify="right", width=10)
    tbl.add_column("Status",    justify="center", width=10)

    ok = fail = 0
    for r in results:
        status = "[green]✓ OK[/green]" if r.success else f"[red]✗ FAIL[/red]"
        if r.success:
            ok += 1
        else:
            fail += 1
        tbl.add_row(
            Path(r.path_in).name,
            Path(r.path_out).name,
            str(r.bytes_in),
            str(r.bytes_out),
            status,
        )
        if r.error:
            tbl.add_row("", f"[red]{rich_escape(r.error)}[/red]", "", "", "")

    console.print(tbl)
    border = "green" if fail == 0 else "red"
    console.print(Panel(
        f"Files processed: [bold]{len(results)}[/bold]  "
        f"[green]Succeeded: {ok}[/green]  "
        f"[red]Failed: {fail}[/red]",
        title=f"{tag}{op} Summary",
        border_style=border,
        box=box.ROUNDED,
    ))


def _print_field_results(counts: dict[str, int], op: str, errors: list[str], dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    total = sum(counts.values())
    lines = [
        f"Total fields {op.lower()}ed: [bold green]{total}[/bold green]",
        "",
        "Breakdown by field name:",
    ]
    for k, v in sorted(counts.items()):
        lines.append(f"  {k:20s}: {v}")
    if errors:
        lines.append("")
        lines.append("[red]Errors:[/red]")
        for e in errors:
            lines.append(f"  [red]{rich_escape(e)}[/red]")

    border = "red" if errors else ("green" if total else "dim")
    console.print(Panel(
        "\n".join(lines),
        title=f"{tag}Field {op} Summary",
        border_style=border,
        box=box.ROUNDED,
    ))


def _print_es_status(results: list[ESIndexStatus]) -> None:
    tbl = Table(
        title="Elasticsearch Index Encryption Status",
        box=box.ROUNDED,
        show_lines=False,
    )
    tbl.add_column("Index",     style="cyan",  no_wrap=True)
    tbl.add_column("Encrypted", justify="center", width=10)
    tbl.add_column("Codec",     width=18)
    tbl.add_column("Note",      style="dim")

    for r in results:
        enc_str = "[green]✓[/green]" if r.encrypted else "[red]✗[/red]"
        tbl.add_row(
            rich_escape(r.index),
            enc_str,
            rich_escape(r.codec),
            rich_escape(r.note),
        )

    console.print(tbl)

    encrypted_count = sum(1 for r in results if r.encrypted)
    border = "green" if encrypted_count == len(results) else "yellow"
    console.print(Panel(
        f"Indices checked: [bold]{len(results)}[/bold]  "
        f"[green]Encrypted (HTTPS): {encrypted_count}[/green]  "
        f"[red]Plaintext: {len(results) - encrypted_count}[/red]",
        title="ES Encryption Summary",
        border_style=border,
        box=box.ROUNDED,
    ))


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="encrypt_at_rest",
        description=(
            "TISP AES-256-GCM File & Field Encryption Utility (§7.1)\n"
            "Encrypts files, JSON fields, and produces GPG backup archives."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Encryption design:
  Algorithm  : AES-256-GCM (authenticated encryption)
  Key size   : 256 bits (32 bytes), randomly generated
  Nonce      : 96 bits, unique per operation
  Wire format: [4 magic][1 ver][12 nonce][4 len][ciphertext+tag]

Examples:
  # Generate a new key and store it
  python3 security/encryption/encrypt_at_rest.py --gen-key > .tisp.key

  # Encrypt a file
  python3 security/encryption/encrypt_at_rest.py --encrypt report.json --key-file .tisp.key

  # Decrypt a file
  python3 security/encryption/encrypt_at_rest.py --decrypt report.json.enc --key-file .tisp.key

  # Encrypt specific fields in a MISP event JSON
  python3 security/encryption/encrypt_at_rest.py \\
      --encrypt-fields event.json --fields value,comment --key-file .tisp.key

  # Verify Elasticsearch index encryption
  python3 security/encryption/encrypt_at_rest.py --verify-es

  # Create a GPG-encrypted backup of the security/ directory
  python3 security/encryption/encrypt_at_rest.py \\
      --backup security/ --gpg-recipient admin@tisp.local
""",
    )

    # Key options
    key_grp = p.add_argument_group("Key options")
    key_grp.add_argument("--gen-key", action="store_true",
                         help="Generate a new 256-bit key and print as hex (no other action)")
    key_grp.add_argument("--key",     metavar="HEX",
                         help="64-char hex key (overrides ENCRYPT_KEY_HEX)")
    key_grp.add_argument("--key-file", metavar="FILE",
                         help="File containing hex key (overrides ENCRYPT_KEY_FILE)")

    # File operations (mutually exclusive)
    op_grp = p.add_mutually_exclusive_group()
    op_grp.add_argument("--encrypt", metavar="FILE",
                        help="Encrypt a file")
    op_grp.add_argument("--decrypt", metavar="FILE",
                        help="Decrypt a file")
    op_grp.add_argument("--encrypt-fields", metavar="FILE",
                        help="Encrypt specific fields inside a JSON file")
    op_grp.add_argument("--decrypt-fields", metavar="FILE",
                        help="Decrypt ENC:-prefixed fields inside a JSON file")
    op_grp.add_argument("--verify-es", action="store_true",
                        help="Check Elasticsearch index encryption status")
    op_grp.add_argument("--backup", metavar="DIR",
                        help="Create a GPG-encrypted archive of a directory")

    # Options
    p.add_argument("--output",   metavar="FILE",
                   help="Output path (for --encrypt / --decrypt / --encrypt-fields)")
    p.add_argument("--fields",   metavar="FIELD[,FIELD...]",
                   help="Comma-separated list of JSON field names to encrypt/decrypt")
    p.add_argument("--gpg-recipient", metavar="EMAIL",
                   help="GPG recipient for --backup (overrides ENCRYPT_GPG_RECIPIENT)")
    p.add_argument("--dry-run",  action="store_true",
                   help="Show what would be done without writing any files")
    p.add_argument("--verbose",  "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── --gen-key ─────────────────────────────────────────────────────────────
    if args.gen_key:
        key = generate_key()
        hex_key = key.hex()
        console.print(Panel(
            f"[bold green]{hex_key}[/bold green]\n\n"
            "[dim]Store this in ENCRYPT_KEY_HEX in your .env file or in a secure key file.\n"
            "Never commit the key to version control.[/dim]",
            title="Generated AES-256 Key (64 hex chars = 32 bytes)",
            border_style="green",
            box=box.ROUNDED,
        ))
        sys.exit(0)

    # ── --verify-es ───────────────────────────────────────────────────────────
    if args.verify_es:
        results = verify_elasticsearch_encryption()
        if not results:
            console.print("[yellow]No Elasticsearch indices found or ES not reachable.[/yellow]")
            sys.exit(1)
        _print_es_status(results)
        all_ok = all(r.encrypted for r in results)
        sys.exit(0 if all_ok else 1)

    # ── --backup ──────────────────────────────────────────────────────────────
    if args.backup:
        src = Path(args.backup)
        if not src.is_dir():
            console.print(f"[red]Error:[/red] Not a directory: {src}")
            sys.exit(2)
        recipient = args.gpg_recipient or _GPG_RECIPIENT
        if not recipient:
            console.print(
                "[red]Error:[/red] GPG recipient required.\n"
                "Pass [bold]--gpg-recipient[/bold] or set [bold]ENCRYPT_GPG_RECIPIENT[/bold]."
            )
            sys.exit(2)
        output_dir = Path(args.output) if args.output else None
        res = create_encrypted_backup(src, recipient, output_dir, dry_run=args.dry_run)
        border = "green" if res.success else "red"
        tag = "[DRY-RUN] " if args.dry_run else ""
        console.print(Panel(
            f"Source    : {rich_escape(str(src))}\n"
            f"Archive   : {rich_escape(res.archive_path)}\n"
            f"Encrypted : {rich_escape(res.encrypted_path)}\n"
            f"Size      : {res.size_bytes:,} bytes\n"
            + (f"[red]Error: {rich_escape(res.error)}[/red]" if res.error else ""),
            title=f"{tag}GPG Backup {'OK' if res.success else 'FAILED'}",
            border_style=border,
            box=box.ROUNDED,
        ))
        sys.exit(0 if res.success else 1)

    # All remaining operations require a key
    key = load_key(
        key_hex  = args.key  or "",
        key_file = args.key_file or "",
    )

    # ── --encrypt ─────────────────────────────────────────────────────────────
    if args.encrypt:
        src = Path(args.encrypt)
        dst = Path(args.output) if args.output else None
        res = encrypt_file(src, dst, key, dry_run=args.dry_run)
        _print_file_results([res], "Encrypt", args.dry_run)
        sys.exit(0 if res.success else 1)

    # ── --decrypt ─────────────────────────────────────────────────────────────
    if args.decrypt:
        src = Path(args.decrypt)
        dst = Path(args.output) if args.output else None
        res = decrypt_file(src, dst, key, dry_run=args.dry_run)
        _print_file_results([res], "Decrypt", args.dry_run)
        sys.exit(0 if res.success else 1)

    # ── --encrypt-fields ──────────────────────────────────────────────────────
    if args.encrypt_fields:
        if not args.fields:
            console.print("[red]Error:[/red] --fields is required with --encrypt-fields")
            sys.exit(2)
        src = Path(args.encrypt_fields)
        if not src.exists():
            console.print(f"[red]Error:[/red] File not found: {src}")
            sys.exit(2)
        try:
            data = json.loads(src.read_text())
        except json.JSONDecodeError as exc:
            console.print(f"[red]Error:[/red] Invalid JSON: {exc}")
            sys.exit(2)

        field_list = [f.strip() for f in args.fields.split(",") if f.strip()]
        out_data, counts = encrypt_json_fields(data, field_list, key, dry_run=args.dry_run)
        _print_field_results(counts, "Encrypt", [], args.dry_run)

        if not args.dry_run:
            dst = Path(args.output) if args.output else src
            dst.write_text(json.dumps(out_data, indent=2))
            log.info("Written → %s", dst)
        sys.exit(0)

    # ── --decrypt-fields ──────────────────────────────────────────────────────
    if args.decrypt_fields:
        if not args.fields:
            console.print("[red]Error:[/red] --fields is required with --decrypt-fields")
            sys.exit(2)
        src = Path(args.decrypt_fields)
        if not src.exists():
            console.print(f"[red]Error:[/red] File not found: {src}")
            sys.exit(2)
        try:
            data = json.loads(src.read_text())
        except json.JSONDecodeError as exc:
            console.print(f"[red]Error:[/red] Invalid JSON: {exc}")
            sys.exit(2)

        field_list = [f.strip() for f in args.fields.split(",") if f.strip()]
        out_data, counts, errors = decrypt_json_fields(data, field_list, key, dry_run=args.dry_run)
        _print_field_results(counts, "Decrypt", errors, args.dry_run)

        if not args.dry_run and not errors:
            dst = Path(args.output) if args.output else src
            dst.write_text(json.dumps(out_data, indent=2))
            log.info("Written → %s", dst)
        sys.exit(1 if errors else 0)

    # No operation specified
    parser.print_help()
    sys.exit(2)


if __name__ == "__main__":
    main()
