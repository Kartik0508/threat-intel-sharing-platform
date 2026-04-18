#!/usr/bin/env python3
"""
MITRE ATT&CK Mapper
===================
Maps MISP event tags and attributes to MITRE ATT&CK techniques, enriches
MISP events with technique IDs, and outputs a technique coverage report
and ATT&CK Navigator layer.

What it does:
  1. Fetch MISP events (filtered by date, event ID, or tag)
  2. Extract ATT&CK technique IDs from all tag sources:
       - misp-galaxy:mitre-attack-pattern="Name - T1234.001"
       - attack.t1234 / attack.t1234.001
       - mitre-attack:attack-pattern:T1234
       - Any tag containing a TX### pattern
  3. Map attribute types to likely ATT&CK techniques (heuristic fallback)
  4. Resolve each technique ID → tactic + name via built-in mapping
  5. Output: per-event technique table + tactic coverage heatmap
  6. Export ATT&CK Navigator layer JSON (--navigator)
  7. Save full mapping report as JSON (--output)
  8. Optionally tag MISP events with confirmed technique IDs (--tag-misp)

Usage:
  python3 analysis/attck_mapper.py                          # all events
  python3 analysis/attck_mapper.py --since 2026-01-01
  python3 analysis/attck_mapper.py --event 42
  python3 analysis/attck_mapper.py --tag-filter tlp:red
  python3 analysis/attck_mapper.py --heatmap                # tactic coverage
  python3 analysis/attck_mapper.py --navigator layer.json   # Navigator export
  python3 analysis/attck_mapper.py --output report.json     # full JSON report
  python3 analysis/attck_mapper.py --tag-misp               # write back to MISP
  python3 analysis/attck_mapper.py --dry-run                # no MISP writes

Config (.env):
  MISP_DIRECT_URL      MISP base URL
  MISP_ADMIN_API_KEY   MISP API key

Exit codes:
  0  — success
  1  — partial failure
  2  — configuration error
"""

import os
import sys
import json
import re
import logging
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import urllib3
from dotenv import load_dotenv
from pymisp import PyMISP
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import track
from rich import box

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)
console = Console()

# ── Config ────────────────────────────────────────────────────────────────────
MISP_URL     = os.getenv("MISP_DIRECT_URL", "http://localhost:8888")
MISP_API_KEY = os.getenv("MISP_ADMIN_API_KEY", "")

OUTPUT_DIR = Path(__file__).parent / "attck_reports"

# ── Regex: extract technique IDs from any string ──────────────────────────────
# Matches T1234 and T1234.001 (sub-techniques)
_TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


# ═══════════════════════════════════════════════════════════════════════════════
# ATT&CK knowledge base  (Enterprise ATT&CK v14 — curated subset)
# ═══════════════════════════════════════════════════════════════════════════════
# Format: "TXXX": ("Tactic", "Technique Name")
# Covers all 14 tactics and the most commonly seen techniques in CTI data.

ATTCK_DB: dict[str, tuple[str, str]] = {
    # ── Reconnaissance ────────────────────────────────────────────────────────
    "T1595": ("reconnaissance",         "Active Scanning"),
    "T1595.001": ("reconnaissance",     "Active Scanning: Scanning IP Blocks"),
    "T1595.002": ("reconnaissance",     "Active Scanning: Vulnerability Scanning"),
    "T1592": ("reconnaissance",         "Gather Victim Host Information"),
    "T1592.001": ("reconnaissance",     "Gather Victim Host Information: Hardware"),
    "T1592.002": ("reconnaissance",     "Gather Victim Host Information: Software"),
    "T1592.004": ("reconnaissance",     "Gather Victim Host Information: Client Configurations"),
    "T1589": ("reconnaissance",         "Gather Victim Identity Information"),
    "T1589.001": ("reconnaissance",     "Gather Victim Identity Information: Credentials"),
    "T1589.002": ("reconnaissance",     "Gather Victim Identity Information: Email Addresses"),
    "T1590": ("reconnaissance",         "Gather Victim Network Information"),
    "T1590.001": ("reconnaissance",     "Gather Victim Network Information: Domain Properties"),
    "T1591": ("reconnaissance",         "Gather Victim Org Information"),
    "T1598": ("reconnaissance",         "Phishing for Information"),
    "T1598.003": ("reconnaissance",     "Phishing for Information: Spearphishing Link"),
    "T1597": ("reconnaissance",         "Search Closed Sources"),
    "T1596": ("reconnaissance",         "Search Open Technical Databases"),
    "T1593": ("reconnaissance",         "Search Open Websites/Domains"),
    "T1593.001": ("reconnaissance",     "Search Open Websites/Domains: Social Media"),
    "T1593.002": ("reconnaissance",     "Search Open Websites/Domains: Search Engines"),
    "T1594": ("reconnaissance",         "Search Victim-Owned Websites"),

    # ── Resource Development ──────────────────────────────────────────────────
    "T1583": ("resource-development",   "Acquire Infrastructure"),
    "T1583.001": ("resource-development", "Acquire Infrastructure: Domains"),
    "T1583.002": ("resource-development", "Acquire Infrastructure: DNS Server"),
    "T1583.003": ("resource-development", "Acquire Infrastructure: Virtual Private Server"),
    "T1583.006": ("resource-development", "Acquire Infrastructure: Web Services"),
    "T1586": ("resource-development",   "Compromise Accounts"),
    "T1586.002": ("resource-development", "Compromise Accounts: Email Accounts"),
    "T1584": ("resource-development",   "Compromise Infrastructure"),
    "T1584.001": ("resource-development", "Compromise Infrastructure: Domains"),
    "T1587": ("resource-development",   "Develop Capabilities"),
    "T1587.001": ("resource-development", "Develop Capabilities: Malware"),
    "T1587.003": ("resource-development", "Develop Capabilities: Digital Certificates"),
    "T1588": ("resource-development",   "Obtain Capabilities"),
    "T1588.001": ("resource-development", "Obtain Capabilities: Malware"),
    "T1588.002": ("resource-development", "Obtain Capabilities: Tool"),
    "T1608": ("resource-development",   "Stage Capabilities"),
    "T1608.001": ("resource-development", "Stage Capabilities: Upload Malware"),

    # ── Initial Access ────────────────────────────────────────────────────────
    "T1189": ("initial-access",         "Drive-by Compromise"),
    "T1190": ("initial-access",         "Exploit Public-Facing Application"),
    "T1133": ("initial-access",         "External Remote Services"),
    "T1200": ("initial-access",         "Hardware Additions"),
    "T1566": ("initial-access",         "Phishing"),
    "T1566.001": ("initial-access",     "Phishing: Spearphishing Attachment"),
    "T1566.002": ("initial-access",     "Phishing: Spearphishing Link"),
    "T1566.003": ("initial-access",     "Phishing: Spearphishing via Service"),
    "T1091": ("initial-access",         "Replication Through Removable Media"),
    "T1195": ("initial-access",         "Supply Chain Compromise"),
    "T1195.001": ("initial-access",     "Supply Chain Compromise: Compromise Software Dependencies"),
    "T1195.002": ("initial-access",     "Supply Chain Compromise: Compromise Software Supply Chain"),
    "T1199": ("initial-access",         "Trusted Relationship"),
    "T1078": ("initial-access",         "Valid Accounts"),
    "T1078.001": ("initial-access",     "Valid Accounts: Default Accounts"),
    "T1078.002": ("initial-access",     "Valid Accounts: Domain Accounts"),
    "T1078.003": ("initial-access",     "Valid Accounts: Local Accounts"),
    "T1078.004": ("initial-access",     "Valid Accounts: Cloud Accounts"),

    # ── Execution ─────────────────────────────────────────────────────────────
    "T1059": ("execution",              "Command and Scripting Interpreter"),
    "T1059.001": ("execution",          "Command and Scripting Interpreter: PowerShell"),
    "T1059.002": ("execution",          "Command and Scripting Interpreter: AppleScript"),
    "T1059.003": ("execution",          "Command and Scripting Interpreter: Windows Command Shell"),
    "T1059.004": ("execution",          "Command and Scripting Interpreter: Unix Shell"),
    "T1059.005": ("execution",          "Command and Scripting Interpreter: Visual Basic"),
    "T1059.006": ("execution",          "Command and Scripting Interpreter: Python"),
    "T1059.007": ("execution",          "Command and Scripting Interpreter: JavaScript"),
    "T1203": ("execution",              "Exploitation for Client Execution"),
    "T1559": ("execution",              "Inter-Process Communication"),
    "T1106": ("execution",              "Native API"),
    "T1053": ("execution",              "Scheduled Task/Job"),
    "T1053.005": ("execution",          "Scheduled Task/Job: Scheduled Task"),
    "T1129": ("execution",              "Shared Modules"),
    "T1072": ("execution",              "Software Deployment Tools"),
    "T1569": ("execution",              "System Services"),
    "T1569.002": ("execution",          "System Services: Service Execution"),
    "T1204": ("execution",              "User Execution"),
    "T1204.001": ("execution",          "User Execution: Malicious Link"),
    "T1204.002": ("execution",          "User Execution: Malicious File"),
    "T1047": ("execution",              "Windows Management Instrumentation"),

    # ── Persistence ───────────────────────────────────────────────────────────
    "T1098": ("persistence",            "Account Manipulation"),
    "T1547": ("persistence",            "Boot or Logon Autostart Execution"),
    "T1547.001": ("persistence",        "Boot or Logon Autostart Execution: Registry Run Keys"),
    "T1547.004": ("persistence",        "Boot or Logon Autostart Execution: Winlogon Helper DLL"),
    "T1547.009": ("persistence",        "Boot or Logon Autostart Execution: Shortcut Modification"),
    "T1037": ("persistence",            "Boot or Logon Initialization Scripts"),
    "T1176": ("persistence",            "Browser Extensions"),
    "T1554": ("persistence",            "Compromise Client Software Binary"),
    "T1136": ("persistence",            "Create Account"),
    "T1543": ("persistence",            "Create or Modify System Process"),
    "T1543.003": ("persistence",        "Create or Modify System Process: Windows Service"),
    "T1546": ("persistence",            "Event Triggered Execution"),
    "T1546.003": ("persistence",        "Event Triggered Execution: Windows Management Instrumentation"),
    "T1574": ("persistence",            "Hijack Execution Flow"),
    "T1574.001": ("persistence",        "Hijack Execution Flow: DLL Search Order Hijacking"),
    "T1525": ("persistence",            "Implant Internal Image"),
    "T1556": ("persistence",            "Modify Authentication Process"),
    "T1137": ("persistence",            "Office Application Startup"),
    "T1542": ("persistence",            "Pre-OS Boot"),
    "T1053.005": ("persistence",        "Scheduled Task/Job: Scheduled Task"),
    "T1505": ("persistence",            "Server Software Component"),
    "T1505.003": ("persistence",        "Server Software Component: Web Shell"),
    "T1078": ("persistence",            "Valid Accounts"),

    # ── Privilege Escalation ──────────────────────────────────────────────────
    "T1548": ("privilege-escalation",   "Abuse Elevation Control Mechanism"),
    "T1548.002": ("privilege-escalation", "Abuse Elevation Control Mechanism: Bypass UAC"),
    "T1134": ("privilege-escalation",   "Access Token Manipulation"),
    "T1134.001": ("privilege-escalation", "Access Token Manipulation: Token Impersonation/Theft"),
    "T1068": ("privilege-escalation",   "Exploitation for Privilege Escalation"),
    "T1055": ("privilege-escalation",   "Process Injection"),
    "T1055.001": ("privilege-escalation", "Process Injection: Dynamic-link Library Injection"),
    "T1055.003": ("privilege-escalation", "Process Injection: Thread Execution Hijacking"),
    "T1055.012": ("privilege-escalation", "Process Injection: Process Hollowing"),
    "T1053": ("privilege-escalation",   "Scheduled Task/Job"),

    # ── Defense Evasion ───────────────────────────────────────────────────────
    "T1140": ("defense-evasion",        "Deobfuscate/Decode Files or Information"),
    "T1562": ("defense-evasion",        "Impair Defenses"),
    "T1562.001": ("defense-evasion",    "Impair Defenses: Disable or Modify Tools"),
    "T1562.004": ("defense-evasion",    "Impair Defenses: Disable or Modify System Firewall"),
    "T1070": ("defense-evasion",        "Indicator Removal"),
    "T1070.001": ("defense-evasion",    "Indicator Removal: Clear Windows Event Logs"),
    "T1070.004": ("defense-evasion",    "Indicator Removal: File Deletion"),
    "T1036": ("defense-evasion",        "Masquerading"),
    "T1036.005": ("defense-evasion",    "Masquerading: Match Legitimate Name or Location"),
    "T1112": ("defense-evasion",        "Modify Registry"),
    "T1027": ("defense-evasion",        "Obfuscated Files or Information"),
    "T1027.002": ("defense-evasion",    "Obfuscated Files or Information: Software Packing"),
    "T1055": ("defense-evasion",        "Process Injection"),
    "T1207": ("defense-evasion",        "Rogue Domain Controller"),
    "T1218": ("defense-evasion",        "System Binary Proxy Execution"),
    "T1218.011": ("defense-evasion",    "System Binary Proxy Execution: Rundll32"),
    "T1553": ("defense-evasion",        "Subvert Trust Controls"),
    "T1497": ("defense-evasion",        "Virtualization/Sandbox Evasion"),
    "T1497.001": ("defense-evasion",    "Virtualization/Sandbox Evasion: System Checks"),

    # ── Credential Access ─────────────────────────────────────────────────────
    "T1110": ("credential-access",      "Brute Force"),
    "T1110.001": ("credential-access",  "Brute Force: Password Guessing"),
    "T1110.003": ("credential-access",  "Brute Force: Password Spraying"),
    "T1555": ("credential-access",      "Credentials from Password Stores"),
    "T1555.003": ("credential-access",  "Credentials from Password Stores: Credentials from Web Browsers"),
    "T1212": ("credential-access",      "Exploitation for Credential Access"),
    "T1187": ("credential-access",      "Forced Authentication"),
    "T1606": ("credential-access",      "Forge Web Credentials"),
    "T1056": ("credential-access",      "Input Capture"),
    "T1056.001": ("credential-access",  "Input Capture: Keylogging"),
    "T1557": ("credential-access",      "Adversary-in-the-Middle"),
    "T1003": ("credential-access",      "OS Credential Dumping"),
    "T1003.001": ("credential-access",  "OS Credential Dumping: LSASS Memory"),
    "T1539": ("credential-access",      "Steal Web Session Cookie"),
    "T1528": ("credential-access",      "Steal Application Access Token"),
    "T1558": ("credential-access",      "Steal or Forge Kerberos Tickets"),
    "T1558.003": ("credential-access",  "Steal or Forge Kerberos Tickets: Kerberoasting"),

    # ── Discovery ─────────────────────────────────────────────────────────────
    "T1087": ("discovery",              "Account Discovery"),
    "T1087.001": ("discovery",          "Account Discovery: Local Account"),
    "T1087.002": ("discovery",          "Account Discovery: Domain Account"),
    "T1010": ("discovery",              "Application Window Discovery"),
    "T1217": ("discovery",              "Browser Information Discovery"),
    "T1538": ("discovery",              "Cloud Service Dashboard"),
    "T1526": ("discovery",              "Cloud Service Discovery"),
    "T1482": ("discovery",              "Domain Trust Discovery"),
    "T1083": ("discovery",              "File and Directory Discovery"),
    "T1046": ("discovery",              "Network Service Discovery"),
    "T1135": ("discovery",              "Network Share Discovery"),
    "T1040": ("discovery",              "Network Sniffing"),
    "T1201": ("discovery",              "Password Policy Discovery"),
    "T1120": ("discovery",              "Peripheral Device Discovery"),
    "T1069": ("discovery",              "Permission Groups Discovery"),
    "T1069.001": ("discovery",          "Permission Groups Discovery: Local Groups"),
    "T1069.002": ("discovery",          "Permission Groups Discovery: Domain Groups"),
    "T1057": ("discovery",              "Process Discovery"),
    "T1012": ("discovery",              "Query Registry"),
    "T1018": ("discovery",              "Remote System Discovery"),
    "T1082": ("discovery",              "System Information Discovery"),
    "T1016": ("discovery",              "System Network Configuration Discovery"),
    "T1049": ("discovery",              "System Network Connections Discovery"),
    "T1033": ("discovery",              "System Owner/User Discovery"),
    "T1007": ("discovery",              "System Service Discovery"),
    "T1124": ("discovery",              "System Time Discovery"),
    "T1497": ("discovery",              "Virtualization/Sandbox Evasion"),

    # ── Lateral Movement ──────────────────────────────────────────────────────
    "T1210": ("lateral-movement",       "Exploitation of Remote Services"),
    "T1534": ("lateral-movement",       "Internal Spearphishing"),
    "T1570": ("lateral-movement",       "Lateral Tool Transfer"),
    "T1563": ("lateral-movement",       "Remote Service Session Hijacking"),
    "T1021": ("lateral-movement",       "Remote Services"),
    "T1021.001": ("lateral-movement",   "Remote Services: Remote Desktop Protocol"),
    "T1021.002": ("lateral-movement",   "Remote Services: SMB/Windows Admin Shares"),
    "T1021.004": ("lateral-movement",   "Remote Services: SSH"),
    "T1021.006": ("lateral-movement",   "Remote Services: Windows Remote Management"),
    "T1091": ("lateral-movement",       "Replication Through Removable Media"),
    "T1072": ("lateral-movement",       "Software Deployment Tools"),
    "T1080": ("lateral-movement",       "Taint Shared Content"),
    "T1550": ("lateral-movement",       "Use Alternate Authentication Material"),
    "T1550.002": ("lateral-movement",   "Use Alternate Authentication Material: Pass the Hash"),

    # ── Collection ────────────────────────────────────────────────────────────
    "T1560": ("collection",             "Archive Collected Data"),
    "T1560.001": ("collection",         "Archive Collected Data: Archive via Utility"),
    "T1123": ("collection",             "Audio Capture"),
    "T1119": ("collection",             "Automated Collection"),
    "T1185": ("collection",             "Browser Session Hijacking"),
    "T1115": ("collection",             "Clipboard Data"),
    "T1530": ("collection",             "Data from Cloud Storage"),
    "T1602": ("collection",             "Data from Configuration Repository"),
    "T1213": ("collection",             "Data from Information Repositories"),
    "T1005": ("collection",             "Data from Local System"),
    "T1039": ("collection",             "Data from Network Shared Drive"),
    "T1025": ("collection",             "Data from Removable Media"),
    "T1074": ("collection",             "Data Staged"),
    "T1114": ("collection",             "Email Collection"),
    "T1114.001": ("collection",         "Email Collection: Local Email Collection"),
    "T1114.002": ("collection",         "Email Collection: Remote Email Collection"),
    "T1056": ("collection",             "Input Capture"),
    "T1113": ("collection",             "Screen Capture"),
    "T1125": ("collection",             "Video Capture"),

    # ── Command and Control ───────────────────────────────────────────────────
    "T1071": ("command-and-control",    "Application Layer Protocol"),
    "T1071.001": ("command-and-control", "Application Layer Protocol: Web Protocols"),
    "T1071.002": ("command-and-control", "Application Layer Protocol: File Transfer Protocols"),
    "T1071.003": ("command-and-control", "Application Layer Protocol: Mail Protocols"),
    "T1071.004": ("command-and-control", "Application Layer Protocol: DNS"),
    "T1092": ("command-and-control",    "Communication Through Removable Media"),
    "T1132": ("command-and-control",    "Data Encoding"),
    "T1001": ("command-and-control",    "Data Obfuscation"),
    "T1568": ("command-and-control",    "Dynamic Resolution"),
    "T1568.002": ("command-and-control", "Dynamic Resolution: Domain Generation Algorithms"),
    "T1573": ("command-and-control",    "Encrypted Channel"),
    "T1573.001": ("command-and-control", "Encrypted Channel: Symmetric Cryptography"),
    "T1573.002": ("command-and-control", "Encrypted Channel: Asymmetric Cryptography"),
    "T1008": ("command-and-control",    "Fallback Channels"),
    "T1105": ("command-and-control",    "Ingress Tool Transfer"),
    "T1104": ("command-and-control",    "Multi-Stage Channels"),
    "T1095": ("command-and-control",    "Non-Application Layer Protocol"),
    "T1571": ("command-and-control",    "Non-Standard Port"),
    "T1572": ("command-and-control",    "Protocol Tunneling"),
    "T1090": ("command-and-control",    "Proxy"),
    "T1090.001": ("command-and-control", "Proxy: Internal Proxy"),
    "T1090.002": ("command-and-control", "Proxy: External Proxy"),
    "T1090.003": ("command-and-control", "Proxy: Multi-hop Proxy"),
    "T1219": ("command-and-control",    "Remote Access Software"),
    "T1205": ("command-and-control",    "Traffic Signaling"),
    "T1102": ("command-and-control",    "Web Service"),
    "T1102.002": ("command-and-control", "Web Service: Bidirectional Communication"),

    # ── Exfiltration ──────────────────────────────────────────────────────────
    "T1020": ("exfiltration",           "Automated Exfiltration"),
    "T1030": ("exfiltration",           "Data Transfer Size Limits"),
    "T1048": ("exfiltration",           "Exfiltration Over Alternative Protocol"),
    "T1048.003": ("exfiltration",       "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol"),
    "T1041": ("exfiltration",           "Exfiltration Over C2 Channel"),
    "T1011": ("exfiltration",           "Exfiltration Over Other Network Medium"),
    "T1052": ("exfiltration",           "Exfiltration Over Physical Medium"),
    "T1567": ("exfiltration",           "Exfiltration Over Web Service"),
    "T1567.002": ("exfiltration",       "Exfiltration Over Web Service: Exfiltration to Cloud Storage"),
    "T1029": ("exfiltration",           "Scheduled Transfer"),
    "T1537": ("exfiltration",           "Transfer Data to Cloud Account"),

    # ── Impact ────────────────────────────────────────────────────────────────
    "T1531": ("impact",                 "Account Access Removal"),
    "T1485": ("impact",                 "Data Destruction"),
    "T1486": ("impact",                 "Data Encrypted for Impact"),
    "T1565": ("impact",                 "Data Manipulation"),
    "T1491": ("impact",                 "Defacement"),
    "T1491.001": ("impact",             "Defacement: Internal Defacement"),
    "T1491.002": ("impact",             "Defacement: External Defacement"),
    "T1561": ("impact",                 "Disk Wipe"),
    "T1499": ("impact",                 "Endpoint Denial of Service"),
    "T1495": ("impact",                 "Firmware Corruption"),
    "T1490": ("impact",                 "Inhibit System Recovery"),
    "T1498": ("impact",                 "Network Denial of Service"),
    "T1496": ("impact",                 "Resource Hijacking"),
    "T1489": ("impact",                 "Service Stop"),
    "T1529": ("impact",                 "System Shutdown/Reboot"),
}

# Tactic display order (ATT&CK kill-chain order)
TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

TACTIC_LABELS = {
    "reconnaissance":      "Recon",
    "resource-development": "Resource Dev",
    "initial-access":      "Initial Access",
    "execution":           "Execution",
    "persistence":         "Persistence",
    "privilege-escalation": "Priv Esc",
    "defense-evasion":     "Def Evasion",
    "credential-access":   "Cred Access",
    "discovery":           "Discovery",
    "lateral-movement":    "Lateral Mov",
    "collection":          "Collection",
    "command-and-control": "C2",
    "exfiltration":        "Exfiltration",
    "impact":              "Impact",
}

# ── Heuristic: MISP attribute type → likely ATT&CK technique(s) ───────────────
# Used only when no explicit technique tag exists on the event.
ATTR_TYPE_TO_TECHNIQUES: dict[str, list[str]] = {
    "ip-dst":        ["T1071", "T1095", "T1571", "T1090"],
    "ip-src":        ["T1071", "T1095"],
    "domain":        ["T1568.002", "T1071.001", "T1071.004"],
    "hostname":      ["T1071.001", "T1071.004"],
    "url":           ["T1566.002", "T1071.001", "T1204.001"],
    "email-src":     ["T1566.001", "T1566.002", "T1598"],
    "email-dst":     ["T1114"],
    "md5":           ["T1204.002", "T1027"],
    "sha1":          ["T1204.002", "T1027"],
    "sha256":        ["T1204.002", "T1027"],
    "filename":      ["T1204.002", "T1036.005"],
    "regkey":        ["T1547.001", "T1112"],
    "regkey|value":  ["T1547.001", "T1112"],
    "mutex":         ["T1480"],
    "user-agent":    ["T1071.001"],
    "AS":            ["T1590"],
}


# ═══════════════════════════════════════════════════════════════════════════════
# Technique extraction
# ═══════════════════════════════════════════════════════════════════════════════

def extract_techniques_from_tags(tags: list[str]) -> set[str]:
    """
    Extract MITRE ATT&CK technique IDs from MISP tag strings.
    Handles all known tag formats:
      - misp-galaxy:mitre-attack-pattern="Phishing - T1566"
      - misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"
      - attack.t1566
      - attack.t1566.001
      - mitre-attack:attack-pattern:T1566
      - tisp:attack.t1566
      - Any tag containing TX### / TX###.YYY
    """
    techniques: set[str] = set()
    for tag in tags:
        for m in _TECHNIQUE_RE.finditer(tag):
            tid = m.group(1).upper()
            techniques.add(tid)
    return techniques


def extract_techniques_from_attributes(attrs) -> dict[str, set[str]]:
    """
    Heuristic: infer likely techniques from MISP attribute types.
    Returns {technique_id: {attr_type, ...}}
    """
    type_counts: dict[str, int] = defaultdict(int)
    for attr in attrs:
        a_type = (getattr(attr, "type", "") if not isinstance(attr, dict)
                  else attr.get("type", ""))
        if a_type:
            type_counts[a_type] += 1

    inferred: dict[str, set[str]] = defaultdict(set)
    for a_type, _ in type_counts.items():
        for tid in ATTR_TYPE_TO_TECHNIQUES.get(a_type, []):
            inferred[tid].add(a_type)
    return dict(inferred)


def resolve_technique(tid: str) -> tuple[str, str]:
    """
    Return (tactic, name) for a technique ID.
    Falls back to ("unknown", tid) for IDs not in the built-in DB.
    For sub-techniques (T1234.001), tries the parent (T1234) if not found.
    """
    upper = tid.upper()
    if upper in ATTCK_DB:
        return ATTCK_DB[upper]
    # Try parent technique
    parent = upper.split(".")[0]
    if parent in ATTCK_DB:
        tactic, name = ATTCK_DB[parent]
        return tactic, f"{name} (sub-technique)"
    return "unknown", upper


# ═══════════════════════════════════════════════════════════════════════════════
# MISP helpers
# ═══════════════════════════════════════════════════════════════════════════════

def connect_misp() -> PyMISP:
    if not MISP_API_KEY:
        console.print("[red]Error:[/red] MISP_ADMIN_API_KEY not set.")
        sys.exit(2)
    try:
        misp = PyMISP(MISP_URL, MISP_API_KEY, ssl=False, debug=False)
        me   = misp.get_user("me")
        log.info("MISP connected as %s", me["User"]["email"])
        return misp
    except Exception as exc:
        console.print(f"[red]MISP connection failed:[/red] {exc}")
        sys.exit(2)


def fetch_events(
    misp:       PyMISP,
    since:      Optional[str],
    event_id:   Optional[int],
    tag_filter: Optional[str],
) -> list:
    kwargs: dict = {"pythonify": True, "limit": 500}
    if event_id:
        kwargs["eventid"] = event_id
    else:
        if since:
            kwargs["date_from"] = since
        if tag_filter:
            kwargs["tags"] = [tag_filter]

    raw = misp.search(controller="events", **kwargs)
    return raw if isinstance(raw, list) else []


# ═══════════════════════════════════════════════════════════════════════════════
# Core mapper
# ═══════════════════════════════════════════════════════════════════════════════

def map_event(ev) -> dict:
    """
    Process one MISP event. Returns a structured result dict:
    {
      ev_id, ev_uuid, ev_info, ev_date, threat_level,
      explicit_techniques: {tid: (tactic, name)},
      inferred_techniques: {tid: (tactic, name, {attr_types})},
      all_techniques: {tid: (tactic, name)},
      tactic_counts: {tactic: count},
    }
    """
    ev_id   = str(getattr(ev, "id", "") if not isinstance(ev, dict) else ev.get("id", ""))
    ev_uuid = getattr(ev, "uuid", "")   if not isinstance(ev, dict) else ev.get("uuid", "")
    ev_info = getattr(ev, "info", "")   if not isinstance(ev, dict) else ev.get("info", "")
    ev_date = str(getattr(ev, "date", "") if not isinstance(ev, dict) else ev.get("date", ""))
    threat_level = int(
        getattr(ev, "threat_level_id", 4) if not isinstance(ev, dict)
        else ev.get("threat_level_id", 4)
    )
    raw_tags = getattr(ev, "tags", []) if not isinstance(ev, dict) else ev.get("Tag", [])
    attrs    = getattr(ev, "attributes", []) if not isinstance(ev, dict) else ev.get("Attribute", [])

    tag_names = [
        (getattr(t, "name", "") if not isinstance(t, dict) else t.get("name", "")).lower()
        for t in raw_tags
    ]

    # Extract techniques
    explicit_ids = extract_techniques_from_tags(tag_names)
    inferred_map = extract_techniques_from_attributes(attrs)

    # Resolve explicit techniques
    explicit = {}
    for tid in explicit_ids:
        tactic, name = resolve_technique(tid)
        explicit[tid] = (tactic, name)

    # Resolve inferred techniques (exclude those already explicitly tagged)
    inferred = {}
    for tid, attr_types in inferred_map.items():
        if tid not in explicit:
            tactic, name = resolve_technique(tid)
            inferred[tid] = (tactic, name, attr_types)

    # Combined
    all_techniques = {**explicit}
    for tid, (tactic, name, _) in inferred.items():
        all_techniques[tid] = (tactic, name)

    # Tactic counts
    tactic_counts: dict[str, int] = defaultdict(int)
    for tid, (tactic, _) in all_techniques.items():
        tactic_counts[tactic] += 1

    return {
        "ev_id":               ev_id,
        "ev_uuid":             ev_uuid,
        "ev_info":             ev_info,
        "ev_date":             ev_date,
        "threat_level":        threat_level,
        "tag_names":           tag_names,
        "explicit_techniques": explicit,
        "inferred_techniques": inferred,
        "all_techniques":      all_techniques,
        "tactic_counts":       dict(tactic_counts),
    }


def run_mapper(events: list) -> list[dict]:
    results = []
    for ev in track(events, description="Mapping ATT&CK techniques..."):
        results.append(map_event(ev))
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# MISP tagging
# ═══════════════════════════════════════════════════════════════════════════════

def tag_misp_events(misp: PyMISP, results: list[dict], dry_run: bool) -> int:
    """
    Write ATT&CK technique tags back to MISP events.
    Only tags explicit (confirmed) techniques, not inferred ones.
    Returns count of events tagged.
    """
    tagged = 0
    for r in results:
        if not r["explicit_techniques"] or not r["ev_uuid"]:
            continue
        for tid in r["explicit_techniques"]:
            tag_name = f"mitre-attack:attack-pattern:{tid}"
            if dry_run:
                log.info("[DRY-RUN] Would tag MISP event #%s with %s", r["ev_id"], tag_name)
            else:
                try:
                    misp.tag(r["ev_uuid"], tag_name)
                except Exception as exc:
                    log.debug("Could not tag event #%s with %s: %s", r["ev_id"], tag_name, exc)
        tagged += 1
    return tagged


# ═══════════════════════════════════════════════════════════════════════════════
# ATT&CK Navigator layer export
# ═══════════════════════════════════════════════════════════════════════════════

def build_navigator_layer(results: list[dict]) -> dict:
    """
    Build an ATT&CK Navigator v4.9 layer JSON.
    Score = number of MISP events that reference the technique.
    """
    technique_event_counts: dict[str, int] = defaultdict(int)
    technique_comments:     dict[str, list[str]] = defaultdict(list)

    for r in results:
        for tid, (tactic, name) in r["all_techniques"].items():
            technique_event_counts[tid] += 1
            technique_comments[tid].append(f"#{r['ev_id']}: {r['ev_info'][:60]}")

    max_score = max(technique_event_counts.values(), default=1)

    techniques_layer = []
    for tid, count in technique_event_counts.items():
        tactic, name = resolve_technique(tid)
        techniques_layer.append({
            "techniqueID": tid,
            "tactic":      tactic if tactic != "unknown" else None,
            "score":       count,
            "color":       _score_to_color(count, max_score),
            "comment":     "; ".join(technique_comments[tid][:3]),
            "enabled":     True,
            "metadata":    [],
        })

    return {
        "name":        "TISP ATT&CK Coverage",
        "versions":    {"attack": "14", "navigator": "4.9.5", "layer": "4.5"},
        "domain":      "enterprise-attack",
        "description": (
            f"Generated by TISP ATT&CK Mapper — "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} — "
            f"{len(results)} MISP events analysed"
        ),
        "filters":     {"platforms": ["Windows", "Linux", "macOS"]},
        "sorting":     0,
        "layout":      {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques":  techniques_layer,
        "gradient": {
            "colors": ["#ffffff", "#ff6666"],
            "minValue": 0,
            "maxValue": max_score,
        },
        "legendItems": [
            {"label": "1 event",           "color": "#ffcccc"},
            {"label": f"{max_score} events", "color": "#ff6666"},
        ],
    }


def _score_to_color(score: int, max_score: int) -> str:
    """Interpolate from white (#ffffff) to red (#ff6666) based on score."""
    if max_score == 0:
        return ""
    ratio = min(score / max_score, 1.0)
    r = int(255)
    g = int(255 - ratio * (255 - 102))
    b = int(255 - ratio * (255 - 102))
    return f"#{r:02x}{g:02x}{b:02x}"


# ═══════════════════════════════════════════════════════════════════════════════
# Rich output
# ═══════════════════════════════════════════════════════════════════════════════

_THREAT_LEVEL_LABEL = {1: "High", 2: "Medium", 3: "Low", 4: "Undefined"}
_THREAT_LEVEL_COLOR = {1: "bold red", 2: "yellow", 3: "white", 4: "dim"}


def print_event_table(results: list[dict]) -> None:
    """Print per-event technique summary table."""
    tbl = Table(
        title="MISP Events — ATT&CK Technique Mapping",
        box=box.ROUNDED,
        show_lines=True,
    )
    tbl.add_column("Event",     style="cyan",  no_wrap=True, width=8)
    tbl.add_column("Info",      style="white", width=45)
    tbl.add_column("Severity",  justify="center", width=10)
    tbl.add_column("Explicit\nTechniques",  justify="right",  width=10)
    tbl.add_column("Inferred\nTechniques",  justify="right",  width=10)
    tbl.add_column("Tactics",   style="dim",  width=35)

    for r in results:
        lvl = r["threat_level"]
        sev_str = f"[{_THREAT_LEVEL_COLOR.get(lvl,'white')}]{_THREAT_LEVEL_LABEL.get(lvl,'?')}[/{_THREAT_LEVEL_COLOR.get(lvl,'white')}]"

        tactics_seen = sorted(
            {t for _, (t, _) in r["all_techniques"].items() if t != "unknown"},
            key=lambda x: TACTIC_ORDER.index(x) if x in TACTIC_ORDER else 99,
        )
        tactic_str = ", ".join(TACTIC_LABELS.get(t, t) for t in tactics_seen[:5])
        if len(tactics_seen) > 5:
            tactic_str += f" +{len(tactics_seen)-5}"

        explicit_count = len(r["explicit_techniques"])
        inferred_count = len(r["inferred_techniques"])

        exp_str = (f"[green]{explicit_count}[/green]" if explicit_count
                   else "[dim]0[/dim]")
        inf_str = (f"[yellow]{inferred_count}[/yellow]" if inferred_count
                   else "[dim]0[/dim]")

        tbl.add_row(
            f"#{r['ev_id']}",
            r["ev_info"][:45],
            sev_str,
            exp_str,
            inf_str,
            tactic_str or "[dim]—[/dim]",
        )

    console.print(tbl)


def print_technique_table(results: list[dict]) -> None:
    """Print top techniques sorted by event frequency."""
    freq: dict[str, int] = defaultdict(int)
    for r in results:
        for tid in r["all_techniques"]:
            freq[tid] += 1

    if not freq:
        console.print("[dim]No ATT&CK techniques found.[/dim]")
        return

    top = sorted(freq.items(), key=lambda x: x[1], reverse=True)[:30]

    tbl = Table(
        title="Top ATT&CK Techniques",
        box=box.ROUNDED,
    )
    tbl.add_column("Technique ID",  style="cyan",   no_wrap=True, width=14)
    tbl.add_column("Name",          style="white",  width=55)
    tbl.add_column("Tactic",        style="yellow", width=22)
    tbl.add_column("Events",        justify="right", width=8)
    tbl.add_column("Source",        justify="center", width=10)

    for tid, count in top:
        tactic, name = resolve_technique(tid)
        # Check if explicit or inferred
        explicit_events = sum(1 for r in results if tid in r["explicit_techniques"])
        source = "[green]explicit[/green]" if explicit_events > 0 else "[yellow]inferred[/yellow]"
        tbl.add_row(tid, name[:55], TACTIC_LABELS.get(tactic, tactic), str(count), source)

    console.print(tbl)


def print_heatmap(results: list[dict]) -> None:
    """Print tactic coverage heatmap."""
    tactic_freq:   dict[str, int] = defaultdict(int)
    tactic_events: dict[str, set] = defaultdict(set)

    for r in results:
        for tid, (tactic, _) in r["all_techniques"].items():
            if tactic in TACTIC_ORDER:
                tactic_freq[tactic] += 1
                tactic_events[tactic].add(r["ev_id"])

    if not tactic_freq:
        console.print("[dim]No tactic coverage data.[/dim]")
        return

    max_count = max(tactic_freq.values(), default=1)

    tbl = Table(
        title="ATT&CK Tactic Coverage Heatmap",
        box=box.ROUNDED,
        show_header=True,
    )
    tbl.add_column("Tactic",         style="white", width=22)
    tbl.add_column("Techniques",     justify="right", width=12)
    tbl.add_column("Events",         justify="right", width=8)
    tbl.add_column("Coverage Bar",   width=40)

    for tactic in TACTIC_ORDER:
        count  = tactic_freq.get(tactic, 0)
        events = len(tactic_events.get(tactic, set()))
        if count == 0:
            bar = "[dim]░░░░░░░░░░░░░░░░░░░░[/dim]"
            count_str = "[dim]0[/dim]"
        else:
            filled = int((count / max_count) * 20)
            bar_color = (
                "red"    if count / max_count >= 0.7 else
                "yellow" if count / max_count >= 0.4 else
                "green"
            )
            bar = f"[{bar_color}]{'█' * filled}[/{bar_color}][dim]{'░' * (20 - filled)}[/dim]"
            count_str = f"[bold]{count}[/bold]"

        tbl.add_row(
            TACTIC_LABELS.get(tactic, tactic),
            count_str,
            str(events) if events else "[dim]0[/dim]",
            bar,
        )

    console.print(tbl)

    total_tactics   = sum(1 for t in TACTIC_ORDER if tactic_freq.get(t, 0) > 0)
    total_techniques = sum(
        len({tid for r in results for tid in r["all_techniques"]})
        for _ in [1]  # single expression
    )
    total_techniques = len({tid for r in results for tid in r["all_techniques"]})
    console.print(
        f"\n[bold]Coverage:[/bold] {total_tactics}/{len(TACTIC_ORDER)} tactics · "
        f"{total_techniques} unique techniques · "
        f"{len(results)} events analysed\n"
    )


def print_summary_panel(results: list[dict], tagged: int, dry_run: bool) -> None:
    tag = "[DRY-RUN] " if dry_run else ""
    total_explicit = sum(len(r["explicit_techniques"]) for r in results)
    total_inferred = sum(len(r["inferred_techniques"]) for r in results)
    unique_techs   = len({tid for r in results for tid in r["all_techniques"]})
    covered_tactics = len({
        tactic
        for r in results
        for _, (tactic, _) in r["all_techniques"].items()
        if tactic in TACTIC_ORDER
    })

    lines = [
        f"Events analysed:        {len(results)}",
        f"Explicit techniques:    [green]{total_explicit}[/green]  (from MISP tags)",
        f"Inferred techniques:    [yellow]{total_inferred}[/yellow]  (from attribute types)",
        f"Unique techniques:      [bold]{unique_techs}[/bold]",
        f"Tactics covered:        [bold]{covered_tactics}/{len(TACTIC_ORDER)}[/bold]",
        f"MISP events tagged:     {tagged}  (mitre-attack:attack-pattern:TXXX)",
    ]
    console.print(
        Panel(
            "\n".join(lines),
            title=f"{tag}ATT&CK Mapper Summary",
            border_style="green" if total_explicit > 0 else "yellow",
            box=box.ROUNDED,
        )
    )


# ═══════════════════════════════════════════════════════════════════════════════
# JSON report builder
# ═══════════════════════════════════════════════════════════════════════════════

def build_json_report(results: list[dict]) -> dict:
    """Build a full JSON report (suitable for --output)."""
    global_freq: dict[str, int] = defaultdict(int)
    for r in results:
        for tid in r["all_techniques"]:
            global_freq[tid] += 1

    technique_summary = []
    for tid, count in sorted(global_freq.items(), key=lambda x: x[1], reverse=True):
        tactic, name = resolve_technique(tid)
        technique_summary.append({
            "id":     tid,
            "name":   name,
            "tactic": tactic,
            "events": count,
        })

    events_out = []
    for r in results:
        events_out.append({
            "event_id":   r["ev_id"],
            "event_uuid": r["ev_uuid"],
            "event_info": r["ev_info"],
            "event_date": r["ev_date"],
            "threat_level": r["threat_level"],
            "explicit_techniques": [
                {"id": tid, "tactic": tac, "name": name}
                for tid, (tac, name) in sorted(r["explicit_techniques"].items())
            ],
            "inferred_techniques": [
                {"id": tid, "tactic": tac, "name": name, "from_attr_types": list(types)}
                for tid, (tac, name, types) in sorted(r["inferred_techniques"].items())
            ],
            "tactic_counts": r["tactic_counts"],
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "events_analysed": len(results),
        "technique_summary": technique_summary,
        "tactic_coverage": {
            tactic: sum(1 for r in results if tactic in r["tactic_counts"])
            for tactic in TACTIC_ORDER
        },
        "events": events_out,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="attck_mapper",
        description="Map MISP events to MITRE ATT&CK techniques.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Map all events and show technique table + heatmap
  python3 analysis/attck_mapper.py --heatmap

  # Map events from a specific date
  python3 analysis/attck_mapper.py --since 2026-01-01 --heatmap

  # Map a single event
  python3 analysis/attck_mapper.py --event 3

  # Export ATT&CK Navigator layer
  python3 analysis/attck_mapper.py --navigator analysis/attck_reports/navigator_layer.json

  # Save full JSON report
  python3 analysis/attck_mapper.py --output analysis/attck_reports/report.json

  # Tag MISP events with confirmed technique IDs
  python3 analysis/attck_mapper.py --tag-misp

  # Dry-run: show what would be tagged without writing
  python3 analysis/attck_mapper.py --tag-misp --dry-run
""",
    )
    p.add_argument("--since",       metavar="YYYY-MM-DD",
                   help="Only process events from this date onward")
    p.add_argument("--event",       metavar="ID", type=int,
                   help="Process only this MISP event ID")
    p.add_argument("--tag-filter",  metavar="TAG",
                   help="Only process events with this tag")
    p.add_argument("--heatmap",     action="store_true",
                   help="Print tactic coverage heatmap")
    p.add_argument("--navigator",   metavar="FILE",
                   help="Export ATT&CK Navigator layer JSON to this path")
    p.add_argument("--output",      metavar="FILE",
                   help="Save full mapping report as JSON to this path")
    p.add_argument("--tag-misp",    action="store_true",
                   help="Write confirmed technique tags back to MISP events")
    p.add_argument("--dry-run",     action="store_true",
                   help="Preview MISP tagging without writing")
    p.add_argument("--no-inferred", action="store_true",
                   help="Suppress inferred (heuristic) techniques from output")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Enable DEBUG logging")
    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    misp    = connect_misp()
    events  = fetch_events(misp, args.since, args.event, args.tag_filter)

    if not events:
        console.print("[yellow]No MISP events found matching the given filters.[/yellow]")
        sys.exit(0)

    log.info("Fetched %d MISP event(s).", len(events))

    # ── Map techniques ─────────────────────────────────────────────────────────
    results = run_mapper(events)

    # ── Suppress inferred if requested ────────────────────────────────────────
    if args.no_inferred:
        for r in results:
            r["inferred_techniques"] = {}
            r["all_techniques"] = dict(r["explicit_techniques"])
            r["tactic_counts"] = defaultdict(int)
            for tid, (tactic, _) in r["explicit_techniques"].items():
                r["tactic_counts"][tactic] += 1
            r["tactic_counts"] = dict(r["tactic_counts"])

    # ── Print event table ──────────────────────────────────────────────────────
    print_event_table(results)

    # ── Print technique table ──────────────────────────────────────────────────
    print_technique_table(results)

    # ── Heatmap ────────────────────────────────────────────────────────────────
    if args.heatmap:
        print_heatmap(results)

    # ── Tag MISP events ────────────────────────────────────────────────────────
    tagged = 0
    if args.tag_misp or args.dry_run:
        tagged = tag_misp_events(misp, results, dry_run=args.dry_run)

    # ── Summary panel ──────────────────────────────────────────────────────────
    print_summary_panel(results, tagged, dry_run=args.dry_run)

    # ── ATT&CK Navigator export ────────────────────────────────────────────────
    if args.navigator:
        nav_path = Path(args.navigator)
        nav_path.parent.mkdir(parents=True, exist_ok=True)
        layer = build_navigator_layer(results)
        nav_path.write_text(json.dumps(layer, indent=2))
        console.print(f"[green]Navigator layer saved:[/green] {nav_path}")
        log.info("Navigator layer: %d techniques", len(layer["techniques"]))

    # ── Full JSON report ───────────────────────────────────────────────────────
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = build_json_report(results)
        out_path.write_text(json.dumps(report, indent=2))
        console.print(f"[green]Report saved:[/green] {out_path}")
        log.info("JSON report: %d events, %d unique techniques",
                 len(results), len(report["technique_summary"]))

    sys.exit(0)


if __name__ == "__main__":
    main()
