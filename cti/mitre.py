"""A compact, offline ATT&CK reference plus keyword-based technique suggestion.

This is a curated subset (not the full matrix). Techniques written explicitly in a report (T1059...)
are always trusted; keyword matches are returned separately as *suggestions* with their evidence.
"""
from __future__ import annotations

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1566": ("Phishing", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1078": ("Valid Accounts", "Defense Evasion / Persistence / Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1053": ("Scheduled Task/Job", "Persistence / Execution"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement"),
    "T1005": ("Data from Local System", "Collection"),
    "T1560": ("Archive Collected Data", "Collection"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1090": ("Proxy", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1195": ("Supply Chain Compromise", "Initial Access"),
}

# keyword (lowercase) -> technique id
KEYWORDS: dict[str, str] = {
    "phishing": "T1566", "spearphishing": "T1566", "malicious attachment": "T1566",
    "exploited a vulnerability": "T1190", "public-facing": "T1190", "web shell": "T1190",
    "vpn": "T1133", "rdp": "T1133", "valid accounts": "T1078", "stolen credentials": "T1078",
    "powershell": "T1059", "cmd.exe": "T1059", "bash script": "T1059", "wscript": "T1059",
    "user opened": "T1204", "wmi": "T1047", "scheduled task": "T1053", "cron job": "T1053",
    "registry run key": "T1547", "startup folder": "T1547", "new service": "T1543",
    "privilege escalation": "T1068", "process injection": "T1055", "dll injection": "T1055",
    "obfuscat": "T1027", "packed": "T1027", "cleared logs": "T1070", "log deletion": "T1070",
    "disabled antivirus": "T1562", "disable security": "T1562", "mimikatz": "T1003", "lsass": "T1003",
    "credential dump": "T1003", "brute force": "T1110", "password spray": "T1110",
    "port scan": "T1046", "network scan": "T1046", "lateral movement": "T1021", "psexec": "T1021",
    "smb": "T1021", "remote desktop": "T1021", "archive": "T1560", "compressed the data": "T1560",
    "command and control": "T1071", "c2 server": "T1071", "beacon": "T1071", "downloaded additional": "T1105",
    "dropper": "T1105", "exfiltrat": "T1041", "data theft": "T1041", "ransomware": "T1486", "encrypted files": "T1486",
    "shadow copies": "T1490", "ddos": "T1498", "denial of service": "T1498", "supply chain": "T1195",
}


def describe(tid: str) -> dict:
    base = tid.split(".")[0]
    name, tactic = TECHNIQUES.get(base, ("(not in local reference)", "unknown"))
    return {"id": tid, "name": name, "tactic": tactic}


def suggest(text: str) -> list[dict]:
    """Keyword-based technique suggestions with the phrase that triggered each one."""
    low = (text or "").lower()
    found: dict[str, list[str]] = {}
    for kw, tid in KEYWORDS.items():
        if kw in low:
            found.setdefault(tid, []).append(kw)
    return [{**describe(tid), "evidence": sorted(kws), "source": "keyword"} for tid, kws in sorted(found.items())]
