"""MITRE ATT&CK technique names and tactics (single source of truth)."""

TECHNIQUES: dict[str, dict[str, str]] = {
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    "T1053.003": {"name": "Scheduled Task/Job: Cron", "tactic": "Persistence"},
    "T1053.005": {"name": "Scheduled Task/Job: Scheduled Task", "tactic": "Persistence"},
    "T1059.001": {"name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution"},
    "T1059.003": {"name": "Command and Scripting Interpreter: Windows Command Shell", "tactic": "Execution"},
    "T1059.004": {"name": "Command and Scripting Interpreter: Unix Shell", "tactic": "Execution"},
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    "T1078": {"name": "Valid Accounts", "tactic": "Persistence"},
    "T1078.004": {"name": "Valid Accounts: Cloud Accounts", "tactic": "Persistence"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1110.003": {"name": "Brute Force: Password Spraying", "tactic": "Credential Access"},
    "T1140": {"name": "Deobfuscate/Decode Files or Information", "tactic": "Defense Evasion"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1505.003": {"name": "Server Software Component: Web Shell", "tactic": "Persistence"},
    "T1543.003": {"name": "Create or Modify System Process: Windows Service", "tactic": "Persistence"},
    "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactic": "Persistence"},
    "T1571": {"name": "Non-Standard Port", "tactic": "Command and Control"},
    "T1595.002": {"name": "Active Scanning: Vulnerability Scanning", "tactic": "Reconnaissance"},
}

# Rule -> techniques it reports on. Used by signature/behavioural findings for ATT&CK mapping
# and reported per scenario in summary.json (by_technique).
RULE_TECHNIQUES: dict[str, list[str]] = {
    "AOF_USER_AGENT": ["T1595.002"],
    "SCAN_BURST": ["T1046", "T1595.002"],
    "WEB_SHELL_DROP": ["T1505.003", "T1105", "T1140"],
    "WEBSHELL_CHILD_PROCESS": ["T1505.003", "T1059.001", "T1059.003", "T1059.004"],
    "ENCODED_POWERSHELL": ["T1059.001", "T1140"],
    "PERSISTENCE": ["T1547.001", "T1543.003", "T1053.005", "T1053.003"],
    "C2_OUTBOUND": ["T1071.001", "T1571", "T1105"],
    "TOOL_CHAIN": ["T1595.002", "T1190", "T1078", "T1071.001"],
    "CREDENTIAL_BURST": ["T1110.003", "T1078.004"],
}

# Rules produced by each detection layer (used for ablation).
SIGNATURE_RULES = [
    "AOF_USER_AGENT",
    "WEB_SHELL_DROP",
    "WEBSHELL_CHILD_PROCESS",
    "ENCODED_POWERSHELL",
    "PERSISTENCE",
]
BEHAVIOURAL_RULES = [
    "SCAN_BURST",
    "C2_OUTBOUND",
    "TOOL_CHAIN",
    "CREDENTIAL_BURST",
]
ALL_RULES = SIGNATURE_RULES + BEHAVIOURAL_RULES

SEVERITY = {
    "AOF_USER_AGENT": 40,
    "SCAN_BURST": 30,
    "WEB_SHELL_DROP": 80,
    "WEBSHELL_CHILD_PROCESS": 70,
    "ENCODED_POWERSHELL": 60,
    "PERSISTENCE": 60,
    "C2_OUTBOUND": 75,
    "TOOL_CHAIN": 90,
    "CREDENTIAL_BURST": 65,
}


def techniques_for(rule: str) -> list[str]:
    return list(RULE_TECHNIQUES.get(rule, []))


def technique_name(tid: str) -> str:
    return TECHNIQUES.get(tid, {}).get("name", tid)
