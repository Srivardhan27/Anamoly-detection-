from typing import Dict, Any, List

class MITREAttackMapper:
    """
    Enriches detection events and correlated incidents with official MITRE ATT&CK framework
    tactics, techniques, descriptions, and SOC triage playbooks.
    """

    TECHNIQUE_CATALOG = {
        "T1059.001": {
            "name": "PowerShell",
            "tactic": "Execution",
            "description": "Adversaries may abuse PowerShell commands and scripts for execution and command-and-control.",
            "playbook": "Isolate endpoint, dump PowerShell ScriptBlock log Event 4104, inspect memory for C2 beacons."
        },
        "T1059.003": {
            "name": "Windows Command Shell",
            "tactic": "Execution",
            "description": "Adversaries may abuse cmd.exe to execute commands, scripts, and perform system reconnaissance.",
            "playbook": "Check parent process lineage and identify automated script execution."
        },
        "T1003.001": {
            "name": "LSASS Memory Dumping",
            "tactic": "Credential Access",
            "description": "Adversaries may attempt to access LSASS process memory to extract plaintext credentials or NTLM hashes.",
            "playbook": "IMMEDIATE CRITICAL: Reset domain user/computer credentials, check active LSASS handle accesses (Sysmon 10), quarantine host."
        },
        "T1021.002": {
            "name": "SMB/Windows Admin Shares (PsExec)",
            "tactic": "Lateral Movement",
            "description": "Adversaries may move laterally using SMB admin shares (C$, ADMIN$) to execute commands via PSEXESVC service.",
            "playbook": "Block inbound port 445 between workstations, audit SMB session logs, terminate PSEXESVC service."
        },
        "T1105": {
            "name": "Ingress Tool Transfer",
            "tactic": "Command and Control",
            "description": "Adversaries may transfer tools or secondary payloads from external infrastructure into targeted environments.",
            "playbook": "Block remote C2 IP address at firewall, inspect downloaded file hash against VirusTotal, search for secondary staging."
        },
        "T1053.005": {
            "name": "Scheduled Task",
            "tactic": "Persistence",
            "description": "Adversaries may create scheduled tasks to execute malicious binaries at system boot or on routine intervals.",
            "playbook": "Inspect Task Scheduler log (Event 4698), remove suspicious scheduled tasks via schtasks /delete."
        },
        "T1070.001": {
            "name": "Clear Windows Event Logs",
            "tactic": "Defense Evasion",
            "description": "Adversaries may clear Windows Security or System event logs to impair detection and SOC investigation.",
            "playbook": "Check central SIEM for log gap backup, verify endpoint agent status, initiate forensic snapshot."
        },
        "T1136.001": {
            "name": "Local Account Creation",
            "tactic": "Persistence",
            "description": "Adversaries may create local domain or local machine accounts to maintain unauthorized access.",
            "playbook": "Audit local administrators group, disable newly created account immediately, revoke active tokens."
        },
        "T1055": {
            "name": "Process Injection",
            "tactic": "Defense Evasion",
            "description": "Adversaries may inject code into legitimate processes to evade process-based monitoring and elevate privileges.",
            "playbook": "Inspect CreateRemoteThread calls (Sysmon 8), perform process memory scan for unbacked executable code."
        },
        "T1047": {
            "name": "Windows Management Instrumentation (WMI)",
            "tactic": "Execution",
            "description": "Adversaries may abuse WMI to execute commands and scripts remotely or maintain persistent subscriptions.",
            "playbook": "Audit WMI EventConsumers and EventFilter bindings using Get-CimInstance."
        }
    }

    def get_technique_details(self, tech_id: str) -> Dict[str, Any]:
        """Returns metadata and playbook for a given MITRE Technique ID."""
        clean_id = tech_id.strip().upper()
        return self.TECHNIQUE_CATALOG.get(clean_id, {
            "name": "Unknown Technique",
            "tactic": "Uncategorized",
            "description": f"MITRE Technique {clean_id}",
            "playbook": "Standard incident response protocol: isolate host, collect triage log bundle."
        })

    def enrich_incident_mitre(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        """Enriches an incident dictionary with detailed MITRE metadata."""
        tech_details = []
        tactics = set()

        for tech_id in incident.get("mitre_techniques", []):
            info = self.get_technique_details(tech_id)
            info["tech_id"] = tech_id
            tech_details.append(info)
            tactics.add(info["tactic"])

        incident["mitre_details"] = tech_details
        incident["tactics"] = sorted(list(tactics))
        return incident
