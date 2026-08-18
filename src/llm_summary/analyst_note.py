from typing import Dict, Any
from src.mitre.attck_mapper import MITREAttackMapper

class SOCAnalystNoteGenerator:
    """
    Generates plain-English, executive-ready SOC Analyst Notes and Incident Summaries
    from correlated incident telemetry.
    """

    def __init__(self):
        self.mitre_mapper = MITREAttackMapper()

    def generate_incident_report(self, incident: Dict[str, Any]) -> str:
        """Generates a complete markdown report for a correlated incident."""
        incident = self.mitre_mapper.enrich_incident_mitre(incident)
        
        inc_id = incident.get("incident_id", "INC-UNK")
        computer = incident.get("computer", "Unknown Host")
        user = incident.get("user", "Unknown User")
        severity = incident.get("severity", "HIGH")
        max_risk = incident.get("max_risk_score", 0.0)
        rules = incident.get("rules_triggered", [])
        tactics = incident.get("tactics", [])
        timeline = incident.get("timeline", [])
        mitre_details = incident.get("mitre_details", [])

        # Executive Summary Narrative
        exec_summary = (
            f"**Incident ID {inc_id}** triggered a **{severity}** alert (Unified Risk Score: {max_risk}/100) "
            f"on host **{computer}** under user account **{user}**. The incident correlates **{len(timeline)}** raw log telemetry events "
            f"spanning from `{incident.get('start_time')}` to `{incident.get('end_time')}` across attack tactics: "
            f"**{', '.join(tactics) if tactics else 'Execution'}**."
        )

        # Attack Timeline Narrative
        attack_narrative_lines = []
        for i, item in enumerate(timeline, start=1):
            ts = item.get("timestamp")
            cmd = item.get("command_line", item.get("image", ""))
            rule_str = f" [Rules: {item.get('rules')}]" if item.get('rules') else ""
            attack_narrative_lines.append(f"{i}. `{ts}` — Executed `{cmd}`{rule_str}")

        attack_narrative = "\n".join(attack_narrative_lines)

        # MITRE Breakdown
        mitre_lines = []
        for m in mitre_details:
            mitre_lines.append(
                f"- **[{m['tech_id']}] {m['name']}** (Tactic: *{m['tactic']}*)\n  "
                f"  *Description*: {m['description']}\n  "
                f"  *Playbook Recommendation*: {m['playbook']}"
            )
        mitre_text = "\n".join(mitre_lines) if mitre_lines else "- No explicit MITRE techniques tagged."

        report_md = f"""# SOC INCIDENT SUMMARY REPORT: {inc_id}

## 1. Executive Summary
{exec_summary}

## 2. Incident Overview
- **Incident ID**: {inc_id}
- **Severity Level**: `{severity}`
- **Unified Risk Score**: `{max_risk} / 100`
- **Target System (Computer)**: `{computer}`
- **Associated Account (User)**: `{user}`
- **Correlated Event Count**: `{len(timeline)} events`

## 3. Matched Sigma Detection Rules
{chr(10).join([f"- **{r}**" for r in rules]) if rules else "- Behavioral Anomaly Only"}

## 4. Chronological Attack Sequence
{attack_narrative}

## 5. MITRE ATT&CK Mapping & Response Playbooks
{mitre_text}

## 6. Recommended Containment Steps
1. **Network Isolation**: Immediately disconnect host `{computer}` from local network VLAN to prevent potential lateral movement.
2. **Credential Revocation**: Reset credentials for user `{user}` and terminate active Kerberos/NTLM sessions.
3. **Forensic Collection**: Preserve memory dump (`C:\\Windows\\Tasks\\`) and pull Sysmon / Windows Security Event logs for deep forensic timeline analysis.
4. **Threat Hunting**: Search SIEM logs across all domain controllers for secondary IOC occurrences.
"""
        return report_md
