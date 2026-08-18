import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple
from config.settings import CORRELATION_CONFIG

class IncidentClusterer:
    """
    Correlates raw alerts and high-risk events into grouped Incidents
    within sliding time windows, dramatically reducing SOC alert fatigue.
    """

    def __init__(self, time_window_minutes: int = CORRELATION_CONFIG["time_window_minutes"]):
        self.time_window = timedelta(minutes=time_window_minutes)

    def cluster_incidents(self, df_risk: pd.DataFrame) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Clusters raw alerts into correlated SOC Incidents.
        Returns (list_of_incidents, alert_reduction_metrics).
        """
        if df_risk.empty:
            return [], {"raw_alerts": 0, "incidents": 0, "reduction_pct": 0.0}

        # Filter alerts that triggered Sigma rules OR have unified risk score >= 30
        alert_mask = (df_risk["sigma_score"] > 0) | (df_risk["unified_risk_score"] >= 30)
        raw_alerts_df = df_risk[alert_mask].copy()

        total_raw_alerts = len(raw_alerts_df)
        if total_raw_alerts == 0:
            return [], {"raw_alerts": 0, "incidents": 0, "reduction_pct": 0.0}

        # Ensure datetime sorting
        raw_alerts_df["dt"] = pd.to_datetime(raw_alerts_df["timestamp"])
        raw_alerts_df = raw_alerts_df.sort_values(by="dt")

        incidents = []
        incident_id_counter = 1001

        # Group by host (computer) and user
        grouped = raw_alerts_df.groupby(["computer"])

        for host, group in grouped:
            current_cluster = []
            cluster_start = None

            for idx, row in group.iterrows():
                row_dt = row["dt"]

                if not current_cluster:
                    current_cluster.append(row)
                    cluster_start = row_dt
                else:
                    # Check if event falls within sliding time window from last event in cluster
                    if (row_dt - current_cluster[-1]["dt"]) <= self.time_window:
                        current_cluster.append(row)
                    else:
                        # Finalize current cluster into incident
                        incidents.append(self._build_incident_dict(f"INC-{incident_id_counter}", current_cluster))
                        incident_id_counter += 1
                        current_cluster = [row]
                        cluster_start = row_dt

            if current_cluster:
                incidents.append(self._build_incident_dict(f"INC-{incident_id_counter}", current_cluster))
                incident_id_counter += 1

        total_incidents = len(incidents)
        reduction_pct = round((1.0 - (total_incidents / float(total_raw_alerts))) * 100.0, 2) if total_raw_alerts > 0 else 0.0

        metrics = {
            "total_raw_events": len(df_risk),
            "raw_alerts": total_raw_alerts,
            "incidents": total_incidents,
            "reduction_pct": reduction_pct
        }

        return incidents, metrics

    def _build_incident_dict(self, incident_id: str, cluster_events: List[pd.Series]) -> Dict[str, Any]:
        """Constructs an Incident object from a list of correlated event series."""
        cluster_df = pd.DataFrame(cluster_events)
        
        host = cluster_df["computer"].iloc[0]
        user_list = [u for u in cluster_df["user"].unique() if u]
        primary_user = user_list[0] if user_list else "SYSTEM"
        
        start_time = cluster_df["timestamp"].min()
        end_time = cluster_df["timestamp"].max()
        
        max_risk = float(cluster_df["unified_risk_score"].max())
        
        # Aggregate matched rules and MITRE techniques
        all_rules = set()
        for r_str in cluster_df["matched_sigma_rules"]:
            if r_str:
                for r in r_str.split(", "):
                    all_rules.add(r)

        all_mitre = set()
        for m_str in cluster_df["mitre_techniques"]:
            if m_str:
                for m in m_str.split(", "):
                    if m:
                        all_mitre.add(m)

        # Assign Incident Severity
        if max_risk >= 70:
            severity = "CRITICAL"
        elif max_risk >= 45:
            severity = "HIGH"
        elif max_risk >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Construct attack chain timeline summary
        timeline = []
        for _, row in cluster_df.iterrows():
            timeline.append({
                "timestamp": row["timestamp"],
                "image": row["image"],
                "command_line": row["command_line"],
                "rules": row["matched_sigma_rules"],
                "mitre": row["mitre_techniques"],
                "risk_score": row["unified_risk_score"]
            })

        return {
            "incident_id": incident_id,
            "computer": host,
            "user": primary_user,
            "start_time": start_time,
            "end_time": end_time,
            "alert_count": len(cluster_df),
            "max_risk_score": max_risk,
            "severity": severity,
            "rules_triggered": sorted(list(all_rules)),
            "mitre_techniques": sorted(list(all_mitre)),
            "timeline": timeline,
            "events_df": cluster_df
        }
