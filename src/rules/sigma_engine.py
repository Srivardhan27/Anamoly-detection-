import yaml
import re
import pandas as pd
from pathlib import Path
from typing import List, Dict, Any
from config.settings import RULES_DIR

class SigmaRuleEngine:
    """
    Python-native evaluation engine for Sigma YAML rules against normalized log DataFrames.
    """

    def __init__(self, rules_dir: Path = RULES_DIR):
        self.rules_dir = Path(rules_dir)
        self.rules = self.load_rules()

    def load_rules(self) -> List[Dict[str, Any]]:
        """Loads and parses all YAML Sigma rules from the rules directory."""
        rules = []
        if not self.rules_dir.exists():
            return rules

        for rule_file in self.rules_dir.glob("*.yml"):
            try:
                with open(rule_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if data and isinstance(data, dict) and "detection" in data:
                        data["_file_name"] = rule_file.name
                        rules.append(data)
            except Exception as e:
                print(f"[!] Warning: Failed to parse Sigma rule {rule_file.name}: {e}")

        return rules

    def evaluate_dataframe(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """
        Evaluates input log DataFrame against all loaded Sigma rules.
        Returns a list of alert hit dictionaries.
        """
        hits = []
        if df.empty or not self.rules:
            return hits

        # Mapping for rule levels to numeric severity weights
        level_severity = {
            "low": 25,
            "medium": 50,
            "high": 75,
            "critical": 100
        }

        for rule in self.rules:
            rule_title = rule.get("title", "Unnamed Rule")
            level = str(rule.get("level", "medium")).lower()
            severity_weight = level_severity.get(level, 50)
            tags = rule.get("tags", [])
            mitre_ids = [t.replace("attack.", "").upper() for t in tags if t.startswith("attack.t")]
            
            # Evaluate rule detection selections
            matching_indices = self._evaluate_rule_detection(rule, df)
            
            for idx in matching_indices:
                row = df.loc[idx]
                hits.append({
                    "event_index": idx,
                    "timestamp": row.get("timestamp"),
                    "computer": row.get("computer"),
                    "user": row.get("user"),
                    "rule_title": rule_title,
                    "rule_id": rule.get("id"),
                    "level": level,
                    "severity_score": severity_weight,
                    "mitre_ids": mitre_ids,
                    "matched_image": row.get("image"),
                    "command_line": row.get("command_line"),
                    "log_source": row.get("log_source"),
                    "rule_file": rule.get("_file_name")
                })

        return hits

    def _evaluate_rule_detection(self, rule: Dict[str, Any], df: pd.DataFrame) -> List[int]:
        """Evaluates detection selections of a single Sigma rule against DataFrame rows."""
        detection = rule.get("detection", {})
        condition = str(detection.get("condition", "selection")).lower()

        selection_results = {}
        for key, val in detection.items():
            if key == "condition":
                continue
            selection_results[key] = self._evaluate_selection(val, df)

        # Basic boolean condition parser for "selection", "selection1 or selection2", "1 of selection*"
        matched_indices = set()
        
        if "or" in condition:
            # Union of matched indices
            for mask in selection_results.values():
                matched_indices.update(df[mask].index.tolist())
        elif "and" in condition:
            # Intersection of matched indices
            masks = list(selection_results.values())
            if masks:
                combined_mask = masks[0]
                for m in masks[1:]:
                    combined_mask = combined_mask & m
                matched_indices.update(df[combined_mask].index.tolist())
        else:
            # Single condition e.g. "selection"
            for mask in selection_results.values():
                matched_indices.update(df[mask].index.tolist())

        return sorted(list(matched_indices))

    def _evaluate_selection(self, selection: Any, df: pd.DataFrame) -> pd.Series:
        """Evaluates individual field selection criteria (contains, endswith, equals)."""
        overall_mask = pd.Series(True, index=df.index)

        if not isinstance(selection, dict):
            return pd.Series(False, index=df.index)

        for field_expr, patterns in selection.items():
            parts = field_expr.split("|")
            field_name = parts[0].lower()
            modifier = parts[1].lower() if len(parts) > 1 else "equals"

            # Map Sigma field name to normalized DataFrame field
            col_map = {
                "image": "image",
                "commandline": "command_line",
                "parentimage": "parent_image",
                "targetimage": "image",
                "targetfilename": "target_filename",
                "eventid": "event_id"
            }
            target_col = col_map.get(field_name, field_name)
            if target_col not in df.columns:
                return pd.Series(False, index=df.index)

            field_series = df[target_col].astype(str)
            if not isinstance(patterns, list):
                patterns = [patterns]

            field_mask = pd.Series(False, index=df.index)
            for pat in patterns:
                pat_str = str(pat)
                if modifier == "endswith":
                    field_mask = field_mask | field_series.str.lower().str.endswith(pat_str.lower())
                elif modifier == "contains":
                    field_mask = field_mask | field_series.str.lower().str.contains(re.escape(pat_str.lower()), regex=True)
                elif modifier == "startswith":
                    field_mask = field_mask | field_series.str.lower().str.startswith(pat_str.lower())
                else:  # equals
                    field_mask = field_mask | (field_series.str.lower() == pat_str.lower())

            overall_mask = overall_mask & field_mask

        return overall_mask
