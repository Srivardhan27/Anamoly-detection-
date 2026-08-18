import sqlite3
import pandas as pd
import numpy as np
from datetime import datetime
from pathlib import Path
from config.settings import DB_PATH, SCHEMA_COLUMNS

class LogNormalizer:
    """
    Normalizes heterogeneous Windows Event Logs, Sysmon EVTX/JSON/CSV entries into a standard,
    queryable schema for downstream Sigma detection rules and ML feature extractors.
    """

    @staticmethod
    def normalize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
        """
        Ensures all expected schema columns are present, properly named, typed, and sanitized.
        """
        if df.empty:
            return pd.DataFrame(columns=SCHEMA_COLUMNS)

        # Standardize column names (lowercase, stripped)
        df.columns = [str(c).lower().strip() for c in df.columns]

        # Field mapping dictionary for common Sysmon/Windows EVTX log key variations
        mapping = {
            "utc_time": "timestamp",
            "timecreated": "timestamp",
            "date": "timestamp",
            "eventid": "event_id",
            "event_code": "event_id",
            "host": "computer",
            "hostname": "computer",
            "computername": "computer",
            "username": "user",
            "user_name": "user",
            "targetuser": "user",
            "image_path": "image",
            "process_name": "image",
            "cmdline": "command_line",
            "commandline": "command_line",
            "parentimage": "parent_image",
            "parentcommandline": "parent_command_line",
            "processid": "process_id",
            "parentprocessid": "parent_process_id",
            "targetfilename": "target_filename",
            "sourceip": "source_ip",
            "src_ip": "source_ip",
            "destinationip": "destination_ip",
            "dest_ip": "destination_ip",
            "destinationport": "destination_port",
            "dest_port": "destination_port",
            "logontype": "logon_type",
            "hashes_sha256": "hashes",
            "logsource": "log_source"
        }

        df = df.rename(columns=mapping)

        # Ensure all standard columns exist
        for col in SCHEMA_COLUMNS:
            if col not in df.columns:
                df[col] = None

        # Clean timestamps to string ISO format
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce").dt.strftime('%Y-%m-%d %H:%M:%S')
        df["timestamp"] = df["timestamp"].fillna(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))

        # Ensure string types for text fields to prevent pandas dtype conversion issues
        string_cols = ["computer", "user", "image", "command_line", "parent_image", 
                       "parent_command_line", "target_filename", "source_ip", "destination_ip", "hashes", "log_source"]
        for sc in string_cols:
            df[sc] = df[sc].fillna("").astype(str)

        # Convert numeric fields
        df["event_id"] = pd.to_numeric(df["event_id"], errors="coerce").fillna(0).astype(int)
        df["process_id"] = pd.to_numeric(df["process_id"], errors="coerce").fillna(0).astype(int)
        df["parent_process_id"] = pd.to_numeric(df["parent_process_id"], errors="coerce").fillna(0).astype(int)
        df["destination_port"] = pd.to_numeric(df["destination_port"], errors="coerce").fillna(0).astype(int)

        # Retain only standard columns in fixed order
        df = df[SCHEMA_COLUMNS]
        return df

    @staticmethod
    def save_to_sqlite(df: pd.DataFrame, db_path: Path = DB_PATH, table_name: str = "siem_events") -> None:
        """Stores normalized dataframe into SQLite database for SIEM querying."""
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(db_path) as conn:
            df.to_sql(table_name, conn, if_exists="replace", index=False)
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_timestamp ON {table_name} (timestamp);")
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_event_id ON {table_name} (event_id);")
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_computer ON {table_name} (computer);")
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_user ON {table_name} (user);")

    @staticmethod
    def load_from_sqlite(db_path: Path = DB_PATH, table_name: str = "siem_events") -> pd.DataFrame:
        """Loads normalized DataFrame from SQLite database."""
        if not db_path.exists():
            return pd.DataFrame(columns=SCHEMA_COLUMNS)
        with sqlite3.connect(db_path) as conn:
            return pd.read_sql_query(f"SELECT * FROM {table_name}", conn)
