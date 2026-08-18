import json
import xml.etree.ElementTree as ET
import pandas as pd
from pathlib import Path
from typing import Union, List, Dict, Any
from Evtx.Evtx import Evtx
from src.ingestion.normalizer import LogNormalizer

class EVTXParser:
    """
    Parser for Windows Event Logs (.evtx files) as well as Sysmon JSON and CSV logs.
    Converts raw binary/structured log files into normalized DataFrames.
    """

    def __init__(self):
        self.normalizer = LogNormalizer()

    def parse_evtx_file(self, file_path: Union[str, Path]) -> pd.DataFrame:
        """Parses a Windows EVTX binary log file using python-evtx."""
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"EVTX file not found: {file_path}")

        records = []
        try:
            with Evtx(str(file_path)) as log:
                for record in log.records():
                    try:
                        xml_content = record.xml()
                        parsed_dict = self._parse_xml_record(xml_content)
                        if parsed_dict:
                            records.append(parsed_dict)
                    except Exception:
                        continue
        except Exception as e:
            print(f"[!] Error parsing EVTX file {file_path}: {e}")

        df = pd.DataFrame(records)
        return self.normalizer.normalize_dataframe(df)

    def parse_json_log(self, file_path: Union[str, Path]) -> pd.DataFrame:
        """Parses Sysmon/Windows event logs formatted as JSON or JSON lines."""
        file_path = Path(file_path)
        records = []
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    records.append(data)
                except json.JSONDecodeError:
                    continue

        df = pd.DataFrame(records)
        return self.normalizer.normalize_dataframe(df)

    def parse_csv_log(self, file_path: Union[str, Path]) -> pd.DataFrame:
        """Parses Sysmon/Windows event logs exported in CSV format."""
        df = pd.read_csv(file_path)
        return self.normalizer.normalize_dataframe(df)

    def _parse_xml_record(self, xml_str: str) -> Dict[str, Any]:
        """Parses XML string extracted from EVTX record into flat dictionary."""
        try:
            # Remove XML namespace prefixes for easier parsing
            clean_xml = xml_str
            if 'xmlns="' in clean_xml:
                clean_xml = ET.canonicalize(clean_xml)
            
            root = ET.fromstring(clean_xml)
            record_dict = {}

            # Extract System metadata
            system = root.find(".//System") or root.find("System")
            if system is not None:
                for elem in system:
                    tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                    if tag == "EventID":
                        record_dict["event_id"] = elem.text
                    elif tag == "TimeCreated":
                        record_dict["timestamp"] = elem.attrib.get("SystemTime", "")
                    elif tag == "Computer":
                        record_dict["computer"] = elem.text
                    elif tag == "Execution":
                        record_dict["process_id"] = elem.attrib.get("ProcessID", 0)

            # Extract EventData Data key-values (Sysmon EventData)
            event_data = root.find(".//EventData") or root.find("EventData")
            if event_data is not None:
                for data in event_data.findall("Data"):
                    name = data.attrib.get("Name", "")
                    value = data.text or ""
                    if name:
                        record_dict[name.lower()] = value

            return record_dict
        except Exception:
            return {}
