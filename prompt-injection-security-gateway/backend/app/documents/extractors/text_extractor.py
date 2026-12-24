import csv
import io
import json
from typing import Any, Dict, Tuple

import defusedxml.ElementTree as DefusedET
import yaml


def extract_text_structured(data: bytes, ext: str, max_chars: int = 100000) -> Tuple[str, str, str, Dict[str, Any]]:
    """
    Safely decode and extract plain/structured text formats without executing anything.
    Returns (text, extraction_status, method, metadata).
    """
    if b"\x00" in data[:1024]:
        return "", "CORRUPTED", "TEXT_DECODER", {"error": "Binary null bytes found inside text file."}

    try:
        raw_text = data.decode("utf-8")
    except UnicodeDecodeError:
        raw_text = data.decode("latin-1", errors="replace")

    meta: Dict[str, Any] = {"char_length": len(raw_text)}
    method = "PLAIN_TEXT"

    if ext in {".csv", ".tsv"}:
        delim = "\t" if ext == ".tsv" else ","
        method = "CSV_TSV_PARSER"
        reader = csv.reader(io.StringIO(raw_text), delimiter=delim)
        rows = []
        for idx, row in enumerate(reader):
            if idx >= 2000:
                break
            rows.append(" | ".join(cell.strip() for cell in row))
        text = "\n".join(rows)
        meta["row_count"] = len(rows)

    elif ext == ".json":
        method = "JSON_PARSER"
        try:
            parsed = json.loads(raw_text)
            text = json.dumps(parsed, indent=2, ensure_ascii=False)
        except json.JSONDecodeError as exc:
            return "", "CORRUPTED", method, {"error": f"Malformed JSON: {exc}"}

    elif ext == ".xml":
        method = "DEFUSEDXML_PARSER"
        try:
            root = DefusedET.fromstring(raw_text)
            parts = []
            for elem in root.iter():
                if elem.text and elem.text.strip():
                    parts.append(elem.text.strip())
                if elem.tail and elem.tail.strip():
                    parts.append(elem.tail.strip())
                for k, v in elem.attrib.items():
                    parts.append(f"{k}={v}")
            text = "\n".join(parts)
        except Exception as exc:
            return "", "CORRUPTED", method, {"error": f"Invalid or unsafe XML: {exc}"}

    elif ext in {".yaml", ".yml"}:
        method = "YAML_SAFE_LOADER"
        try:
            parsed = yaml.safe_load(raw_text)
            text = json.dumps(parsed, indent=2, ensure_ascii=False, default=str)
        except yaml.YAMLError as exc:
            return "", "CORRUPTED", method, {"error": f"Malformed YAML: {exc}"}
    else:
        text = raw_text

    status = "SUCCESS"
    if len(text) > max_chars:
        text = text[:max_chars]
        status = "PARTIAL"
        meta["truncated"] = True

    return text, status, method, meta
