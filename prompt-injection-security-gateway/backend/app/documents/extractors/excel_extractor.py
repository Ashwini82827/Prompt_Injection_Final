import io
from typing import Any, Dict, Tuple
import openpyxl


def extract_xlsx(data: bytes, max_chars: int = 100000, max_sheets: int = 20) -> Tuple[str, str, str, Dict[str, Any]]:
    """Extracts sheet names, cell values, and formulas passively as text (never executed)."""
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False, read_only=True)
        sheet_names = wb.sheetnames
        parts = []
        for s_idx, name in enumerate(sheet_names):
            if s_idx >= max_sheets:
                break
            ws = wb[name]
            parts.append(f"=== Sheet: {name} ===")
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                row_count += 1
                if row_count > 1000:
                    break
                vals = [str(v).strip() for v in row if v is not None and str(v).strip()]
                if vals:
                    parts.append(" | ".join(vals))
        wb.close()
        combined = "\n".join(parts)
        status = "SUCCESS"
        meta: Dict[str, Any] = {"sheet_count": len(sheet_names), "sheets": sheet_names[:max_sheets]}
        if len(sheet_names) > max_sheets or len(combined) > max_chars:
            combined = combined[:max_chars]
            status = "PARTIAL"
            meta["truncated"] = True
        return combined, status, "OPENPYXL_PASSIVE", meta
    except Exception as exc:
        return "", "CORRUPTED", "OPENPYXL_PASSIVE", {"error": f"Failed to parse XLSX: {exc}"}
