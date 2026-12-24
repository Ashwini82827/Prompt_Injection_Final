import shutil
import subprocess
import tempfile
import os
from typing import Any, Dict, Tuple


def convert_legacy_office(data: bytes, ext: str, lib_path: str = "soffice", enabled: bool = False) -> Tuple[bytes | None, str, str, Dict[str, Any]]:
    """
    Optional isolated LibreOffice converter for legacy .doc / .ppt / .xls.
    Clearly reports unavailable status if disabled or LibreOffice is not installed.
    """
    if not enabled:
        return None, "UNSUPPORTED", "LIBREOFFICE_DISABLED", {
            "note": f"Legacy format '{ext}' requires LIBREOFFICE_CONVERSION_ENABLED=true and LibreOffice installed."
        }
    binary = shutil.which(lib_path)
    if not binary:
        return None, "UNSUPPORTED", "LIBREOFFICE_UNAVAILABLE", {
            "note": f"LibreOffice binary ('{lib_path}') not found on this machine; legacy '{ext}' cannot be converted."
        }

    target_map = {".doc": "docx", ".ppt": "pptx", ".xls": "xlsx"}
    target_ext = target_map.get(ext)
    if not target_ext:
        return None, "UNSUPPORTED", "LIBREOFFICE_UNSUPPORTED", {}

    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, f"input{ext}")
        with open(src, "wb") as f:
            f.write(data)
        try:
            subprocess.run(
                [binary, "--headless", "--norestore", "--convert-to", target_ext, "--outdir", tmp, src],
                check=True,
                timeout=30,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            out_path = os.path.join(tmp, f"input.{target_ext}")
            if not os.path.isfile(out_path):
                return None, "EXTRACTION_FAILED", "LIBREOFFICE_CONVERT", {"error": "Converted file missing."}
            with open(out_path, "rb") as f:
                return f.read(), "CONVERTED", f"LIBREOFFICE_TO_{target_ext.upper()}", {}
        except Exception as exc:
            return None, "EXTRACTION_FAILED", "LIBREOFFICE_CONVERT", {"error": str(exc)}
