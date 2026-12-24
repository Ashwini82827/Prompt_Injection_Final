def classify_extension(ext: str) -> str:
    ext = (ext or "").lower()
    if ext in {".txt", ".md", ".rst", ".log", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml"}:
        return "TEXT_STRUCTURED"
    if ext in {".html", ".htm"}:
        return "HTML"
    if ext == ".pdf":
        return "PDF"
    if ext == ".docx":
        return "WORD"
    if ext == ".pptx":
        return "POWERPOINT"
    if ext == ".xlsx":
        return "EXCEL"
    if ext in {".odt", ".ods", ".odp"}:
        return "OPENDOCUMENT"
    if ext == ".rtf":
        return "RTF"
    if ext in {".eml", ".msg"}:
        return "EMAIL"
    if ext in {".png", ".jpg", ".jpeg", ".tiff", ".bmp"}:
        return "IMAGE_OCR"
    if ext in {".doc", ".ppt", ".xls"}:
        return "LEGACY_OFFICE"
    return "UNSUPPORTED"
