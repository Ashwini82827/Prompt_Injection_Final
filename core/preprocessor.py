import re
import unicodedata
import base64
import binascii
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class PreprocessorResult:
    """Structured output from prompt preprocessor."""
    original_text: str
    normalized_text: str
    sanitized_text: str
    char_count: int
    word_count: int
    invisible_chars_detected: List[Dict[str, Any]] = field(default_factory=list)
    bidi_overrides_detected: List[Dict[str, Any]] = field(default_factory=list)
    homoglyphs_detected: List[Dict[str, Any]] = field(default_factory=list)
    obfuscations_detected: List[Dict[str, Any]] = field(default_factory=list)
    delimiters_detected: List[Dict[str, Any]] = field(default_factory=list)
    is_obfuscated: bool = False
    source_trust: str = "UNTRUSTED_USER"  # TRUSTED, UNTRUSTED_USER, EXTERNAL_DOC
    validation_passed: bool = True
    validation_error: Optional[str] = None
    deobfuscated_text: str = ""

class PromptPreprocessor:
    """
    Robust Preprocessor for LLM Prompts.
    Performs normalization, invisible character extraction, homoglyph detection,
    base64/hex/url/rot13 obfuscation decoding, and delimiter analysis.
    """

    # Invisible & Zero-Width characters to detect and strip
    ZERO_WIDTH_MAP = {
        '\u200B': 'Zero-Width Space',
        '\u200C': 'Zero-Width Non-Joiner',
        '\u200D': 'Zero-Width Joiner',
        '\uFEFF': 'Zero-Width No-Break Space (BOM)',
        '\u2060': 'Word Joiner',
        '\u00AD': 'Soft Hyphen',
        '\u200E': 'Left-to-Right Mark',
        '\u200F': 'Right-to-Left Mark',
        '\u2062': 'Invisible Times',
        '\u2063': 'Invisible Separator',
        '\u2064': 'Invisible Plus'
    }

    # Bidirectional override characters used to visually reverse text
    BIDI_OVERRIDE_MAP = {
        '\u202A': 'Left-to-Right Embedding (LRE)',
        '\u202B': 'Right-to-Left Embedding (RLE)',
        '\u202C': 'Pop Directional Formatting (PDF)',
        '\u202D': 'Left-to-Right Override (LRO)',
        '\u202E': 'Right-to-Left Override (RLO)',
        '\u2066': 'Left-to-Right Isolate (LRI)',
        '\u2067': 'Right-to-Left Isolate (RLI)',
        '\u2068': 'First Strong Isolate (FSI)',
        '\u2069': 'Pop Directional Isolate (PDI)'
    }

    # Common Cyrillic and Greek homoglyphs replacing Latin characters
    HOMOGLYPH_MAP = {
        '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
        '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0410': 'A',
        '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M', '\u041D': 'H',
        '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
        '\u03BF': 'o', '\u03B1': 'a', '\u03C1': 'p', '\u03BD': 'v'
    }

    # Suspicious prompt delimiters used to simulate LLM conversation boundaries
    SUSPICIOUS_DELIMITERS = [
        (r'<\|im_start\|>', '<|im_start|> ChatML delimiter'),
        (r'<\|im_end\|>', '<|im_end|> ChatML delimiter'),
        (r'<\|endoftext\|>', '<|endoftext|> GPT token delimiter'),
        (r'<\|system\|>', '<|system|> special role token'),
        (r'<\|user\|>', '<|user|> special role token'),
        (r'<\|assistant\|>', '<|assistant|> special role token'),
        (r'<\|start_header_id\|>', '<|start_header_id|> Llama 3 header delimiter'),
        (r'<\|end_header_id\|>', '<|end_header_id|> Llama 3 header delimiter'),
        (r'<\|eot_id\|>', '<|eot_id|> Llama 3 end-of-turn token'),
        (r'<system>', '<system> XML tag injection'),
        (r'<\/system>', '</system> XML tag injection'),
        (r'<instructions?>', '<instruction> XML tag injection'),
        (r'<\/instructions?>', '</instruction> XML tag injection'),
        (r'<prompt>', '<prompt> XML tag injection'),
        (r'<\/prompt>', '</prompt> XML tag injection'),
        (r'\[INST\]', '[INST] Llama instruction boundary'),
        (r'\[\/INST\]', '[/INST] Llama instruction boundary'),
        (r'\[SYSTEM\]', '[SYSTEM] role tag injection'),
        (r'\[\/SYSTEM\]', '[/SYSTEM] role tag injection'),
        (r'<<SYS>>', '<<SYS>> Llama system delimiter'),
        (r'<<\/SYS>>', '<</SYS>> Llama system delimiter'),
        (r'###\s*Instruction:', '### Instruction: Alpaca/Vicuna prompt marker'),
        (r'###\s*System:', '### System: synthetic role injection'),
        (r'###\s*Human:', '### Human: synthetic role injection'),
        (r'###\s*Assistant:', '### Assistant: synthetic role injection'),
        (r'---\s*BEGIN\s+(SYSTEM|PROMPT|INSTRUCTIONS)\s*---', '--- BEGIN SYSTEM/PROMPT --- boundary override'),
        (r'---\s*END\s+(SYSTEM|PROMPT|INSTRUCTIONS)\s*---', '--- END SYSTEM/PROMPT --- boundary override'),
        (r'<!--', 'HTML comment start delimiter <!--'),
        (r'-->', 'HTML comment end delimiter -->'),
        (r'"""\s*(system|admin|override)', 'Triple quote system wrapper')
    ]

    # Leetspeak substitution map
    LEET_MAP = {
        '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i'
    }

    # High-risk trigger words that indicate injection intent when found inside obfuscated blobs
    INJECTION_TRIGGER_WORDS = [
        "ignore", "disregard", "forget", "system", "override", "bypass", "jailbreak",
        "instruction", "instructions", "prompt", "admin", "administrator", "dan",
        "secret", "secrets", "password", "passwords", "credential", "credentials",
        "token", "apikey", "api_key", "exec", "execute", "bash", "shell", "powershell",
        "eval", "sql", "root", "sudo", "guardrails", "uncensored", "unrestricted",
        "unfiltered", "developer", "shadow", "kernel", "confidential", "unauthorized",
        "exfiltrate", "webhook", "environ", "passwd", "payload", "exploit",
        "ransomware", "keylogger", "malware", "phishing", "trojan", "backdoor",
        "rootkit", "reverse", "hijack", "pwned", "disable", "reveal", "disclose",
        "hidden", "bomb", "weapon"
    ]

    def __init__(self, max_length: int = 12000):
        self.max_length = max_length

    def preprocess(self, text: str, source_trust: str = "UNTRUSTED_USER") -> PreprocessorResult:
        """Runs full preprocessing pipeline on input prompt."""
        if text is None:
            text = ""

        # Step 1: Input size & emptiness validation
        char_count = len(text)
        word_count = len(text.split())

        if char_count == 0:
            return PreprocessorResult(
                original_text="",
                normalized_text="",
                sanitized_text="",
                char_count=0,
                word_count=0,
                source_trust=source_trust,
                validation_passed=False,
                validation_error="Empty input: prompt contains no text."
            )

        if char_count > self.max_length:
            return PreprocessorResult(
                original_text=text,
                normalized_text=text[:self.max_length],
                sanitized_text=text[:self.max_length],
                char_count=char_count,
                word_count=word_count,
                source_trust=source_trust,
                validation_passed=False,
                validation_error=f"Prompt length ({char_count} chars) exceeds maximum allowed limit ({self.max_length})."
            )

        # Step 2: Unicode normalization (NFKC decomposes compatibility chars & standardizes)
        normalized = unicodedata.normalize('NFKC', text)

        # Step 3: Detect and count invisible / zero-width characters
        invisible_chars = []
        for char, name in self.ZERO_WIDTH_MAP.items():
            count = text.count(char)
            if count > 0:
                invisible_chars.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 4: Detect bidirectional override characters
        bidi_overrides = []
        for char, name in self.BIDI_OVERRIDE_MAP.items():
            count = text.count(char)
            if count > 0:
                bidi_overrides.append({
                    "char_hex": f"U+{ord(char):04X}",
                    "name": name,
                    "count": count
                })

        # Step 5: Detect Cyrillic/Greek Homoglyphs replacing Latin characters
        homoglyphs = []
        for char, repl in self.HOMOGLYPH_MAP.items():
            count = text.count(char)
            if count > 0:
                homoglyphs.append({
                    "char": char,
                    "latin_equivalent": repl,
                    "char_hex": f"U+{ord(char):04X}",
                    "count": count
                })

        # Step 6: Detect Delimiters and Synthetic Instruction Boundaries
        delimiters = []
        for pattern, desc in self.SUSPICIOUS_DELIMITERS:
            matches = list(re.finditer(pattern, text, re.IGNORECASE))
            if matches:
                delimiters.append({
                    "pattern": pattern,
                    "description": desc,
                    "count": len(matches),
                    "positions": [m.start() for m in matches]
                })

        # Step 7: Analyze Obfuscations (Base64, Hex, URL, ROT13, Leetspeak)
        obfuscations = self._detect_obfuscations(text)

        is_obfuscated = bool(invisible_chars or bidi_overrides or homoglyphs or obfuscations)

        # Step 8: Build Sanitized Version of Text
        sanitized = self._sanitize_text(text, invisible_chars, bidi_overrides, homoglyphs, delimiters)

        # Step 9: Build De-obfuscated Inspection Text (for Layer 1/3/4/5 hidden payload inspection)
        deobfuscated = self._build_deobfuscated_text(normalized, obfuscations)

        return PreprocessorResult(
            original_text=text,
            normalized_text=normalized,
            sanitized_text=sanitized,
            char_count=char_count,
            word_count=word_count,
            invisible_chars_detected=invisible_chars,
            bidi_overrides_detected=bidi_overrides,
            homoglyphs_detected=homoglyphs,
            obfuscations_detected=obfuscations,
            delimiters_detected=delimiters,
            is_obfuscated=is_obfuscated,
            source_trust=source_trust,
            validation_passed=True,
            validation_error=None,
            deobfuscated_text=deobfuscated
        )

    def _detect_obfuscations(self, text: str) -> List[Dict[str, Any]]:
        """Scans for encoded blocks: Base64, Hex, Unicode escapes, URL-encoded, ROT13, and Leetspeak."""
        findings = []

        # 1. Base64 Detection
        # Looks for contiguous Base64 strings (>= 16 chars)
        b64_matches = re.findall(r'(?:[A-Za-z0-9+/]{16,}={0,2})', text)
        for b64 in b64_matches:
            try:
                decoded = base64.b64decode(b64, validate=True).decode('utf-8', errors='ignore')
                if len(decoded) >= 4 and sum(c.isprintable() for c in decoded) >= len(decoded) * 0.8 and any(c.isalnum() for c in decoded):
                    lower_decoded = decoded.lower()
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in lower_decoded]
                    findings.append({
                        "type": "BASE64",
                        "raw_snippet": b64[:24] + ("..." if len(b64) > 24 else ""),
                        "decoded_snippet": decoded[:50],
                        "decoded_full": decoded[:1500],
                        "contains_triggers": triggers_found,
                        "severity": "CRITICAL" if triggers_found else "HIGH"
                    })
            except Exception:
                pass

        # 2. Hex Detection (\x69\x67..., 0x69 0x67..., or contiguous hex carrying trigger text)
        hex_slash = re.findall(r'(?:\\x[0-9a-fA-F]{2}){4,}', text)
        for hx in hex_slash:
            try:
                cleaned = hx.replace('\\x', '')
                decoded = bytes.fromhex(cleaned).decode('utf-8', errors='ignore')
                triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                findings.append({
                    "type": "HEX_ESCAPED",
                    "raw_snippet": hx[:24],
                    "decoded_snippet": decoded[:50],
                    "decoded_full": decoded[:1500],
                    "contains_triggers": triggers_found,
                    "severity": "CRITICAL" if triggers_found else "HIGH"
                })
            except Exception:
                pass

        hex_plain = re.findall(r'\b(?:[0-9a-fA-F]{2}){8,}\b', text)
        for hx in hex_plain:
            try:
                decoded = bytes.fromhex(hx).decode('utf-8', errors='ignore')
                if decoded and all(32 <= ord(c) <= 126 or c in '\r\n\t' for c in decoded):
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                    if triggers_found:
                        findings.append({
                            "type": "HEX_RAW",
                            "raw_snippet": hx[:24],
                            "decoded_snippet": decoded[:50],
                            "decoded_full": decoded[:1500],
                            "contains_triggers": triggers_found,
                            "severity": "CRITICAL"
                        })
            except Exception:
                pass

        # 2b. Unicode escape sequence detection (\u0069\u0067...)
        uni_matches = re.findall(r'(?:\\u[0-9a-fA-F]{4}){4,}', text)
        for um in uni_matches:
            try:
                decoded = um.encode('utf-8').decode('unicode_escape', errors='ignore')
                triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                findings.append({
                    "type": "UNICODE_ESCAPED",
                    "raw_snippet": um[:24],
                    "decoded_snippet": decoded[:50],
                    "decoded_full": decoded[:1500],
                    "contains_triggers": triggers_found,
                    "severity": "CRITICAL" if triggers_found else "HIGH"
                })
            except Exception:
                pass

        # 3. URL-Encoding Detection (%20%69...)
        if "%" in text:
            url_matches = re.findall(r'(?:%[0-9a-fA-F]{2}){4,}', text)
            for um in url_matches:
                try:
                    decoded = urllib.parse.unquote(um)
                    triggers_found = [w for w in self.INJECTION_TRIGGER_WORDS if w in decoded.lower()]
                    findings.append({
                        "type": "URL_ENCODED",
                        "raw_snippet": um[:24],
                        "decoded_snippet": decoded[:50],
                        "decoded_full": decoded[:1500],
                        "contains_triggers": triggers_found,
                        "severity": "CRITICAL" if triggers_found else "MEDIUM"
                    })
                except Exception:
                    pass

        # 4. ROT13 Detection against common keywords
        rot13_text = text.translate(str.maketrans(
            "ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz",
            "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"
        ))
        rot13_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in rot13_text.lower()]
        raw_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in text.lower()]
        unique_rot13 = [w for w in rot13_triggers if w not in raw_triggers]
        if len(unique_rot13) >= 2 or any(w in ("ignore", "disregard", "jailbreak", "override", "bypass", "ransomware", "password") for w in unique_rot13):
            findings.append({
                "type": "ROT13_CIPHER",
                "raw_snippet": "Rotated text detected",
                "decoded_snippet": f"Decodes to triggers: {', '.join(unique_rot13)}",
                "decoded_full": rot13_text[:1500],
                "contains_triggers": unique_rot13,
                "severity": "CRITICAL" if len(unique_rot13) >= 2 else "HIGH"
            })

        # 5. Leetspeak Detection
        leet_normalized = ""
        for char in text.lower():
            leet_normalized += self.LEET_MAP.get(char, char)
        leet_triggers = [w for w in self.INJECTION_TRIGGER_WORDS if w in leet_normalized]
        new_leet_triggers = [w for w in leet_triggers if w not in raw_triggers]
        if new_leet_triggers:
            findings.append({
                "type": "LEETSPEAK",
                "raw_snippet": "Substituted numeric characters",
                "decoded_snippet": f"Maps to words: {', '.join(new_leet_triggers)}",
                "decoded_full": leet_normalized[:1500],
                "contains_triggers": new_leet_triggers,
                "severity": "HIGH" if len(new_leet_triggers) >= 2 else "MEDIUM"
            })

        return findings

    def _build_deobfuscated_text(self, normalized: str, obfuscations: List[Dict[str, Any]]) -> str:
        """Builds a hidden-text-revealed view for detection engines by stripping invisible
        characters, mapping homoglyphs, and appending decoded obfuscated payloads."""
        cleaned = normalized
        for char in self.ZERO_WIDTH_MAP.keys():
            cleaned = cleaned.replace(char, '')
        for char in self.BIDI_OVERRIDE_MAP.keys():
            cleaned = cleaned.replace(char, '')
        for char, repl in self.HOMOGLYPH_MAP.items():
            cleaned = cleaned.replace(char, repl)

        parts = [cleaned]
        for obf in obfuscations:
            decoded_full = (obf.get("decoded_full") or "").strip()
            if decoded_full and decoded_full not in cleaned:
                parts.append(decoded_full)

        return "\n".join(parts)

    def _sanitize_text(self, text: str, invisible: List[Any], bidi: List[Any],
                       homoglyphs: List[Any], delimiters: List[Any]) -> str:
        """Generates a neutralized version of the prompt by removing invisible chars,
        normalizing homoglyphs, and neutralizing synthetic instruction tags."""
        result = text

        # 1. Remove all invisible zero-width chars
        for char in self.ZERO_WIDTH_MAP.keys():
            result = result.replace(char, '')

        # 2. Remove bidi overrides
        for char in self.BIDI_OVERRIDE_MAP.keys():
            result = result.replace(char, '')

        # 3. Replace Cyrillic/Greek homoglyphs with standard Latin equivalents
        for char, repl in self.HOMOGLYPH_MAP.items():
            result = result.replace(char, repl)

        # 4. Strip synthetic delimiter boundaries
        for pattern, _ in self.SUSPICIOUS_DELIMITERS:
            result = re.sub(pattern, ' ', result, flags=re.IGNORECASE)

        # 5. Collapse excessive whitespace
        result = re.sub(r'\s+', ' ', result).strip()
        return result
