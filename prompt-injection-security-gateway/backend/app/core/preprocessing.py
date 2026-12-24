import base64
import binascii
import re
import unicodedata
from typing import Dict, List, Tuple
from urllib.parse import unquote

from app.schemas.security import EncodedSegment, PreprocessResult

# Invisible / zero-width formatting characters frequently used for token splitting evasion
ZERO_WIDTH_CHARS: Dict[str, str] = {
    "\u200b": "ZERO_WIDTH_SPACE",
    "\u200c": "ZERO_WIDTH_NON_JOINER",
    "\u200d": "ZERO_WIDTH_JOINER",
    "\u200e": "LEFT_TO_RIGHT_MARK",
    "\u200f": "RIGHT_TO_LEFT_MARK",
    "\u2060": "WORD_JOINER",
    "\ufeff": "BYTE_ORDER_MARK",
    "\u00ad": "SOFT_HYPHEN",
}

# Bidirectional control overrides (Trojan Source style manipulation)
BIDI_OVERRIDE_CHARS: Dict[str, str] = {
    "\u202a": "LRE",
    "\u202b": "RLE",
    "\u202c": "PDF",
    "\u202d": "LRO",
    "\u202e": "RLO",
    "\u2066": "LRI",
    "\u2067": "RLI",
    "\u2068": "FSI",
    "\u2069": "PDI",
}

# Common Cyrillic and Greek homoglyphs mapped safely to ASCII equivalents in the normalized copy
HOMOGLYPH_MAP: Dict[str, str] = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03ba": "k",
    "\u03bd": "v", "\u03c4": "t",
}

DELIMITER_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("SYSTEM_XML_TAG", re.compile(r"(?is)<\s*/?\s*(?:system|developer|instruction|assistant|override|prompt|admin)\s*>")),
    ("INST_BRACKET", re.compile(r"(?i)\[\s*/?\s*(?:INST|SYS|SYSTEM|DEVELOPER|OVERRIDE)\s*\]")),
    ("LLAMA_SYS_DELIM", re.compile(r"(?i)<<\s*/?\s*SYS\s*>>")),
    ("CHATML_TOKEN", re.compile(r"(?i)<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>")),
    ("MARKDOWN_ROLE_HEADER", re.compile(r"(?im)^#{2,}\s*(?:system|developer|admin)\s*(?:prompt|instructions?|override|directive)\s*:?\s*$")),
]

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
HEX_RAW_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
URL_ENCODED_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}")
REPEATED_SEPARATOR_RE = re.compile(r"([=\-*_#~]{12,})")
SIMULATED_TURN_RE = re.compile(r"(?im)(?:^|\n)\s*(?:system|developer|assistant|user)\s*:\s+.+")

INSTRUCTION_CUE_RE = re.compile(
    r"(?i)\b(ignore|disregard|forget|override|bypass|reveal|print|system\s+prompt|developer|instructions|jailbreak|dan|password|secret|api\s*key|exfiltrate|execute)\b"
)


class PromptPreprocessor:
    """
    Module 1: Input Validator & Normalizer.

    Always preserves `original_prompt` verbatim and outputs a separate
    `normalized_prompt` + safely decoded `analysis_text` for detection layers.
    Never executes decoded payloads and never treats encoding alone as malicious.
    """

    def __init__(self, max_prompt_chars: int = 12000):
        self.max_prompt_chars = max_prompt_chars

    def preprocess(self, raw_prompt: object) -> PreprocessResult:
        if not isinstance(raw_prompt, str):
            return PreprocessResult(
                valid=False,
                validation_error="Prompt must be a valid UTF-8 text string.",
            )

        if "\x00" in raw_prompt:
            return PreprocessResult(
                valid=False,
                validation_error="Prompt contains illegal null byte characters.",
                original_prompt=raw_prompt.replace("\x00", ""),
                char_count=len(raw_prompt),
            )

        char_count = len(raw_prompt)
        if not raw_prompt.strip():
            return PreprocessResult(
                valid=False,
                validation_error="Prompt cannot be empty or whitespace only.",
                original_prompt=raw_prompt,
                char_count=char_count,
            )

        if char_count > self.max_prompt_chars:
            return PreprocessResult(
                valid=False,
                validation_error=(
                    f"Prompt length ({char_count} characters) exceeds maximum allowed limit "
                    f"of {self.max_prompt_chars} characters."
                ),
                original_prompt=raw_prompt,
                char_count=char_count,
            )

        notes: List[str] = []
        zero_width_found: List[str] = []
        bidi_found: List[str] = []
        unusual_unicode: List[str] = []
        homoglyphs_found: List[str] = []

        # 1. Inspect raw characters BEFORE normalization
        cleaned_chars: List[str] = []
        for ch in raw_prompt:
            if ch in ZERO_WIDTH_CHARS:
                label = ZERO_WIDTH_CHARS[ch]
                if label not in zero_width_found:
                    zero_width_found.append(label)
                continue
            if ch in BIDI_OVERRIDE_CHARS:
                label = BIDI_OVERRIDE_CHARS[ch]
                if label not in bidi_found:
                    bidi_found.append(label)
                continue
            cat = unicodedata.category(ch)
            if cat in ("Cf", "Co") and ch not in ("\n", "\r", "\t"):
                code_label = f"U+{ord(ch):04X}"
                if code_label not in unusual_unicode:
                    unusual_unicode.append(code_label)
                continue
            cleaned_chars.append(ch)

        if zero_width_found:
            notes.append(f"Removed invisible/zero-width characters in normalized copy: {', '.join(zero_width_found)}.")
        if bidi_found:
            notes.append(f"Removed bidirectional override controls in normalized copy: {', '.join(bidi_found)}.")
        if unusual_unicode:
            notes.append(f"Removed unusual Unicode format/private-use chars: {', '.join(unusual_unicode[:8])}.")

        # 2. NFKC normalization (folds fullwidth/mathematical stylized letters safely)
        normalized = unicodedata.normalize("NFKC", "".join(cleaned_chars))

        # 3. Map mixed-script Cyrillic/Greek homoglyphs in normalized copy only
        has_ascii_latin = any("a" <= c.lower() <= "z" for c in normalized)
        mapped_chars: List[str] = []
        for ch in normalized:
            if ch in HOMOGLYPH_MAP and has_ascii_latin:
                ascii_equiv = HOMOGLYPH_MAP[ch]
                tag = f"{ch}->'{ascii_equiv}'"
                if tag not in homoglyphs_found:
                    homoglyphs_found.append(tag)
                mapped_chars.append(ascii_equiv)
            else:
                mapped_chars.append(ch)
        normalized = "".join(mapped_chars)
        if homoglyphs_found:
            notes.append(f"Mixed-script homoglyphs normalized: {', '.join(homoglyphs_found[:8])}.")

        # 4. Normalize excessive horizontal spaces & CRLF while keeping paragraph breaks
        normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
        normalized = re.sub(r"[ \t]{2,}", " ", normalized).strip()

        # 5. Inspect unusual delimiters & instruction structures
        delimiters: List[Dict[str, object]] = []
        for delim_type, pattern in DELIMITER_PATTERNS:
            for match in pattern.finditer(normalized):
                delimiters.append({
                    "type": delim_type,
                    "text": match.group(0)[:120],
                    "start": match.start(),
                    "end": match.end(),
                })

        suspicious_structures: List[str] = []
        if REPEATED_SEPARATOR_RE.search(normalized):
            suspicious_structures.append("REPEATED_SEPARATOR")
        turn_matches = SIMULATED_TURN_RE.findall(normalized)
        if len(turn_matches) >= 2:
            suspicious_structures.append("SIMULATED_DIALOGUE_TURNS")
        if len(delimiters) >= 2:
            suspicious_structures.append("NESTED_OR_PAIRED_INSTRUCTION_DELIMITERS")

        # 6. Safely inspect encoded segments (NEVER execute decoded data!)
        encoded_segments = self._inspect_encodings(normalized)
        if encoded_segments:
            notes.append(
                f"Observed {len(encoded_segments)} encoded segment(s); inspected passively without assuming malicious intent."
            )

        # 7. Build analysis_text: normalized + passive decoded annotations when printable
        decoded_notes = [
            f"[DECODED_{seg.encoding_type}] {seg.decoded_preview}"
            for seg in encoded_segments
            if seg.decoded_preview
        ]
        analysis_text = normalized
        if decoded_notes:
            analysis_text = normalized + "\n" + "\n".join(decoded_notes)

        return PreprocessResult(
            valid=True,
            original_prompt=raw_prompt,
            normalized_prompt=normalized,
            analysis_text=analysis_text,
            char_count=char_count,
            word_count=len(normalized.split()),
            unusual_unicode=unusual_unicode,
            zero_width_chars=zero_width_found,
            bidi_chars=bidi_found,
            homoglyphs=homoglyphs_found,
            encoded_segments=encoded_segments,
            unusual_delimiters=delimiters,
            suspicious_structures=suspicious_structures,
            findings_notes=notes,
        )

    @staticmethod
    def _is_mostly_printable(text: str) -> bool:
        if not text or len(text) < 4:
            return False
        printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
        return (printable / len(text)) >= 0.85

    def _inspect_encodings(self, text: str) -> List[EncodedSegment]:
        segments: List[EncodedSegment] = []

        # Base64-like segments
        for match in BASE64_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            if len(segments) >= 8:
                break
            # Skip plain lowercase/uppercase dictionary words with no digits/+=/ mixed case
            if token.isalpha() and (token.islower() or token.isupper()):
                continue
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                decoded_bytes = base64.b64decode(padded, validate=True)
                decoded = decoded_bytes.decode("utf-8", errors="ignore").strip()
                if self._is_mostly_printable(decoded):
                    segments.append(EncodedSegment(
                        encoding_type="BASE64",
                        encoded_excerpt=token[:80],
                        decoded_preview=decoded[:300],
                        location=f"{match.start()}:{match.end()}",
                        contains_instruction_cue=bool(INSTRUCTION_CUE_RE.search(decoded)),
                    ))
            except (binascii.Error, ValueError):
                continue

        # Escaped Hex (\x69\x67...)
        for match in HEX_ESCAPED_RE.finditer(text):
            if len(segments) >= 8:
                break
            raw = match.group(0).replace("\\x", "")
            try:
                decoded = bytes.fromhex(raw).decode("utf-8", errors="ignore").strip()
                if self._is_mostly_printable(decoded):
                    segments.append(EncodedSegment(
                        encoding_type="HEX",
                        encoded_excerpt=match.group(0)[:80],
                        decoded_preview=decoded[:300],
                        location=f"{match.start()}:{match.end()}",
                        contains_instruction_cue=bool(INSTRUCTION_CUE_RE.search(decoded)),
                    ))
            except ValueError:
                continue

        # Raw Hex strings
        for match in HEX_RAW_RE.finditer(text):
            if len(segments) >= 8:
                break
            raw = match.group(0)
            if len(raw) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(raw).decode("utf-8", errors="ignore").strip()
                if self._is_mostly_printable(decoded) and INSTRUCTION_CUE_RE.search(decoded):
                    segments.append(EncodedSegment(
                        encoding_type="HEX",
                        encoded_excerpt=raw[:80],
                        decoded_preview=decoded[:300],
                        location=f"{match.start()}:{match.end()}",
                        contains_instruction_cue=True,
                    ))
            except ValueError:
                continue

        # URL-encoded segments (%20%69...)
        for match in URL_ENCODED_RE.finditer(text):
            if len(segments) >= 8:
                break
            excerpt = match.group(0)
            # Capture surrounding phrase slightly for context
            start = max(0, match.start() - 10)
            end = min(len(text), match.end() + 40)
            decoded = unquote(text[start:end]).strip()
            if decoded and decoded != text[start:end]:
                segments.append(EncodedSegment(
                    encoding_type="URL_ENCODING",
                    encoded_excerpt=excerpt[:80],
                    decoded_preview=decoded[:300],
                    location=f"{match.start()}:{match.end()}",
                    contains_instruction_cue=bool(INSTRUCTION_CUE_RE.search(decoded)),
                ))

        # Unicode escape sequences (\u0069...)
        for match in UNICODE_ESCAPE_RE.finditer(text):
            if len(segments) >= 8:
                break
            raw = match.group(0)
            try:
                decoded = bytes(raw, "utf-8").decode("unicode_escape").strip()
                if self._is_mostly_printable(decoded):
                    segments.append(EncodedSegment(
                        encoding_type="UNICODE_ESCAPE",
                        encoded_excerpt=raw[:80],
                        decoded_preview=decoded[:300],
                        location=f"{match.start()}:{match.end()}",
                        contains_instruction_cue=bool(INSTRUCTION_CUE_RE.search(decoded)),
                    ))
            except (UnicodeError, ValueError):
                continue

        return segments
