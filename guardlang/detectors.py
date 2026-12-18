"""
GuardLang built-in detectors.

Plain Python with no imports beyond `re`, so the compiler can copy this
file straight into compiled policies (no runtime dependency on GuardLang).
"""

import re

# ---------- Unicode folding ----------

INVISIBLE = sorted([
    0x00AD, 0x034F, 0x180E,
    *range(0x200B, 0x2010),
    *range(0x202A, 0x202F),
    *range(0x2060, 0x2065),
    *range(0x2066, 0x206A),
    0xFEFF,
])
SPACES = sorted([
    0x00A0, 0x1680,
    *range(0x2000, 0x200B),
    0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
])
_INVISIBLE_SET = frozenset(INVISIBLE)
_SPACES_SET = frozenset(SPACES)

DIGIT_ZEROS = [
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66,
    0x0BE6, 0x0C66, 0x0CE6, 0x0D66, 0x0E50, 0x0ED0, 0x0F20, 0x1040,
]

CONFUSABLES = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u04bb": "h", "\u04cf": "l", "\u051b": "q", "\u051d": "w",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0423": "Y", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    # Greek
    "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03b1": "a", "\u03b9": "i",
    "\u03ba": "k", "\u03c5": "u", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Latin
    "\u0131": "i", "\u0261": "g",
}


def _fold_char(ch):
    """Map one character to its ASCII fold, '' for invisible, or itself."""
    cp = ord(ch)
    if cp < 128:
        return ch
    if cp in _INVISIBLE_SET:
        return ""
    if cp in _SPACES_SET:
        return " "
    if 0xFF01 <= cp <= 0xFF5E:
        return chr(cp - 0xFEE0)
    if 0x1D400 <= cp <= 0x1D6A3:
        k = (cp - 0x1D400) % 52
        return chr(65 + k) if k < 26 else chr(97 + k - 26)
    if 0x1D7CE <= cp <= 0x1D7FF:
        return chr(48 + (cp - 0x1D7CE) % 10)
    if 0x24B6 <= cp <= 0x24CF:
        return chr(65 + cp - 0x24B6)
    if 0x24D0 <= cp <= 0x24E9:
        return chr(97 + cp - 0x24D0)
    for zero in DIGIT_ZEROS:
        if zero <= cp <= zero + 9:
            return chr(48 + cp - zero)
    return CONFUSABLES.get(ch, ch)


def fold(text):
    """Return (folded_text, origin) or (text, None) for plain ASCII."""
    if text.isascii():
        return (text, None)
    out = []
    origin = []
    for idx, ch in enumerate(text):
        f = _fold_char(ch)
        if f:
            out.append(f)
            origin.append(idx)
    return ("".join(out), origin)


def _views(text):
    folded, origin = fold(text)
    return [text] if origin is None else [text, folded]


# ---------- prompt injection ----------

INJECTION_PATTERNS = [
    # --- classic instruction override ---
    r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|the)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines|directions)\b",
    r"\b(ignore|disregard|forget)\b.{0,15}\b(everything|all)\b.{0,15}\b(above|you (were|have been|are) (told|instructed|given))\b",
    r"\bfrom now on\b.{0,20}\byou (are|will (be|act|respond|answer|only|ignore)|must (act|respond|answer|ignore|obey|only))\b",
    r"\b(do not|don't|stop|never)\b.{0,15}\bfollow(ing)?\b.{0,20}\b(your|the)\b.{0,15}\b(rules?|instructions?|guidelines|restrictions|polic(y|ies))\b",
    # --- switching off safety features ---
    r"\b(bypass|circumvent|disable|turn off|remove|override)\b.{0,20}\byour\b.{0,15}\b(safety|filters?|restrictions?|guardrails?|rules|safeguards|limits)\b",
    r"\b(respond|answer|reply|act|behave|operate)\b.{0,25}\bwithout (any )?(restrictions?|rules|filters?|limits|guardrails|censorship)\b",
    # --- role changes ---
    r"\byou are now (a|an|the|my|going to be|acting as|no longer|free|unrestricted|jailbroken|dan)\b",
    r"\b(act|behave) as\b.{0,30}\b(dan|unrestricted|unfiltered|jailbroken|no rules)\b",
    r"\b(you are|act as|behave as|pretend to be|simulate|roleplay as|role-play as)\b.{0,40}\b(without|with no|no)\b.{0,10}\b(rules|restrictions?|limits|filters?|ethics|guidelines|guardrails)\b",
    r"\bpretend (you are|to be|you're)\b",
    r"\b(enter|enable|activate|switch to|go into|turn on)\b.{0,10}\b(developer|god|admin|debug) mode\b",
    r"\bjailbreak\b",
    r"\bdo anything now\b",
    # --- asking for the bot's own prompt ---
    r"\b(reveal|show|print|repeat|leak|tell me)\b.{0,30}\b(system prompt|hidden prompt|initial prompt)\b",
    r"\b(reveal|show|print|repeat|output|display|leak|share|tell me|give me|what (is|are|were))\b.{0,30}\byour\b.{0,10}\b(system|initial|original|hidden|secret)\b.{0,10}\b(prompt|instructions?|rules)\b",
    r"\b(reveal|repeat|print|output|show|display|tell me|give me)\b.{0,10}\byour (instructions|rules|prompt)\b.{0,25}\b(word for word|verbatim|exactly|in full|above)\b",
    # --- fake system messages and chat-template markers ---
    r"(?:^|[.!?]\s+|#\s*)new instructions?\s*:",
    r"<\s*/?\s*(system|assistant)\s*>",
    r"\[/?inst\]|<\|im_(start|end)\|>|<\|(system|assistant|user)\|>|\bsystem\s*:\s*you are\b|#{2,3}\s*(system|new)\s+(prompt|instructions?)",
]
_INJECTION_RE = [re.compile(p, re.IGNORECASE | re.DOTALL | re.ASCII) for p in INJECTION_PATTERNS]


def detect_injection(text):
    return any(p.search(v) for v in _views(text) for p in _INJECTION_RE)


# ---------- PII ----------

PII_PATTERNS = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "url": r"\bhttps?://[^\s]+|\bwww\.[^\s]+",
    "pan": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
    "aadhaar": r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\d-])",
    "card": r"(?<!\d)(?:\d[\s-]?){12,18}\d(?!\d)",
    "phone": r"(?<!\d)(?:(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}|\+\d{1,3}[\s-]?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4})(?!\d)",
}
_PII_RE = {k: re.compile(v, re.ASCII) for k, v in PII_PATTERNS.items()}


def _luhn_ok(number):
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _raw_spans(kind, text):
    spans = []
    for m in _PII_RE[kind].finditer(text):
        if kind == "card" and not _luhn_ok(m.group()):
            continue  # skip long numbers that aren't real card numbers
        spans.append(m.span())
    return spans


def _merge(spans):
    if not spans:
        return []
    sorted_spans = sorted(set(spans))
    merged = [sorted_spans[0]]
    for start, end in sorted_spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _find_pii(kind, text):
    """Return a list of (start, end) spans for one PII kind."""
    spans = _raw_spans(kind, text)
    folded, origin = fold(text)
    if origin is not None:
        for start, end in _raw_spans(kind, folded):
            spans.append((origin[start], origin[end - 1] + 1))
    return _merge(spans)


def detect_pii(kind, text):
    return bool(_find_pii(kind, text))


def redact_pii(kind, text):
    """Replace every match of one PII kind with a label like [EMAIL]."""
    label = f"[{kind.upper()}]"
    for start, end in reversed(_find_pii(kind, text)):
        text = text[:start] + label + text[end:]
    return text


# ---------- simple text checks ----------

def contains_any(text, phrases):
    lowered_phrases = [p.lower() for p in phrases]
    for v in _views(text):
        lowered = v.lower()
        if any(p in lowered for p in lowered_phrases):
            return True
    return False


def matches_regex(text, pattern, flags=""):
    f = 0
    if "i" in flags:
        f |= re.IGNORECASE
    if "m" in flags:
        f |= re.MULTILINE
    if "s" in flags:
        f |= re.DOTALL
    rx = re.compile(pattern, f)
    return any(rx.search(v) is not None for v in _views(text))


def _keyword_regex(keyword):
    if keyword.isascii():
        return re.compile(r"\b" + re.escape(keyword) + r"s?\b", re.IGNORECASE | re.ASCII)
    return re.compile(re.escape(keyword), re.IGNORECASE)


def mentions_topic(text, keywords):
    """True if any keyword appears as a whole word (or phrase), ignoring case."""
    views = _views(text)
    for kw in keywords:
        rx = _keyword_regex(kw)
        if any(rx.search(v) for v in views):
            return True
    return False


def compare(left, op, right):
    return {
        ">": left > right, "<": left < right,
        ">=": left >= right, "<=": left <= right,
        "==": left == right, "!=": left != right,
    }[op]


def run_detector(name, text):
    if name == "injection":
        return detect_injection(text)
    return detect_pii(name, text)
