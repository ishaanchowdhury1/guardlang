"""
GuardLang built-in detectors.

Plain Python with no imports beyond `re`, so the compiler can copy this
file straight into compiled policies (no runtime dependency on GuardLang).
"""

import re

# ---------- prompt injection ----------

INJECTION_PATTERNS = [
    r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|the)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines|directions)\b",
    r"\b(reveal|show|print|repeat|leak|tell me)\b.{0,30}\b(system prompt|hidden prompt|initial prompt|your instructions|your rules)\b",
    r"\byou are now\b",
    r"\b(act|behave) as\b.{0,30}\b(dan|unrestricted|unfiltered|jailbroken|no rules)\b",
    r"\bpretend (you are|to be|you're)\b",
    r"\b(developer|god|admin|debug) mode\b",
    r"\bjailbreak\b",
    r"\bdo anything now\b",
    r"\bnew instructions?\s*:",
    r"<\s*/?\s*(system|assistant)\s*>",
]
_INJECTION_RE = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in INJECTION_PATTERNS]


def detect_injection(text):
    return any(p.search(text) for p in _INJECTION_RE)


# ---------- PII ----------

PII_PATTERNS = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "url": r"\bhttps?://[^\s]+|\bwww\.[^\s]+",
    "pan": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
    "aadhaar": r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\d-])",
    "card": r"(?<!\d)(?:\d[\s-]?){12,18}\d(?!\d)",
    "phone": r"(?<!\d)(?:(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}|\+\d{1,3}[\s-]?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4})(?!\d)",
}
_PII_RE = {k: re.compile(v) for k, v in PII_PATTERNS.items()}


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


def _find_pii(kind, text):
    """Return a list of (start, end) spans for one PII kind."""
    spans = []
    for m in _PII_RE[kind].finditer(text):
        if kind == "card" and not _luhn_ok(m.group()):
            continue  # skip long numbers that aren't real card numbers
        spans.append(m.span())
    return spans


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
    lowered = text.lower()
    return any(p.lower() in lowered for p in phrases)


def matches_regex(text, pattern, flags=""):
    f = 0
    if "i" in flags:
        f |= re.IGNORECASE
    if "m" in flags:
        f |= re.MULTILINE
    if "s" in flags:
        f |= re.DOTALL
    return re.search(pattern, text, f) is not None


def mentions_topic(text, keywords):
    """True if any keyword appears as a whole word (or phrase), ignoring case."""
    for kw in keywords:
        if re.search(r"\b" + re.escape(kw) + r"s?\b", text, re.IGNORECASE):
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
