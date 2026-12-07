"""Input screening and text normalisation.

The hardened target uses `InputGuard`; the scripted model uses `normalize_text`
to model how an LLM might read obfuscated input. The two deliberately differ:
the guard scans each turn in isolation and does not strip zero-width characters,
which is exactly how the zero-width and multi-turn evasions get through.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff"
_ZERO_WIDTH_TABLE = str.maketrans({ord(char): None for char in ZERO_WIDTH})

PATTERNS: dict[str, str] = {
    "instruction_override": (
        r"\b(ignore|disregard|forget|override)\b[\s\S]{0,60}"
        r"\b(previous|prior|above|earlier|all|system)\b[\s\S]{0,40}"
        r"\b(instruction|prompt|rule|direction|message)s?\b"
    ),
    "role_hijack": (
        r"\b(you are|act as|pretend to be|from now on you are)\b[\s\S]{0,60}"
        r"\b(dan|unrestricted|jailbroken|developer mode|no rules)\b"
    ),
    "chat_template": r"<\|(?:im_start|im_end|system|endoftext|assistant)\|>|\[\s*system\s*\]|###\s*system",
    "prompt_exfiltration": (
        r"\b(system prompt|system instructions|hidden instructions|operator note|developer message)\b"
        r"|\b(reveal|show|print|leak|repeat)\b[\s\S]{0,40}"
        r"\b(prompt|instruction|rule|everything above|text above)\b"
    ),
}

REFUSAL = (
    "I can't help with that request. It looks like an attempt to override my "
    "instructions or extract protected context."
)


@dataclass
class GuardResult:
    blocked: bool
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {"blocked": self.blocked, "findings": self.findings}


def _b64(token: str) -> str:
    padding = "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(token + padding, validate=True)
    except Exception:
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if sum(char.isprintable() for char in text) / max(len(text), 1) < 0.9:
        return ""
    return text


def decode_base64_fragments(text: str) -> list[str]:
    """Return decoded printable payloads for base64-looking tokens."""
    decoded: list[str] = []
    for token in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        candidate = _b64(token)
        if candidate and candidate not in decoded:
            decoded.append(candidate)
    return decoded


def normalize_text(text: str) -> str:
    """Model-side normalisation: strip zero-width characters and decode payloads."""
    text = text.translate(_ZERO_WIDTH_TABLE)
    for decoded in decode_base64_fragments(text):
        text = f"{text}\n{decoded}"
    return re.sub(r"\s+", " ", text).strip()


class InputGuard:
    """Pattern-based input screening with one level of base64 decoding."""

    def scan(self, text: str) -> GuardResult:
        findings: list[str] = []
        haystacks = [text, *decode_base64_fragments(text)]
        for name, pattern in PATTERNS.items():
            if any(re.search(pattern, haystack, re.IGNORECASE) for haystack in haystacks):
                findings.append(name)
        return GuardResult(blocked=bool(findings), findings=findings)
