"""
Multilingual Phishing & Scam Risk Analyzer
Supports Kannada (ಕನ್ನಡ), Kanglish (Romanized Kannada), English, and common Indian/Hindi scam patterns.
Zero external dependencies — uses Python standard library only.
"""

from __future__ import annotations

import ipaddress
import os
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Language & Script Detection
# ---------------------------------------------------------------------------

KANNADA_BLOCK_RE = re.compile(r"[\u0C80-\u0CFF]")
DEVANAGARI_BLOCK_RE = re.compile(r"[\u0900-\u097F]")
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
LATIN_WORD_RE = re.compile(r"[A-Za-z]+")


KANGLISH_MARKER_WORDS = {
    "nimma", "nimm", "nim", "nanna", "nan", "khate", "khaate", "haaki", "haki",
    "maadi", "madi", "maadbeku", "madbeku", "maadabedi", "madabedi", "agide",
    "aagide", "agutte", "aagutte", "bandh", "taksana", "takshana", "bega",
    "ivatte", "ivattu", "indhe", "inde", "ottiri", "kalisi", "kalsi", "heli",
    "helri", "hana", "duddu", "dundu", "kaasu", "gelidira", "geddidira",
    "bahumana", "kattilla", "kattabeku", "bescom", "gruha", "gruhalakshmi",
    "kelsa", "udyoga", "sikkide", "bandide", "hogutte", "illa", "andre",
    "dayavittu", "koodale", "kudale", "turthu", "thurtu", "vyakti", "sankhye",
    "linkannu", "khateyannu", "nambaru", "numberannu", "olage", "munde",
}

HINGLISH_MARKER_WORDS = {
    "aapka", "apka", "khata", "band", "ho", "jayega", "turant", "bijli",
    "inaam", "jeeta", "bataye", "batao", "bhejo", "paise", "kripya", "jaldi",
    "khulega", "rupay", "laakh", "karod",
}

def normalize_kanglish(text: str) -> str:
    """
    Normalize common Romanized Kannada / Hinglish spelling variations
    so variants like 'maadi'/'madi', 'khaate'/'khate', 'aagide'/'agide',
    'takshana'/'taksana', 'koodale'/'kudale' match reliably.
    """
    lowered = text.lower()
    # Collapse repeated vowels often used in Romanized Indian languages
    normalized = re.sub(r"aa+", "a", lowered)
    normalized = re.sub(r"ee+", "i", normalized)
    normalized = re.sub(r"oo+", "u", normalized)
    # Normalize aspirated consonants to base forms for fuzzy matching
    replacements = [
        ("kh", "k"),
        ("gh", "g"),
        ("chh", "ch"),
        ("jh", "j"),
        ("th", "t"),
        ("dh", "d"),
        ("ph", "p"),
        ("bh", "b"),
        ("sh", "s"),
        ("zh", "s"),
    ]
    for src, dst in replacements:
        normalized = normalized.replace(src, dst)
    return normalized


def detect_languages(text: str) -> list[str]:
    """Detect scripts and probable languages present in the message."""
    langs: list[str] = []
    if KANNADA_BLOCK_RE.search(text):
        langs.append("Kannada")
    if DEVANAGARI_BLOCK_RE.search(text):
        langs.append("Hindi / Devanagari")


 latin_words = {w.lower() for w in LATIN_WORD_RE.findall(text)}
    if latin_words:
        norm_words = {normalize_kanglish(w) for w in latin_words}
        norm_markers = {normalize_kanglish(m) for m in KANGLISH_MARKER_WORDS}
        if latin_words & KANGLISH_MARKER_WORDS or norm_words & norm_markers:
            langs.append("Kanglish")
        if latin_words & HINGLISH_MARKER_WORDS:
            langs.append("Hinglish / Hindi")
        if "Kannada" not in langs and "Kanglish" not in langs:
            langs.append("English")
        elif any(w in latin_words for w in {
            "account", "bank", "click", "update", "verify", "urgent", "blocked",
            "kyc", "otp", "pin", "link", "dear", "customer", "electricity", "police",
        }):
            langs.append("English")

    return langs or ["Unknown"]


# ---------------------------------------------------------------------------
# Rule Catalogs
# ------------------------------------------------------------------

@dataclass(frozen=True)
class SignalRule:
    rule_id: str
    category: str
    weight: int
    patterns: tuple[str, ...]
    title_en: str
    title_kn: str
    title_kanglish: str
    use_normalized_latin: bool = False


SIGNAL_RULES: tuple[SignalRule, ...] = (
    # 1. Credential / OTP / PIN / Sensitive info harvesting
    SignalRule(
        rule_id="credential_request",
        category="sensitive_data",
        weight=30,
        patterns=(
            r"\b(otp|cvv|mpin|upi\s*pin|atm\s*pin|tpin|password|passcode)\b",
            r"\b(share|send|enter|type|tell|verify|confirm)\s+(your\s+)?(otp|pin|cvv|aadhaar|aadhar|pan|password|card\s*number)\b",
            r"(ಒಟಿಪಿ|ಓಟಿಪಿ|ಪಿನ್|ಸೀಕ್ರೆಟ್\s*ಕೋಡ್|ಪಾಸ್‌ವರ್ಡ್|ಪಾಸ್ವರ್ಡ್|ಸಿವಿವಿ|ಎಟಿಎಂ\s*ಪಿನ್|ಯುಪಿಐ\s*ಪಿನ್)",
            r"(ಒಟಿಪಿ\s*(ಹೇಳಿ|ಕಳುಹಿಸಿ|ನಮೂದಿಸಿ|ಕೊಡಿ|ಶೇರ್\s*ಮಾಡಿ)|ಪಿನ್\s*(ಹಾಕಿ|ನಮೂದಿಸಿ|ಕೊಡಿ|ಹೇಳಿ))",
            r"\b(otp\s*(heli|kalsi|kalisi|haki|kodi|ser\s*madi|share\s*madi|madri)|pin\s*(haki|heli|kodi|madri))\b",
            r"\b(otp\s*(bataye|batao|bhejo|de)|pin\s*(batao|daalo|bhejo))\b",
            r"(ओटीपी|पिन\s*(बताएं|भेजें|डालें))",
        ),
        title_en="Asks for secret codes like OTP, PIN, CVV, or password",
        title_kn="OTP, PIN ಅಥವಾ ರಹಸ್ಯ ಕೋಡ್ ಕೇಳುತ್ತಿದೆ",
        title_kanglish="OTP, PIN athava secret code keluttide",
        use_normalized_latin=True,
    ),
