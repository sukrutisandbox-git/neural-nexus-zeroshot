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
