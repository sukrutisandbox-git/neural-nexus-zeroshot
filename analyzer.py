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
