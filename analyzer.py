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
# ---------------------------------------------------------------------------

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
    # 2. Account / SIM / KYC suspension threats
    SignalRule(
        rule_id="account_kyc_threat",
        category="impersonation",
        weight=24,
        patterns=(
            r"\b(kyc|re-?kyc|e-?kyc|pan\s*(card)?\s*(update|link)|aadhaar\s*(update|link))\b",
            r"\b(account|bank|card|sim|wallet|upi|netbanking)\s+(will\s+be\s+)?(blocked|suspended|frozen|deactivated|closed|disabled|terminated|hold)\b",
            r"(ಕೆವೈಸಿ|ಖಾತೆ\s*(ಬ್ಲಾಕ್|ಬಂದ್|ಸ್ಥಗಿತ|ರದ್ದು|ನಿಷ್ಕ್ರಿಯ)|ಸಿಮ್\s*(ಬ್ಲಾಕ್|ಬಂದ್)|ಪ್ಯಾನ್\s*ಕಾರ್ಡ್|ಆಧಾರ್\s*(ಲಿಂಕ್|ನವೀಕರಣ))",
            r"(ಖಾತೆ\s*ನವೀಕರಿಸಿ|ಕೆವೈಸಿ\s*(ಅಪ್‌ಡೇಟ್|ಅಪ್ಡೇಟ್|ನವೀಕರಣ|ಮಾಡಿ))",
            r"\b(kate|account|sim|card)\s*(blak|blok|band|sasped|suspend|klos|close)?\s*(agide|agute|madbeku|agbodu)\b",
            r"\b(kyc|pan|adar|aadhar)\s*(apdet|update|link)\s*(madi|madbeku|madri|karo|kare)\b",
            r"\b(kata|account)\s*(band|blak)\s*(ho\s*jayega|hoga)\b",
            r"(केवाईसी|खाता\s*बंद|सिम\s*बंद)",
        ),
        title_en="Claims your bank account, SIM, or KYC will be blocked",
        title_kn="ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ, ಸಿಮ್ ಅಥವಾ KYC ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂದು ಹೆದರಿಸುತ್ತಿದೆ",
        title_kanglish="Nimma bank account, SIM athava KYC block agutte anta hedarisuttide",
        use_normalized_latin=True,
    ),
    # 3. Urgency & Fear Pressure
    SignalRule(
        rule_id="urgency_pressure",
        category="urgency",
        weight=18,
        patterns=(
            r"\b(urgent|immediately|right\s*now|within\s*\d+\s*(min|mins|minutes|hr|hrs|hours)|today\s*only|last\s*chance|final\s*warning|act\s*fast|expire[sd]?\s*(today|soon|tonight))\b",
            r"(ತಕ್ಷಣ|ಈಗಲೇ|ಕೂಡಲೇ|ಇಂದೇ|ಇವತ್ತೇ|ಕೊನೆಯ\s*ಅವಕಾಶ|ಕೊನೆಯ\s*ಎಚ್ಚರಿಕೆ|೨೪\s*ಗಂಟೆ|24\s*ಗಂಟೆ|ತುರ್ತು|ಬೇಗ)",
            r"\b(taksana|kudale|ivate|inde|igale|bega|last\s*cans|turtu)\b",
            r"\b(turant|jaldi|abhi|aaj\s*hi|aakhri\s*mauka)\b",
            r"(तुरंत|अभी|आज\s*ही|अंतिम\s*चेतावनी)",
        ),
        title_en="Creates panic or urgency ('immediately', 'today only', '24 hours')",
        title_kn="ತಕ್ಷಣ ಮಾಡಬೇಕು ಎಂದು ಆತುರ ಮತ್ತು ಭಯ ಹುಟ್ಟಿಸುತ್ತಿದೆ",
        title_kanglish="Takshana madbeku anta ghabari mattu urgency create maduttide",
        use_normalized_latin=True,
    ),
    # 4. Utility / BESCOM / Electricity Disconnection Scams
    SignalRule(
        rule_id="utility_disconnection",
        category="utility_scam",
        weight=26,
        patterns=(
            r"\b(bescom|mescom|hescom|gescom|cesc|electricity|power|water|gas)\s*(bill|power|connection|supply)?\s*(disconnect|cut|pending|unpaid|update)\b",
            r"\b(electricity|power)\s*(will\s*be\s*)?(disconnected|cut\s*off)\s*(tonight|today|at\s*\d+)\b",
            r"(ಬೆಸ್ಕಾಂ|ಮೆಸ್ಕಾಂ|ಹೆಸ್ಕಾಂ|ವಿದ್ಯುತ್\s*(ಬಿಲ್|ಸಂಪರ್ಕ|ಕಡಿತ)|ಕರೆಂಟ್\s*(ಕಟ್|ಬಂದ್)|ಪವರ್\s*ಕಟ್)",
            r"\b(beskam|bescom|mescom|karent|current|bijli|elaktrisiti)\s*(bil|bill|kat|cut|band|diskanekt|disconnect)\b",
            r"\b(bil|bill)\s*(katila|kattilla|pending|apdet)\b",
            r"(बिजली\s*बिल|कनेक्शन\s*काट)",
        ),
        title_en="Threatens electricity / BESCOM / utility disconnection tonight",
        title_kn="ವಿದ್ಯುತ್ ಬಿಲ್ / BESCOM ಸಂಪರ್ಕ ಕಡಿತಗೊಳಿಸುತ್ತೇವೆ ಎಂದು ಬೆದರಿಸುತ್ತಿದೆ",
        title_kanglish="Current / BESCOM bill katilla, power cut agutte anta bedarisuttide",
        use_normalized_latin=True,
    ),
    # 5. Police / Digital Arrest / Legal / Customs Threat
    SignalRule(
        rule_id="authority_digital_arrest",
        category="extortion",
        weight=30,
        patterns=(
            r"\b(digital\s*arrest|cbi|ncb|ed\b|cyber\s*crime\s*police|police\s*case|arrest\s*warrant|customs|fedex|dhl\s*parcel|illegal\s*parcel|court\s*notice|money\s*laundering)\b",
            r"(ಡಿಜಿಟಲ್\s*ಅರೆಸ್ಟ್|ಪೊಲೀಸ್\s*(ಕೇಸ್|ಪ್ರಕರಣ|ಠಾಣೆ)|ಬಂಧನ|ಅರೆಸ್ಟ್\s*ವಾರಂಟ್|ಕೋರ್ಟ್\s*ನೋಟಿಸ್|ಕಸ್ಟಮ್ಸ್|ಪಾರ್ಸೆಲ್|ಸಿಬಿಐ)",
            r"\b(digital\s*arest|polis\s*kes|arest\s*warent|kort\s*notis|kastams|parsel|sibiI|cbi)\b",
            r"(पुलिस\s*केस|गिरफ्तारी|डिजिटल\s*अरेस्ट)",
        ),
        title_en="Threatens fake police case, 'digital arrest', court, or customs parcel",
        title_kn="ಪೊಲೀಸ್ ಕೇಸ್, ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಅಥವಾ ಕಸ್ಟಮ್ಸ್ ಪಾರ್ಸೆಲ್ ಹೆಸರಿನಲ್ಲಿ ಬೆದರಿಕೆ",
        title_kanglish="Police case, digital arrest athava customs parcel hesaralli bedarike",
        use_normalized_latin=True,
    ),
    # 6. Lottery / Cashback / Free Prize / Claim Credited Money Lure
    SignalRule(
        rule_id="reward_lottery_lure",
        category="financial_lure",
        weight=26,
        patterns=(
            r"\b(congratulations|you\s*(have\s*)?won|lottery|jackpot|lucky\s*winner|prize\s*money|cashback|free\s*recharge|unclaimed\s*amount)\b",
            r"\b(claim\s*(this|the|your)?\s*(money|amount|cash|funds|payment|credit|reward|prize|bonus|refund|rs\.?|inr))\b",
            r"\b(credited|deposited|received)\b.{0,80}\b(claim|accept|receive|collect)\b",
            r"(ಅಭಿನಂದನೆಗಳು|ಲಾಟರಿ|ಬಹುಮಾನ|ಗೆದ್ದಿದ್ದೀರಿ|ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್|ಕ್ಯಾಶ್ಬ್ಯಾಕ್|ರಿವಾರ್ಡ್|ಉಚಿತ\s*ರೀಚಾರ್ಜ್|ಹಣ\s*ಪಡೆಯಿರಿ|ಲಕ್ಷ\s*ರೂಪಾಯಿ|ಕೋಟಿ)",
            r"(ಜಮಾ\s*ಆಗಿದೆ|ಹಣ\s*ಬಂದಿದೆ).{0,70}(ಕ್ಲಿಕ್|ಲಿಂಕ್|ಪಡೆಯಲು|ಪಡೆಯಿರಿ|ಸ್ವೀಕರಿಸಿ)",
            r"(ಈ\s*ಹಣ\s*(ಪಡೆಯಲು|ಸ್ವೀಕರಿಸಲು)|ಹಣ\s*ಕ್ಲೈಮ್)",
            r"(ಗೃಹಲಕ್ಷ್ಮಿ|ಪಿಎಂ\s*ಕಿಸಾನ್|ರೇಷನ್\s*ಕಾರ್ಡ್|ಸಬ್ಸಿಡಿ|ಪಿಂಚಣಿ).{0,40}(ಲಿಂಕ್|ಕ್ಲಿಕ್|ಹಣ\s*ಪಡೆಯಿರಿ|ಅಪ್ಲೈ)",
            r"\b(latari|lottery|bahumana|inam|gelidira|gedidira|kasbak|cashback|riward|reward|pri\s*ricarj|free\s*recharge)\b",
            r"\b(laksa|laksha|koti|rupayi|hana|dudu)\s*(gelidira|sikide|bandide|padeiri|padeyalu|togoloke)\b",
            r"\b(kredit|credit)\s*(agide|aagide)\b.{0,70}\b(klik|click|link|padeiri|padeyalu|klem|claim)\b",
            r"(लॉटरी|इनाम|जीता\s*है|कैशबैक|पैसे\s*(पाने|क्लेम))",
        ),
        title_en="Asks you to claim money, prize, cashback, or credited funds",
        title_kn="ಹಣ ಪಡೆಯಲು (Claim), ಲಾಟರಿ ಅಥವಾ ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಆಸೆ ತೋರಿಸುತ್ತಿದೆ",
        title_kanglish="Hana claim madalu, lottery athava cashback aase torisuttide",
        use_normalized_latin=True,
    ),
    # 7. Remote Access / Screen Sharing Apps & APK Installs
    SignalRule(
        rule_id="remote_access_or_apk",
        category="malware",
        weight=35,
        patterns=(
            r"\b(anydesk|teamviewer|quicksupport|rustdesk|airdroid|screen\s*share|remote\s*support)\b",
            r"\b(download|install)\s+(this\s+)?(app|apk|file)\b",
            r"\.apk\b",
            r"(ಎನಿಡೆಸ್ಕ್|ಟೀಮ್‌ವ್ಯೂವರ್|ಸ್ಕ್ರೀನ್\s*ಶೇರ್|ಆ್ಯಪ್\s*(ಡೌನ್‌ಲೋಡ್|ಇನ್‌ಸ್ಟಾಲ್|ಇನ್ಸ್ಟಾಲ್)\s*ಮಾಡಿ|ಎಪಿಕೆ)",
            r"\b(enidesk|anydesk|timviwar|teamviewer|apk|ap\s*daunlod|app\s*download|instal\s*madi)\b",
        ),
        title_en="Asks to install an APK file or screen-sharing app (AnyDesk / TeamViewer)",
        title_kn="ಹಾನಿಕಾರಕ APK ಫೈಲ್ ಅಥವಾ ಸ್ಕ್ರೀನ್-ಶೇರ್ ಆ್ಯಪ್ (AnyDesk) ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಹೇಳುತ್ತಿದೆ",
        title_kanglish="Harmful APK file athava screen-share app (AnyDesk) install madalu heluttide",
        use_normalized_latin=True,
    ),
    # 8. Direct Click / Call / QR / Pay-to-Receive Trap
    SignalRule(
        rule_id="action_trap",
        category="action_trap",
        weight=25,
        patterns=(
            r"\b(click\s*(here|below|the\s*link(\s*below)?|below\s*link|this\s*link|now)|tap\s*(the\s*)?link(\s*below)?|open\s*(the\s*)?link(\s*below)?|scan\s*(the\s*)?qr\s*(code)?\s*(to\s*receive|for\s*money)|pay\s*(rs\.?|inr|₹)?\s*\d+\s*to\s*(receive|claim|verify))\b",
            r"\b(call\s*(immediately|now|this\s*number|customer\s*care)|whatsapp\s*(on|this)\s*number)\b",
            r"(ಲಿಂಕ್\s*(ಕ್ಲಿಕ್|ಒತ್ತಿ|ತೆರೆಯಿರಿ)|ಕೆಳಗಿನ\s*ಲಿಂಕ್|ಕ್ಯೂಆರ್\s*ಕೋಡ್\s*ಸ್ಕ್ಯಾನ್|ಈ\s*ನಂಬರ್‌ಗೆ\s*(ಕರೆ|ಕಾಲ್)\s*ಮಾಡಿ)",
            r"\b(link\s*(klik|click|otiri|ottiri|pres|press)\s*(madi|madri)?|kelagina\s*link|i\s*nambar|number\s*ge\s*(kal|call)\s*madi)\b",
        ),
        title_en="Pushes you to click a link, scan a QR code, or call an unknown number",
        title_kn="ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಲು, QR ಸ್ಕ್ಯಾನ್ ಮಾಡಲು ಅಥವಾ ಅಪರಿಚಿತ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಲು ಒತ್ತಾಯಿಸುತ್ತಿದೆ",
        title_kanglish="Link click madalu, QR scan madalu athava unknown number ge call madalu heluttide",
        use_normalized_latin=True,
    ),
    # 9. Bank / Account Mention Combined with Action or Money Claim
    SignalRule(
        rule_id="bank_money_action_impersonation",
        category="impersonation",
        weight=22,
        patterns=(
            r"\b(sbi|hdfc|icici|axis|canara|kotak|pnb|rbi|paytm|phonepe|gpay|google\s*pay|upi|a/c|account)\b.{0,120}\b(click|tap|claim|verify|link\s*below|update\s*now)\b",
            r"\b(dear\s*(sir|madam|customer|user))\b.{0,80}\b(a/c|account|credited|debited|bank|kyc)\b.{0,80}\b(click|link|claim|verify)\b",
            r"(ಎಸ್‌ಬಿಐ|ಬ್ಯಾಂಕ್|ಖಾತೆ|ಯುಪಿಐ|ಫೋನ್‌ಪೇ|ಗೂಗಲ್\s*ಪೇ|ಪೇಟಿಎಂ).{0,100}(ಲಿಂಕ್\s*(ಕ್ಲಿಕ್|ಒತ್ತಿ)|ಕೆಳಗಿನ\s*ಲಿಂಕ್|ಕ್ಲೈಮ್|ಪಡೆಯಲು\s*ಕ್ಲಿಕ್)",
            r"\b(sbi|bank|kate|account|upi|phonepe|gpay|paytm)\b.{0,100}\b(link\s*(klik|click|otiri)|kelagina\s*link|klem|claim)\b",
        ),
        title_en="Mentions your bank or account while asking you to click a link or claim money",
        title_kn="ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಅಥವಾ ಖಾತೆಯ ಹೆಸರಿನಲ್ಲಿ ಲಿಂಕ್ ಒತ್ತಲು / ಹಣ ಪಡೆಯಲು ಹೇಳುತ್ತಿದೆ (ಅಸಲಿ ಬ್ಯಾಂಕ್ ಹೀಗೆ ಕೇಳುವುದಿಲ್ಲ)",
        title_kanglish="Nimma bank athava account hesaralli link click madalu heluttide (Real bank heege kelalla)",
        use_normalized_latin=True,
    ),
)

# Protective / genuine warning phrases often found in real bank OTP alerts
SAFE_DISCLAIMER_PATTERNS: tuple[str, ...] = (
    r"\b(do\s*not|don'?t|never)\s+(share|disclose|forward|tell)\s+(this\s+|your\s+)?(otp|pin|cvv|password)\b",
    r"\b(valid\s+for\s+\d+\s*(min|minutes|secs|seconds))\b",
    r"(ಯಾರೊಂದಿಗೂ\s*ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ಯಾರಿಗೂ\s*(ಹೇಳಬೇಡಿ|ಕೊಡಬೇಡಿ|ತಿಳಿಸಬೇಡಿ))",
    r"\b(yarigu\s*(helbedi|helabedi|kodbedi|ser\s*madbedi)|share\s*madabedi)\b",
    r"(किसी\s*के\s*साथ\s*साझा\s*न\s*करें)",
)


# ---------------------------------------------------------------------------
# URL & Domain Inspection
# ---------------------------------------------------------------------------

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+|\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b(?:/[^\s<>\"'\]\)]*)?",
    re.IGNORECASE,
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at",
    "rebrand.ly", "ow.ly", "goo.gl", "tiny.cc", "buff.ly", "adf.ly", "s.id",
    "v.gd", "bl.ink", "clck.ru", "t.ly", "wa.me",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "loan", "win",
    "vip", "buzz", "work", "club", "icu", "cam", "rest", "surf", "monster",
}

TRUSTED_INDIAN_DOMAINS = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "canarabank.com", "bankofbaroda.in", "unionbankofindia.co.in",
    "bescom.karnataka.gov.in", "karnataka.gov.in", "gov.in", "nic.in",
    "uidai.gov.in", "incometax.gov.in", "cybercrime.gov.in", "npci.org.in",
    "rbi.org.in", "paytm.com", "phonepe.com", "airtel.in", "jio.com",
}

IMPERSONATED_BRANDS = {
    "sbi", "hdfc", "icici", "axis", "canara", "kotak", "pnb", "bob", "rbi",
    "paytm", "phonepe", "gpay", "googlepay", "upi", "bhim", "bescom", "mescom",
    "aadhaar", "aadhar", "uidai", "pan", "epfo", "irctc", "indpost", "fedex", "dhl",
    "amazon", "flipkart", "whatsapp", "jio", "airtel", "bsnl", "karnataka",
}

COMMON_FILE_EXTENSIONS_NOT_URLS = {
    "rs.1", "rs.10", "rs.50", "rs.100", "rs.500", "a.m", "p.m", "e.g", "i.e",
    "no.1", "mr.a", "dr.a",
}


@dataclass
class UrlFinding:
    url: str
    host: str
    reasons_en: list[str] = field(default_factory=list)
    reasons_kn: list[str] = field(default_factory=list)
    reasons_kanglish: list[str] = field(default_factory=list)
    score: int = 0
    is_trusted: bool = False


def _is_trusted_host(host: str) -> bool:
    for trusted in TRUSTED_INDIAN_DOMAINS:
        if host == trusted or host.endswith("." + trusted):
            return True
    return False


def _looks_like_real_domain_or_url(candidate: str) -> bool:
    low = candidate.lower().rstrip(".,!?;:")
    if low in COMMON_FILE_EXTENSIONS_NOT_URLS:
        return False
    if low.startswith(("http://", "https://", "www.")):
        return True
    # Avoid treating decimal numbers or abbreviations like "Rs.500" or "12.30" as URLs
    if re.fullmatch(r"\d+(?:\.\d+)+", low):
        return False
    if low.startswith("rs.") or low.startswith("mr.") or low.startswith("dr."):
        return False
    parts = low.split("/")[0].split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if not re.fullmatch(r"[a-z]{2,12}", tld):
        return False
    # Common valid TLDs or known shorteners/suspicious TLDs
    common_tlds = {
        "com", "in", "org", "net", "co", "gov", "edu", "io", "ly", "me", "cc",
        "info", "biz", "app", "dev", "ai", "sbi",
    } | SUSPICIOUS_TLDS
    return tld in common_tlds or "/" in low


def inspect_urls(text: str) -> list[UrlFinding]:
    findings: list[UrlFinding] = []
    seen: set[str] = set()

    for match in URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,!?;:)")
        if not _looks_like_real_domain_or_url(raw):
            continue
        if raw.lower() in seen:
            continue
        seen.add(raw.lower())

        parsed_target = raw if raw.lower().startswith(("http://", "https://")) else f"http://{raw}"
        parsed = urlparse(parsed_target)
        host = (parsed.hostname or "").lower()
        if not host:
            continue

        finding = UrlFinding(url=raw, host=host)
        if _is_trusted_host(host):
            finding.is_trusted = True
            findings.append(finding)
            continue

        # 1. URL shorteners hide the real destination
        if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
            finding.score += 24
            finding.reasons_en.append(f"Uses shortened link ({host}) that hides the real website")
            finding.reasons_kn.append(f"ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುವ ಶಾರ್ಟ್ ಲಿಂಕ್ ({host}) ಬಳಸಿದೆ")
            finding.reasons_kanglish.append(f"Nijavada website hide maduva short link ({host}) ide")

        # 2. Raw IP address URL
        try:
            ipaddress.ip_address(host)
            finding.score += 32
            finding.reasons_en.append(f"Uses a raw IP address ({host}) instead of a real bank/company name")
            finding.reasons_kn.append(f"ಅಸಲಿ ಹೆಸರಿನ ಬದಲು IP ಸಂಖ್ಯೆ ({host}) ಲಿಂಕ್ ಬಳಸಿದೆ")
            finding.reasons_kanglish.append(f"Asali hesaru badalu IP number ({host}) link ide")
        except ValueError:
            pass

        # 3. '@' symbol credential trick in URL
        if "@" in raw:
            finding.score += 28
            finding.reasons_en.append("Contains '@' inside the web link to trick you about the real site")
            finding.reasons_kn.append("ನಿಜವಾದ ಸೈಟ್ ಮರೆಮಾಚಲು ಲಿಂಕ್‌ನಲ್ಲಿ '@' ಚಿಹ್ನೆ ಬಳಸಿದೆ")
            finding.reasons_kanglish.append("Link nalli '@' symbol use madi misguide maduttide")

        # 4. Insecure HTTP explicitly specified
        if raw.lower().startswith("http://"):
            finding.score += 10
            finding.reasons_en.append("Uses unencrypted 'http://' instead of secure 'https://'")
            finding.reasons_kn.append("ಸುರಕ್ಷಿತವಲ್ಲದ 'http://' ಲಿಂಕ್ ಆಗಿದೆ")
            finding.reasons_kanglish.append("Safe allada 'http://' link aagide")

        # 5. Suspicious / cheap scam TLDs
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            finding.score += 20
            finding.reasons_en.append(f"Ends with '.{tld}', commonly used in scam websites")
            finding.reasons_kn.append(f"ವಂಚನೆ ವೆಬ್‌ಸೈಟ್‌ಗಳು ಹೆಚ್ಚಾಗಿ ಬಳಸುವ '.{tld}' ಲಿಂಕ್ ಆಗಿದೆ")
            finding.reasons_kanglish.append(f"Scam website galu jasti use maduva '.{tld}' link ide")

        # 6. Punycode or mixed Cyrillic/Latin homoglyphs
        if "xn--" in host or CYRILLIC_RE.search(raw):
            finding.score += 30
            finding.reasons_en.append("Uses lookalike international characters to imitate a real website")
            finding.reasons_kn.append("ಅಸಲಿ ವೆಬ್‌ಸೈಟ್‌ನಂತೆ ಕಾಣುವ ನಕಲಿ ಅಕ್ಷರಗಳನ್ನು ಬಳಸಿದೆ")
            finding.reasons_kanglish.append("Asali website thara kanuva fake characters use madide")

        # 7. Brand impersonation inside non-official domain
        host_tokens = set(re.split(r"[-.]", host))
        matched_brands = sorted(host_tokens & IMPERSONATED_BRANDS)
        if matched_brands and not finding.is_trusted:
            brand_str = ", ".join(b.upper() for b in matched_brands[:2])
            finding.score += 26
            finding.reasons_en.append(f"Imitates '{brand_str}' on an unofficial website ({host})")
            finding.reasons_kn.append(f"ಅಧಿಕೃತವಲ್ಲದ ವೆಬ್‌ಸೈಟ್ ({host}) ಮೂಲಕ '{brand_str}' ಹೆಸರನ್ನು ನಕಲು ಮಾಡಿದೆ")
            finding.reasons_kanglish.append(f"Unofficial website ({host}) nalli '{brand_str}' hesaru copy madide")

        # 8. Direct APK download link
        if ".apk" in raw.lower():
            finding.score += 32
            finding.reasons_en.append("Links directly to an Android '.apk' app download (high malware risk)")
            finding.reasons_kn.append("ನೇರವಾಗಿ '.apk' ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಲಿಂಕ್ ನೀಡಿದೆ (ಬಹಳ ಅಪಾಯಕಾರಿ)")
            finding.reasons_kanglish.append("Direct '.apk' app download link kottide (tumba dangerous)")

        # 9. Too many subdomains / hyphens
        if host.count("-") >= 3 or host.count(".") >= 4:
            finding.score += 12
            finding.reasons_en.append(f"Unusually complex web address ({host})")
            finding.reasons_kn.append(f"ಅಸಾಮಾನ್ಯ ಮತ್ತು ಅನುಮಾನಾಸ್ಪದ ವೆಬ್ ವಿಳಾಸ ({host})")
            finding.reasons_kanglish.append(f"Anumanaspada mattu complex web address ({host})")

        findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# Main Risk Analyzer
# ---------------------------------------------------------------------------

def _collect_highlights(text: str, patterns: tuple[str, ...], use_normalized_latin: bool) -> list[str]:
    found: list[str] = []
    norm_text = normalize_kanglish(text) if use_normalized_latin else ""
    for pat in patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            snippet = m.group(0).strip()
            if snippet and snippet not in found:
                found.append(snippet)
        if use_normalized_latin and not found:
            for m in re.finditer(pat, norm_text, flags=re.IGNORECASE):
                start, end = m.span()
                snippet = text[start:end].strip() if end <= len(text) else m.group(0).strip()
                if snippet and snippet not in found:
                    found.append(snippet)
    return found


def build_verdict_bundle(
    risk_score: int,
) -> tuple[str, dict[str, str], dict[str, str], dict[str, list[str]]]:
    """Build multilingual risk_level, verdict, summary, and next_steps for a 0-100 score."""
    if risk_score >= 60:
        return (
            "danger",
            {
                "en": "DANGER — High Risk of Scam!",
                "kn": "ಅಪಾಯ — ಇದು ವಂಚನೆ (Scam) ಆಗಿರುವ ಸಾಧ್ಯತೆ ಹೆಚ್ಚು!",
                "kanglish": "DANGER — Idu Scam / Mosagaarara message irabahudu!",
            },
            {
                "en": "Do NOT click any link, do NOT share OTP/PIN, and do NOT send money. Delete this message or show it to a trusted family member.",
                "kn": "ದಯವಿಟ್ಟು ಯಾವುದೇ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, OTP ಅಥವಾ PIN ಯಾರಿಗೂ ಹೇಳಬೇಡಿ, ಹಣ ಕಳುಹಿಸಬೇಡಿ. ಅನುಮಾನವಿದ್ದರೆ ನಿಮ್ಮ ಮನೆಯವರನ್ನು ಕೇಳಿ.",
                "kanglish": "Dayavittu yavude link click madabedi, OTP athava PIN yarigu helabedi, hana kalsabedi. Nimma maneyavarannu keli.",
            },
            {
                "en": [
                    "Do not tap any link or call the phone number inside this message.",
                    "Never share OTP, UPI PIN, ATM PIN, or install apps like AnyDesk.",
                    "If worried about your bank or electricity, call the official number on your bank passbook or electricity bill.",
                    "If you already lost money or shared details, immediately call 1930 (National Cyber Crime Helpline).",
                ],
                "kn": [
                    "ಈ ಸಂದೇಶದಲ್ಲಿರುವ ಯಾವುದೇ ಲಿಂಕ್ ಒತ್ತಬೇಡಿ ಮತ್ತು ಆ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಬೇಡಿ.",
                    "OTP, UPI PIN, ATM PIN ಯಾರಿಗೂ ಹೇಳಬೇಡಿ ಮತ್ತು AnyDesk ನಂತಹ ಆ್ಯಪ್ ಹಾಕಬೇಡಿ.",
                    "ಬ್ಯಾಂಕ್ ಅಥವಾ ಕರೆಂಟ್ ಬಿಲ್ ಬಗ್ಗೆ ಅನುಮಾನವಿದ್ದರೆ ನಿಮ್ಮ ಪಾಸ್‌ಬುಕ್ ಅಥವಾ ಬಿಲ್‌ನಲ್ಲಿರುವ ಅಧಿಕೃತ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ.",
                    "ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ 1930 (ಸೈಬರ್ ಕ್ರೈಂ ಸಹಾಯವಾಣಿ) ಗೆ ಕರೆ ಮಾಡಿ.",
                ],
                "kanglish": [
                    "Ee message nalli iruva link ottabedi mattu aa number ge call madabedi.",
                    "OTP, UPI PIN, ATM PIN yarigu helabedi mattu AnyDesk app install madabedi.",
                    "Bank athava current bill bagge doubt iddare nimma passbook athava bill meliruva official number ge call madi.",
                    "Hana hogiddare takshana 1930 (Cyber Crime Helpline) ge call madi.",
                ],
            },
        )

    if risk_score >= 25:
        return (
            "caution",
            {
                "en": "BE CAREFUL — Suspicious Message",
                "kn": "ಎಚ್ಚರಿಕೆ — ಇದು ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ",
                "kanglish": "ECHARIKE — Idu Anumanaspada (Suspicious) message",
            },
            {
                "en": "This message has warning signs. Do not hurry or click links until you check with your bank, office, or a family member.",
                "kn": "ಈ ಸಂದೇಶದಲ್ಲಿ ಕೆಲವು ಅನುಮಾನಾಸ್ಪದ ಅಂಶಗಳಿವೆ. ಆತುರಪಡಬೇಡಿ — ಮೊದಲು ಮನೆಯವರು ಅಥವಾ ಅಧಿಕೃತ ಕಚೇರಿಯಲ್ಲಿ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
                "kanglish": "Ee message nalli kelavu warning signs ive. Ghabari padabedi — modalu maneyavaru athava bank nalli confirm madikolli.",
            },
            {
                "en": [
                    "Pause and do not act in a hurry, even if the message says 'today only'.",
                    "Do not share personal details, Aadhaar, PAN, or OTP.",
                    "Verify directly through the official app, website, or a trusted family member.",
                ],
                "kn": [
                    "ಸಂದೇಶದಲ್ಲಿ 'ಇಂದೇ ಮಾಡಿ' ಎಂದು ಬರೆದಿದ್ದರೂ ಆತುರಪಡಬೇಡಿ.",
                    "ಆಧಾರ್, ಪ್ಯಾನ್, ಬ್ಯಾಂಕ್ ವಿವರ ಅಥವಾ OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
                    "ನಿಮ್ಮ ಮನೆಯವರು ಅಥವಾ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
                ],
                "kanglish": [
                    "'Ivatte madi' anta iddaru ghabari mattu aatura padabedi.",
                    "Aadhaar, PAN, bank details athava OTP share madabedi.",
                    "Nimma maneyavaru athava official app mulaka check madi.",
                ],
            },
        )

    return (
        "safe",
        {
            "en": "LOOKS SAFE — No Major Scam Signs Found",
            "kn": "ಸುರಕ್ಷಿತವಾಗಿದೆ — ವಂಚನೆಯ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ",
            "kanglish": "SAFE AAGIDE — Scam signs kandubandilla",
        },
        {
            "en": "We did not find common scam links or pressure tactics. Still, never share your OTP, PIN, or passwords with anyone who calls or messages you.",
            "kn": "ಇದರಲ್ಲಿ ಸಾಮಾನ್ಯ ವಂಚನೆಯ ಲಿಂಕ್ ಅಥವಾ ಬೆದರಿಕೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ, ನಿಮ್ಮ OTP ಅಥವಾ PIN ಅನ್ನು ಎಂದಿಗೂ ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.",
            "kanglish": "Idaralli scam link athava bedarike kandubandilla. Aadaru, nimma OTP athava PIN yarigu helabedi.",
        },
        {
            "en": [
                "Even if a message looks safe, never share your OTP or PIN on a phone call.",
                "Always double-check who is asking before sending money.",
            ],
            "kn": [
                "ಸಂದೇಶ ಸುರಕ್ಷಿತವಾಗಿ ಕಂಡರೂ, ಫೋನ್ ಕರೆಯಲ್ಲಿ OTP ಅಥವಾ PIN ಹೇಳಬೇಡಿ.",
                "ಹಣ ಕಳುಹಿಸುವ ಮುನ್ನ ಯಾರು ಕೇಳುತ್ತಿದ್ದಾರೆ ಎಂದು ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
            ],
            "kanglish": [
                "Message safe anta kansidaru, phone call nalli OTP athava PIN helabedi.",
                "Hana kalsuva munche yaru keluttiddare anta confirm madikolli.",
            ],
        },
    )


def merge_ai_assessment(result: dict[str, Any], ai_data: dict[str, Any]) -> dict[str, Any]:
    """
    Blend structured AI API analysis with local heuristic results.
    Preserves high-confidence rule detections while improving nuance on slang,
    context, and unfamiliar regional phrasing.
    """
    rule_score = int(result.get("risk_score", 0))
    try:
        ai_score = max(0, min(100, int(round(float(ai_data.get("ai_risk_score", rule_score))))))
    except (TypeError, ValueError):
        ai_score = rule_score

    if rule_score >= 60:
        # Never allow AI to downgrade high-confidence rule traps (OTP/APK/malicious URLs)
        blended_score = max(rule_score, int(round(0.65 * rule_score + 0.35 * ai_score)))
    elif ai_score >= 65:
        # AI caught a nuanced social-engineering scam missed by fixed regex rules
        blended_score = max(ai_score, int(round(0.35 * rule_score + 0.65 * ai_score)))
    else:
        blended_score = int(round(0.45 * rule_score + 0.55 * ai_score))

    blended_score = max(0, min(100, blended_score))
    risk_level, verdict, summary, next_steps = build_verdict_bundle(blended_score)

    merged = dict(result)
    merged["rule_score"] = rule_score
    merged["risk_score"] = blended_score
    merged["risk_level"] = risk_level
    merged["verdict"] = verdict
    merged["summary"] = summary
    merged["next_steps"] = next_steps
    merged["analysis_mode"] = "hybrid_ai"

    reasons = list(merged.get("reasons", []))
    existing_en = {r.get("en", "").lower() for r in reasons}
    for idx, flag in enumerate(ai_data.get("extra_red_flags") or []):
        if not isinstance(flag, dict):
            continue
        en_msg = str(flag.get("en", "")).strip()
        if not en_msg or en_msg.lower() in existing_en:
            continue
        reasons.append({
            "id": f"ai_flag_{idx + 1}",
            "category": "ai_insight",
            "severity": "high" if ai_score >= 60 else "medium",
            "source": "ai",
            "en": en_msg,
            "kn": str(flag.get("kn") or en_msg).strip(),
            "kanglish": str(flag.get("kanglish") or en_msg).strip(),
            "matched": [],
        })
        existing_en.add(en_msg.lower())
    merged["reasons"] = reasons

    merged["ai_analysis"] = {
        "provider": str(ai_data.get("provider", "AI")),
        "model": str(ai_data.get("model", "")),
        "ai_risk_score": ai_score,
        "intent": str(ai_data.get("intent", "")).strip(),
        "reasoning": {
            "en": str(ai_data.get("reasoning_en", "")).strip(),
            "kn": str(ai_data.get("reasoning_kn") or ai_data.get("reasoning_en", "")).strip(),
            "kanglish": str(ai_data.get("reasoning_kanglish") or ai_data.get("reasoning_en", "")).strip(),
        },
    }
    return merged


def analyze_message(message: str, ui_lang: str = "en") -> dict[str, Any]:
    """
    Analyze a message for phishing/scam risk across Kannada, Kanglish, English, and Hindi.
    Returns structured risk score (0-100), risk level ('safe', 'caution', 'danger'),
    detected languages, red flags in all three UI languages, highlights, and safety advice.
    """
    cleaned = unicodedata.normalize("NFKC", message or "").strip()
    if not cleaned:
        raise ValueError("Message cannot be empty.")

    detected_languages = detect_languages(cleaned)
    raw_score = 0
    matched_rule_ids: list[str] = []
    reasons: list[dict[str, str]] = []
    highlights: list[str] = []

    norm_cleaned = normalize_kanglish(cleaned)

    # 1. Pattern rules
    for rule in SIGNAL_RULES:
        matched_snippets: list[str] = []
        for pat in rule.patterns:
            for m in re.finditer(pat, cleaned, flags=re.IGNORECASE | re.DOTALL):
                snip = m.group(0).strip()
                if snip and snip not in matched_snippets:
                    matched_snippets.append(snip)

        if not matched_snippets and rule.use_normalized_latin:
            for pat in rule.patterns:
                if re.search(pat, norm_cleaned, flags=re.IGNORECASE | re.DOTALL):
                    # Extract matching raw words when possible
                    for word_match in re.finditer(r"[A-Za-z0-9@._:/-]+", cleaned):
                        if re.search(pat, normalize_kanglish(word_match.group(0)), flags=re.IGNORECASE | re.DOTALL):
                            matched_snippets.append(word_match.group(0))
                    if not matched_snippets:
                        matched_snippets.append(rule.category.replace("_", " "))
                    break

        if matched_snippets:
            matched_rule_ids.append(rule.rule_id)
            raw_score += rule.weight
            reasons.append({
                "id": rule.rule_id,
                "category": rule.category,
                "severity": "high" if rule.weight >= 24 else "medium",
                "en": rule.title_en,
                "kn": rule.title_kn,
                "kanglish": rule.title_kanglish,
                "matched": matched_snippets[:4],
            })
            for snip in matched_snippets[:3]:
                if snip not in highlights and 1 < len(snip) <= 60:
                    highlights.append(snip)

    # 2. URL analysis
    url_findings = inspect_urls(cleaned)
    suspicious_urls: list[str] = []
    trusted_urls: list[str] = []
    for uf in url_findings:
        if uf.is_trusted:
            trusted_urls.append(uf.url)
            continue
        if uf.score > 0:
            suspicious_urls.append(uf.url)
            raw_score += uf.score
            highlights.append(uf.url)
            for en, kn, kg in zip(uf.reasons_en, uf.reasons_kn, uf.reasons_kanglish):
                reasons.append({
                    "id": f"url_{uf.host}",
                    "category": "suspicious_link",
                    "severity": "high" if uf.score >= 22 else "medium",
                    "en": en,
                    "kn": kn,
                    "kanglish": kg,
                    "matched": [uf.url],
                })
        else:
            # Unknown external link still warrants mild caution if paired with risky context
            if matched_rule_ids:
                raw_score += 10
                suspicious_urls.append(uf.url)
                highlights.append(uf.url)
                reasons.append({
                    "id": f"unknown_link_{uf.host}",
                    "category": "suspicious_link",
                    "severity": "medium",
                    "en": f"Contains an unverified web link ({uf.host}) alongside urgent claims",
                    "kn": f"ಅಪರಿಚಿತ ವೆಬ್ ಲಿಂಕ್ ({uf.host}) ಜೊತೆ ತುರ್ತು ಸಂದೇಶವಿದೆ",
                    "kanglish": f"Verify madada web link ({uf.host}) jote urgent message ide",
                    "matched": [uf.url],
                })

    # 3. Mixed Cyrillic homoglyphs in text outside URLs
    if CYRILLIC_RE.search(cleaned) and "url_homoglyph" not in matched_rule_ids:
        raw_score += 22
        reasons.append({
            "id": "homoglyph_text",
            "category": "spoofing",
            "severity": "high",
            "en": "Contains disguised lookalike characters used to bypass spam filters",
            "kn": "ಸ್ಪ್ಯಾಮ್ ಫಿಲ್ಟರ್ ತಪ್ಪಿಸಲು ನಕಲಿ ಅಕ್ಷರಗಳನ್ನು ಬಳಸಲಾಗಿದೆ",
            "kanglish": "Spam filter bypass madalu fake lookalike akshara use madide",
            "matched": [],
        })

    # 4. Excessive exclamation marks / shouting / callback mobile number with pressure
    if cleaned.count("!") >= 3 or len(re.findall(r"\b[A-Z]{4,}\b", cleaned)) >= 3:
        if matched_rule_ids or suspicious_urls:
            raw_score += 6

    phone_matches = re.findall(r"(?:\+91[\s-]?)?[6-9]\d{9}\b", cleaned)
    if phone_matches and ("authority_digital_arrest" in matched_rule_ids or "utility_disconnection" in matched_rule_ids or "account_kyc_threat" in matched_rule_ids):
        raw_score += 14
        highlights.append(phone_matches[0])
        reasons.append({
            "id": "fake_helpline_number",
            "category": "impersonation",
            "severity": "high",
            "en": f"Asks you to call a personal 10-digit mobile number ({phone_matches[0]}) instead of an official bank/BESCOM helpline",
            "kn": f"ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಯ ಬದಲು ವೈಯಕ್ತಿಕ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಗೆ ({phone_matches[0]}) ಕರೆ ಮಾಡಲು ಹೇಳುತ್ತಿದೆ",
            "kanglish": f"Official helpline badalu personal mobile number ({phone_matches[0]}) ge call madalu heluttide",
            "matched": [phone_matches[0]],
        })

    # 5. Combination bonus (multiple scam tactics together = classic phishing)
    if len(reasons) >= 3:
        raw_score += 12
    elif len(reasons) == 2:
        raw_score += 6

    # 6. Safe disclaimer reduction (ONLY if no suspicious links, no remote-access APK, no police/utility extortion)
    has_safe_disclaimer = any(
        re.search(pat, cleaned, flags=re.IGNORECASE) or re.search(pat, norm_cleaned, flags=re.IGNORECASE)
        for pat in SAFE_DISCLAIMER_PATTERNS
    )
    high_risk_traps = {"remote_access_or_apk", "authority_digital_arrest", "utility_disconnection"}
    if has_safe_disclaimer and not suspicious_urls and not (set(matched_rule_ids) & high_risk_traps):
        raw_score = max(0, raw_score - 28)
        reasons.append({
            "id": "protective_disclaimer",
            "category": "safe_signal",
            "severity": "safe",
            "en": "Contains a standard safety reminder not to share your OTP/PIN with anyone",
            "kn": "OTP/PIN ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ ಎಂಬ ಸುರಕ್ಷತಾ ಸೂಚನೆ ಇದೆ",
            "kanglish": "OTP/PIN yarigu share madabedi anta safety warning ide",
            "matched": [],
        })

    if trusted_urls and not suspicious_urls and raw_score < 25:
        reasons.append({
            "id": "trusted_domain",
            "category": "safe_signal",
            "severity": "safe",
            "en": f"Web link belongs to a recognized official domain ({trusted_urls[0]})",
            "kn": f"ಈ ಲಿಂಕ್ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ಗೆ ({trusted_urls[0]}) ಸೇರಿದೆ",
            "kanglish": f"Ee link official website ({trusted_urls[0]}) ge seride",
            "matched": trusted_urls[:2],
        })

    risk_score = max(0, min(100, raw_score))
    risk_level, verdict, summary, next_steps = build_verdict_bundle(risk_score)

    # Deduplicate highlights while preserving order
    unique_highlights: list[str] = []
    for h in highlights:
        if h not in unique_highlights:
            unique_highlights.append(h)

    highlight_details: list[dict[str, str]] = []
    for term in unique_highlights[:10]:
        matching_reasons = [
            r for r in reasons
            if r.get("severity") != "safe" and term in r.get("matched", [])
        ]
        if not matching_reasons:
            matching_reasons = [
                r for r in reasons
                if r.get("severity") != "safe"
                and any(term.lower() in m.lower() or m.lower() in term.lower() for m in r.get("matched", []))
            ]
        if matching_reasons:
            highlight_details.append({
                "term": term,
                "severity": matching_reasons[0]["severity"],
                "en": " • ".join(dict.fromkeys(r["en"] for r in matching_reasons)),
                "kn": " • ".join(dict.fromkeys(r["kn"] for r in matching_reasons)),
                "kanglish": " • ".join(dict.fromkeys(r["kanglish"] for r in matching_reasons)),
            })

    return {
        "risk_score": risk_score,
        "rule_score": risk_score,
        "analysis_mode": "rules_only",
        "risk_level": risk_level,
        "detected_languages": detected_languages,
        "verdict": verdict,
        "summary": summary,
        "reasons": reasons,
        "highlights": unique_highlights[:10],
        "highlight_details": highlight_details,
        "urls_found": [uf.url for uf in url_findings],
        "suspicious_urls": suspicious_urls,
        "next_steps": next_steps,
        "ui_lang": ui_lang if ui_lang in ("en", "kn", "kanglish") else "en",
    }
