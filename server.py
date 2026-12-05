"""
HTTP Backend Server for NammaShield (Kannada, Kanglish & Multilingual Phishing Analyzer).
Serves REST API endpoints and the elderly-friendly frontend static files.
Zero third-party dependencies — runs with standard Python 3.
"""

from __future__ import annotations

import base64
import binascii
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.request
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Support both nested layout (backend/ + frontend/) and flat root layout
HERE = Path(__file__).resolve().parent
if (HERE / "index.html").exists() and (HERE / "analyzer.py").exists():
    BASE_DIR = HERE
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    from analyzer import analyze_message, build_verdict_bundle, merge_ai_assessment  # noqa: E402
    from samples import SAMPLE_MESSAGES  # noqa: E402
    FRONTEND_DIR = HERE
else:
    BASE_DIR = HERE.parent
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    from backend.analyzer import analyze_message, build_verdict_bundle, merge_ai_assessment  # noqa: E402
    from backend.samples import SAMPLE_MESSAGES  # noqa: E402
    FRONTEND_DIR = BASE_DIR / "frontend"

ALLOWED_STATIC_FILES = {"index.html", "styles.css", "app.js"}
ALLOWED_IMAGE_MIMES = {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"}
MAX_REQUEST_BYTES = 6 * 1024 * 1024  # 6 MB limit (supports pasted/uploaded screenshots)


def get_ai_provider_config() -> dict[str, str] | None:
    """
    Detect configured AI API provider from environment variables.
    Supports Google Gemini, Groq, and OpenAI (or any OpenAI-compatible AI_BASE_URL).
    """
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if gemini_key:
        model = os.environ.get("GEMINI_MODEL", os.environ.get("AI_MODEL", "gemini-2.5-flash")).strip()
        return {
            "provider": "Gemini",
            "api_key": gemini_key,
            "model": model,
            "kind": "gemini",
        }

    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    if groq_key:
        model = os.environ.get("AI_MODEL", "llama-3.3-70b-versatile").strip()
        return {
            "provider": "Groq",
            "api_key": groq_key,
            "model": model,
            "base_url": "https://api.groq.com/openai/v1/chat/completions",
            "kind": "openai_compat",
        }

    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if openai_key:
        model = os.environ.get("AI_MODEL", "gpt-4o-mini").strip()
        base_url = os.environ.get("AI_BASE_URL", "https://api.openai.com/v1/chat/completions").strip()
        return {
            "provider": "OpenAI",
            "api_key": openai_key,
            "model": model,
            "base_url": base_url,
            "kind": "openai_compat",
        }

    return None


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    """Extract a JSON object from raw model text, stripping optional code fences."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(cleaned[start:end + 1])
                return parsed if isinstance(parsed, dict) else None
            except ValueError:
                return None
        return None


def _build_ai_prompt(message: str, heuristic_result: dict[str, Any]) -> str:
    return (
        "You are NammaShield's cybersecurity AI helping protect elderly users in Karnataka from SMS/WhatsApp scams "
        "in Kannada, Kanglish (Romanized Kannada), English, Hindi, or Hinglish.\n"
        f"Local rule score: {heuristic_result['risk_score']}/100 ({heuristic_result['risk_level']}).\n"
        "Analyze the message carefully for social engineering, urgency, impersonation, fake credit/claim traps, "
        "malicious links, remote-access requests, or benign family/official bank alerts.\n"
        "Return ONLY valid JSON with these exact keys:\n"
        "{\n"
        '  "ai_risk_score": <integer 0-100>,\n'
        '  "intent": "<short 2-5 word label, e.g. Fake Bank Credit Scam or Safe Family Message>",\n'
        '  "reasoning_en": "<1-2 simple sentences for an elderly user>",\n'
        '  "reasoning_kn": "<1-2 simple Kannada sentences>",\n'
        '  "reasoning_kanglish": "<1-2 simple Kanglish sentences>",\n'
        '  "extra_red_flags": [{"en": "...", "kn": "...", "kanglish": "..."}]\n'
        "}\n\n"
        f"Message:\n{message[:1800]}"
    )


def run_ai_api_analysis(message: str, heuristic_result: dict[str, Any]) -> dict[str, Any] | None:
    """
    Call the configured AI API (Gemini / Groq / OpenAI) for structured phishing analysis.
    Returns None gracefully if no key is configured or if the network call fails.
    """
    cfg = get_ai_provider_config()
    if not cfg:
        return None

    prompt = _build_ai_prompt(message, heuristic_result)
    try:
        if cfg["kind"] == "gemini":
            endpoint = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{cfg['model']}:generateContent?key={cfg['api_key']}"
            )
            payload = json.dumps({
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": 0.1,
                    "responseMimeType": "application/json",
                },
            }).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
        else:
            payload = json.dumps({
                "model": cfg["model"],
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": "Return strict JSON only."},
                    {"role": "user", "content": prompt},
                ],
            }).encode("utf-8")
            req = urllib.request.Request(
                cfg["base_url"],
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {cfg['api_key']}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw_text = body["choices"][0]["message"]["content"]

        parsed = _extract_json_object(raw_text)
        if not parsed:
            return None
        parsed["provider"] = cfg["provider"]
        parsed["model"] = cfg["model"]
        return parsed
    except (urllib.error.URLError, KeyError, IndexError, TimeoutError, ValueError, OSError):
        return None


def _clean_image_payload(image_base64: str, image_mime: str) -> tuple[str, str]:
    """Validate and normalize base64 screenshot data and MIME type."""
    raw_b64 = (image_base64 or "").strip()
    mime = (image_mime or "").strip().lower()
    if raw_b64.startswith("data:") and ";base64," in raw_b64:
        header, raw_b64 = raw_b64.split(";base64,", 1)
        if not mime:
            mime = header[5:].split(";", 1)[0].strip().lower()

    if mime == "image/jpg":
        mime = "image/jpeg"
    if mime not in ALLOWED_IMAGE_MIMES:
        raise ValueError("Unsupported screenshot format. Please use PNG, JPG, WEBP, or GIF.")

    compact_b64 = "".join(raw_b64.split())
    if not compact_b64:
        raise ValueError("Screenshot image data is empty.")

    try:
        decoded = base64.b64decode(compact_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid screenshot image encoding.") from exc

    if len(decoded) > 4 * 1024 * 1024:
        raise ValueError("Screenshot is too large (max 4 MB).")

    return base64.b64encode(decoded).decode("ascii"), mime


def run_ai_image_analysis(
    image_base64: str,
    image_mime: str,
    optional_text: str = "",
) -> dict[str, Any] | None:
    """
    Use multimodal AI Vision (Gemini / OpenAI / Groq Vision) to read text from a
    pasted/uploaded screenshot and assess phishing/scam risk.
    """
    cfg = get_ai_provider_config()
    if not cfg:
        return None

    prompt = (
        "You are NammaShield's cybersecurity AI helping protect elderly users in Karnataka from SMS/WhatsApp/email scams.\n"
        "Carefully read ALL text visible inside this screenshot (including Kannada script, Kanglish, English, Hindi, "
        "links/URLs, phone numbers, QR prompts, and fake bank/government logos).\n"
        + (f"User also typed: {optional_text[:500]}\n" if optional_text.strip() else "")
        + "Return ONLY valid JSON with these exact keys:\n"
        "{\n"
        '  "extracted_text": "<exact text transcribed from the screenshot>",\n'
        '  "ai_risk_score": <integer 0-100>,\n'
        '  "intent": "<short 2-5 word label, e.g. Fake Bank Credit Scam or Safe Family Message>",\n'
        '  "reasoning_en": "<1-2 simple sentences for an elderly user>",\n'
        '  "reasoning_kn": "<1-2 simple Kannada sentences>",\n'
        '  "reasoning_kanglish": "<1-2 simple Kanglish sentences>",\n'
        '  "extra_red_flags": [{"en": "...", "kn": "...", "kanglish": "..."}]\n'
        "}"
    )

    try:
        if cfg["kind"] == "gemini":
            endpoint = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{cfg['model']}:generateContent?key={cfg['api_key']}"
            )
            payload = json.dumps({
                "contents": [{
                    "parts": [
                        {"text": prompt},
                        {"inlineData": {"mimeType": image_mime, "data": image_base64}},
                    ]
                }],
                "generationConfig": {
                    "temperature": 0.1,
                    "responseMimeType": "application/json",
                },
            }).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
            used_model = cfg["model"]
        else:
            used_model = (
                os.environ.get("GROQ_VISION_MODEL", "meta-llama/llama-4-scout-17b-16e-instruct").strip()
                if cfg["provider"] == "Groq"
                else cfg["model"]
            )
            payload = json.dumps({
                "model": used_model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": "Return strict JSON only."},
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {"type": "image_url", "image_url": {"url": f"data:{image_mime};base64,{image_base64}"}},
                        ],
                    },
                ],
            }).encode("utf-8")
            req = urllib.request.Request(
                cfg["base_url"],
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {cfg['api_key']}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw_text = body["choices"][0]["message"]["content"]

        parsed = _extract_json_object(raw_text)
        if not parsed:
            return None
        parsed["provider"] = cfg["provider"]
        parsed["model"] = used_model
        return parsed
    except (urllib.error.URLError, KeyError, IndexError, TimeoutError, ValueError, OSError):
        return None


class PhishingAnalyzerHandler(BaseHTTPRequestHandler):
    server_version = "NammaShield/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise server log
        sys.stderr.write(f"[NammaShield] {self.address_string()} - {format % args}\n")

    def _send_json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, file_path: Path) -> None:
        if not file_path.exists() or not file_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        mime, _ = mimetypes.guess_type(str(file_path))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type = f"{content_type}; charset=utf-8"

        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route == "/api/health":
            ai_cfg = get_ai_provider_config()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "NammaShield Phishing Risk Analyzer",
                    "languages_supported": ["Kannada", "Kanglish", "English", "Hinglish / Hindi"],
                    "ai_enrichment_enabled": ai_cfg is not None,
                    "ai_provider": ai_cfg["provider"] if ai_cfg else None,
                    "ai_model": ai_cfg["model"] if ai_cfg else None,
                },
            )
            return

        if route == "/api/samples":
            self._send_json(HTTPStatus.OK, {"samples": SAMPLE_MESSAGES})
            return

        # Serve frontend assets safely
        if route == "/" or route == "":
            self._send_file(FRONTEND_DIR / "index.html")
            return

        rel = route.lstrip("/")
        if rel not in ALLOWED_STATIC_FILES:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return

        target = (FRONTEND_DIR / rel).resolve()
        try:
            target.relative_to(FRONTEND_DIR.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return

        self._send_file(target)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/analyze":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        content_length = self.headers.get("Content-Length")
        if not content_length:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing Content-Length header"})
            return

        try:
            length = int(content_length)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
            return

        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE if length > MAX_REQUEST_BYTES else HTTPStatus.BAD_REQUEST,
                {"error": f"Request size must be between 1 and {MAX_REQUEST_BYTES} bytes."},
            )
            return

        raw_body = self.rfile.read(length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        if not isinstance(payload, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
            return

        message = payload.get("message", "")
        image_base64 = payload.get("image_base64", "")
        image_mime = payload.get("image_mime_type", "")
        ui_lang = str(payload.get("ui_lang", "en"))
        use_ai = bool(payload.get("use_ai", True))

        has_text = isinstance(message, str) and bool(message.strip())
        has_image = isinstance(image_base64, str) and bool(image_base64.strip())

        if not has_text and not has_image:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Please enter a message or paste/upload a screenshot to check.",
                    "error_kn": "ದಯವಿಟ್ಟು ಸಂದೇಶವನ್ನು ಹಾಕಿ ಅಥವಾ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ (Screenshot) ಅಪ್‌ಲೋಡ್ ಮಾಡಿ.",
                    "error_kanglish": "Dayavittu message type madi athava screenshot paste/upload madi.",
                },
            )
            return

        if has_image:
            try:
                clean_b64, clean_mime = _clean_image_payload(image_base64, str(image_mime))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if not get_ai_provider_config():
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "error": "Screenshot scanning needs a Gemini or OpenAI API key configured on the server. Or paste the message text directly.",
                        "error_kn": "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಓದಲು ಸರ್ವರ್‌ನಲ್ಲಿ Gemini API Key ಬೇಕಾಗುತ್ತದೆ. ಅಥವಾ ಸಂದೇಶದ ಪಠ್ಯವನ್ನು ನೇರವಾಗಿ ಪೇಸ್ಟ್ ಮಾಡಿ.",
                        "error_kanglish": "Screenshot scan madalu server nalli Gemini API Key beku. Athava text na direct paste madi.",
                    },
                )
                return

            vision_data = run_ai_image_analysis(clean_b64, clean_mime, optional_text=message if has_text else "")
            if not vision_data:
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "error": "Could not read the screenshot right now. Please try a clearer image or paste the message text.",
                        "error_kn": "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಓದಲು ಸಾಧ್ಯವಾಗಲಿಲ್ಲ. ದಯವಿಟ್ಟು ಸ್ಪಷ್ಟವಾದ ಚಿತ್ರ ಹಾಕಿ ಅಥವಾ ಪಠ್ಯವನ್ನು ಪೇಸ್ಟ್ ಮಾಡಿ.",
                        "error_kanglish": "Screenshot odalu aaglilla. Clear image haki athava text paste madi.",
                    },
                )
                return

            extracted_text = str(vision_data.get("extracted_text", "")).strip()
            combined_parts = [p for p in (message.strip() if has_text else "", extracted_text) if p]
            combined_text = "\n".join(combined_parts)

            if combined_text:
                base_result = analyze_message(combined_text, ui_lang=ui_lang)
            else:
                risk_level, verdict, summary, next_steps = build_verdict_bundle(0)
                base_result = {
                    "risk_score": 0,
                    "rule_score": 0,
                    "analysis_mode": "rules_only",
                    "risk_level": risk_level,
                    "detected_languages": ["Screenshot"],
                    "verdict": verdict,
                    "summary": summary,
                    "reasons": [],
                    "highlights": [],
                    "highlight_details": [],
                    "urls_found": [],
                    "suspicious_urls": [],
                    "next_steps": next_steps,
                    "ui_lang": ui_lang if ui_lang in ("en", "kn", "kanglish") else "en",
                }

            result = merge_ai_assessment(base_result, vision_data)
            result["extracted_text"] = extracted_text
            result["input_type"] = "text_and_screenshot" if has_text else "screenshot"
            self._send_json(HTTPStatus.OK, result)
            return

        result = analyze_message(message, ui_lang=ui_lang)
        result["input_type"] = "text"
        if use_ai:
            ai_data = run_ai_api_analysis(message, result)
            if ai_data:
                result = merge_ai_assessment(result, ai_data)

        self._send_json(HTTPStatus.OK, result)


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), PhishingAnalyzerHandler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    server = create_server(host=host, port=port)
    print(f"NammaShield running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down NammaShield...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
