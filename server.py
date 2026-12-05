"""
HTTP Backend Server for NammaShield (Kannada, Kanglish & Multilingual Phishing Analyzer).
Serves REST API endpoints and the elderly-friendly frontend static files.
Zero third-party dependencies — runs with standard Python 3.
"""

from __future__ import annotations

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
    from analyzer import analyze_message  # noqa: E402
    from samples import SAMPLE_MESSAGES  # noqa: E402
    FRONTEND_DIR = HERE
else:
    BASE_DIR = HERE.parent
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    from backend.analyzer import analyze_message  # noqa: E402
    from backend.samples import SAMPLE_MESSAGES  # noqa: E402
    FRONTEND_DIR = BASE_DIR / "frontend"

ALLOWED_STATIC_FILES = {"index.html", "styles.css", "app.js"}
MAX_REQUEST_BYTES = 32 * 1024  # 32 KB limit per message payload


def optional_ai_second_opinion(message: str, heuristic_result: dict[str, Any]) -> dict[str, Any] | None:
    """
    Optional AI second-opinion hook when GEMINI_API_KEY is configured in the environment.
    Never required — the local multilingual analyzer works 100% offline.
    """
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    prompt = (
        "You are helping protect elderly users in Karnataka from SMS/WhatsApp phishing in Kannada, Kanglish, English, or Hindi. "
        f"Local rule score is {heuristic_result['risk_score']}/100 ({heuristic_result['risk_level']}). "
        "Give a 2-sentence plain warning or reassurance in simple English and simple Kannada. "
        f"Message:\n{message[:1500]}"
    )
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        text = body["candidates"][0]["content"]["parts"][0]["text"].strip()
        return {"model": model, "note": text}
    except (urllib.error.URLError, KeyError, IndexError, TimeoutError, ValueError):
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
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "NammaShield Phishing Risk Analyzer",
                    "languages_supported": ["Kannada", "Kanglish", "English", "Hinglish / Hindi"],
                    "ai_enrichment_enabled": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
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
        ui_lang = str(payload.get("ui_lang", "en"))
        use_ai = bool(payload.get("use_ai", False))

        if not isinstance(message, str) or not message.strip():
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Please enter or paste a message to check.",
                    "error_kn": "ದಯವಿಟ್ಟು ಪರಿಶೀಲಿಸಲು ಸಂದೇಶವನ್ನು ಟೈಪ್ ಮಾಡಿ ಅಥವಾ ಪೇಸ್ಟ್ ಮಾಡಿ.",
                    "error_kanglish": "Dayavittu check madalu message type athava paste madi.",
                },
            )
            return

        result = analyze_message(message, ui_lang=ui_lang)
        if use_ai:
            ai_note = optional_ai_second_opinion(message, result)
            if ai_note:
                result["ai_note"] = ai_note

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
