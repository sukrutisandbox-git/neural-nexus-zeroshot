import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if (HERE / "analyzer.py").exists():
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    from analyzer import analyze_message, detect_languages, merge_ai_assessment, normalize_kanglish  # noqa: E402
    import server as server_mod  # noqa: E402
    from server import create_server  # noqa: E402
else:
    ROOT_DIR = HERE.parent
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from backend.analyzer import analyze_message, detect_languages, merge_ai_assessment, normalize_kanglish  # noqa: E402
    from backend import server as server_mod  # noqa: E402
    from backend.server import create_server  # noqa: E402


class TestAnalyzerEngine(unittest.TestCase):
    def test_kannada_bank_kyc_scam_is_danger(self):
        msg = (
            "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ SBI ಬ್ಯಾಂಕ್ ಖಾತೆ ಇಂದೇ ಬ್ಲಾಕ್ ಆಗಲಿದೆ! "
            "ತಕ್ಷಣ ಕೆವೈಸಿ ನವೀಕರಿಸಿ: http://sbi-kyc-update.xyz ಮತ್ತು ನಿಮ್ಮ OTP ಹಂಚಿಕೊಳ್ಳಿ."
        )
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "danger")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("Kannada", res["detected_languages"])
        self.assertTrue(len(res["reasons"]) >= 3)
        self.assertIn("http://sbi-kyc-update.xyz", res["suspicious_urls"])

    def test_kanglish_bescom_scam_with_spelling_variants(self):
        msg = (
            "Nimma BESCOM current bill kattilla. Ivattu ratri 9.30 ge power cut agutte! "
            "Taksana ee link click madi bit.ly/bescom-pay99 athava 9876543210 ge call madi."
        )
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "danger")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("Kanglish", res["detected_languages"])
        self.assertIn("bit.ly/bescom-pay99", res["suspicious_urls"])
        # Ensure '9.30' is NOT treated as a URL
        self.assertNotIn("9.30", res["urls_found"])

    def test_kanglish_lottery_anydesk_apk(self):
        msg = (
            "Abhinandanegalu! Nimge 5 laksha lottery bahumana bandide. "
            "AnyDesk app download madi mattu nimma UPI PIN haki."
        )
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "danger")
        self.assertGreaterEqual(res["risk_score"], 60)
        reason_ids = {r["id"] for r in res["reasons"]}
        self.assertIn("remote_access_or_apk", reason_ids)
        self.assertIn("reward_lottery_lure", reason_ids)

    def test_hinglish_scam_detected(self):
        msg = "Aapka SBI khata aaj band ho jayega! Turant KYC update karo bit.ly/sbi-kyc-in aur OTP bataye."
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "danger")
        self.assertIn("Hinglish / Hindi", res["detected_languages"])

    def test_english_digital_arrest_scam(self):
        msg = (
            "URGENT: CBI Cyber Crime has registered a police case on your illegal FedEx parcel. "
            "You are under digital arrest. Call 9811223344 within 2 hours."
        )
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "danger")
        self.assertGreaterEqual(res["risk_score"], 60)

    def test_safe_kannada_bank_otp_message(self):
        msg = (
            "ನಿಮ್ಮ SBI ಖಾತೆಗೆ ₹2,500 ಜಮಾ ಆಗಿದೆ. ನಿಮ್ಮ OTP ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. "
            "ಹೆಚ್ಚಿನ ಮಾಹಿತಿಗೆ https://sbi.co.in ಭೇಟಿ ನೀಡಿ."
        )
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "safe")
        self.assertLess(res["risk_score"], 25)
        self.assertEqual(res["suspicious_urls"], [])

    def test_safe_casual_kanglish_message(self):
        msg = "Amma, naale beligge 10 gantege manege baruttene. Oota ready maadabedi, naane tiffan tartini."
        res = analyze_message(msg)
        self.assertEqual(res["risk_level"], "safe")
        self.assertLess(res["risk_score"], 25)
        self.assertIn("Kanglish", res["detected_languages"])

    def test_rs_amount_not_parsed_as_url(self):
        msg = "Send Rs.500 for groceries when you come home."
        res = analyze_message(msg)
        self.assertEqual(res["urls_found"], [])
        self.assertEqual(res["risk_level"], "safe")

    def test_normalize_kanglish_variants(self):
        self.assertEqual(normalize_kanglish("khaate"), normalize_kanglish("khate"))
        self.assertEqual(normalize_kanglish("maadi"), normalize_kanglish("madi"))
        self.assertEqual(normalize_kanglish("takshana"), normalize_kanglish("taksana"))

    def test_empty_message_raises(self):
        with self.assertRaises(ValueError):
            analyze_message("   ")


class TestBackendAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_health_endpoint(self):
        with urllib.request.urlopen(self._url("/api/health")) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertIn("Kannada", data["languages_supported"])

    def test_samples_endpoint(self):
        with urllib.request.urlopen(self._url("/api/samples")) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
        self.assertGreaterEqual(len(data["samples"]), 4)

    def test_frontend_html_served(self):
        with urllib.request.urlopen(self._url("/")) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
        self.assertIn("Namma", html)
        self.assertIn("Shield", html)

    def test_analyze_endpoint_kannada(self):
        payload = json.dumps({
            "message": "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗಿದೆ, ತಕ್ಷಣ http://bit.ly/fake-kyc ಕ್ಲಿಕ್ ಮಾಡಿ OTP ಹೇಳಿ",
            "ui_lang": "kn",
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(data["risk_level"], "danger")
        self.assertIn("kn", data["verdict"])

    def test_analyze_endpoint_rejects_empty_message(self):
        payload = json.dumps({"message": "   "}).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

    def test_static_assets_and_path_traversal_blocked(self):
        for asset in ("/styles.css", "/app.js"):
            with urllib.request.urlopen(self._url(asset)) as resp:
                self.assertEqual(resp.status, 200)
        for blocked_path in ("/../backend/server.py", "/server.py"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self._url(blocked_path))
            self.assertIn(ctx.exception.code, (403, 404))
            ctx.exception.close()

    def test_kannada_gruhalakshmi_lure_with_suspicious_tld(self):
        msg = "ಗೃಹಲಕ್ಷ್ಮಿ ಯೋಜನೆ ₹2000 ಹಣ ಪಡೆಯಿರಿ! ತಕ್ಷಣ ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ: http://gruhalakshmi-apply.top"
        res = analyze_message(msg, ui_lang="kn")
        self.assertEqual(res["risk_level"], "danger")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("Kannada", res["detected_languages"])

    def test_fake_credited_money_claim_click_link_scams(self):
        en_msg = (
            "Dear Sir,\n"
            "You SBI A/C xxxxxxxx900 has been credited 1000 Rs\n"
            "only\n"
            "To claim this money, click the link below"
        )
        res_en = analyze_message(en_msg)
        self.assertEqual(res_en["risk_level"], "danger")
        self.assertGreaterEqual(res_en["risk_score"], 60)
        self.assertTrue(len(res_en["highlight_details"]) >= 1)
        self.assertIn("en", res_en["highlight_details"][0])
        self.assertIn("kn", res_en["highlight_details"][0])
        self.assertIn("kanglish", res_en["highlight_details"][0])

        kn_msg = "ನಿಮ್ಮ SBI ಖಾತೆಗೆ ₹1000 ಜಮಾ ಆಗಿದೆ. ಈ ಹಣ ಪಡೆಯಲು ಕೆಳಗಿನ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ"
        res_kn = analyze_message(kn_msg)
        self.assertEqual(res_kn["risk_level"], "danger")
        self.assertGreaterEqual(res_kn["risk_score"], 60)

        kg_msg = "Nimma SBI account ge 1000 Rs credit agide. Ee hana padeyalu kelagina link click madi"
        res_kg = analyze_message(kg_msg)
        self.assertEqual(res_kg["risk_level"], "danger")
        self.assertGreaterEqual(res_kg["risk_score"], 60)

    def test_hybrid_ai_merge_upgrades_subtle_scam_and_preserves_rule_traps(self):
        subtle_base = analyze_message("Uncle, nan friend hospital alli iddare, 5000 kalistira?")
        self.assertEqual(subtle_base["risk_level"], "safe")
        upgraded = merge_ai_assessment(
            subtle_base,
            {
                "provider": "Gemini",
                "model": "gemini-2.5-flash",
                "ai_risk_score": 88,
                "intent": "Emergency Impersonation Scam",
                "reasoning_en": "This pretends to be a relative/friend in a hospital emergency asking for money.",
                "reasoning_kn": "ತುರ್ತು ಆಸ್ಪತ್ರೆ ನೆಪ ಹೇಳಿ ಹಣ ಕೇಳುತ್ತಿರುವ ವಂಚನೆ ಇರಬಹುದು.",
                "reasoning_kanglish": "Hospital emergency anta helikondu hana keluva scam irabahudu.",
                "extra_red_flags": [
                    {
                        "en": "Emotional emergency money request without verification",
                        "kn": "ಪರಿಶೀಲನೆ ಇಲ್ಲದೆ ತುರ್ತು ಹಣ ಕೇಳುತ್ತಿದೆ",
                        "kanglish": "Verify madade emergency hana keluttide",
                    }
                ],
            },
        )
        self.assertEqual(upgraded["analysis_mode"], "hybrid_ai")
        self.assertEqual(upgraded["risk_level"], "danger")
        self.assertGreaterEqual(upgraded["risk_score"], 65)
        self.assertEqual(upgraded["ai_analysis"]["intent"], "Emergency Impersonation Scam")

        # High-confidence rule traps must never be downgraded by a low AI score
        trap_base = analyze_message("Nimma SBI account block agutte, AnyDesk download madi OTP heli")
        self.assertGreaterEqual(trap_base["risk_score"], 60)
        preserved = merge_ai_assessment(trap_base, {"ai_risk_score": 10, "reasoning_en": "Uncertain"})
        self.assertEqual(preserved["risk_level"], "danger")
        self.assertGreaterEqual(preserved["risk_score"], trap_base["risk_score"])

    def test_api_analyze_uses_ai_layer_when_available_and_falls_back_cleanly(self):
        mock_ai = {
            "provider": "Gemini",
            "model": "gemini-2.5-flash",
            "ai_risk_score": 82,
            "intent": "Impersonation Money Request",
            "reasoning_en": "Asks for urgent money transfer pretending to be a known person.",
            "reasoning_kn": "ಪರಿಚಿತರಂತೆ ನಟಿಸಿ ತುರ್ತಾಗಿ ಹಣ ಕಳುಹಿಸಲು ಕೇಳುತ್ತಿದೆ.",
            "reasoning_kanglish": "Parichitara thara natisi urgent hana kalsalu keluttide.",
            "extra_red_flags": [],
        }
        payload = json.dumps({"message": "Hi uncle, urgent 3000 Rs gpay madi", "ui_lang": "en", "use_ai": True}).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with mock.patch.object(server_mod, "run_ai_api_analysis", return_value=mock_ai):
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(data["analysis_mode"], "hybrid_ai")
        self.assertEqual(data["risk_level"], "danger")
        self.assertEqual(data["ai_analysis"]["provider"], "Gemini")

        # Without AI (fallback), endpoint still returns valid rules_only response
        req2 = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with mock.patch.object(server_mod, "run_ai_api_analysis", return_value=None):
            with urllib.request.urlopen(req2) as resp2:
                self.assertEqual(resp2.status, 200)
                data2 = json.loads(resp2.read().decode("utf-8"))
        self.assertEqual(data2["analysis_mode"], "rules_only")

    def test_api_analyze_screenshot_success_and_validation(self):
        # 1x1 transparent PNG in base64
        tiny_png_b64 = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
            "+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        mock_vision = {
            "provider": "Gemini",
            "model": "gemini-2.5-flash",
            "extracted_text": "Dear Sir, You SBI A/C xxxxxxxx900 has been credited 1000 Rs. To claim this money, click the link below",
            "ai_risk_score": 92,
            "intent": "Fake Bank Credit Scam",
            "reasoning_en": "Screenshot shows a fake SBI credit message asking you to click a link to claim money.",
            "reasoning_kn": "ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ನಲ್ಲಿ ನಕಲಿ SBI ಹಣದ ಸಂದೇಶವಿದ್ದು ಲಿಂಕ್ ಒತ್ತಲು ಹೇಳುತ್ತಿದೆ.",
            "reasoning_kanglish": "Screenshot nalli fake SBI credit message iddu link click madalu heluttide.",
            "extra_red_flags": [],
        }
        payload = json.dumps({
            "message": "",
            "image_base64": tiny_png_b64,
            "image_mime_type": "image/png",
            "ui_lang": "en",
        }).encode("utf-8")
        req = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with (
            mock.patch.object(server_mod, "get_ai_provider_config", return_value={"provider": "Gemini", "model": "gemini-2.5-flash", "api_key": "test", "kind": "gemini"}),
            mock.patch.object(server_mod, "run_ai_image_analysis", return_value=mock_vision),
        ):
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))

        self.assertEqual(data["risk_level"], "danger")
        self.assertGreaterEqual(data["risk_score"], 85)
        self.assertEqual(data["input_type"], "screenshot")
        self.assertEqual(data["analysis_mode"], "hybrid_ai")
        self.assertIn("SBI A/C", data["extracted_text"])
        self.assertTrue(len(data["highlight_details"]) >= 1)

        # Unsupported image format returns 400
        bad_req = urllib.request.Request(
            self._url("/api/analyze"),
            data=json.dumps({
                "image_base64": tiny_png_b64,
                "image_mime_type": "image/bmp",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_req)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()

        # Screenshot without any AI key configured returns clear 400 guidance
        nokey_req = urllib.request.Request(
            self._url("/api/analyze"),
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with mock.patch.object(server_mod, "get_ai_provider_config", return_value=None):
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(nokey_req)
            self.assertEqual(ctx2.exception.code, 400)
            ctx2.exception.close()


if __name__ == "__main__":
    unittest.main()
