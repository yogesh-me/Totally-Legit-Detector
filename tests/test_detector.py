"""
tests/test_detector.py - Unit Tests for FraudGuard Scam & Fraud Detection
Validates Cases A, B, C, D, E specified in the project requirements.
"""

import unittest
import os
import sys

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from detector import analyze_message, analyze_url
import database


class TestFraudGuardDetector(unittest.TestCase):

    def setUp(self):
        database.init_db()

    def test_case_a_suspicious_banking_message(self):
        """Case A: Suspicious banking message demanding immediate OTP verification."""
        text = "Your bank account will be blocked. Verify your OTP immediately at http://example-login.net"
        result = analyze_message(text, input_type="SMS")

        self.assertTrue(result["is_valid"])
        self.assertIn(result["classification"], ["Suspicious", "High Risk"])
        self.assertGreaterEqual(result["risk_score"], 50)
        
        # Check indicators detected
        indicator_titles = [ind["title"] for ind in result["indicators"]]
        self.assertTrue(any("Urgent" in t or "Threat" in t for t in indicator_titles))
        self.assertTrue(any("Credentials" in t or "Banking" in t for t in indicator_titles))
        self.assertTrue(len(result["recommendations"]) > 0)
        self.assertIn("disclaimer", result)

    def test_case_b_prize_scam(self):
        """Case B: Prize scam with advance processing fee."""
        text = "Congratulations! You have won a free prize. Pay a processing fee to claim your reward."
        result = analyze_message(text, input_type="SMS")

        self.assertTrue(result["is_valid"])
        self.assertIn(result["classification"], ["Suspicious", "High Risk"])
        self.assertGreaterEqual(result["risk_score"], 30)

        indicator_titles = [ind["title"] for ind in result["indicators"]]
        self.assertTrue(any("Reward" in t or "Lottery" in t or "Fee" in t for t in indicator_titles))

    def test_case_c_ordinary_message(self):
        """Case C: Ordinary message should be Safe / Low Risk with disclaimer."""
        text = "Hi, we are meeting at the library at 4 PM. See you there."
        result = analyze_message(text, input_type="General Text")

        self.assertTrue(result["is_valid"])
        self.assertEqual(result["classification"], "Safe / Low Risk")
        self.assertLess(result["risk_score"], 30)
        # Check disclaimer exists and does NOT claim guaranteed safety
        self.assertIn("disclaimer", result)
        self.assertTrue(any("does not guarantee safety" in r.lower() for r in result["recommendations"]))

    def test_case_d_url_with_ip_address(self):
        """Case D: URL with an IP address host."""
        url = "http://192.0.2.1/login"
        result = analyze_url(url)

        self.assertTrue(result["is_valid"])
        self.assertTrue(result["has_ip"])
        self.assertIn(result["classification"], ["Suspicious", "High Risk"])
        self.assertGreaterEqual(result["risk_score"], 40)

        indicator_titles = [ind["title"] for ind in result["indicators"]]
        self.assertTrue(any("IP Address" in t for t in indicator_titles))

    def test_case_e_empty_input(self):
        """Case E: Empty input handling without crashing."""
        msg_result = analyze_message("   ", input_type="SMS")
        self.assertFalse(msg_result["is_valid"])
        self.assertIn("error", msg_result)

        url_result = analyze_url("")
        self.assertFalse(url_result["is_valid"])
        self.assertIn("error", url_result)

    def test_reference_image_sbi_sample(self):
        """Test specific sample from the project prompt reference image."""
        text = "Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net"
        result = analyze_message(text, input_type="SMS")

        self.assertTrue(result["is_valid"])
        self.assertEqual(result["classification"], "High Risk")
        self.assertGreaterEqual(result["risk_score"], 60)
        
        indicator_titles = [ind["title"] for ind in result["indicators"]]
        self.assertTrue(any("Urgent" in t for t in indicator_titles))
        self.assertTrue(any("Impersonation" in t or "SBI" in t for t in indicator_titles))
        self.assertTrue(any("Suspicious URL" in t for t in indicator_titles))

    def test_detection_without_ml_model(self):
        """Ensure system falls back gracefully to pure rule-based heuristics if ML is disabled."""
        import detector
        original_model = detector._ml_pipeline
        original_loaded = detector._ml_loaded
        try:
            # Force ML model to be None
            detector._ml_pipeline = None
            detector._ml_loaded = True
            
            text = "Your bank account will be blocked. Verify your OTP immediately at http://example-login.net"
            result = detector.analyze_message(text, input_type="SMS")
            self.assertTrue(result["is_valid"])
            self.assertIn(result["classification"], ["Suspicious", "High Risk"])
            self.assertFalse(result["details"]["ml_available"])
        finally:
            detector._ml_pipeline = original_model
            detector._ml_loaded = original_loaded

    def test_database_operations(self):
        """Test save, retrieve, summary, and history queries."""
        text = "Test alert: Urgent OTP request"
        res = analyze_message(text, input_type="SMS")
        rec_id = database.save_analysis(res)
        
        self.assertIsNotNone(rec_id)
        saved = database.get_analysis_by_id(rec_id)
        self.assertIsNotNone(saved)
        self.assertEqual(saved["input_type"], "SMS")

        summary = database.get_dashboard_summary()
        self.assertGreaterEqual(summary["total"], 1)

        history = database.get_history(limit=10)
        self.assertTrue(len(history) >= 1)

    def test_vercel_env_uses_tmp_db(self):
        """When VERCEL is truthy, SQLite database path switches to /tmp/detector.db."""
        prev_vercel = os.environ.get("VERCEL")
        try:
            os.environ["VERCEL"] = "1"
            self.assertEqual(database.get_db_path(), "/tmp/detector.db")
            rec_id = database.save_analysis(analyze_message("Urgent OTP verify now", input_type="SMS"))
            self.assertIsNotNone(rec_id)
            self.assertTrue(os.path.exists("/tmp/detector.db"))
            saved = database.get_analysis_by_id(rec_id)
            self.assertIsNotNone(saved)
        finally:
            if prev_vercel is None:
                os.environ.pop("VERCEL", None)
            else:
                os.environ["VERCEL"] = prev_vercel
            if os.path.exists("/tmp/detector.db"):
                os.remove("/tmp/detector.db")

    def test_missing_or_unreadable_model_falls_back_gracefully(self):
        """Missing or corrupt model.joblib falls back cleanly to rule-based heuristics."""
        import tempfile
        import detector

        original_path = detector.MODEL_PATH
        original_model = detector._ml_pipeline
        original_loaded = detector._ml_loaded
        temp_file = None
        try:
            # Missing model file
            detector.MODEL_PATH = os.path.join(os.path.dirname(original_path), "missing_model.joblib")
            detector._ml_pipeline = None
            detector._ml_loaded = False
            self.assertIsNone(detector.get_ml_model())

            # Unreadable / invalid model payload
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tf.write(b"not a valid joblib archive")
                temp_file = tf.name
            detector.MODEL_PATH = temp_file
            detector._ml_pipeline = None
            detector._ml_loaded = False
            self.assertIsNone(detector.get_ml_model())

            res = detector.analyze_message(
                "Your bank account will be blocked. Verify your OTP immediately at http://example-login.net",
                input_type="SMS",
            )
            self.assertTrue(res["is_valid"])
            self.assertFalse(res["details"]["ml_available"])
            self.assertIn(res["classification"], ["Suspicious", "High Risk"])
        finally:
            detector.MODEL_PATH = original_path
            detector._ml_pipeline = original_model
            detector._ml_loaded = original_loaded
            if temp_file and os.path.exists(temp_file):
                os.remove(temp_file)


if __name__ == "__main__":
    unittest.main()
