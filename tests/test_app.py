"""
tests/test_app.py - Integration and Web Route Tests for FraudGuard
Validates all Flask endpoints, form submissions, redirects, and edge cases.
"""

import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import app
import database


class TestFraudGuardApp(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        self.client = app.test_client()
        database.init_db()

    def test_dashboard_route(self):
        """Dashboard should render with 200 OK, no sidebar, and one unified search bar."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Totally Legit Detector", response.data)
        self.assertIn(b"Security Dashboard", response.data)
        self.assertNotIn(b'class="sidebar"', response.data)
        self.assertEqual(response.data.count(b"<form "), 1)

    def test_unified_analyze_post(self):
        """Unified search bar routes both URLs and messages cleanly."""
        res_url = self.client.post("/analyze", data={
            "query": "http://192.0.2.1/login"
        }, follow_redirects=True)
        self.assertEqual(res_url.status_code, 200)
        self.assertIn(b"IP Address Used as Hostname", res_url.data)

        res_msg = self.client.post("/analyze", data={
            "query": "Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net"
        }, follow_redirects=True)
        self.assertEqual(res_msg.status_code, 200)
        self.assertIn(b"High Risk", res_msg.data)

        res_empty = self.client.post("/analyze", data={
            "query": "   "
        }, follow_redirects=True)
        self.assertEqual(res_empty.status_code, 200)
        self.assertIn(b"Please enter a message or URL", res_empty.data)

    def test_message_analysis_get(self):
        """Analyze message page should render with 200 OK."""
        response = self.client.get("/analyze/message")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Message Threat Analysis", response.data)

    def test_message_analysis_post(self):
        """Posting a message should process detection and redirect to result page."""
        response = self.client.post("/analyze/message", data={
            "content": "Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net",
            "input_type": "SMS"
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"High Risk", response.data)
        self.assertIn(b"Technical Breakdown", response.data)
        self.assertIn(b"Safety Recommendations", response.data)

    def test_message_analysis_empty_post(self):
        """Posting empty text should trigger flash validation error and redirect."""
        response = self.client.post("/analyze/message", data={
            "content": "   ",
            "input_type": "SMS"
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Please enter or paste message text", response.data)

    def test_url_analysis_post(self):
        """Posting a URL should process detection and redirect to result page."""
        response = self.client.post("/analyze/url", data={
            "url": "http://192.0.2.1/login"
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IP Address Used as Hostname", response.data)

    def test_url_analysis_empty_post(self):
        """Posting empty URL should show validation error."""
        response = self.client.post("/analyze/url", data={
            "url": ""
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Please enter a valid URL", response.data)

    def test_history_and_clear(self):
        """History view should render, show records, and support clear history."""
        # Ensure at least 1 record
        self.client.post("/analyze/message", data={
            "content": "Test history message entry",
            "input_type": "General Text"
        })

        hist_res = self.client.get("/history")
        self.assertEqual(hist_res.status_code, 200)
        self.assertIn(b"Test history message entry", hist_res.data)

        # Clear history
        clear_res = self.client.post("/history/clear", follow_redirects=True)
        self.assertEqual(clear_res.status_code, 200)
        self.assertIn(b"history has been successfully cleared", clear_res.data)

    def test_statistics_with_empty_and_populated_database(self):
        """Statistics page must render cleanly when DB is empty and when populated."""
        database.clear_history()
        # Empty state check
        res_empty = self.client.get("/statistics")
        self.assertEqual(res_empty.status_code, 200)
        self.assertIn(b"No Statistical Data Available Yet", res_empty.data)

        # Populate one record
        self.client.post("/analyze/message", data={
            "content": "Test stats message",
            "input_type": "SMS"
        })
        res_pop = self.client.get("/statistics")
        self.assertEqual(res_pop.status_code, 200)
        self.assertIn(b"Classification Distribution", res_pop.data)

    def test_about_page(self):
        """About page should render correctly."""
        response = self.client.get("/about")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"About Totally Legit Detector", response.data)
        self.assertIn(b"Scoring Rules", response.data)
        self.assertIn(b"Prototype Limitations", response.data)

    def test_api_endpoints(self):
        """JSON API endpoints for message and URL."""
        res_msg = self.client.post("/api/analyze/message", json={
            "content": "Urgent! Send OTP to unblock card",
            "input_type": "SMS"
        })
        self.assertEqual(res_msg.status_code, 200)
        json_data = res_msg.get_json()
        self.assertTrue(json_data["is_valid"])
        self.assertIn("risk_score", json_data)

        res_url = self.client.post("/api/analyze/url", json={
            "url": "http://sbl-login.net/verify"
        })
        self.assertEqual(res_url.status_code, 200)
        url_json = res_url.get_json()
        self.assertTrue(url_json["is_valid"])
        self.assertIn("hostname", url_json)


if __name__ == "__main__":
    unittest.main()
