import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from analysis import aggregate_events, assess_threats, get_risk_level
from monitor import send_email
from sources import fetch_virustotal, load_demo_reputation, load_suricata

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "config.example.json").read_text())
LOG = ROOT / CONFIG["log_path"]
DEMO = ROOT / CONFIG["demo_reputation_path"]


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        events, self.status = load_suricata(LOG)
        self.rows = aggregate_events(events, 60)
        vt, _ = load_demo_reputation(DEMO, [r["ip"] for r in self.rows])
        self.threats = assess_threats(self.rows, vt, CONFIG)

    def test_answers_ignored(self):
        self.assertEqual(self.status["ignored_records"], 4)
        self.assertEqual(sum(r["event_count"] for r in self.rows), 72)

    def test_scores(self):
        self.assertEqual([r["risk_score"] for r in self.threats],
                         [100, 57, 30, 6.5])

    def test_actions(self):
        self.assertEqual([r["actions"][-1] for r in self.threats],
                         ["simulate_block", "notify", "review", "log"])

    def test_boundaries(self):
        levels = [get_risk_level(x, CONFIG) for x in (24.9, 25, 50, 75)]
        self.assertEqual(levels, ["low", "medium", "high", "critical"])

    def test_no_vt(self):
        rows = assess_threats(self.rows, {}, CONFIG)
        self.assertTrue(rows)
        self.assertTrue(all(r["risk_is_partial"] for r in rows))
        self.assertIsNone(rows[0]["vt_malicious"])

    def test_vt_only(self):
        vt = {"1.1.1.1": {"status": "ok", "malicious": 3}}
        self.assertEqual(assess_threats([], vt, CONFIG)[0]["risk_score"], 15)

    def test_window(self):
        events = [dict(ip="192.0.2.1", event_type="dns", severity=None,
                       timestamp="2025-01-01T12:" + t + "Z")
                  for t in ("01:00", "00:00", "00:59")]
        self.assertEqual(aggregate_events(events, 60)[0]["peak_dns_requests"], 2)

    def test_quiet_ip(self):
        self.assertNotIn("198.51.100.50", [r["ip"] for r in self.threats])


class SourceTests(unittest.TestCase):
    def test_broken_lines(self):
        line = LOG.read_bytes().splitlines(keepends=True)[0]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_bytes(line + b"bad\n\xff\n" + line)
            rows, status = load_suricata(path)
            self.assertEqual(len(rows), 2)
            self.assertEqual(status["invalid_records"], 2)

    def test_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(load_suricata(Path(folder) / "missing")[1]["status"],
                             "error")

    def test_no_key(self):
        self.assertEqual(fetch_virustotal(["1.1.1.1"], "", CONFIG)[1]["status"],
                         "unavailable")

    @patch("sources.requests.Session")
    def test_rate_limit(self, session):
        get = session.return_value.__enter__.return_value.get
        get.return_value.status_code = 429
        rows, _ = fetch_virustotal(["1.1.1.1", "8.8.8.8"], "test", CONFIG)
        self.assertEqual(rows["1.1.1.1"]["status"], "http_429")
        self.assertEqual(get.call_count, 1)

    @patch("sources.requests.Session")
    def test_network_errors(self, session):
        get = session.return_value.__enter__.return_value.get
        for error, status in [(requests.Timeout(), "timeout"),
                              (requests.ConnectionError(), "network_error")]:
            get.side_effect = error
            rows, _ = fetch_virustotal(["1.1.1.1"], "test", CONFIG)
            self.assertEqual(rows["1.1.1.1"]["status"], status)

    @patch("sources.requests.Session")
    def test_matching_response(self, session):
        response = session.return_value.__enter__.return_value.get.return_value
        response.status_code = 200
        stats = dict(malicious=0, suspicious=0)
        response.json.return_value = dict(data=dict(
            type="ip_address", id="1.1.1.1",
            attributes=dict(last_analysis_stats=stats)))
        rows, status = fetch_virustotal(["1.1.1.1"], "test", CONFIG)
        self.assertEqual(status["successful_requests"], 1)
        self.assertEqual(rows["1.1.1.1"]["malicious"], 0)

    @patch.dict(os.environ, SMTP_HOST="smtp.example.org", SMTP_PASSWORD="test",
                SMTP_USER="a@example.org", ALERT_TO="b@example.org")
    @patch("monitor.smtplib.SMTP_SSL")
    def test_email(self, smtp):
        rows = [dict(ip="192.0.2.1", risk_level="low", risk_score=5)]
        self.assertEqual(send_email(rows), "sent")
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()
