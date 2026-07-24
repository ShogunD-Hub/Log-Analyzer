"""Basic unit tests for log_analyzer.py"""

import unittest
from log_analyzer import LogAnalyzer, parse_timestamp


class TestLogAnalyzer(unittest.TestCase):

    def test_parse_timestamp(self):
        ts = parse_timestamp("Jan", "15", "09:03:15")
        self.assertEqual(ts.month, 1)
        self.assertEqual(ts.day, 15)
        self.assertEqual(ts.hour, 9)

    def test_detects_brute_force(self):
        analyzer = LogAnalyzer(threshold=3, window_seconds=300)
        lines = [
            "Jan 15 09:03:15 server sshd[1]: Failed password for invalid user admin from 10.0.0.1 port 1 ssh2",
            "Jan 15 09:03:17 server sshd[2]: Failed password for invalid user admin from 10.0.0.1 port 2 ssh2",
            "Jan 15 09:03:20 server sshd[3]: Failed password for invalid user admin from 10.0.0.1 port 3 ssh2",
        ]
        for line in lines:
            analyzer.process_line(line)

        self.assertEqual(len(analyzer.alerts), 1)
        self.assertIn("BRUTE FORCE", analyzer.alerts[0])

    def test_detects_success_after_failure(self):
        analyzer = LogAnalyzer(threshold=2, window_seconds=300)
        lines = [
            "Jan 15 09:03:15 server sshd[1]: Failed password for invalid user root from 10.0.0.5 port 1 ssh2",
            "Jan 15 09:03:17 server sshd[2]: Failed password for invalid user root from 10.0.0.5 port 2 ssh2",
            "Jan 15 09:03:20 server sshd[3]: Accepted password for root from 10.0.0.5 port 3 ssh2",
        ]
        for line in lines:
            analyzer.process_line(line)

        self.assertTrue(any("SUSPICIOUS" in a for a in analyzer.alerts))

    def test_tracks_invalid_users(self):
        analyzer = LogAnalyzer()
        analyzer.process_line(
            "Jan 15 10:15:00 server sshd[1]: Invalid user postgres from 198.51.100.22 port 1 ssh2"
        )
        self.assertEqual(analyzer.invalid_users["198.51.100.22"], 1)

    def test_no_false_positive_on_normal_login(self):
        analyzer = LogAnalyzer()
        analyzer.process_line(
            "Jan 15 08:12:01 server sshd[1]: Accepted password for alice from 192.168.1.50 port 1 ssh2"
        )
        self.assertEqual(len(analyzer.alerts), 0)
        self.assertEqual(len(analyzer.successful_logins), 1)


if __name__ == "__main__":
    unittest.main()
