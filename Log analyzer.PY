#!/usr/bin/env python3
"""
Log Analyzer - A beginner-friendly security log analysis tool.

Parses SSH/auth logs (OpenSSH style, e.g. /var/log/auth.log or /var/log/secure)
and flags suspicious activity:

  - Brute-force login attempts: N+ failed logins from one IP within a time window
  - Post-failure success: a successful login right after a burst of failures
    from the same IP (a strong signal the brute force worked)
  - Invalid-user probing: IPs guessing usernames like admin, root, postgres

Usage:
    python log_analyzer.py --file sample_logs/auth.log
    python log_analyzer.py --file /var/log/auth.log --threshold 3 --window 60
"""

import argparse
import re
import sys
from collections import defaultdict
from datetime import datetime

CURRENT_YEAR = datetime.now().year

# --- Regex patterns for common OpenSSH auth.log entries ---
FAILED_LOGIN_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*"
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPTED_LOGIN_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*"
    r"Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+)"
)
INVALID_USER_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+).*"
    r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_timestamp(month, day, time_str):
    """Turn syslog-style month/day/time into a datetime (assumes current year)."""
    dt_str = f"{CURRENT_YEAR} {month} {int(day):02d} {time_str}"
    return datetime.strptime(dt_str, "%Y %b %d %H:%M:%S")


class LogAnalyzer:
    def __init__(self, threshold=5, window_seconds=300):
        self.threshold = threshold
        self.window_seconds = window_seconds

        self.failed_attempts = defaultdict(list)      # ip -> [datetime, ...]
        self.successful_logins = []                    # [(ip, user, datetime), ...]
        self.invalid_users = defaultdict(int)           # ip -> count
        self.alerts = []
        self._flagged_brute_force = set()               # ips already alerted, avoid dupes

    def _recent_failures(self, ip, now):
        """Failed attempts for this ip within window_seconds of `now`."""
        cutoff = now.timestamp() - self.window_seconds
        return [t for t in self.failed_attempts[ip] if t.timestamp() >= cutoff]

    def process_line(self, line):
        if m := FAILED_LOGIN_RE.search(line):
            ip = m.group("ip")
            user = m.group("user")
            ts = parse_timestamp(m.group("month"), m.group("day"), m.group("time"))
            self.failed_attempts[ip].append(ts)

            recent = self._recent_failures(ip, ts)
            if len(recent) >= self.threshold and ip not in self._flagged_brute_force:
                self.alerts.append(
                    f"🚨 BRUTE FORCE: {len(recent)} failed login attempts from {ip} "
                    f"(user attempted: '{user}') within {self.window_seconds}s"
                )
                self._flagged_brute_force.add(ip)

        elif m := ACCEPTED_LOGIN_RE.search(line):
            ip = m.group("ip")
            user = m.group("user")
            ts = parse_timestamp(m.group("month"), m.group("day"), m.group("time"))
            self.successful_logins.append((ip, user, ts))

            recent = self._recent_failures(ip, ts)
            if len(recent) >= self.threshold:
                self.alerts.append(
                    f"⚠️  SUSPICIOUS: Successful login for '{user}' from {ip} "
                    f"after {len(recent)} failed attempts"
                )

        elif m := INVALID_USER_RE.search(line):
            ip = m.group("ip")
            self.invalid_users[ip] += 1

    def parse_file(self, filepath):
        try:
            with open(filepath, "r") as f:
                for line in f:
                    self.process_line(line)
        except FileNotFoundError:
            print(f"Error: log file '{filepath}' not found.")
            sys.exit(1)

    def generate_report(self):
        lines = []
        lines.append("=" * 60)
        lines.append("LOG ANALYSIS REPORT")
        lines.append("=" * 60)
        lines.append("")
        lines.append(f"Total successful logins: {len(self.successful_logins)}")
        lines.append(f"IPs with failed attempts: {len(self.failed_attempts)}")
        lines.append(f"IPs probing invalid usernames: {len(self.invalid_users)}")
        lines.append("")

        if self.invalid_users:
            lines.append("Top invalid-user probing IPs:")
            top = sorted(self.invalid_users.items(), key=lambda x: -x[1])[:5]
            for ip, count in top:
                lines.append(f"  {ip}: {count} attempts")
            lines.append("")

        lines.append(f"--- ALERTS ({len(self.alerts)}) ---")
        if self.alerts:
            for alert in self.alerts:
                lines.append(alert)
        else:
            lines.append("No alerts triggered.")
        lines.append("=" * 60)
        return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Analyze auth logs for suspicious activity.")
    parser.add_argument("--file", "-f", required=True, help="Path to the log file")
    parser.add_argument("--threshold", "-t", type=int, default=5,
                         help="Failed attempts before flagging brute force (default: 5)")
    parser.add_argument("--window", "-w", type=int, default=300,
                         help="Time window in seconds for brute-force detection (default: 300)")
    parser.add_argument("--output", "-o", help="Optional file path to save the report")
    args = parser.parse_args()

    analyzer = LogAnalyzer(threshold=args.threshold, window_seconds=args.window)
    analyzer.parse_file(args.file)
    report = analyzer.generate_report()

    print(report)

    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"\nReport saved to {args.output}")


if __name__ == "__main__":
    main()
