# Log-Analyzer
A lightweight Python tool that parses SSH/auth logs and flags suspicious activity — brute-force attempts, logins that succeed right after a string of failures, and IPs probing for invalid usernames.

Why this project?

Attackers scanning the internet for SSH servers almost always leave a trail in the auth logs: repeated failed logins, username guessing, sudden successful logins after many failures. Manually scrolling through thousands of log lines to spot this is impractical — this tool automates that triage step, which is exactly what SOC analysts and sysadmins do with tools like fail2ban, OSSEC, or a SIEM, just at a much smaller and more transparent scale.

Features
Brute-force detection — flags an IP once its failed login attempts cross a threshold within a configurable time window
Post-failure success detection — flags a successful login that follows a burst of failed attempts from the same IP (a strong signal of a successful compromise)
Invalid user probing — tracks IPs that are guessing usernames (admin, root, postgres, etc.), a common recon pattern
Zero external dependencies — pure Python standard library
