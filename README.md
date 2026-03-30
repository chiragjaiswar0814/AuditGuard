# AuditGuard

```
    _              _ _   _____                     _
   / \   _   _  __| (_) |_   _|__  _ __ ___  _ __ | |__
  / _ \ | | | |/ _` | |   | |/ _ \| '_ ` _ \| '_ \| '_ \\
 / ___ \| |_| | (_| | |   | | (_) | | | | | | |_) | | | |
/_/   \_\\__,_|\__,_|_|   |_|\___/|_| |_| |_| .__/|_| |_|
                                            |_|
```

A clean, zero-dependency (except `rich`) Python CLI tool that scans Nginx/Apache-style access logs and flags common web attacks using regular expressions.

## What is this?

**AuditGuard** is a portfolio-ready SecOps/Blue-Team utility that:

- Reads standard access logs line-by-line
- Extracts key fields (IP, timestamp, request path)
- Detects common attack patterns (SQLi, XSS, Path Traversal)
- Produces a polished, color-coded terminal report using `rich`

It is intentionally designed to be:

- Easy to run locally
- Easy to understand in a code review
- Safe (offline analysis only; no network calls)

## Features

- **Pure Python + minimal dependency footprint**
- **Regex-based detections** for:
  - SQL Injection (SQLi)
  - Cross-Site Scripting (XSS)
  - Path Traversal / Directory Traversal
- **Beautiful `rich` output**
  - Summary panel (lines scanned, threats found, malicious IP count)
  - Detections table (IP, timestamp, attack type, line number)
- **Works out-of-the-box** with a built-in sample log generator

## Installation

1. Clone the repository:

```bash
git clone https://github.com/<your-username>/AuditGuard.git
cd AuditGuard
```

2. Create and activate a virtual environment:

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS/Linux
source .venv/bin/activate
```

3. Install requirements:

```bash
pip install -r requirements.txt
```

## Usage

1. Generate a sample access log:

```bash
python generate_logs.py
```

This creates `sample_access.log` with:

- 100 lines of normal web traffic
- 10–15 lines of obvious malicious payloads (SQLi/XSS/Traversal)

2. Scan the log with AuditGuard:

```bash
python auditguard.py sample_access.log
```

Optional: show the raw lines that triggered detections:

```bash
python auditguard.py sample_access.log --show-lines
```

## Supported Log Format

AuditGuard is optimized for **Apache/Nginx combined-style access logs**, similar to:

```
127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
```

## Legal Disclaimer

This project is provided **for educational and demonstration purposes only**.

- Do not use it to target systems you do not own or explicitly have permission to test.
- The detections are heuristic and regex-based; this tool is **not** a replacement for a production WAF/IDS.
- You are responsible for complying with all applicable laws and policies.
