"""AuditGuard - CLI access log threat detector.

AuditGuard scans common web server access logs (Apache/Nginx combined format) and detects
common web attack patterns using regular expressions.

Supported detections:
- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Path Traversal

This project intentionally uses zero dependencies except `rich` for terminal output.
"""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Iterable, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


class AttackType(str, Enum):
    SQLI = "SQLi"
    XSS = "XSS"
    PATH_TRAVERSAL = "Path Traversal"


@dataclass(frozen=True)
class Finding:
    ip: str
    timestamp: str
    attack_type: AttackType
    line_number: int
    raw_line: str


# Apache/Nginx combined log (typical) example:
# 127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "-" "UA"
_LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+\"(?P<method>[A-Z]+)\s+(?P<path>[^\s]+)\s+(?P<proto>[^\"]+)\"\s+(?P<status>\d{3})\s+(?P<size>\S+)\s+\"(?P<referer>[^\"]*)\"\s+\"(?P<ua>[^\"]*)\"\s*$"
)


def _compile_attack_patterns() -> list[tuple[AttackType, re.Pattern[str]]]:
    """Return ordered attack regex patterns.

    Patterns are intentionally "obvious" (portfolio-friendly) rather than attempting
    deep, high-fidelity WAF-grade detection.
    """

    patterns: list[tuple[AttackType, re.Pattern[str]]] = [
        (
            AttackType.SQLI,
            re.compile(
                r"(?ix)"
                r"(\bUNION\b\s+\bSELECT\b|\bSELECT\b.+\bFROM\b|\bINSERT\b\s+\bINTO\b|\bUPDATE\b\s+\w+\s+\bSET\b|\bDELETE\b\s+\bFROM\b)"
                r"|('(?:\s|%20)*OR(?:\s|%20)*\d+=\d+)"
                r"|(%27(?:\s|%20)*OR(?:\s|%20)*\d+%3D\d+)"
                r"|(\bOR\b\s+1=1)"
                r"|(--|%2D%2D|#|%23)"
                r"|(\bSLEEP\s*\()"
            ),
        ),
        (
            AttackType.XSS,
            re.compile(
                r"(?ix)"
                r"(<\s*script\b[^>]*>.*?<\s*/\s*script\s*>)"
                r"|(<\s*img\b[^>]*\bonerror\s*=)"
                r"|(<\s*svg\b[^>]*\bonload\s*=)"
                r"|(javascript\s*:)"
                r"|(%3C\s*script\b)"
                r"|(%3C\s*img\b)"
                r"|(%3C\s*svg\b)"
            ),
        ),
        (
            AttackType.PATH_TRAVERSAL,
            re.compile(
                r"(?ix)"
                r"(\.\./|\.\.\\)"
                r"|(%2e%2e%2f|%2e%2e%5c)"
                r"|(%2f\.\.%2f|%5c\.\.%5c)"
                r"|(etc/passwd)"
                r"|(windows/win\.ini|win\.ini)"
            ),
        ),
    ]

    return patterns


def parse_log_line(line: str) -> Optional[dict[str, str]]:
    """Parse a combined-format access log line.

    Returns a dict with keys like ip, time, method, path.
    If parsing fails, returns None.
    """

    match = _LOG_PATTERN.match(line.rstrip("\n"))
    if not match:
        return None
    return match.groupdict()


def detect_attacks(path_and_query: str, patterns: list[tuple[AttackType, re.Pattern[str]]]) -> list[AttackType]:
    """Return a list of AttackTypes matched in the request path/query."""

    hits: list[AttackType] = []
    for attack_type, pattern in patterns:
        if pattern.search(path_and_query):
            hits.append(attack_type)
    return hits


def scan_log_lines(lines: Iterable[str]) -> tuple[int, list[Finding]]:
    """Scan raw log lines and return (total_lines, findings)."""

    patterns = _compile_attack_patterns()
    findings: list[Finding] = []

    total = 0
    for idx, line in enumerate(lines, start=1):
        total += 1
        parsed = parse_log_line(line)
        if not parsed:
            # Skip unrecognized lines; they still count toward scanned total.
            continue

        hits = detect_attacks(parsed["path"], patterns)
        for attack_type in hits:
            findings.append(
                Finding(
                    ip=parsed["ip"],
                    timestamp=parsed["time"],
                    attack_type=attack_type,
                    line_number=idx,
                    raw_line=line.rstrip("\n"),
                )
            )

    return total, findings


def _make_summary_panel(total_lines: int, total_threats: int, distinct_ips: int) -> Panel:
    summary = Table.grid(padding=(0, 2))
    summary.add_column(justify="right", style="bold")
    summary.add_column(justify="left")

    summary.add_row("Lines scanned", str(total_lines))
    summary.add_row("Threats found", str(total_threats))
    summary.add_row("Malicious IPs", str(distinct_ips))

    title = Text("AuditGuard", style="bold cyan")
    return Panel(summary, title=title, border_style="cyan")


def _make_findings_table(findings: list[Finding]) -> Table:
    table = Table(title="Detections", header_style="bold magenta")
    table.add_column("#", justify="right", style="dim", width=4)
    table.add_column("IP", style="bold")
    table.add_column("Timestamp", style="green")
    table.add_column("Attack Type", style="yellow")
    table.add_column("Line", justify="right", style="dim")

    # Stable and readable ordering: by IP then timestamp then line number.
    ordered = sorted(findings, key=lambda f: (f.ip, f.timestamp, f.line_number, f.attack_type.value))

    for i, f in enumerate(ordered, start=1):
        table.add_row(
            str(i),
            f.ip,
            f.timestamp,
            f.attack_type.value,
            str(f.line_number),
        )

    return table


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditguard",
        description="AuditGuard scans access logs and detects common web attacks using regex.",
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to an Apache/Nginx access log file (combined format recommended).",
    )
    parser.add_argument(
        "--show-lines",
        action="store_true",
        help="Print the raw log line for each detection (useful for demos; noisy).",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    console = Console()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.logfile.exists() or not args.logfile.is_file():
        console.print(f"[bold red]Error:[/bold red] Log file not found: {args.logfile}")
        return 2

    try:
        with args.logfile.open("r", encoding="utf-8", errors="replace") as f:
            total_lines, findings = scan_log_lines(f)
    except OSError as exc:
        console.print(f"[bold red]Error:[/bold red] Failed to read file: {exc}")
        return 2

    distinct_ips = len({f.ip for f in findings})

    console.print(_make_summary_panel(total_lines, len(findings), distinct_ips))

    if findings:
        console.print(_make_findings_table(findings))

        if args.show_lines:
            details = Table(title="Raw Lines", header_style="bold blue")
            details.add_column("Line", justify="right", style="dim", width=6)
            details.add_column("Attack", style="yellow", width=14)
            details.add_column("Log Entry", style="white")

            for f in sorted(findings, key=lambda x: (x.line_number, x.attack_type.value)):
                details.add_row(str(f.line_number), f.attack_type.value, f.raw_line)

            console.print(details)
    else:
        console.print("[bold green]No threats detected.[/bold green]")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
