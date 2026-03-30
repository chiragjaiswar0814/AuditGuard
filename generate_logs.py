"""AuditGuard sample log generator.

This script creates a realistic-looking access log file named `sample_access.log` in the
current working directory. The output is a mix of benign HTTP traffic and a small set of
obvious malicious payloads (SQLi, XSS, directory traversal).

The generated format closely resembles the Apache/Nginx *combined* log format.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class LogLine:
    ip: str
    timestamp: datetime
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referer: str
    user_agent: str

    def to_combined_format(self) -> str:
        time_str = self.timestamp.strftime("%d/%b/%Y:%H:%M:%S %z")
        request = f"{self.method} {self.path} {self.protocol}"
        return (
            f"{self.ip} - - [{time_str}] \"{request}\" {self.status} {self.size} "
            f"\"{self.referer}\" \"{self.user_agent}\""
        )


def _random_ipv4(rng: random.Random) -> str:
    # Avoid special/reserved ranges to keep output looking "internet-like".
    first_octet = rng.choice([23, 31, 45, 50, 66, 71, 82, 91, 102, 109, 128, 141, 156, 172, 185, 193, 201])
    return f"{first_octet}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _random_timestamp(rng: random.Random, start: datetime, minutes_span: int) -> datetime:
    return start + timedelta(seconds=rng.randint(0, minutes_span * 60))


def _benign_paths() -> list[str]:
    return [
        "/",
        "/index.html",
        "/login",
        "/signup",
        "/products",
        "/products/123",
        "/search?q=shoes",
        "/search?q=wireless+headphones",
        "/api/v1/users",
        "/api/v1/users/42",
        "/api/v1/orders",
        "/static/app.css",
        "/static/app.js",
        "/images/logo.png",
        "/blog/hello-world",
        "/contact",
    ]


def _user_agents() -> list[str]:
    return [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
        "curl/8.5.0",
    ]


def _referers() -> list[str]:
    return [
        "-",
        "https://www.google.com/",
        "https://duckduckgo.com/",
        "https://github.com/",
        "https://example.com/",
    ]


def _malicious_requests() -> list[tuple[str, str]]:
    """Return (attack_label, request_path) pairs."""

    sqli = [
        "/login?user=admin&pass=' OR 1=1--",
        "/products?id=1 UNION SELECT username,password FROM users--",
        "/search?q=%27%20OR%201%3D1%20--%20",
        "/api/v1/users?id=1%20AND%20SLEEP(2)",
    ]

    xss = [
        "/search?q=<script>alert(1)</script>",
        "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "/profile?bio=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
        "/comments?text=<svg/onload=alert(1)>",
    ]

    traversal = [
        "/download?file=../../../etc/passwd",
        "/../../../../etc/passwd",
        "/static/..%2f..%2f..%2fetc%2fpasswd",
        "/?page=..%2f..%2f..%2fwindows%2fwin.ini",
    ]

    out: list[tuple[str, str]] = []
    out.extend([("SQLi", p) for p in sqli])
    out.extend([("XSS", p) for p in xss])
    out.extend([("Path Traversal", p) for p in traversal])
    return out


def generate_lines(
    *,
    normal_count: int,
    malicious_count: int,
    rng: random.Random,
) -> Iterable[str]:
    base_time = datetime.now(timezone.utc) - timedelta(hours=1)

    benign_paths = _benign_paths()
    user_agents = _user_agents()
    referers = _referers()

    normal_lines: list[str] = []
    for _ in range(normal_count):
        method = rng.choices(["GET", "POST"], weights=[0.85, 0.15], k=1)[0]
        path = rng.choice(benign_paths)
        status = rng.choices([200, 204, 301, 302, 400, 401, 403, 404, 500], weights=[70, 3, 6, 6, 3, 2, 2, 7, 1], k=1)[0]
        size = rng.randint(200, 5000) if status not in (204, 304) else 0

        line = LogLine(
            ip=_random_ipv4(rng),
            timestamp=_random_timestamp(rng, base_time, minutes_span=55),
            method=method,
            path=path,
            protocol=rng.choice(["HTTP/1.1", "HTTP/2.0"]),
            status=status,
            size=size,
            referer=rng.choice(referers),
            user_agent=rng.choice(user_agents),
        ).to_combined_format()
        normal_lines.append(line)

    malicious_templates = _malicious_requests()
    malicious_lines: list[str] = []

    # Use a smaller set of repeat offender IPs to make the output more realistic.
    offender_ips = [_random_ipv4(rng) for _ in range(rng.randint(3, 6))]

    for _ in range(malicious_count):
        _attack, path = rng.choice(malicious_templates)
        status = rng.choice([400, 403, 404, 500])
        size = rng.randint(100, 3000)

        line = LogLine(
            ip=rng.choice(offender_ips),
            timestamp=_random_timestamp(rng, base_time, minutes_span=55),
            method=rng.choice(["GET", "POST"]),
            path=path,
            protocol="HTTP/1.1",
            status=status,
            size=size,
            referer=rng.choice(referers),
            user_agent=rng.choice(user_agents + ["sqlmap/1.7.2", "python-requests/2.31.0"]),
        ).to_combined_format()
        malicious_lines.append(line)

    all_lines = normal_lines + malicious_lines
    rng.shuffle(all_lines)
    return all_lines


def main() -> int:
    rng = random.Random()

    normal_count = 100
    malicious_count = rng.randint(10, 15)

    output_path = Path("sample_access.log")
    lines = list(generate_lines(normal_count=normal_count, malicious_count=malicious_count, rng=rng))

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Generated {len(lines)} log lines: {normal_count} normal + {malicious_count} malicious")
    print(f"Wrote: {output_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
