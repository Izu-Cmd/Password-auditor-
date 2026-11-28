#!/usr/bin/env python3
"""A small local-first password strength auditor.

The password is evaluated locally. Optional Have I Been Pwned checks use the
k-anonymity range API: only the first five SHA-1 hash characters are sent.
Never use this tool to collect or store other people's passwords.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import math
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from getpass import getpass
from pathlib import Path

COMMON = {
    "123456", "12345678", "123456789", "password", "password1",
    "qwerty", "qwerty123", "admin", "letmein", "welcome", "iloveyou",
    "abc123", "111111", "123123", "000000", "passw0rd"
}
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop")

@dataclass
class Report:
    length: int
    score: int
    rating: str
    estimated_entropy_bits: float
    checks: dict[str, bool]
    suggestions: list[str]
    breached_count: int | None = None
    breach_check: str = "not requested"


def estimate_entropy(password: str) -> float:
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^A-Za-z0-9]", password): pool += 32
    return round(len(password) * math.log2(pool), 1) if pool else 0.0


def audit(password: str) -> Report:
    lower = password.lower()
    checks = {
        "at least 12 characters": len(password) >= 12,
        "uppercase letter": bool(re.search(r"[A-Z]", password)),
        "lowercase letter": bool(re.search(r"[a-z]", password)),
        "number": bool(re.search(r"[0-9]", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
        "not a common password": lower not in COMMON,
        "no long repeated characters": not re.search(r"(.)\\1{2,}", password),
        "no obvious sequence": not any(seq in lower for seq in SEQUENCES) and not any(seq[::-1] in lower for seq in SEQUENCES),
    }
    score = round(sum(checks.values()) / len(checks) * 100)
    if lower in COMMON or len(password) < 8: score = min(score, 20)
    rating = "Very weak" if score < 30 else "Weak" if score < 50 else "Fair" if score < 70 else "Strong" if score < 90 else "Very strong"
    suggestions = []
    if len(password) < 12: suggestions.append("Use at least 12 characters; a longer passphrase is better.")
    if not checks["uppercase letter"] or not checks["lowercase letter"]: suggestions.append("Mix uppercase and lowercase letters.")
    if not checks["number"]: suggestions.append("Include at least one number.")
    if not checks["symbol"]: suggestions.append("Consider adding a symbol.")
    if not checks["not a common password"]: suggestions.append("Avoid common or predictable passwords.")
    if not checks["no long repeated characters"]: suggestions.append("Avoid repeated-character patterns.")
    if not checks["no obvious sequence"]: suggestions.append("Avoid keyboard or numeric sequences.")
    if not suggestions: suggestions.append("Good baseline. Use a unique password and store it in a password manager.")
    return Report(len(password), score, rating, estimate_entropy(password), checks, suggestions)


def hibp_count(password: str, timeout: float = 8.0) -> int:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true", "User-Agent": "PasswordAuditor/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = response.read().decode("ascii", errors="replace")
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            return int(parts[1])
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Local-first password strength auditor")
    parser.add_argument("--hibp", action="store_true", help="check breach exposure using HIBP k-anonymity API")
    parser.add_argument("--json", dest="json_path", help="write a JSON report (never includes the password)")
    args = parser.parse_args()
    password = getpass("Enter a sample password (input is hidden): ")
    if not password:
        print("No password entered.", file=sys.stderr); return 2
    report = audit(password)
    if args.hibp:
        try:
            report.breached_count = hibp_count(password)
            report.breach_check = "completed via k-anonymity range API"
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            report.breach_check = f"unavailable ({type(exc).__name__})"
    print("\\nPASSWORD AUDIT REPORT")
    print("=" * 42)
    print(f"Length:                 {report.length} characters")
    print(f"Strength score:         {report.score}/100")
    print(f"Rating:                 {report.rating}")
    print(f"Estimated entropy:      {report.estimated_entropy_bits} bits (rough estimate)")
    print("\\nCHECKS")
    for label, passed in report.checks.items(): print(f"  [{'PASS' if passed else 'FAIL'}] {label}")
    print("\\nRECOMMENDATIONS")
    for item in report.suggestions: print(f"  - {item}")
    print("\\nBREACH CHECK")
    if report.breached_count is not None:
        print(f"  Matches found: {report.breached_count:,}")
        print("  Note: a breach match does not identify a specific account.")
    else: print(f"  {report.breach_check}")
    print("\\nPRIVACY: The password is not printed, saved, or included in the JSON report.")
    if args.json_path:
        Path(args.json_path).write_text(json.dumps(asdict(report), indent=2) + "\\n", encoding="utf-8")
        print(f"JSON report saved to: {args.json_path}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
