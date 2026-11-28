# Password Auditor

A local-first Python command-line tool that evaluates password strength and gives practical improvement suggestions. It can optionally check whether a password appears in known breach data using the Have I Been Pwned (HIBP) range API and its k-anonymity model.

## Features

- Hidden password input through the terminal.
- Strength checks for length, character variety, common passwords, repeated characters and obvious sequences.
- Transparent score, rating, rough entropy estimate and recommendations.
- Optional HIBP breach lookup: only the first five characters of the SHA-1 hash are sent.
- Optional JSON report that never contains the password.
- Automated tests and GitHub Actions CI.

## Requirements

- Python 3.10 or newer
- No third-party packages required to run the auditor or its tests.

## Usage

```bash
python password_auditor.py
python password_auditor.py --hibp
python password_auditor.py --json report.json
python password_auditor.py --hibp --json report.json
```

Use a sample password you control. Do not enter another person's password or use this tool to collect credentials.

## Privacy and security

Password strength evaluation happens locally. With `--hibp`, the tool computes a SHA-1 hash locally and sends only its first five hexadecimal characters to the HIBP range endpoint; the full hash suffix is compared locally against the response. The raw password is not printed, stored, or included in the JSON report. A breach match does not identify a specific account.

The score is a lightweight educational heuristic, not a guarantee of resistance to guessing or cracking. Prefer long, unique passwords or passphrases and use a reputable password manager.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
