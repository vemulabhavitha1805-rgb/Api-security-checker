# API Security Tester

An automated tool for testing APIs for common security vulnerabilities aligned with the OWASP API Top 10.

## Features

This tool automatically tests APIs for:

1. **IDOR/BOLA** - Insecure Direct Object References / Broken Object Level Authorization
2. **Weak Authentication** - Endpoints accepting requests without valid credentials
3. **Rate Limiting Bypass** - APIs without proper rate limiting controls
4. **Sensitive Data Exposure** - Exposure of emails, passwords, tokens, etc.

## Installation

```bash
pip install -r requirements.txt
```

## Quick start (simple)

Use a remote OpenAPI/Swagger specification or a local spec you maintain. The scanner will use the spec's `servers` value to determine which host to call.

Run a live scan using a remote OpenAPI URL (example uses the Petstore demo spec):

```powershell
cd "C:\Users\shiva\Downloads\website\API Security Tester"
python .\api_tester.py --spec https://petstore.swagger.io/v2/swagger.json --output findings.json --live
```

If you prefer to use a local spec file you control, point `--spec` at that file path. For example:

```powershell
python .\api_tester.py --spec .\myspec.json --output findings.json --live
```

For safe, controlled GET-only timing and basic availability checks, use the helper script `api_tester2.py`:

```powershell
python .\api_tester2.py --target http://localhost:8000 --requests 20 --concurrency 4 --rate 2 --output report.json
```

Notes:
- `--live` makes the tester perform real HTTP requests described by the spec. Only use `--live` against hosts you control or have permission to test.
- `api_tester2.py` is conservative by default and includes an explicit `--allow-disruptive` flag if you intentionally want to run high-volume tests (use only with written permission).

## Output

**Machine-readable JSON** (`findings.json`) - Structured findings for integration.

## Test Categories

### IDOR/BOLA Testing
- Replaces ID parameters with test values (1, 2, 9999, etc.)
- Compares responses to detect unauthorized data access
- Tests UUID parameters with valid and invalid values

### Weak Authentication Testing
- Checks endpoints requiring security but returning 200 without tokens
- Tests with empty, invalid, and malformed tokens
- Detects JWT signature verification issues (detection only)

### Rate Limiting Bypass
- Sends rapid sequential requests (5-10)
- Checks for missing 429 responses
- Verifies absence of rate limiting headers

### Sensitive Data Exposure
- Scans responses for:
  - Email addresses
  - Phone numbers
  - Credit card numbers
  - JWT tokens
  - API keys
  - Password fields
  - Payment information

## Project Structure

```
api-security-tester/
├── api_tester.py          # Main application entry point
├── api_tester2.py         # Helper script for controlled testing
├── parser.py              # OpenAPI/Swagger specification parser
├── testers/
│   ├── idor.py           # IDOR/BOLA vulnerability tester
│   ├── auth.py           # Authentication weakness tester
│   ├── ratelimit.py      # Rate limiting bypass tester
│   └── sensitive.py      # Sensitive data exposure tester
├── utils.py              # Utility functions
└── README.md             # This file
```

## Disclaimer

This tool is for authorized security testing only. Always ensure you have permission before testing any API.