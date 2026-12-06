# APIProbe

Automated API security testing: point it at a Postman Collection or an OpenAPI spec, and it probes every endpoint for common API vulnerabilities and produces a single HTML report with evidence and remediation.

> **Legal notice:** use only on targets you own or have explicit written permission to test (e.g. crAPI, VAmPI, Juice Shop). Running this against systems you are not authorized to test may be illegal.

## Why this exists

I built this after completing a manual penetration test of [crAPI](https://github.com/OWASP/crAPI) (a deliberately vulnerable API) during my Web & API Penetration Testing diploma, where I found 9 vulnerabilities by hand and wrote a full client-style report. APIProbe automates the checks that **can** be automated reliably, so that kind of initial sweep takes seconds instead of hours — while being honest about what still needs a human.

## What it checks

| Check | OWASP API Top 10 | Severity | Confirmed on crAPI? |
|---|---|---|---|
| Missing Authentication / BOLA | API1, API2 | Critical/High | ✅ Found a real endpoint leaking payment data with no auth at all |
| Broken Function Level Authorization (BFLA) | API5 | High | ✅ Found an admin endpoint reachable by an ordinary user |
| Weak Schema Validation (Mass Assignment) | API6/API8 | Medium | ✅ Confirmed: signup accepts unknown fields (`role`, `is_admin`...) without rejecting them |
| JWT `alg:none` Signature Bypass | API2 | Critical | ✅ Found: the server accepts an unsigned, re-algorithm'd token for any known user |
| Missing Rate Limiting on Login | API4 | Medium | ✅ Confirmed: 40+ consecutive failed logins, no lockout or 429 |

### What it does NOT check (yet)

Being upfront about scope matters more to me than inflating it. These were found manually in my diploma's pentest report and are **not yet automated** here:

- Race conditions (order/payment manipulation under concurrent requests)
- SSRF (server-side request forgery via user-supplied URLs)
- NoSQL/SQL injection
- CORS misconfiguration
- JWT algorithm confusion (RS256 → HS256 key confusion, as opposed to `alg:none`)
- Sensitive data exposure outside the API itself (e.g. secrets in emails)

Some of these (race conditions, SSRF, injection) need per-target knowledge that is hard to generalize automatically; others are on the roadmap.

## How it works
Each check is an independent plugin behind the same interface (`applies_to` / `run`), so adding a new check means adding one file, not touching the rest of the tool.

**Safety by design:** the BFLA check defaults to probing with a safe `GET` instead of the endpoint's real method (`DELETE`/`POST`/`PUT`), because an early version of this tool sent a real `DELETE` during testing and deleted a video from a live crAPI instance. Real methods are opt-in only, via `--allow-unsafe-methods`, with an explicit warning.

## Quick start

```bash
git clone https://github.com/seifhaytham-pentester/apiprobe.git
cd apiprobe
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp config.example.yaml config.yaml   # edit with your target's URL and test accounts
pytest                                 # 40 tests
```

### Run the full scan and generate a report

```bash
apiprobe report path/to/collection.json \
  --out report.html \
  --id order_id:alice:6 \
  --jwt-probe-path /identity/api/v2/user/dashboard \
  --jwt-probe-user alice \
  --rate-limit-user alice \
  --schema-path /identity/api/auth/signup \
  --schema-email test@example.com
```

### Or run checks individually

```bash
apiprobe parse collection.json                          # list all endpoints
apiprobe login-check                                     # verify every configured user can log in
apiprobe check-ownership /orders/6 --owner alice --other bob
apiprobe check-jwt /dashboard --user alice
apiprobe check-rate-limit --user alice
apiprobe check-schema /auth/signup --email test@example.com
```

## Tech stack

Python 3.11+, `httpx` (async-capable HTTP client), `pydantic` (data validation), `typer` (CLI), `pytest` (40 tests, all mocked — no network needed to run the test suite).

## Project status

Built in 6 weeks as a learning project: parser → auth → plugin system → 5 security checks → HTML reporting. Every check here was verified manually against crAPI before being automated (see commit history for the debugging process — including a destructive DELETE that taught me to default BFLA probing to a safe method).

## Author

Seif El-Din Haytham — Cyber Security student, Web & API Penetration Testing Diploma. [Medium](https://medium.com/@seifhaytham502) · [LinkedIn](https://linkedin.com/in/seif-eldin-haytham-ahmed-ali-5929a6245)
