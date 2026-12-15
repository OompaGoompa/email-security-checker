# mailcheck — email security audit for any domain

[![tests](https://github.com/OompaGoompa/email-security-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/OompaGoompa/email-security-checker/actions/workflows/tests.yml)

A fast command-line tool that checks whether a domain is protected against email spoofing and phishing.
It inspects the DNS records that decide whether attackers can send mail "from" your domain, scores
the result out of 100, and tells you exactly what to fix.

```
$ python mailcheck.py github.com

github.com  -  score 72/100  (grade C)
------------------------------------------------------------
[PASS] MX       1 mail server(s): github-com.mail.protection.outlook.com
[WARN] SPF      Valid SPF record (8/10 DNS lookups) - close to the 10-lookup limit.
                -> Consider flattening includes before adding new senders.
[PASS] DMARC    DMARC enforced (p=quarantine) with reporting enabled.
[WARN] DKIM     DKIM keys on: google, selector1, k1, k2, s1, s2, cm. Weak or empty: selector1 (1024-bit or smaller), ...
                -> Rotate to 2048-bit RSA keys.
[INFO] MTA-STS  MTA-STS not configured (optional hardening).
```

## What it checks

| Check | What it catches |
|---|---|
| **SPF** | Missing record, duplicate records, `+all` (anyone can send), `?all`, missing `all`, more than the 10-DNS-lookup limit |
| **DMARC** | Missing record, monitor-only `p=none`, partial `pct`, no aggregate reporting, invalid policy |
| **DKIM** | Keys on 20+ common provider selectors (Google, Microsoft 365, Zoho, SendGrid, SES…), revoked keys, weak 1024-bit keys |
| **MX** | Whether the domain receives mail (non-mail domains should still lock down SPF/DMARC) |
| **MTA-STS** | Whether inbound mail delivery is forced over TLS |

Each finding comes with a plain-English recommendation, so the report can go straight to a client.

## Install

```bash
pip install -r requirements.txt
```

Requires Python 3.9+.

## Usage

```bash
python mailcheck.py example.com                         # readable report
python mailcheck.py a.com b.com c.com                   # several domains at once
python mailcheck.py example.com --format json           # for scripts and dashboards
python mailcheck.py example.com --format markdown > report.md   # client-ready report
python mailcheck.py example.com --selector mycustomsel  # check a custom DKIM selector
```

Exit codes: `0` no failures, `1` at least one failed check, `2` invalid input or DNS error,
so it drops straight into CI pipelines or scheduled monitoring.

## Tests

```bash
pytest -q
```

DNS is replaced with an in-memory fake in the tests, so they run offline and cover every rule.

## Scoring

| Check | Weight |
|---|---|
| DMARC | 35 |
| SPF | 30 |
| DKIM | 20 |
| MX | 10 |
| MTA-STS | 5 |

Pass earns full weight, warn/info earn half, fail earns nothing. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40.

## Notes

- Read-only: it only performs public DNS lookups and never sends email.
- DKIM can only be verified when the selector is known; a miss on common selectors is reported as
  *info*, not failure.

---

Built by **Goompa** — Python automation & security check-ups.
Need an audit of your domains or a fix rolled out? [Hire me on Upwork](https://www.upwork.com/freelancers/goompaoompa).

MIT licensed.
