#!/usr/bin/env python3
"""
mailcheck - audit a domain's email security settings (SPF, DKIM, DMARC, MX, MTA-STS).

Usage:
    python mailcheck.py example.com
    python mailcheck.py example.com other.org --format json
    python mailcheck.py example.com --format markdown > report.md

Each check returns a status (pass / warn / fail / info), a short finding and,
where relevant, a concrete recommendation. The domain gets an overall score
out of 100 and a letter grade.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

import dns.exception
import dns.resolver

__version__ = "1.0.0"

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"

# Selectors used by the most common mail providers. DKIM keys can only be
# found when the selector is known, so a miss here is "info", not "fail".
COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2",
    "dkim", "mail", "smtp", "mxvault", "zoho", "protonmail", "protonmail2",
    "fm1", "fm2", "mandrill", "everlytickey1", "cm", "sendgrid", "amazonses",
)

WEIGHTS = {"MX": 10, "SPF": 30, "DMARC": 35, "DKIM": 20, "MTA-STS": 5}


@dataclass
class Check:
    name: str
    status: str
    finding: str
    recommendation: str = ""
    record: str = ""


@dataclass
class Report:
    domain: str
    checks: list[Check] = field(default_factory=list)

    @property
    def score(self) -> int:
        earned = 0.0
        for c in self.checks:
            w = WEIGHTS.get(c.name, 0)
            earned += {PASS: w, WARN: w * 0.5, INFO: w * 0.5, FAIL: 0}[c.status]
        return round(earned)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def to_dict(self) -> dict:
        return {"domain": self.domain, "score": self.score, "grade": self.grade,
                "checks": [asdict(c) for c in self.checks]}


# --------------------------------------------------------------------------- DNS

Lookup = Callable[[str, str], list[str]]


def dns_lookup(name: str, rtype: str) -> list[str]:
    """Return record strings for name/rtype, or [] if none exist."""
    try:
        answers = dns.resolver.resolve(name, rtype, lifetime=8)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise RuntimeError(f"DNS timeout looking up {rtype} {name}")
    out = []
    for r in answers:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode("utf-8", "replace"))
        else:
            out.append(r.to_text())
    return out


def parse_tags(record: str) -> dict[str, str]:
    """Parse 'v=DMARC1; p=reject; rua=...' style records into a dict."""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


# ------------------------------------------------------------------------ checks

def check_mx(domain: str, lookup: Lookup) -> Check:
    mx = lookup(domain, "MX")
    if not mx:
        return Check("MX", WARN, "No MX records - this domain cannot receive email.",
                     "If the domain never sends mail, publish 'v=spf1 -all' and a "
                     "'p=reject' DMARC policy so it can't be spoofed.")
    hosts = sorted(m.split()[-1].rstrip(".") for m in mx)
    return Check("MX", PASS, f"{len(hosts)} mail server(s): {', '.join(hosts)}", record="; ".join(mx))


def check_spf(domain: str, lookup: Lookup) -> Check:
    records = [t for t in lookup(domain, "TXT") if t.lower().startswith("v=spf1")]
    if not records:
        return Check("SPF", FAIL, "No SPF record found.",
                     "Publish a TXT record listing your senders, ending in '-all' or '~all'.")
    if len(records) > 1:
        return Check("SPF", FAIL, f"{len(records)} SPF records found - receivers treat this as an error.",
                     "Merge them into a single 'v=spf1 ...' record.", record=" | ".join(records))
    rec = records[0]
    terms = rec.split()
    lookups = sum(1 for t in terms if re.match(r"^[+~?-]?(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", t))
    all_term = next((t for t in terms if t.lstrip("+~?-") == "all"), None)

    if all_term in ("+all", "all"):
        return Check("SPF", FAIL, "SPF ends in '+all', which authorises every server on the internet.",
                     "Change '+all' to '-all' (or '~all' while testing).", record=rec)
    if lookups > 10:
        return Check("SPF", FAIL, f"SPF needs {lookups} DNS lookups; the limit is 10, so it will fail (permerror).",
                     "Flatten includes or remove unused senders.", record=rec)
    if all_term is None and not any(t.startswith("redirect=") for t in terms):
        return Check("SPF", WARN, "SPF has no 'all' mechanism, so unlisted senders are not rejected.",
                     "End the record with '-all'.", record=rec)
    if all_term == "?all":
        return Check("SPF", WARN, "SPF ends in '?all' (neutral) - it gives no protection.",
                     "Use '~all' or '-all'.", record=rec)
    note = f"Valid SPF record ({lookups}/10 DNS lookups)"
    if lookups >= 8:
        return Check("SPF", WARN, note + " - close to the 10-lookup limit.",
                     "Consider flattening includes before adding new senders.", record=rec)
    return Check("SPF", PASS, note + f", ends in '{all_term or 'redirect'}'.", record=rec)


def check_dmarc(domain: str, lookup: Lookup) -> Check:
    records = [t for t in lookup(f"_dmarc.{domain}", "TXT") if t.lower().startswith("v=dmarc1")]
    if not records:
        return Check("DMARC", FAIL, "No DMARC record - anyone can send mail that appears to come from this domain.",
                     f"Start with 'v=DMARC1; p=none; rua=mailto:dmarc@{domain}', review reports, "
                     "then move to p=quarantine and p=reject.")
    if len(records) > 1:
        return Check("DMARC", FAIL, "Multiple DMARC records found - receivers will ignore DMARC.",
                     "Keep exactly one record at _dmarc.", record=" | ".join(records))
    rec = records[0]
    tags = parse_tags(rec)
    policy = tags.get("p", "").lower()
    pct = tags.get("pct", "100")
    if policy not in ("none", "quarantine", "reject"):
        return Check("DMARC", FAIL, f"DMARC policy 'p={policy or '?'}' is missing or invalid.",
                     "Set p=quarantine or p=reject.", record=rec)
    if policy == "none":
        return Check("DMARC", WARN, "DMARC is in monitor-only mode (p=none): spoofed mail is still delivered.",
                     "Once reports look clean, move to p=quarantine, then p=reject.", record=rec)
    if pct != "100":
        return Check("DMARC", WARN, f"DMARC p={policy} applies to only {pct}% of failing mail.",
                     "Raise pct to 100.", record=rec)
    if "rua" not in tags:
        return Check("DMARC", WARN, f"DMARC p={policy} is enforced but no aggregate reports (rua) are collected.",
                     "Add rua=mailto:... so you can see who sends as your domain.", record=rec)
    return Check("DMARC", PASS, f"DMARC enforced (p={policy}) with reporting enabled.", record=rec)


def check_dkim(domain: str, lookup: Lookup, selectors: Iterable[str] = COMMON_DKIM_SELECTORS) -> Check:
    found = []
    for sel in selectors:
        for rec in lookup(f"{sel}._domainkey.{domain}", "TXT"):
            if "p=" in rec:
                found.append((sel, rec))
                break
    if not found:
        return Check("DKIM", INFO, "No DKIM key found on common selectors (your provider may use a custom one).",
                     "Check your mail provider's admin console and enable DKIM signing; "
                     "re-run with --selector <name> to verify.")
    weak = []
    for sel, rec in found:
        key = parse_tags(rec).get("p", "")
        if not key:
            weak.append(f"{sel} (revoked/empty key)")
        elif len(key) < 300:  # base64 length of a 1024-bit RSA key is ~216
            weak.append(f"{sel} (1024-bit or smaller)")
    names = ", ".join(s for s, _ in found)
    if weak:
        return Check("DKIM", WARN, f"DKIM keys on: {names}. Weak or empty: {', '.join(weak)}.",
                     "Rotate to 2048-bit RSA keys.", record=found[0][1][:120])
    return Check("DKIM", PASS, f"DKIM key(s) published on selector(s): {names}.", record=found[0][1][:120])


def check_mta_sts(domain: str, lookup: Lookup) -> Check:
    recs = [t for t in lookup(f"_mta-sts.{domain}", "TXT") if t.lower().startswith("v=stsv1")]
    if recs:
        return Check("MTA-STS", PASS, "MTA-STS is published (inbound mail requires TLS).", record=recs[0])
    return Check("MTA-STS", INFO, "MTA-STS not configured (optional hardening).",
                 "Publish an MTA-STS policy to force encrypted delivery to your mail servers.")


def audit(domain: str, lookup: Lookup = dns_lookup, selectors: Iterable[str] | None = None) -> Report:
    domain = domain.strip().lower().rstrip(".")
    if not re.match(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", domain):
        raise ValueError(f"'{domain}' is not a valid domain name")
    report = Report(domain)
    report.checks.append(check_mx(domain, lookup))
    report.checks.append(check_spf(domain, lookup))
    report.checks.append(check_dmarc(domain, lookup))
    report.checks.append(check_dkim(domain, lookup, selectors or COMMON_DKIM_SELECTORS))
    report.checks.append(check_mta_sts(domain, lookup))
    return report


# ----------------------------------------------------------------------- output

ICONS = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL", INFO: "INFO"}


def render_text(r: Report) -> str:
    lines = [f"\n{r.domain}  -  score {r.score}/100  (grade {r.grade})", "-" * 60]
    for c in r.checks:
        lines.append(f"[{ICONS[c.status]}] {c.name:<8} {c.finding}")
        if c.recommendation and c.status != PASS:
            lines.append(f"{'':16}-> {c.recommendation}")
    return "\n".join(lines)


def render_markdown(r: Report) -> str:
    out = [f"## Email security report: `{r.domain}`", "",
           f"**Score:** {r.score}/100 &nbsp; **Grade:** {r.grade}", "",
           "| Check | Status | Finding | Recommendation |", "|---|---|---|---|"]
    for c in r.checks:
        out.append(f"| {c.name} | {c.status.upper()} | {c.finding} | {c.recommendation if c.status != PASS else ''} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit a domain's email security (SPF, DKIM, DMARC, MX, MTA-STS).")
    p.add_argument("domains", nargs="+", help="one or more domains to check")
    p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p.add_argument("--selector", action="append", help="extra DKIM selector to try (repeatable)")
    p.add_argument("--version", action="version", version=f"mailcheck {__version__}")
    args = p.parse_args(argv)

    selectors = tuple(args.selector or ()) + COMMON_DKIM_SELECTORS
    reports, exit_code = [], 0
    for d in args.domains:
        try:
            reports.append(audit(d, selectors=selectors))
        except (ValueError, RuntimeError) as e:
            print(f"error: {e}", file=sys.stderr)
            exit_code = 2

    if args.format == "json":
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        render = render_markdown if args.format == "markdown" else render_text
        print("\n".join(render(r) for r in reports))

    if any(c.status == FAIL for r in reports for c in r.checks):
        exit_code = exit_code or 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
