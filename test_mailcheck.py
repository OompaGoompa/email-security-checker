"""Unit tests for mailcheck. DNS is replaced with an in-memory fake, so tests run offline."""
import pytest

import mailcheck as m


def fake_dns(records: dict):
    def lookup(name, rtype):
        return records.get((name, rtype), [])
    return lookup


STRONG = {
    ("example.com", "MX"): ["10 mx1.example.com.", "20 mx2.example.com."],
    ("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all", "google-site-verification=abc"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=" + "A" * 392],
    ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20260101"],
}


def test_strong_domain_scores_a():
    r = m.audit("example.com", fake_dns(STRONG))
    assert [c.status for c in r.checks] == [m.PASS] * 5
    assert r.score == 100 and r.grade == "A"


def test_missing_everything_scores_f():
    r = m.audit("empty.org", fake_dns({}))
    statuses = {c.name: c.status for c in r.checks}
    assert statuses["SPF"] == m.FAIL and statuses["DMARC"] == m.FAIL
    assert r.grade == "F"


@pytest.mark.parametrize("spf, expected", [
    ("v=spf1 +all", m.FAIL),
    ("v=spf1 include:a.com", m.WARN),
    ("v=spf1 include:a.com ?all", m.WARN),
    ("v=spf1 include:a.com ~all", m.PASS),
    ("v=spf1 " + " ".join(f"include:s{i}.com" for i in range(11)) + " -all", m.FAIL),
    ("v=spf1 " + " ".join(f"include:s{i}.com" for i in range(9)) + " -all", m.WARN),
])
def test_spf_rules(spf, expected):
    assert m.check_spf("d.com", fake_dns({("d.com", "TXT"): [spf]})).status == expected


def test_duplicate_spf_fails():
    c = m.check_spf("d.com", fake_dns({("d.com", "TXT"): ["v=spf1 -all", "v=spf1 mx -all"]}))
    assert c.status == m.FAIL and "2 SPF records" in c.finding


@pytest.mark.parametrize("dmarc, expected", [
    ("v=DMARC1; p=none; rua=mailto:x@d.com", m.WARN),
    ("v=DMARC1; p=quarantine; pct=50; rua=mailto:x@d.com", m.WARN),
    ("v=DMARC1; p=reject", m.WARN),
    ("v=DMARC1; p=bogus", m.FAIL),
    ("v=DMARC1; p=quarantine; rua=mailto:x@d.com", m.PASS),
])
def test_dmarc_rules(dmarc, expected):
    assert m.check_dmarc("d.com", fake_dns({("_dmarc.d.com", "TXT"): [dmarc]})).status == expected


def test_weak_dkim_key_warns():
    dns = fake_dns({("selector1._domainkey.d.com", "TXT"): ["v=DKIM1; p=" + "A" * 216]})
    c = m.check_dkim("d.com", dns)
    assert c.status == m.WARN and "1024-bit" in c.finding


def test_custom_selector():
    dns = fake_dns({("acme2026._domainkey.d.com", "TXT"): ["v=DKIM1; p=" + "B" * 392]})
    assert m.check_dkim("d.com", dns).status == m.INFO
    assert m.check_dkim("d.com", dns, ["acme2026"]).status == m.PASS


def test_invalid_domain_rejected():
    with pytest.raises(ValueError):
        m.audit("not a domain", fake_dns({}))


def test_markdown_and_json_output():
    r = m.audit("example.com", fake_dns(STRONG))
    assert "| SPF | PASS |" in m.render_markdown(r)
    assert r.to_dict()["grade"] == "A"
