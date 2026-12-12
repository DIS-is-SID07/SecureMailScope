"""Run with:  pytest -q"""
import email_analyzer as ea

LEGIT = """\
Received: from mail.sender.com (mail.sender.com [203.0.113.10]) by mx.google.com with ESMTPS id x1 (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384); Mon, 1 Jan 2026 10:00:00 -0800
Received: from app01 ([10.0.0.5]) by mail.sender.com with ESMTP id y2; Mon, 1 Jan 2026 09:59:59 -0800
Authentication-Results: mx.google.com; dkim=pass header.d=sender.com; spf=pass smtp.mailfrom=sender.com; dmarc=pass header.from=sender.com
DKIM-Signature: v=1; a=rsa-sha256; d=sender.com; s=sel1; h=from:to
Return-Path: <bounce@sender.com>
From: "Sender Team" <team@sender.com>
To: you@example.org
Subject: Your report
Date: Mon, 1 Jan 2026 09:59:00 -0800
Message-ID: <abc@sender.com>
Content-Type: text/html; charset=utf-8

<p>Hi, see <a href="https://sender.com/report">sender.com/report</a>.</p>
"""

PHISH = """\
Received: from unknown (HELO evil) ([198.51.100.7]) by mx.google.com with SMTP id z9; Mon, 1 Jan 2026 10:00:00 -0800
Authentication-Results: mx.google.com; dkim=none; spf=fail smtp.mailfrom=evil-mail.ru; dmarc=fail header.from=paypal-security.com
Return-Path: <x@evil-mail.ru>
From: "PayPal paypal.com Support" <support@paypal-security.com>
Reply-To: help@gmail-collect.net
To: you@example.org
Subject: URGENT account suspended
Date: Mon, 1 Jan 2026 09:59:00 -0800
Message-ID: <q@evil-mail.ru>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/html; charset=utf-8

<p>Urgent: verify your account immediately or your account will be closed.</p>
<a href="http://203.0.113.9/login">https://paypal.com/signin</a>
<form action="http://x"><input name=p></form>
--B
Content-Type: application/octet-stream; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA
--B--
"""


def test_legit_message_is_low_risk():
    r = ea.analyze_email(LEGIT)
    assert r["verdict"] == "low risk" and r["risk_score"] < 10
    assert r["authentication_verified"] and r["auth"]["dmarc"] == "pass"
    assert not [f for f in r["findings"] if f["severity"] == "high"]
    assert [h["internal"] for h in r["hops"]] == [True, False]      # chronological; 10.x is internal


def test_phish_is_high_risk_with_expected_findings():
    r = ea.analyze_email(PHISH)
    text = " ".join(f["issue"] for f in r["findings"])
    assert r["verdict"] == "high risk" and r["risk_score"] >= 60
    for expected in ("DMARC failed", "SPF fail", "double extension", "raw IP address",
                     "Display name mentions", "Reply-To", "HTML form", "no TLS"):
        assert expected in text, expected
    assert r["attachments"][0]["sha256"] and r["attachments"][0]["flag"] == "double-extension"


def test_missing_auth_results_is_unverified_not_failed():
    no_auth = "\n".join(l for l in LEGIT.splitlines() if not l.startswith("Authentication-Results"))
    r = ea.analyze_email(no_auth)
    assert r["authentication_verified"] is False
    assert not any("DMARC failed" in f["issue"] for f in r["findings"])
    assert "could not be verified" in r["summary"]


def test_duplicate_from_header_flagged():
    r = ea.analyze_email("From: a@x.com\nFrom: b@y.com\nSubject: s\nDate: d\nMessage-ID: <1@x>\n\nhi")
    assert any("more than one From" in f["issue"] for f in r["findings"])


def test_text_vs_destination_mismatch():
    html = LEGIT.replace('<a href="https://sender.com/report">sender.com/report</a>',
                         '<a href="https://evil.example.net/x">www.sender.com/report</a>')
    r = ea.analyze_email(html)
    assert any("Link text shows" in f["issue"] for f in r["findings"])


def test_macro_and_archive_attachments():
    msg = LEGIT.replace("Content-Type: text/html; charset=utf-8", "Content-Type: multipart/mixed; boundary=B") \
        .replace("\n<p>Hi", "\n--B\nContent-Type: text/html\n\n<p>Hi") \
        + '--B\nContent-Type: application/zip; name="a.zip"\nContent-Disposition: attachment; filename="a.zip"\n\nPK\n' \
          '--B\nContent-Type: application/vnd.ms-excel; name="b.xlsm"\nContent-Disposition: attachment; filename="b.xlsm"\n\nxx\n--B--\n'
    flags = {a["flag"] for a in ea.analyze_email(msg)["attachments"] if "flag" in a}
    assert flags == {"archive", "macro-document"}


def test_org_domain_handles_two_part_suffix():
    assert ea.org_domain("mail.example.co.uk") == "example.co.uk"
    assert ea.org_domain("a.b.example.com") == "example.com"


def test_live_sender_lookup_adds_finding_when_dmarc_not_enforced():
    r = ea.analyze_email(LEGIT, lookup_sender=True, lookup=lambda d: {"dmarc": "none"})
    assert any("does not enforce DMARC" in f["issue"] for f in r["findings"])
    r2 = ea.analyze_email(LEGIT, lookup_sender=True, lookup=lambda d: {"dmarc": "reject"})
    assert any("enforces DMARC" in n for n in r2["notes"])


def test_punycode_sender_and_old_tls():
    msg = LEGIT.replace("team@sender.com", "team@xn--pypal-4ve.com").replace("TLS1_3", "TLS1_0")
    r = ea.analyze_email(msg)
    text = " ".join(f["issue"] for f in r["findings"])
    assert "punycode" in text and "outdated TLS" in text


def test_garbage_input_does_not_crash():
    r = ea.analyze_email(b"\xff\xfe not an email at all")
    assert "verdict" in r


def test_independent_dkim_verification_uses_signature_selector_and_domain():
    raw = ("DKIM-Signature: v=1; a=rsa-sha256; d=cs.ajce.in; s=google; b=abc; bh=xyz\n"
           "From: sender@cs.ajce.in\nTo: receiver@example.net\nSubject: test\n\nhello\n")
    seen = {}
    def lookup(name):
        seen["dns_name"] = name.decode() if isinstance(name, bytes) else name
        return b"v=DKIM1; k=rsa; p=public-key"
    def verifier(message, index, dnsfunc):
        seen["key"] = dnsfunc(b"google._domainkey.cs.ajce.in")
        return True
    result = ea.verify_dkim_signatures(raw, dns_lookup=lookup, verifier=verifier)
    assert result["status"] == "pass"
    assert result["independent"] is True
    assert result["signatures"][0]["domain"] == "cs.ajce.in"
    assert result["signatures"][0]["selector"] == "google"
    assert result["signatures"][0]["dns_name"] == "google._domainkey.cs.ajce.in"
    assert seen["key"] == b"v=DKIM1; k=rsa; p=public-key"


def test_independent_dkim_bad_signature_is_failure():
    raw = "DKIM-Signature: v=1; d=example.com; s=mail; b=abc\nFrom: a@example.com\n\nhello"
    result = ea.verify_dkim_signatures(raw, dns_lookup=lambda name: b"v=DKIM1; p=key",
                                       verifier=lambda message, index, dnsfunc: False)
    assert result["status"] == "fail"
    assert result["signatures"][0]["status"] == "fail"


def test_independent_dkim_dns_failure_is_unknown_not_fail():
    raw = "DKIM-Signature: v=1; d=example.com; s=mail; b=abc\nFrom: a@example.com\n\nhello"
    def broken_dns(name):
        raise TimeoutError("DNS timed out")
    def verifier(message, index, dnsfunc):
        dnsfunc(b"mail._domainkey.example.com")
        raise RuntimeError("public key unavailable")
    result = ea.verify_dkim_signatures(raw, dns_lookup=broken_dns, verifier=verifier)
    assert result["status"] == "unknown"
    assert "not a signature failure" in result["summary"]


def test_independent_dkim_reports_unsigned_message():
    result = ea.verify_dkim_signatures("From: a@example.com\n\nhello")
    assert result["status"] == "not_signed"
