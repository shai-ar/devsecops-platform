import hashlib
import unittest
from unittest.mock import patch
from binding import issue, canonical
from test_binding import clean_report
from combined import decide
import hmac

class CombinedIntegrationTests(unittest.TestCase):
    def test_authenticated_report_required(self):
        candidate = b"x = 1\n"
        digest = hashlib.sha256(candidate).hexdigest()
        report = clean_report()
        key = bytes(range(32))
        payload = dict(scanner="sast", digest=digest, status="passed",
                       critical=0, high=0, issued_at=100)
        metadata = dict(payload=payload, report_sha256=hashlib.sha256(report).hexdigest(),
                        exit_code=0, scanner_version="1.8.6", configuration="bandit-default-json")
        with patch("binding.scan", return_value=(metadata, report)):
            envelope, retained = issue(candidate, digest, 100, "fixture", key)
        trust = {name: bytes([i])*32 for i, name in enumerate(("sast","sca","secrets"), 1)}
        reports = {}
        for name, secret in trust.items():
            p = dict(payload, scanner=name)
            reports[name] = dict(payload=p, mac=hmac.digest(secret, canonical(p), "sha256").hex())
        def check(**overrides):
            args = dict(reports=reports, trust=trust, envelope=envelope, candidate=candidate,
                        report=retained, now=100, execution_id="fixture", key=key)
            args.update(overrides)
            return decide(**args)["allowed"]
        self.assertTrue(check())
        for overrides in (dict(report=b"substituted"), dict(envelope=None),
                          dict(now=401), dict(execution_id="other"), dict(key=b"x")):
            with self.subTest(overrides=overrides):
                self.assertFalse(check(**overrides))
        del reports["sca"]
        self.assertFalse(check())
