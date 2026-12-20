"""Hosted acceptance contract for the existing scanner lab; synthetic inputs only."""
import hashlib
import unittest
from scanner import normalize
from labs.bandit_contract import FIXTURES
import subprocess
import sys
import tempfile
from pathlib import Path

class ActualScannerContract(unittest.TestCase):
    def test_actual_reports_and_candidate_digest(self):
        for name, source in FIXTURES.items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as directory:
                raw = source.encode()
                path = Path(directory) / "candidate.py"
                path.write_bytes(raw)
                result = subprocess.run(
                    [sys.executable, "-I", "-m", "bandit", "-f", "json", str(path)],
                    cwd=directory, capture_output=True, timeout=30, check=False,
                )
                digest = hashlib.sha256(raw).hexdigest()
                self.assertEqual(path.read_bytes(), raw)
                payload = normalize(raw, digest, result.stdout, result.returncode, 100)
                self.assertEqual(payload["status"], "passed" if name in ("clean", "low") else "failed")
                with self.assertRaises(ValueError):
                    normalize(raw + b" ", digest, result.stdout, result.returncode, 100)

class AuthenticatedScannerContract(unittest.TestCase):
    def test_actual_authenticated_release(self):
        import hmac
        from binding import issue, canonical
        from combined import decide

        # Deterministic lab keys only; never use these in a deployment.
        key = bytes(range(32))
        trust = {name: bytes([i]) * 32 for i, name in
                 enumerate(("sast", "sca", "secrets"), 1)}
        for name, source in FIXTURES.items():
            with self.subTest(fixture=name):
                candidate = source.encode()
                digest = hashlib.sha256(candidate).hexdigest()
                envelope, report = issue(candidate, digest, 100, name, key)
                self.assertEqual(envelope["body"]["schema"], 2)
                self.assertEqual(envelope["body"]["exit_code"], 0 if name == "clean" else 1)
                payload = envelope["body"]["payload"]
                self.assertEqual(envelope["body"]["report_sha256"],
                                 hashlib.sha256(report).hexdigest())
                reports = {}
                for scanner, secret in trust.items():
                    # Only SAST is real; other scanner evidence is modeled.
                    p = payload if scanner == "sast" else dict(
                        scanner=scanner, digest=digest, status="passed",
                        critical=0, high=0, issued_at=100)
                    reports[scanner] = dict(payload=p, mac=hmac.digest(
                        secret, canonical(p), "sha256").hex())

                def check(**overrides):
                    args = dict(reports=reports, trust=trust, envelope=envelope,
                                candidate=candidate, report=report, now=100,
                                execution_id=name, key=key)
                    args.update(overrides)
                    return decide(**args)["allowed"]

                expected = name in ("clean", "low")
                self.assertEqual(payload["status"], "passed" if expected else "failed")
                self.assertEqual(check(), expected)
                if expected:
                    self.assertFalse(check(report=report + b" "))
                    self.assertFalse(check(envelope=None))
                    self.assertFalse(check(candidate=candidate + b" "))
                    self.assertFalse(check(reports={k: v for k, v in reports.items()
                                                    if k != "sca"}))

if __name__ == "__main__":
    unittest.main()
