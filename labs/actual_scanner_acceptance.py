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

if __name__ == "__main__":
    unittest.main()
