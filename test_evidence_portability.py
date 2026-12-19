import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from binding import canonical
from labs.evidence_portability import retain, verify_fixture, lab_keys
from labs.bandit_contract import FIXTURES
from scanner import normalize

REV = "a"*40

def synthetic_issue(candidate, digest, now, execution, key):
    name = next(n for n,s in FIXTURES.items() if s.encode()==candidate)
    counts = {s: int(name.upper()==s) for s in ("LOW","MEDIUM","HIGH")}
    report = canonical(dict(errors=[],results=[dict(issue_severity=s) for s in counts if counts[s]],
        metrics={"_totals":dict(loc=1, **{"SEVERITY."+s:c for s,c in counts.items()})}))
    body = dict(schema=2,execution_id=execution,exit_code=int(bool(sum(counts.values()))),
        payload=normalize(candidate,digest,report,int(bool(sum(counts.values()))),now),
        report_sha256=hashlib.sha256(report).hexdigest(),
        scanner_version="1.8.6",configuration="bandit-default-json")
    return dict(body=body,mac=hmac.digest(key,canonical(body),"sha256").hex()),report

class PortabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/"output"
        with patch("labs.evidence_portability.issue",side_effect=synthetic_issue):
            retain(self.root,REV,"1","1")
    def check(self,name="clean",revision=REV,run="1",attempt="1"):
        return verify_fixture(self.root/name,revision,run,attempt,name)
    def test_decisions(self):
        for name in FIXTURES:
            self.assertEqual(self.check(name),name in ("clean","low"))
    def test_identity(self):
        for kwargs in (dict(revision="b"*40),dict(run="2"),dict(attempt="2")):
            with self.assertRaises(ValueError):
                self.check(**kwargs)
    def test_candidate(self):
        (self.root/"clean"/"candidate.py").write_bytes(b"other")
        with self.assertRaises(ValueError): self.check()
    def test_report(self):
        p=self.root/"clean"/"report.json"
        p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaises(ValueError): self.check()
    def test_missing(self):
        (self.root/"clean"/"modeled.json").unlink()
        with self.assertRaises(FileNotFoundError): self.check()
    def test_oversized(self):
        (self.root/"clean"/"envelope.json").write_bytes(b"x"*65537)
        with self.assertRaises(ValueError): self.check()
    def test_duplicate(self):
        (self.root/"clean"/"envelope.json").write_text('{"body":{},"body":{}}')
        with self.assertRaises(ValueError): self.check()
    def test_mac(self):
        p=self.root/"clean"/"envelope.json"
        e=json.loads(p.read_bytes()); e["mac"]="0"*64
        p.write_bytes(canonical(e))
        with self.assertRaises(ValueError): self.check()
    def test_modeled(self):
        p=self.root/"clean"/"modeled.json"
        e=json.loads(p.read_bytes()); e["sca"]["mac"]="0"*64
        p.write_bytes(canonical(e))
        with self.assertRaises(ValueError): self.check()

    def change_body(self, name, mutate, resign):
        p = self.root/name/"envelope.json"
        e = json.loads(p.read_bytes())
        mutate(e["body"])
        if resign:
            key, _ = lab_keys()
            e["mac"] = hmac.digest(key,canonical(e["body"]),"sha256").hex()
        p.write_bytes(canonical(e))

    def test_observed_exit_codes_retained(self):
        for name in FIXTURES:
            e = json.loads((self.root/name/"envelope.json").read_bytes())
            with self.subTest(name=name):
                self.assertEqual(e["body"]["schema"],2)
                self.assertEqual(e["body"]["exit_code"],0 if name == "clean" else 1)
                self.assertEqual(self.check(name),name in ("clean","low"))

    def test_exit_status_tamper(self):
        self.change_body("clean",lambda b: b.update(exit_code=1),False)
        with self.assertRaises(ValueError):
            self.check()

    def test_resigned_invalid_exit_status(self):
        p = self.root/"clean"/"envelope.json"
        original = p.read_bytes()
        for value in (1,-1,2,False,True,0.0,"0",None):
            with self.subTest(value=value):
                p.write_bytes(original)
                self.change_body("clean",lambda b: b.update(exit_code=value),True)
                with self.assertRaises(ValueError):
                    self.check()
        for name in ("low","medium","high"):
            with self.subTest(name=name):
                self.change_body(name,lambda b: b.update(exit_code=0),True)
                with self.assertRaises(ValueError):
                    self.check(name)

    def test_missing_status_and_legacy_schema(self):
        self.change_body("clean",lambda b: b.pop("exit_code"),True)
        with self.assertRaises(ValueError):
            self.check()
        self.change_body("clean",lambda b: b.update(schema=1),True)
        with self.assertRaises(ValueError):
            self.check()

    def test_schema_confusion(self):
        p = self.root/"clean"/"envelope.json"
        original = p.read_bytes()
        for schema in (1,3,True,2.0,"2"):
            with self.subTest(schema=schema):
                p.write_bytes(original)
                self.change_body("clean",lambda b: b.update(schema=schema),True)
                with self.assertRaises(ValueError):
                    self.check()
