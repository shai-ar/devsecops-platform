import hashlib
import hmac
import json
import unittest
from scanner import normalize
from evidence import canonical, verify

class ScannerContractTests(unittest.TestCase):
    def test_contract(self):
        raw = b"x = 1\n"
        digest = hashlib.sha256(raw).hexdigest()
        keys = {n: bytes([i])*32 for i,n in enumerate(("sast","sca","secrets"),1)}
        for severity in (None,"LOW","MEDIUM","HIGH",[]):
            with self.subTest(severity=severity):
                report = {"errors":[],"results":[] if severity is None else [{"issue_severity":severity}],"metrics":{"_totals":{"loc":1,**{"SEVERITY."+s:int(severity==s) for s in ("LOW","MEDIUM","HIGH")}}}}
                args = (raw,digest,json.dumps(report).encode(),int(severity is not None),100)
                if isinstance(severity,list):
                    with self.assertRaises(ValueError):
                        normalize(*args)
                    continue
                payload = normalize(*args)
                reports = {}
                for name,key in keys.items():
                    p = payload if name=="sast" else dict(payload,scanner=name,status="passed",high=0)
                    reports[name] = {"payload":p,"mac":hmac.new(key,canonical(p),hashlib.sha256).hexdigest()}
                self.assertEqual(verify(reports,digest,keys,100)["allowed"],severity in (None,"LOW"))
                for missing in keys:
                    self.assertFalse(verify({k:v for k,v in reports.items() if k!=missing},digest,keys,100)["allowed"])
                with self.assertRaises(ValueError):
                    normalize(raw+b" ",*args[1:])
