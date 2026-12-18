import hashlib, json, subprocess, unittest
from pathlib import Path
from unittest.mock import patch
from trusted_scan import scan

class TrustedScanTests(unittest.TestCase):
    def setUp(self):
        self.raw = b'x = 1\n'
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.report = json.dumps({'errors': [], 'results': [], 'metrics': {'_totals': {'loc': 1, **{'SEVERITY.'+s: 0 for s in ('LOW','MEDIUM','HIGH')}}}}).encode()
        self.version = patch('trusted_scan.importlib.metadata.version', return_value='1.8.6')
        self.version.start(); self.addCleanup(self.version.stop)
    def test_matching(self):
        with patch('trusted_scan.run', return_value=subprocess.CompletedProcess([],0,self.report,b'')) as run:
            result, retained = scan(self.raw,self.digest,100)
            self.assertEqual(retained, self.report)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result['payload']['digest'],self.digest)
            self.assertEqual(result['report_sha256'],hashlib.sha256(self.report).hexdigest())
            self.assertEqual(run.call_args.kwargs['timeout'],30)
    def test_mismatch(self):
        with patch('trusted_scan.run') as run:
            with self.assertRaises(ValueError): scan(b'x=2',self.digest,100)
            run.assert_not_called()
    def test_external_report_not_accepted(self):
        with self.assertRaises(TypeError): scan(self.raw,self.digest,100,report=self.report)
    def test_timeout(self):
        with patch('trusted_scan.run',side_effect=subprocess.TimeoutExpired([],30)):
            with self.assertRaises(subprocess.TimeoutExpired): scan(self.raw,self.digest,100)
    def test_failure(self):
        with patch('trusted_scan.run',return_value=subprocess.CompletedProcess([],2,self.report,b'')):
            with self.assertRaises(ValueError): scan(self.raw,self.digest,100)
    def test_mutation(self):
        def mutate(args,**kwargs):
            Path(args[-1]).write_bytes(b'changed')
            return subprocess.CompletedProcess([],0,self.report,b'')
        with patch('trusted_scan.run',side_effect=mutate):
            with self.assertRaises(ValueError): scan(self.raw,self.digest,100)
    def test_version(self):
        with patch('trusted_scan.importlib.metadata.version',return_value='0'):
            with self.assertRaises(ValueError): scan(self.raw,self.digest,100)

    def test_observed_findings_exit_status(self):
        for level in ('LOW', 'MEDIUM', 'HIGH'):
            data = json.loads(self.report)
            data['results'] = [{'issue_severity':level}]
            data['metrics']['_totals']['SEVERITY.'+level] = 1
            report = json.dumps(data).encode()
            with self.subTest(level=level), patch('trusted_scan.run',
                    return_value=subprocess.CompletedProcess([],1,report,b'')):
                metadata, retained = scan(self.raw,self.digest,100)
                self.assertEqual(metadata['exit_code'],1)
                self.assertEqual(metadata['payload']['status'],'passed' if level == 'LOW' else 'failed')
                self.assertEqual(retained,report)

    def test_inconsistent_exit_status_not_retained(self):
        for invalid in (1, -9, False, 0.0):
            with self.subTest(code=invalid), patch('trusted_scan.run',
                    return_value=subprocess.CompletedProcess([],invalid,self.report,b'')):
                with self.assertRaises(ValueError):
                    scan(self.raw,self.digest,100)
