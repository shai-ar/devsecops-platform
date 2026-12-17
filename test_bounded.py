import sys, subprocess, unittest
from bounded import run

class BoundedTests(unittest.TestCase):
    def test_exact_bytes(self):
        r = run([sys.executable,'-c',"import os; os.write(1,b'abc'); os.write(2,b'def')"],cwd='.',limit=3)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(0,b'abc',b'def'))
    def test_stdout_limit(self):
        with self.assertRaisesRegex(ValueError,'limit'):
            run([sys.executable,'-c',"print('x'*10000)"],cwd='.',limit=100)
    def test_stderr_limit(self):
        with self.assertRaisesRegex(ValueError,'limit'):
            run([sys.executable,'-c',"import sys; print('x'*10000,file=sys.stderr)"],cwd='.',limit=100)
    def test_timeout(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            run([sys.executable,'-c','import time; time.sleep(5)'],cwd='.',timeout=.1)
