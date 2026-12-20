"""Local trusted scanner boundary. Caller supplies bytes, never report or command."""
import hashlib
import importlib.metadata
from bounded import run
import sys
import tempfile
from pathlib import Path
from scanner import normalize


def scan(candidate: bytes, digest: str, issued_at: int):
    if type(candidate) is not bytes or len(candidate) > 1_000_000 or hashlib.sha256(candidate).hexdigest() != digest:
        raise ValueError('invalid candidate')
    if importlib.metadata.version('bandit') != '1.8.6':
        raise ValueError('unexpected scanner version')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'candidate.py'
        path.write_bytes(candidate)
        result = run([sys.executable, '-I', '-m', 'bandit', '-f', 'json', str(path)], cwd=directory, timeout=30)
        if path.read_bytes() != candidate:
            raise ValueError('candidate changed during scan')
        payload = normalize(candidate, digest, result.stdout, result.returncode, issued_at)
        return {'payload': payload, 'exit_code': result.returncode, 'report_sha256': hashlib.sha256(result.stdout).hexdigest(), 'scanner_version': '1.8.6', 'configuration': 'bandit-default-json'}, result.stdout
