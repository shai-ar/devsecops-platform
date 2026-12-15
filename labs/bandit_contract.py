"""Independent Bandit report contract lab; fixtures are scanned, never executed."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import hmac
import secrets

# Run as a module from the repository root.
from scanner import normalize
from evidence import canonical, verify

FIXTURES = {
    "clean": "value = 1\n",
    "low": "assert True\n",
    "medium": "import tempfile\nvalue = tempfile.mktemp()\n",
    "high": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",
}

def main():
    if importlib.metadata.version("bandit") != "1.8.6":
        raise ValueError("expected Bandit 1.8.6")
    output = Path(sys.argv[1])
    output.mkdir(exist_ok=False)
    for name, source in FIXTURES.items():
        raw = source.encode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.py"
            path.write_bytes(raw)
            result = subprocess.run(
                [sys.executable, "-I", "-m", "bandit", "-f", "json", str(path)],
                cwd=directory, capture_output=True, timeout=30, check=False,
            )
            if path.read_bytes() != raw:
                raise ValueError("fixture changed")
        (output / (name + ".json")).write_bytes(result.stdout)
        (output / (name + ".stderr")).write_bytes(result.stderr)
        metadata = {"version": "1.8.6", "sha256": hashlib.sha256(raw).hexdigest(),
                    "exit_code": result.returncode}
        (output / (name + ".meta.json")).write_text(json.dumps(metadata))
        report = json.loads(result.stdout)
        if report["errors"] or result.returncode not in (0, 1):
            raise ValueError("scanner failure")
        counts = {level: 0 for level in ("LOW", "MEDIUM", "HIGH")}
        for finding in report["results"]:
            counts[finding["issue_severity"]] += 1
        for level, count in counts.items():
            if report["metrics"]["_totals"]["SEVERITY." + level] != count:
                raise ValueError("inconsistent severity metrics")
        if result.returncode != int(bool(sum(counts.values()))):
            raise ValueError("inconsistent exit status")
        if name == "clean":
            if sum(counts.values()):
                raise ValueError("unexpected clean findings")
        elif not counts[name.upper()]:
            raise ValueError("expected severity missing: " + name)
        payload = normalize(raw, metadata['sha256'], result.stdout, result.returncode, 100)
        keys = {kind: secrets.token_bytes(32) for kind in ('sast', 'sca', 'secrets')}
        envelopes = {}
        for kind, key in keys.items():
            item = payload if kind == 'sast' else dict(payload, scanner=kind, status='passed', high=0)
            envelopes[kind] = {'payload': item, 'mac': hmac.new(key, canonical(item), hashlib.sha256).hexdigest()}
        expected = name in ('clean', 'low')
        if verify(envelopes, metadata['sha256'], keys, 100)['allowed'] != expected:
            raise ValueError('unexpected authenticated decision')
        for kind in keys:
            incomplete = {k: v for k, v in envelopes.items() if k != kind}
            if verify(incomplete, metadata['sha256'], keys, 100)['allowed']:
                raise ValueError('missing evidence accepted')
        tampered = dict(envelopes, sast=dict(envelopes['sast'], mac='0' * 64))
        if verify(tampered, metadata['sha256'], keys, 100)['allowed']:
            raise ValueError('tampered evidence accepted')
        print(name, counts, metadata['exit_code'], 'allowed=', expected)

if __name__ == "__main__":
    main()
