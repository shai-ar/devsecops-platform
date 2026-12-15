"""Independent Bandit report contract lab; fixtures are scanned, never executed."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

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
        print(name, counts, metadata["exit_code"])

if __name__ == "__main__":
    main()
