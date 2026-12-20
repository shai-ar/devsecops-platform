"""Integration regressions exercising the real repository evidence verifier."""
import hashlib
import hmac
import json
import os
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from binding import canonical
from labs.evidence_portability import lab_keys, retain
from labs.portable_archive import MAX_ARCHIVE_BYTES, verify_archive
from test_evidence_portability import REV, synthetic_issue


class RepositoryArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        fixture = self.root / "fixtures"
        with patch("labs.evidence_portability.issue", side_effect=synthetic_issue):
            retain(fixture, REV, "1", "1")
        self.members = {str(p.relative_to(fixture)): p.read_bytes()
                        for p in fixture.glob("*/*")}
        self.archive = self.root / "artifact.zip"

    def write(self, members=None, compression=zipfile.ZIP_DEFLATED):
        entries = self.members.items() if members is None else members
        with zipfile.ZipFile(self.archive, "w", compression=compression) as archive:
            for name, raw in entries:
                archive.writestr(name, raw)
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def check(self, digest=None, revision=REV, run="1", attempt="1"):
        return verify_archive(self.archive, revision, run, attempt,
                              digest if digest is not None else self.write())

    def test_real_verifier_accepts_complete_archive(self):
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                self.assertEqual(self.check(self.write(compression=compression)),
                                 dict(clean=True,low=True,medium=False,high=False))

    def test_digest_required_and_matches(self):
        self.write()
        for value in (None, "", "0"*64, "A"*64, False):
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify_archive(self.archive,REV,"1","1",value)

    def test_expected_identity_not_derived_from_archive(self):
        digest = self.write()
        for kwargs in (dict(revision="b"*40),dict(run="2"),dict(attempt="2"),
                       dict(revision=None),dict(run=True)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.check(digest,**kwargs)

    def test_missing_extra_traversal_and_alias_members(self):
        for name in (None,"../candidate.py","/candidate.py","clean/../candidate.py",
                     "clean\\candidate.py","clean//candidate.py","clean/unknown.py",
                     "C:/candidate.py","clean/"):
            with self.subTest(name=name):
                entries = dict(self.members)
                raw = entries.pop("clean/candidate.py")
                if name is not None:
                    entries[name] = raw
                with self.assertRaises(ValueError):
                    self.check(self.write(entries.items()))

    def test_extra_member(self):
        with self.assertRaises(ValueError):
            self.check(self.write([*self.members.items(),("unexpected",b"data")]))

    def test_duplicate_member(self):
        entries = list(self.members.items())
        entries[-1] = entries[0]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            digest = self.write(entries)
        with self.assertRaises(ValueError):
            self.check(digest)

    def test_special_file_attributes(self):
        for mode in (stat.S_IFLNK,stat.S_IFDIR,stat.S_IFIFO,stat.S_IFCHR):
            with self.subTest(mode=mode):
                info = zipfile.ZipInfo("clean/candidate.py")
                info.create_system = 3
                info.external_attr = (mode | 0o600) << 16
                entries = [(info if name == info.filename else name,raw)
                           for name,raw in self.members.items()]
                with self.assertRaises(ValueError):
                    self.check(self.write(entries))

    def test_archive_file_symlink(self):
        digest = self.write()
        target = self.root / "target.zip"
        self.archive.rename(target)
        self.archive.symlink_to(target)
        with self.assertRaises(ValueError):
            self.check(digest)

    def test_archive_fifo(self):
        os.mkfifo(self.archive)
        with self.assertRaises(ValueError):
            self.check("0"*64)

    def test_archive_size_bound(self):
        with self.archive.open("wb") as stream:
            stream.truncate(MAX_ARCHIVE_BYTES + 1)
        with self.assertRaises(ValueError):
            self.check("0"*64)

    def test_member_size_bound(self):
        self.members["clean/envelope.json"] = b"x"*65537
        with self.assertRaises(ValueError):
            self.check(self.write())

    def test_unsupported_compression(self):
        with self.assertRaises(ValueError):
            self.check(self.write(compression=zipfile.ZIP_BZIP2))

    def test_invalid_archive_and_truncated_archive(self):
        self.write()
        valid = self.archive.read_bytes()
        for raw in (b"not a zip archive",valid[:-8],b"prefix"+valid):
            with self.subTest(raw=raw[:12]):
                self.archive.write_bytes(raw)
                with self.assertRaises(ValueError):
                    self.check(hashlib.sha256(raw).hexdigest())

    def test_corrupted_member_crc_even_with_matching_archive_hash(self):
        self.write(compression=zipfile.ZIP_STORED)
        data = bytearray(self.archive.read_bytes())
        with zipfile.ZipFile(self.archive) as z:
            info = z.getinfo("clean/candidate.py")
        start = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
        data[start] ^= 1
        self.archive.write_bytes(data)
        with self.assertRaises(ValueError):
            self.check(hashlib.sha256(data).hexdigest())

    def test_candidate_report_and_modeled_tampering(self):
        originals = dict(self.members)
        for filename in ("clean/candidate.py","clean/report.json","clean/modeled.json"):
            with self.subTest(filename=filename):
                self.members = dict(originals)
                self.members[filename] += b" " if filename != "clean/modeled.json" else b"x"
                with self.assertRaises(ValueError):
                    self.check(self.write())

    def test_authenticated_content_is_verified_not_only_archive_hash(self):
        original = self.members["clean/envelope.json"]
        for mac in (False,None,"0"*64,"not-hex"):
            with self.subTest(mac=mac):
                data = json.loads(original)
                data["mac"] = mac
                self.members["clean/envelope.json"] = canonical(data)
                with self.assertRaises(ValueError):
                    self.check(self.write())

    def test_resigned_contradictory_return_code_and_schema(self):
        original = self.members["clean/envelope.json"]
        key, _ = lab_keys()
        for updates in (dict(exit_code=1),dict(exit_code=False),dict(schema=1)):
            with self.subTest(updates=updates):
                data = json.loads(original)
                data["body"].update(updates)
                data["mac"] = hmac.digest(key,canonical(data["body"]),"sha256").hex()
                self.members["clean/envelope.json"] = canonical(data)
                with self.assertRaises(ValueError):
                    self.check(self.write())

    def test_report_nonfinite_json_with_valid_digest_and_mac(self):
        original = self.members["clean/report.json"]
        raw = original[:-1]+b',"extra":NaN}'
        data = json.loads(self.members["clean/envelope.json"])
        data["body"]["report_sha256"] = hashlib.sha256(raw).hexdigest()
        key, _ = lab_keys()
        data["mac"] = hmac.digest(key,canonical(data["body"]),"sha256").hex()
        self.members["clean/report.json"] = raw
        self.members["clean/envelope.json"] = canonical(data)
        with self.assertRaises(ValueError):
            self.check(self.write())
