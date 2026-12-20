"""Bounded, extraction-free verification of synthetic portable CI evidence."""
import hashlib
import hmac
import io
import os
import re
import stat
import struct
import zipfile
import zlib

from labs.bandit_contract import FIXTURES
from labs.evidence_portability import FILE_LIMITS, identity, verify_fixture_bytes

EXPECTED = {f"{name}/{filename}": limit for name in FIXTURES
            for filename, limit in FILE_LIMITS.items()}
# Allow all known fixture limits plus a small ZIP overhead. No ZIP64 or
# multipart archives are needed for this deliberately small lab format.
MAX_ARCHIVE_BYTES = sum(EXPECTED.values()) + 256 * 1024
MAX_DIRECTORY_BYTES = 64 * 1024


def read_archive(path):
    # The caller selects the containing directory; do not follow a symlink
    # at the final path or block opening a FIFO/device. Never extract entries.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("invalid archive file or size")
        raw = stream.read(MAX_ARCHIVE_BYTES + 1)
        if len(raw) != info.st_size or len(raw) > MAX_ARCHIVE_BYTES:
            raise ValueError("archive size changed or exceeds limit")
    return raw


def check_directory(raw):
    # Validate EOCD before ZipFile allocates central-directory entries.
    # This profile intentionally rejects ZIP64, split and prefixed archives.
    offset = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557))
    if offset < 0 or len(raw) - offset < 22:
        raise ValueError("invalid ZIP directory")
    _, disk, directory_disk, count_disk, count, size, start, comment = (
        struct.unpack_from("<4s4H2LH", raw, offset))
    if (disk or directory_disk or count_disk != count or count != len(EXPECTED)
            or size > MAX_DIRECTORY_BYTES or start + size != offset
            or offset + 22 + comment != len(raw)):
        raise ValueError("unsupported ZIP directory or inventory")


def read_members(raw):
    check_directory(raw)
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
        members = archive.infolist()
        names = [entry.filename for entry in members]
        if (len(names) != len(EXPECTED) or set(names) != set(EXPECTED)
                or min(entry.header_offset for entry in members) != 0):
            raise ValueError("unexpected, missing or duplicate archive members")
        for entry in members:
            mode = stat.S_IFMT(entry.external_attr >> 16)
            limit = EXPECTED[entry.filename]
            if (entry.orig_filename != entry.filename or entry.is_dir()
                    or entry.external_attr & 0x10
                    or mode not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1
                    or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or not 0 <= entry.file_size <= limit
                    or not 0 <= entry.compress_size <= MAX_ARCHIVE_BYTES):
                raise ValueError("invalid archive member metadata")
            # Full bounded read verifies member CRC through ZipExtFile.
            with archive.open(entry) as stream:
                content = stream.read(limit + 1)
            if len(content) != entry.file_size or len(content) > limit:
                raise ValueError("invalid archive member size")
            files[entry.filename] = content
    return files


def verify_archive(path, revision, run, attempt, expected_sha256):
    """Return all historical decisions only after archive and evidence checks.

    The expected digest must come from independently trusted CI metadata.
    Public lab keys do not provide production provenance.
    """
    for name in FIXTURES:
        identity(revision, run, attempt, name)
    if type(expected_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid expected archive digest")
    try:
        raw = read_archive(path)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
            raise ValueError("archive digest mismatch")
        members = read_members(raw)
        return {name: verify_fixture_bytes(
            {filename: members[f"{name}/{filename}"] for filename in FILE_LIMITS},
            revision, run, attempt, name) for name in FIXTURES}
    except (OSError, zipfile.BadZipFile, EOFError, RuntimeError, TypeError,
            KeyError, OverflowError, UnicodeError, zlib.error, NotImplementedError) as exc:
        raise ValueError("invalid archive evidence") from exc
