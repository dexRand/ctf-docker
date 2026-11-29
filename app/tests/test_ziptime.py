"""ziptime: flag hidden in the NTFS mtime of ZIP members (issue #47).

The archive stores an NTFS extra field (`0x000a`, tag 1 = three FILETIMEs) per
member; the two low bytes of the mtime FILETIME are two ASCII characters.
"""
from __future__ import annotations

import struct
import zipfile
from types import SimpleNamespace

from backend.analyzers.ziptime import ZipTimeAnalyzer, ntfs_mtime_lo

FLAG = "ITS{zip_time_1}"


def _ntfs_extra(lo: int) -> bytes:
    """Extra field with an NTFS attribute (tag 1) whose mtime ends in `lo`."""
    mtime = 0x01D4E36100000000 | (lo & 0xFFFF)
    attr = struct.pack("<HH", 1, 24) + struct.pack("<QQQ", mtime, mtime, mtime)
    payload = b"\x00" * 4 + attr
    return struct.pack("<HH", 0x000A, len(payload)) + payload


def _zip_with_mtimes(path, los):
    with zipfile.ZipFile(path, "w") as z:
        for i, lo in enumerate(los):
            zi = zipfile.ZipInfo(f"file{i:02d}.txt")
            zi.extra = _ntfs_extra(lo)
            z.writestr(zi, b"x")


def _chunks(text: str) -> list[int]:
    if len(text) % 2:
        text += " "
    return [(ord(text[i]) << 8) | ord(text[i + 1]) for i in range(0, len(text), 2)]


def test_ntfs_mtime_low_bits_are_parsed():
    assert ntfs_mtime_lo(_ntfs_extra(0x7069)) == 0x7069
    assert ntfs_mtime_lo(b"\x55\x54\x05\x00\x01\x00\x00\x00\x00") is None


def test_flag_from_ntfs_mtimes(tmp_path):
    # a decoy whose low bits are not both printable must be skipped, not glued
    los = [0x1104] + _chunks(FLAG) + [0x0041]
    path = tmp_path / "flag.zip"
    _zip_with_mtimes(path, los)
    r = ZipTimeAnalyzer().run(SimpleNamespace(input=path))
    assert r.status == "done"
    assert FLAG in r.output
    assert "8 members" in r.summary


def test_zip_without_ntfs_extra_is_skipped(tmp_path):
    path = tmp_path / "plain.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("a.txt", b"hello")
        z.writestr("b.txt", b"world")
    r = ZipTimeAnalyzer().run(SimpleNamespace(input=path))
    assert r.status == "skipped"


def test_truncated_ntfs_extra_does_not_crash(tmp_path):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as z:
        zi = zipfile.ZipInfo("a.txt")
        zi.extra = struct.pack("<HH", 0x000A, 99) + b"\x00" * 4
        z.writestr(zi, b"x")
    r = ZipTimeAnalyzer().run(SimpleNamespace(input=path))
    assert r.status == "skipped"


def test_non_zip_is_skipped(tmp_path):
    path = tmp_path / "fake.zip"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 8)   # signature, but not a valid zip
    r = ZipTimeAnalyzer().run(SimpleNamespace(input=path))
    assert r.status == "skipped"

    plain = tmp_path / "x.zip"
    plain.write_bytes(b"hello world")
    assert ZipTimeAnalyzer().run(SimpleNamespace(input=plain)).status == "skipped"
