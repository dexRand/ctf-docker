"""Flags hidden in the NTFS timestamps of ZIP members (picoCTF *b1g-mac*).

Windows stores an NTFS extra field (id ``0x000a``) in every ZIP member: four
reserved bytes, then attributes; the ``tag == 1`` one holds mtime/atime/ctime as
64-bit FILETIMEs. A challenge can put two ASCII characters in the low 16 bits of
the mtime (high byte first); read in central-directory order the pairs spell a
flag. Members whose two bytes are not both printable are skipped.
"""
from __future__ import annotations

import struct
import time
import zipfile
from pathlib import Path

from .base import Analyzer, ToolContext, ToolResult
from .registry import register

NTFS_ID = 0x000A
_SIGS = (b"PK\x03\x04", b"PK\x05\x06")
_MAX_INPUT = 512 << 20          # never open a bigger archive
_MAX_MEMBERS = 1000
_BUDGET_S = 20.0                # whole analyzer, not per member
_OUT = 200_000


def ntfs_mtime_lo(extra: bytes) -> int | None:
    """Low 16 bits of the tag-1 mtime FILETIME in the NTFS extra field, or None."""
    i, n = 0, len(extra)
    while i + 4 <= n:
        hid, size = struct.unpack_from("<HH", extra, i)
        body = extra[i + 4:i + 4 + size]
        if hid == NTFS_ID:
            if len(body) < size:
                return None                     # truncated extra field
            j = 4                                # skip the four reserved bytes
            while j + 4 <= len(body):
                tag, alen = struct.unpack_from("<HH", body, j)
                data = body[j + 4:j + 4 + alen]
                if tag == 1:
                    if len(data) < 8:
                        return None
                    return struct.unpack_from("<Q", data)[0] & 0xFFFF
                j += 4 + alen
            return None
        i += 4 + size
    return None


def _is_zip(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in _SIGS
    except OSError:
        return False


class ZipTimeAnalyzer(Analyzer):
    name = "ziptime"
    category = "archive"
    description = "ZIP NTFS timestamps: two ASCII chars in each member's mtime low bits."
    tier = "normal"
    accepts = (".zip", "application/zip")
    display_order = 221

    def run(self, ctx: ToolContext) -> ToolResult:
        if not _is_zip(ctx.input):
            return ToolResult(self.name, status="skipped", summary="not a ZIP (no PK signature)")
        try:
            if ctx.input.stat().st_size > _MAX_INPUT:
                return ToolResult(self.name, status="skipped", summary="archive too large")
        except OSError:
            return ToolResult(self.name, status="skipped", summary="cannot stat archive")
        deadline = time.monotonic() + _BUDGET_S
        chars: list[str] = []
        members = examined = 0
        try:
            with zipfile.ZipFile(ctx.input) as z:
                for zi in z.infolist():
                    if examined >= _MAX_MEMBERS or time.monotonic() > deadline:
                        break
                    examined += 1
                    lo = ntfs_mtime_lo(zi.extra)
                    if lo is None:
                        continue
                    hi_b, lo_b = lo >> 8, lo & 0xFF
                    if 0x20 <= hi_b <= 0x7E and 0x20 <= lo_b <= 0x7E:
                        chars.append(chr(hi_b) + chr(lo_b))
                        members += 1
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError):
            return ToolResult(self.name, status="skipped", summary="unreadable ZIP")
        if not members:
            return ToolResult(self.name, status="skipped",
                              summary="no printable NTFS timestamp bytes")
        return ToolResult(self.name, status="done", output="".join(chars)[:_OUT],
                          summary=f"ZIP NTFS timestamps: {members} members")


register(ZipTimeAnalyzer())
