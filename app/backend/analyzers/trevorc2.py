"""TrevorC2 covert-channel decoder (trustedsec/trevorc2).

TrevorC2 hides its commands in ordinary-looking HTTP: the beacon polls
``GET /images?guid=<session>`` and the server's HTML response carries the
encrypted stub in an ``oldcss=<base64>`` marker (``<!-- oldcss=... -->``).
The framework encrypts it with AES-256-CBC, key = the 32 raw bytes of
SHA256(passphrase) and payload = base64(IV + ciphertext), PKCS#7 padded; the
plaintext is ``<OS>::::<command>``. Decrypting the responses therefore shows
the operator's commands, flag included.

The capture is parsed here (classic pcap and pcapng) instead of with tshark:
nothing external is needed, so the decoder also works where the image lacks
tshark, and the TCP payloads of one direction are glued with a short tail so a
marker split across two segments is still read. The gate is a bounded read of
the capture's first bytes, so a capture without the marker stops at once.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
from pathlib import Path

from .base import Analyzer, ToolContext, ToolResult
from .registry import register
from .rtp import tcp_segment
from .usbhid import PCAP_EXT

# TrevorC2 defaults (core/trevor.py): the beacon path, the response marker that
# carries the encrypted stub, and the AES passphrase.
CIPHER = "Tr3v0rC2R0x@nd1s@w350m3#TrevorForget"
_KEY = hashlib.sha256(CIPHER.encode("utf-8")).digest()
_SIGNATURES = (b"oldcss=", b"/images?guid=")
_TOKEN = re.compile(rb"oldcss=([A-Za-z0-9+/]{16,8192}={0,2})")

MAX_INPUT = 512 << 20       # never open a bigger capture
GATE_BYTES = 4 << 20        # the marker is looked for in this head only
MAX_FRAME = 4 << 20         # a single captured frame
MAX_BLOCK = MAX_FRAME + (64 << 10)
MAX_PACKETS = 2_000_000     # frames walked in the extraction pass
MAX_STREAMS = 512           # directions kept for segment gluing
TAIL = 1024                 # bytes carried between two segments of a direction
MAX_VALUES = 1000           # oldcss values extracted
BUDGET_S = 120.0            # whole analyzer, not per value
OUT = 200_000

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


# ---------------------------------------------------------------------------
# capture parsing (pcap + pcapng, bounded, no external tool)
# ---------------------------------------------------------------------------

def _pcap_frames(fh, endian: str, linktype: int, max_packets: int):
    """Yield the frames of a classic pcap, bounded by count and record size."""
    for _ in range(max_packets):
        rec = fh.read(16)
        if len(rec) < 16:
            return
        size = int.from_bytes(rec[8:12], "little" if endian == "<" else "big")
        if size == 0:                      # no progress possible
            return
        if size > MAX_FRAME:
            fh.seek(size, 1)               # cannot be a real record: skip it
            continue
        frame = fh.read(size)
        if len(frame) < size:              # truncated capture
            return
        yield linktype, frame


def _pcapng_frames(fh, endian: str, max_packets: int):
    """Yield ``(linktype, frame)`` from the blocks of a pcapng (first section)."""
    order = "little" if endian == "<" else "big"
    interfaces: list[int] = []
    count = 0
    while count < max_packets:
        head = fh.read(8)
        if len(head) < 8:
            return
        btype = int.from_bytes(head[0:4], order)
        total = int.from_bytes(head[4:8], order)
        if total < 12 or total % 4 or total > MAX_BLOCK:
            return                          # not a block we can walk
        if btype not in (1, 3, 6):          # not a packet: skip its body
            fh.seek(total - 8, 1)
            continue
        body = fh.read(total - 8)
        if len(body) < total - 8:
            return
        if btype == 1:                      # Interface Description Block
            interfaces.append(int.from_bytes(body[0:2], order))
            continue
        if btype == 6:                      # Enhanced Packet Block
            iface = int.from_bytes(body[0:4], order)
            caplen = int.from_bytes(body[12:16], order)
            if 0 < caplen <= total - 32:    # 20-byte header + 4-byte trailer
                count += 1
                yield (interfaces[iface] if iface < len(interfaces) else 1), body[20:20 + caplen]
            continue
        caplen = min(int.from_bytes(body[0:4], order), total - 16)
        if caplen > 0:                      # Simple Packet Block
            count += 1
            yield (interfaces[0] if interfaces else 1), body[4:4 + caplen]


def iter_frames(path: Path, max_packets: int = MAX_PACKETS):
    """``(linktype, frame)`` from a classic pcap or pcapng; nothing otherwise."""
    try:
        with path.open("rb") as fh:
            head = fh.read(24)
            magic = head[:4]
            if magic in _PCAP_MAGICS:
                endian = _PCAP_MAGICS[magic]
                linktype = int.from_bytes(head[20:24], "little" if endian == "<" else "big")
                yield from _pcap_frames(fh, endian, linktype, max_packets)
            elif magic == _PCAPNG_MAGIC and len(head) == 24:
                bom = head[8:12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else \
                    ">" if bom == b"\x1a\x2b\x3c\x4d" else None
                if endian:
                    fh.seek(0)
                    yield from _pcapng_frames(fh, endian, max_packets)
    except OSError:
        return


# ---------------------------------------------------------------------------
# oldcss extraction and decryption
# ---------------------------------------------------------------------------

def extract_values(path: Path, deadline: float) -> list[bytes]:
    """The ``oldcss=`` base64 values of the capture, in capture order, deduped.

    TCP payloads of one direction (same port pair) are glued with `TAIL` bytes of
    carry-over, so a marker split across segments is read; a frame that is not
    TCP is scanned as it is (captures with an unusual link layer)."""
    values: dict[bytes, None] = {}
    tails: dict[tuple[int, int], bytes] = {}
    frames = 0
    for linktype, frame in iter_frames(path):
        seg = tcp_segment(frame, linktype)
        if seg is None:
            window = frame
        else:
            key = (seg[0], seg[1])
            window = tails.get(key, b"") + seg[2]
            if key in tails or len(tails) < MAX_STREAMS:
                tails[key] = window[-TAIL:]
        frames += 1
        if frames % 256 == 0 and time.monotonic() > deadline:
            break
        if b"oldcss=" not in window:
            continue
        for match in _TOKEN.finditer(window):
            values.setdefault(match.group(1), None)
            if len(values) >= MAX_VALUES:
                return list(values)
    return list(values)


def _unpad(blob: bytes) -> bytes:
    """Strip PKCS#7 padding (kept lenient: a wrong tail is left as it is)."""
    if not blob:
        return b""
    pad = blob[-1]
    if 1 <= pad <= 16 and blob.endswith(bytes([pad]) * pad):
        return blob[:-pad]
    return blob


def decrypt(value: bytes) -> bytes | None:
    """AES-256-CBC decryption of one ``oldcss`` value, or None if it is not one."""
    try:
        raw = base64.b64decode(value + b"=" * (-len(value) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 32 or len(raw) % 16:
        return None
    from Cryptodome.Cipher import AES          # pinned in the image (requirements.txt)
    plain = AES.new(_KEY, AES.MODE_CBC, raw[:16]).decrypt(raw[16:])
    return _unpad(plain)


def text_lines(plain: bytes) -> list[str]:
    """Printable lines of a decrypted stub (``<OS>::::<command>``)."""
    text = "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else "\n" for b in plain)
    return [line.strip() for line in text.splitlines() if len(line.strip()) > 1]


class TrevorC2Analyzer(Analyzer):
    name = "trevorc2"
    category = "network"
    description = "Decrypt TrevorC2 covert channels (HTTP oldcss payloads, AES-CBC) from a capture."
    accepts = PCAP_EXT
    tier = "normal"
    display_order = 268

    def run(self, ctx: ToolContext) -> ToolResult:
        try:
            size = ctx.input.stat().st_size
        except OSError:
            return ToolResult(self.name, status="skipped", summary="capture unreadable")
        if size > MAX_INPUT:
            return ToolResult(self.name, status="skipped",
                              summary=f"capture too large ({size} B)")
        try:
            with ctx.input.open("rb") as fh:
                head = fh.read(GATE_BYTES)
        except OSError:
            return ToolResult(self.name, status="skipped", summary="capture unreadable")
        magic = head[:4]
        if magic not in _PCAP_MAGICS and magic != _PCAPNG_MAGIC:
            return ToolResult(self.name, status="skipped", summary="not a pcap/pcapng")
        if not any(sig in head for sig in _SIGNATURES):
            return ToolResult(self.name, status="skipped", summary="no TrevorC2 traffic")
        values = extract_values(ctx.input, time.monotonic() + BUDGET_S)
        lines: list[str] = []
        for value in values:
            plain = decrypt(value)
            if plain is not None:
                lines += text_lines(plain)
        if not lines:
            return ToolResult(self.name, status="skipped",
                              summary="no decryptable oldcss payload")
        lines.sort(key=len, reverse=True)       # the flag command survives truncation
        shown: list[str] = []
        used = 0
        for line in lines:                      # never cut a line at the cap
            if used + len(line) + 1 > OUT:
                break
            shown.append(line)
            used += len(line) + 1
        return ToolResult(self.name, status="done",
                          summary=f"{len(values)} oldcss payload(s), {len(lines)} decrypted",
                          output="\n".join(shown))


register(TrevorC2Analyzer())
