"""TrevorC2 covert-channel decoder (issue #49).

The captures are built here with the stdlib: an HTTP response whose body carries
``oldcss=<base64(IV + AES-CBC ciphertext)>``, encrypted with the framework's
documented default passphrase (trustedsec/trevorc2). No network, no tshark: the
analyzer parses the pcap/pcapng bytes itself.
"""
from __future__ import annotations

import base64
import hashlib
import struct

from Cryptodome.Cipher import AES

from backend.analyzers.base import ToolContext
from backend.analyzers.trevorc2 import TrevorC2Analyzer

CIPHER = "Tr3v0rC2R0x@nd1s@w350m3#TrevorForget"


# --- capture builders -------------------------------------------------------

def _checksum(data: bytes) -> int:
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + (data[i + 1] if i + 1 < len(data) else 0)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame(payload: bytes, sport: int = 80, dport: int = 4444, seq: int = 1) -> bytes:
    """One Ethernet/IPv4/TCP frame (no options) carrying `payload`."""
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    src, dst = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"
    tcp = struct.pack("!HHLLBBHHH", sport, dport, seq, 1, 0x50, 0x18, 0xFFFF, 0, 0)
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return eth + ip + tcp + payload


def pcap(frames: list[bytes]) -> bytes:
    """Classic little-endian pcap, Ethernet link type."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, data in enumerate(frames):
        out += struct.pack("<IIII", i, 0, len(data), len(data)) + data
    return out


def _block(btype: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    total = 8 + len(body) + 4
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def pcapng(frames: list[bytes]) -> bytes:
    """pcapng: SHB + one Ethernet IDB + one Enhanced Packet Block per frame."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _block(1, struct.pack("<HHI", 1, 0, 65535))
    for i, data in enumerate(frames):
        out += _block(6, struct.pack("<IIIII", 0, 0, i, len(data), len(data)) + data)
    return out


# --- TrevorC2 payloads ------------------------------------------------------

def oldcss(command: str, iv: bytes = b"\x11" * 16) -> bytes:
    """base64(IV + AES-256-CBC(PKCS7(command))) with the default TrevorC2 key."""
    key = hashlib.sha256(CIPHER.encode()).digest()
    pad = 16 - len(command.encode()) % 16
    plain = command.encode() + bytes([pad]) * pad
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(plain)
    return base64.b64encode(iv + ct)


def response(token: bytes) -> bytes:
    body = b"<html><body>hello</body><!-- oldcss=" + token + b" --></html>"
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
    return head + body


def _run(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return TrevorC2Analyzer().run(ToolContext(input=path, workdir=tmp_path))


# --- tests ------------------------------------------------------------------

def test_pcapng_payload_decrypts_to_the_command(tmp_path):
    token = oldcss('WINDOWS::::echo "ITS{trevor_1}" > flag.txt')
    r = _run(tmp_path, "c2.pcapng", pcapng([frame(response(token))]))
    assert r.status == "done"
    assert 'WINDOWS::::echo "ITS{trevor_1}" > flag.txt' in r.output
    assert r.output.endswith('> flag.txt')          # PKCS#7 padding removed


def test_flag_after_small_traffic_is_still_found(tmp_path):
    frames = [frame(response(oldcss("cd Desktop"))) for _ in range(3)]
    frames.append(frame(response(oldcss('echo "ITS{big}" > flag.txt'))))
    r = _run(tmp_path, "many.pcapng", pcapng(frames))
    assert 'ITS{big}' in r.output


def test_classic_pcap_with_token_split_across_segments(tmp_path):
    token = oldcss("type ITS{trevor_split}")
    body = response(token)
    cut = body.index(b"oldcss=") + 12             # split inside the base64 value
    frames = [frame(body[:cut], seq=1), frame(body[cut:], seq=1 + cut)]
    r = _run(tmp_path, "split.pcap", pcap(frames))
    assert r.status == "done"
    assert "ITS{trevor_split}" in r.output


def test_capture_without_oldcss_is_skipped(tmp_path):
    r = _run(tmp_path, "plain.pcapng", pcapng([frame(b"GET /index.html HTTP/1.1\r\n\r\n")]))
    assert r.status == "skipped"


def test_not_a_capture_is_skipped(tmp_path):
    r = _run(tmp_path, "fake.pcap", b"oldcss=" + oldcss("echo x"))
    assert r.status == "skipped"


def test_non_capture_extension_is_not_accepted(tmp_path):
    # `accepts` keeps the analyzer off a text file that merely mentions the marker
    assert not TrevorC2Analyzer().matches("text/plain", "notes.txt")
    assert TrevorC2Analyzer().matches("application/x-pcapng", "capture.pcapng")


def test_undecryptable_marker_is_skipped(tmp_path):
    # a random `oldcss=` value (not IV+ciphertext) must not raise nor print noise
    r = _run(tmp_path, "junk.pcapng", pcapng([frame(b"<!-- oldcss=" + b"QUJD" * 8 + b" -->")]))
    assert r.status == "skipped"


def test_decrypted_binary_is_not_printed(tmp_path):
    # right key, garbage plaintext: only printable lines may reach the output
    key = hashlib.sha256(CIPHER.encode()).digest()
    ct = AES.new(key, AES.MODE_CBC, b"\x22" * 16).encrypt(bytes(range(32)))
    token = base64.b64encode(b"\x22" * 16 + ct)
    r = _run(tmp_path, "binary.pcapng", pcapng([frame(response(token))]))
    assert r.status == "skipped"


def test_request_without_payload_is_skipped(tmp_path):
    req = b"GET /images?guid=abcdef HTTP/1.1\r\nHost: c2\r\n\r\n"
    r = _run(tmp_path, "request.pcapng", pcapng([frame(req, sport=4444, dport=80)]))
    assert r.status == "skipped"
