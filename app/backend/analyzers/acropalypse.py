"""aCropalypse-style PNG recovery (CVE-2023-21036 class).

A cropped/truncated PNG keeps the *original* scanlines in its IDAT while the
IHDR declares the smaller crop (Android Markup's aCropalypse), or its IDAT has
been damaged (a broken zlib/adler wrapper, an embedded fake chunk inside the
compressed data).  Every normal decoder then refuses the file or shows only
part of it.

We ignore the zlib wrapper, inflate the raw deflate stream (tolerating a
truncated tail), infer the real image size from the scanline structure and
re-emit a clean PNG.  The aCropalypse crop is a sub-rectangle, so the original
width is >= the declared one; the row layout (1 filter byte + width * bpp)
picks the width out of the divisors of the decoded length.

A transparent PNG can also hide content under fully transparent pixels.  The
vision OCR flattens on white (as a viewer shows it), so we additionally write
an alpha-dropped copy: the raw colour under transparent pixels becomes
visible.
"""
from __future__ import annotations

import struct
import zlib

from .base import Analyzer, ToolContext, ToolResult
from .png import PNG_SIG, _CHANNELS, _chunk, _chunk_payloads, _idat_bytes, _unfilter
from .registry import register

_MAX_INPUT = 64 << 20        # a PNG larger than this is not worth scanning
_MAX_PIXELS = 8_000_000      # declared (cropped) image: cap before inflating
_MAX_FULL_PIXELS = 16_000_000   # recovered (uncropped) image
_MAX_RAW = 192 << 20         # decompressed scanlines cap
_MAX_SIDE = 1 << 16          # PNG dimension limit
_SAMPLE_ROWS = 24            # filter-byte samples used to validate a width


def _png_ihdr(data: bytes) -> tuple[int, int, int, int] | None:
    """(width, height, bit depth, colour type) or None when unsupported."""
    if len(data) < 33 or data[:8] != PNG_SIG or data[12:16] != b"IHDR":
        return None
    w, h, bd, ct, _comp, _filt, inter = struct.unpack(">IIBBBBB", data[16:29])
    if ct not in _CHANNELS or bd not in (1, 2, 4, 8, 16) or inter:
        return None
    if not w or not h:
        return None
    return w, h, bd, ct


def _stride(w: int, bd: int, ct: int) -> int:
    return (w * _CHANNELS[ct] * bd + 7) // 8


def _bpp(bd: int, ct: int) -> int:
    return max(1, _CHANNELS[ct] * bd // 8)


def _zlib_ok(idat: bytes, expected: int) -> bool:
    """The IDAT is a complete zlib stream holding exactly the declared image.

    max_length is expected + 1 so a normal PNG ends (and verifies its adler)
    *before* the cap, while a stream that keeps going or is truncated does not
    reach `eof`: both mean there is something to recover.
    """
    d = zlib.decompressobj()
    try:
        out = d.decompress(idat, expected + 1)
    except zlib.error:
        return False
    return len(out) == expected and d.eof


def _raw_inflate(idat: bytes, cap: int) -> bytes:
    """Inflate the deflate stream, trying after a zlib header then raw.

    Fed in chunks so a corrupt block keeps the bytes decoded before it instead
    of losing the whole output to one zlib.error.
    """
    for skip in (2, 0):
        src = idat[skip:]
        d = zlib.decompressobj(-15)
        out = bytearray()
        for i in range(0, len(src), 4096):
            try:
                out += d.decompress(src[i:i + 4096], max(1, cap - len(out)))
            except zlib.error:
                break
            if len(out) >= cap:
                return bytes(out[:cap])
        if out:
            return bytes(out[:cap])
    return b""


def _divisors(n: int) -> list[int]:
    small, large = [], []
    i = 1
    while i * i <= n:
        if n % i == 0:
            small.append(i)
            if i != n // i:
                large.append(n // i)
        i += 1
    return small + large[::-1]


def _valid_filters(raw: bytes, row: int, rows: int) -> int:
    """How many sampled scanlines start with a legal filter byte (0..4)."""
    if row < 2 or rows <= 0 or row * rows > len(raw):
        return 0
    idxs = {0, rows - 1}
    if rows > 2:
        step = max(1, rows // _SAMPLE_ROWS)
        idxs.update(range(0, rows, step))
    return sum(1 for k in idxs if raw[k * row] <= 4)


def _infer_dims(raw: bytes, w0: int, h0: int, bd: int, ct: int) -> tuple[int, int] | None:
    """Recover (width, height) from the decompressed scanlines.

    Tries the declared width first, then the widths whose row length divides
    the byte count (a cropped IHDR can lie about the width too).  A width is
    only accepted when its sampled filter bytes look like real scanlines.
    """
    ch = _CHANNELS[ct]
    if bd < 8:
        # sub-byte depths pack several pixels per byte: no additive row length
        row = 1 + _stride(w0, bd, ct)
        rows = len(raw) // row
        return (w0, rows) if rows else None
    px = ch * bd // 8
    row0 = 1 + w0 * px
    rows0 = len(raw) // row0 if row0 else 0
    need = max(1, (_SAMPLE_ROWS * 9) // 10)
    best: tuple[tuple, int, int] | None = None
    if rows0 >= h0:
        score = _valid_filters(raw, row0, rows0)
        if score >= need:                    # the declared width must look like real rows
            best = ((score, len(raw) - rows0 * row0 == 0, True), w0, rows0)
    for row in _divisors(len(raw)):
        if row < 2 or (row - 1) % px:
            continue
        w = (row - 1) // px
        if w < w0 or w > _MAX_SIDE:
            continue
        h = len(raw) // row
        if h < h0 or h > _MAX_SIDE or w * h > _MAX_FULL_PIXELS:
            continue
        score = _valid_filters(raw, row, h)
        if score < need:
            continue
        cand = ((score, True, w == w0), w, h)
        if best is None or cand[0] > best[0]:
            best = cand
    if best is None:
        return None
    return best[1], best[2]


def _drop_alpha(rows: bytes, w: int, h: int, ct: int, bd: int) -> tuple[bytes, int] | None:
    """Remove the alpha channel from unfiltered rows (all filter bytes 0).

    Returns (new rows, new colour type) when the alpha channel actually hides
    something (both transparent and opaque pixels are present).  Sub-byte
    depths are skipped; 8- and 16-bit samples are handled per channel width.
    """
    ch = _CHANNELS[ct]
    if ch not in (2, 4) or bd not in (8, 16):
        return None
    bpc = bd // 8                            # bytes per channel sample
    pix = ch * bpc
    stride = w * pix
    alpha = bytearray()
    for y in range(h):
        line = rows[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
        for x in range(w):
            o = x * pix + (ch - 1) * bpc
            alpha += line[o:o + bpc]
    if not alpha or min(alpha) == max(alpha):
        return None
    keep = (ch - 1) * bpc
    out = bytearray()
    for y in range(h):
        line = rows[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
        out.append(0)
        for x in range(w):
            out += line[x * pix:x * pix + keep]
    return bytes(out), 2 if ch == 4 else 0


def _png(w: int, h: int, bd: int, ct: int, rows: bytes, extra: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", w, h, bd, ct, 0, 0, 0)
    return (PNG_SIG + _chunk(b"IHDR", ihdr) + extra
            + _chunk(b"IDAT", zlib.compress(rows, 6)) + _chunk(b"IEND", b""))


class AcropalypseAnalyzer(Analyzer):
    name = "acropalypse"
    category = "image"
    description = ("Recover a truncated/corrupted PNG (aCropalypse): rebuild the "
                   "hidden image from a damaged or over-long IDAT.")
    accepts = (".png", "image/png")
    display_order = 336
    tier = "normal"

    def run(self, ctx: ToolContext) -> ToolResult:
        try:
            with open(ctx.input, "rb") as fh:
                head = fh.read(33)
            if head[:8] != PNG_SIG:
                return ToolResult(self.name, status="skipped", summary="not a PNG")
            if ctx.input.stat().st_size > _MAX_INPUT:
                return ToolResult(self.name, status="skipped", summary="PNG too large")
            data = ctx.input.read_bytes()
        except OSError:
            return ToolResult(self.name, status="skipped", summary="unreadable")
        ihdr = _png_ihdr(data)
        if ihdr is None:
            return ToolResult(self.name, status="skipped",
                              summary="unsupported IHDR (interlaced/palette depth)")
        w, h, bd, ct = ihdr
        if w * h > _MAX_PIXELS:
            return ToolResult(self.name, status="skipped", summary=f"too large ({w}x{h})")
        idat = _idat_bytes(data)
        if not idat:
            return ToolResult(self.name, status="skipped", summary="no IDAT")
        expected = h * (_stride(w, bd, ct) + 1)
        if expected <= 0 or expected > _MAX_RAW:
            return ToolResult(self.name, status="skipped", summary="implausible IHDR")
        if _zlib_ok(idat, expected):
            return ToolResult(self.name, status="skipped", summary="IDAT decompresses fine")

        raw = _raw_inflate(idat, _MAX_RAW)
        if not raw:
            return ToolResult(self.name, status="skipped",
                              summary="IDAT does not inflate (zlib/deflate)")
        dims = _infer_dims(raw, w, h, bd, ct)
        if dims is None:
            return ToolResult(self.name, status="skipped",
                              summary="cannot infer the image size from the IDAT")
        fw, fh = dims
        if fw * fh > _MAX_FULL_PIXELS or fh * (_stride(fw, bd, ct) + 1) > len(raw):
            return ToolResult(self.name, status="skipped", summary="recovered image too large")
        rows, fixed = _unfilter(raw, _stride(fw, bd, ct), fh, _bpp(bd, ct))
        if not rows:
            return ToolResult(self.name, status="skipped", summary="no complete scanline")

        extra = b""
        if ct == 3:                                  # palette must stay with its image
            for t in (b"PLTE", b"tRNS"):
                payloads = _chunk_payloads(data, t)
                if payloads:
                    extra += _chunk(t, payloads[0])

        outdir = ctx.sub(self.name)
        out = outdir / (ctx.input.stem + ".acropalypse.png")
        out.write_bytes(_png(fw, fh, bd, ct, rows, extra))
        extracted = [str(out)]
        artifacts = [{"name": out.name, "path": str(out), "size": out.stat().st_size}]
        log = [f"IDAT non valido: inflate raw -> {len(raw)} byte",
               f"immagine {w}x{h} -> {fw}x{fh}"
               + (f", {fixed} filter byte riparati" if fixed else "")]

        dropped = _drop_alpha(rows, fw, fh, ct, bd)
        if dropped is not None:
            rgb_rows, rgb_ct = dropped
            rgb = outdir / (ctx.input.stem + ".acropalypse-noleak.png")
            rgb.write_bytes(_png(fw, fh, bd, rgb_ct, rgb_rows, b""))
            extracted.append(str(rgb))
            artifacts.append({"name": rgb.name, "path": str(rgb), "size": rgb.stat().st_size})
            log.append("canale alpha rimosso: contenuto sotto i pixel trasparenti esposto")

        return ToolResult(self.name, status="done",
                          summary=f"PNG ricostruito: {fw}x{fh}",
                          output="\n".join(log)[:200_000],
                          extracted=extracted, artifacts=artifacts)


register(AcropalypseAnalyzer())
