"""acropalypse analyzer (issue #45): recover a cropped/corrupt PNG's hidden image.

The fixtures are built offline with numpy + zlib: a full image (with a fake flag
drawn on it) is stored as a PNG whose IHDR declares only a crop but whose IDAT
holds every scanline, exactly the aCropalypse layout.  A normal decode shows the
crop; the analyzer must rebuild the original.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

from backend.analyzers.acropalypse import AcropalypseAnalyzer
from backend.analyzers.base import ToolContext

PNG_SIG = b"\x89PNG\r\n\x1a\n"
FLAG = "FLAG{acropalypse}"


def _chunk(ctype: bytes, payload: bytes) -> bytes:
    return (struct.pack(">I", len(payload)) + ctype + payload
            + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF))


def _scanlines(img: np.ndarray) -> bytes:
    return b"".join(b"\x00" + img[y].tobytes() for y in range(img.shape[0]))


def _write_png(path, w, h, ct, scanlines, idat=None, bd=8, extra=b""):
    ihdr = struct.pack(">IIBBBBB", w, h, bd, ct, 0, 0, 0)
    idat = zlib.compress(scanlines, 6) if idat is None else idat
    path.write_bytes(PNG_SIG + _chunk(b"IHDR", ihdr) + extra + _chunk(b"IDAT", idat)
                     + _chunk(b"IEND", b""))


def _chunks(data: bytes) -> dict[bytes, list[bytes]]:
    pos, out = 8, {}
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        out.setdefault(ctype, []).append(data[pos + 8:pos + 8 + length])
        pos += 12 + length
        if ctype == b"IEND":
            break
    return out


def _ihdr(path) -> tuple[int, int, int, int]:
    return struct.unpack(">IIBB", _chunks(path.read_bytes())[b"IHDR"][0][:10])


def _scanlines_of(path) -> bytes:
    return zlib.decompress(_chunks(path.read_bytes())[b"IDAT"][0])


def _draw_flag(img: np.ndarray, text: str, fill=(0, 0, 0, 255)) -> np.ndarray:
    im = Image.fromarray(img, "RGBA")
    draw = ImageDraw.Draw(im)
    try:
        font = ImageFont.load_default(size=12)
    except TypeError:                       # older Pillow: bitmap default
        font = ImageFont.load_default()
    draw.text((2, max(0, im.height - 14)), text, fill=fill, font=font)
    return np.asarray(im).copy()


def _run(tmp_path, name, data: bytes | None = None):
    p = tmp_path / name
    if data is not None:                    # a fixture built by _write_png already exists
        p.write_bytes(data)
    return AcropalypseAnalyzer().run(ToolContext(input=p, workdir=tmp_path / "w"))


def _recovered(result) -> np.ndarray:
    assert result.status == "done", (result.status, result.summary, result.output)
    with Image.open(result.extracted[0]) as im:
        return np.asarray(im.convert("RGBA"))


def test_recovers_full_image_from_height_crop(tmp_path):
    wf, hf = 128, 96
    full = np.full((hf, wf, 4), 255, np.uint8)
    full = _draw_flag(full, FLAG)
    assert (full[:, :, 0] == 0).any()       # the fake flag really is drawn
    crop = hf // 2
    # IHDR says 128x48, the IDAT holds all 96 rows
    _write_png(tmp_path / "crop.png", wf, crop, 6, _scanlines(full))

    got = _recovered(_run(tmp_path, "crop.png"))
    assert got.shape == (hf, wf, 4)
    assert np.array_equal(got, full)        # hidden rows recovered pixel-exact
    assert np.array_equal(got[crop:], full[crop:])   # the part a decoder never showed


def test_recovers_when_zlib_checksum_is_broken(tmp_path):
    w, h = 40, 32
    full = np.full((h, w, 4), 200, np.uint8)
    full[0, 0] = (1, 2, 3, 4)
    lines = _scanlines(full)
    broken = zlib.compress(lines, 6)
    broken = broken[:-4] + b"\x00\x00\x00\x00"       # deflate intact, adler wrong
    _write_png(tmp_path / "adler.png", w, h, 6, lines, broken)

    got = _recovered(_run(tmp_path, "adler.png"))
    assert got.shape == (h, w, 4)
    assert np.array_equal(got, full)


def test_infers_original_width_and_height(tmp_path):
    wf, hf = 64, 48
    full = np.zeros((hf, wf, 4), np.uint8)
    full[:, :, 3] = 255
    full[..., 0] = np.arange(wf, dtype=np.uint8)[None, :]
    full[..., 1] = np.arange(hf, dtype=np.uint8)[:, None]
    # cropped IHDR on both axes; the IDAT carries the full 64-wide scanlines
    _write_png(tmp_path / "both.png", 32, 24, 6, _scanlines(full))

    got = _recovered(_run(tmp_path, "both.png"))
    assert got.shape == (hf, wf, 4)
    assert np.array_equal(got, full)


def test_transparency_hidden_colour_is_exposed(tmp_path):
    wf, hf = 64, 48
    full = np.zeros((hf, wf, 4), np.uint8)   # fully transparent, black rgb
    # opaque white text: rgb hidden under the transparent background is black
    full = _draw_flag(full, "FLAG{x}", fill=(255, 255, 255, 255))
    assert full[..., 3].min() == 0 and full[..., 3].max() == 255
    crop = hf // 2
    _write_png(tmp_path / "alpha.png", wf, crop, 6, _scanlines(full))

    result = _run(tmp_path, "alpha.png")
    assert result.status == "done"
    assert len(result.extracted) == 2
    noleak = [p for p in result.extracted if "noleak" in p]
    assert noleak, result.extracted
    with Image.open(noleak[0]) as im:
        assert im.mode == "RGB"
        assert im.size == (wf, hf)
        arr = np.asarray(im)
        assert arr[..., 0].max() == 255      # text colour preserved
        assert arr[..., 0].min() == 0        # transparent background rgb visible


def test_normal_png_is_skipped(tmp_path):
    img = np.full((16, 16, 4), 255, np.uint8)
    _write_png(tmp_path / "ok.png", 16, 16, 6, _scanlines(img))
    assert _run(tmp_path, "ok.png").status == "skipped"


def test_non_png_is_skipped(tmp_path):
    assert _run(tmp_path, "x.png", b"not a png at all").status == "skipped"


def test_empty_file_is_skipped(tmp_path):
    assert _run(tmp_path, "empty.png", b"").status == "skipped"


def test_truncated_deflate_is_graceful(tmp_path):
    img = np.full((16, 16, 4), 255, np.uint8)
    idat = zlib.compress(_scanlines(img), 6)[:12]   # cut mid-stream
    _write_png(tmp_path / "trunc.png", 16, 16, 6, _scanlines(img), idat)
    result = _run(tmp_path, "trunc.png")
    assert result.status in ("skipped", "done")     # never an exception/error


def test_16bit_rgba_crop_primary_is_correct(tmp_path):
    wf, hf = 40, 32
    full = np.zeros((hf, wf, 4), np.uint16)
    full[..., 0] = np.arange(wf, dtype=np.uint16)[None, :] * 1000
    full[..., 3] = 0xFFFF                            # opaque, except a hidden hole
    full[15:20, 10:30, 3] = 0
    be = full.astype(">u2")
    crop = hf // 2
    # IHDR 40x16 16-bit RGBA, IDAT holds all 32 rows
    _write_png(tmp_path / "rgba16.png", wf, crop, 6, _scanlines(be), bd=16)

    result = _run(tmp_path, "rgba16.png")
    assert result.status == "done"
    primary = Path(result.extracted[0])
    assert _ihdr(primary) == (wf, hf, 16, 6)        # primary stays 16-bit RGBA
    assert _scanlines_of(primary) == _scanlines(be)  # every row recovered byte-exact
    # the alpha-dropped copy, if produced, must be a well-formed 16-bit RGB PNG
    for path in result.extracted[1:]:
        w, h, bd, ct = _ihdr(Path(path))
        assert (w, h, bd, ct) == (wf, hf, 16, 2)
        assert len(_scanlines_of(Path(path))) == hf * (1 + wf * 3 * 2)


def test_palette_crop_keeps_plte(tmp_path):
    wf, hf = 32, 24
    idx = (np.arange(wf, dtype=np.uint8)[None, :] % 4) * np.ones((hf, 1), np.uint8)
    palette = bytes([0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255])
    crop = hf // 2
    # IHDR 32x12 palette image, IDAT holds all 24 rows, PLTE re-emitted on repair
    _write_png(tmp_path / "pal.png", wf, crop, 3, _scanlines(idx),
               bd=8, extra=_chunk(b"PLTE", palette))

    result = _run(tmp_path, "pal.png")
    assert result.status == "done"
    assert len(result.extracted) == 1                # palette has no alpha channel
    out = Path(result.extracted[0])
    with Image.open(out) as im:
        assert im.mode == "P"
        assert im.size == (wf, hf)
        assert np.array_equal(np.asarray(im), idx)
        assert bytes(im.getpalette()[:12]) == palette


def test_width_crop_with_short_height_is_skipped(tmp_path):
    wf, hf = 64, 10
    full = np.full((hf, wf, 4), 128, np.uint8)
    full[..., 3] = 255
    # real image 64x10, IHDR lies with 32x5: too few rows to validate any width
    _write_png(tmp_path / "short.png", 32, 5, 6, _scanlines(full))

    result = _run(tmp_path, "short.png")
    assert result.status == "skipped"                # no garbage child
    assert result.extracted == []
