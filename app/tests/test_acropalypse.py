"""acropalypse analyzer (issue #45): recover a cropped/corrupt PNG's hidden image.

The fixtures are built offline with numpy + zlib: a full image (with a fake flag
drawn on it) is stored as a PNG whose IHDR declares only a crop but whose IDAT
holds every scanline, exactly the aCropalypse layout.  A normal decode shows the
crop; the analyzer must rebuild the original.
"""
from __future__ import annotations

import struct
import zlib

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


def _write_png(path, w, h, ct, scanlines, idat=None):
    ihdr = struct.pack(">IIBBBBB", w, h, 8, ct, 0, 0, 0)
    idat = zlib.compress(scanlines, 6) if idat is None else idat
    path.write_bytes(PNG_SIG + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat)
                     + _chunk(b"IEND", b""))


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
