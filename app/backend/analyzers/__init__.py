"""Analyzer package: importing it registers every tool."""
from __future__ import annotations

from .base import Analyzer, ToolContext, ToolResult  # noqa: F401
from .registry import REGISTRY, catalog, get, register, run_tool, subprocess_analyzer  # noqa: F401

# register all tools (import side effects)
from . import metadata, text, hex, decode, disk, openssl, chef, blobs, extract, nested_archive, steg, png, image, gif, vision, morse, audio, same, ask, sstv, qr, pcap, rtp, pcapcreds, trevorc2, repair, elf, dotnet, git, lsb, lsbbits, eml, zerowidth, whitespace, casebits, homoglyph, pngpixels, evtx, sam, sqlite, firefox, pdf, usbhid, dsstore, androidboot, cryptojs, olevba, winreg, wpa, jpegdqt, tarchain, ziptime, colormap, faint, stereodiff, hashes, acropalypse  # noqa: E402,F401
