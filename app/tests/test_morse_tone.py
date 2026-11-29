"""Unit tests for the tone-isolated Morse decoder (issue #44).

Morse over music: the broadband envelope stays "on" because the music is
louder than the tone, so the old decoder printed garbage. The decoder must
find the keyed narrowband tone first and take the envelope of that band only.

All signals are synthesised offline with numpy (no network, no external
tools); the WAV is written to `tmp_path` so the analyzer path is covered too.
"""
from __future__ import annotations

import importlib
import wave
from pathlib import Path

import numpy as np
import pytest

from backend.analyzers.base import ToolContext, which
from backend.analyzers.morse import MORSE, MorseAnalyzer, decode_morse, detect_tone

RATE = 22050
FLAG = "MORSE_MUSIC_1"


def _decode_audio(samples: np.ndarray, rate: int = RATE):
    module = importlib.import_module("backend.analyzers.morse")
    fn = getattr(module, "decode_audio", None)
    assert fn is not None, "morse.decode_audio() is missing: tone isolation not implemented"
    return fn(samples, rate)


_INVERSE = {char: code for code, char in MORSE.items()}


def _morse_mask(text: str, unit: float) -> np.ndarray:
    """Keyed on/off mask (one sample per element) for `text` at `unit` seconds/dot."""
    cells: list[np.ndarray] = []
    for index, char in enumerate(text):
        if char == " ":                     # 3 units were already added, +4
            cells.append(np.zeros(int(round(4 * unit * RATE))))
            continue
        code = _INVERSE[char]
        for symbol_index, symbol in enumerate(code):
            cells.append(np.ones(int(round((3 if symbol == "-" else 1) * unit * RATE))))
            if symbol_index != len(code) - 1:
                cells.append(np.zeros(int(round(unit * RATE))))
        if index != len(text) - 1:
            cells.append(np.zeros(int(round(3 * unit * RATE))))
    cells.append(np.zeros(int(round(3 * unit * RATE))))
    return np.concatenate(cells)


def _morse_signal(text: str, tone: float, unit: float = 0.06,
                  amp: float = 0.25) -> np.ndarray:
    """Phase-continuous tone keyed by `text` (20 WPM at the default unit)."""
    mask = _morse_mask(text, unit)
    t = np.arange(len(mask)) / RATE
    return amp * np.sin(2 * np.pi * tone * t) * mask


def _write_wav(path: Path, samples: np.ndarray) -> None:
    peak = float(np.abs(samples).max()) or 1.0
    pcm = np.clip(samples / peak * 0.95 * 32767, -32768, 32767).astype("<i2")
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(pcm.tobytes())


def _run_analyzer(path: Path, tmp_path: Path):
    return MorseAnalyzer().run(ToolContext(input=path, workdir=tmp_path / "work"))


def test_flag_survives_loud_music(tmp_path: Path) -> None:
    """A 800 Hz keyed tone under sines + noise: broadband would stay on."""
    signal = _morse_signal(FLAG, tone=800.0)
    t = np.arange(len(signal)) / RATE
    music = 0.7 * (np.sin(2 * np.pi * 120 * t)
                   + 0.7 * np.sin(2 * np.pi * 240 * t)
                   + 0.5 * np.sin(2 * np.pi * 480 * t))
    noise = 0.15 * np.random.default_rng(1).standard_normal(len(signal))
    mixed = signal + music + noise

    path = tmp_path / "morse_music.wav"
    _write_wav(path, mixed)

    with wave.open(str(path), "rb") as w:
        raw = w.readframes(w.getnframes())
    samples = np.frombuffer(raw, dtype="<i2").astype("float32")
    text, _runs, tone = _decode_audio(samples)
    assert text == FLAG
    assert tone is not None and abs(tone - 800.0) < 40.0

    if which("ffmpeg"):                 # the analyzer gate needs ffmpeg
        result = _run_analyzer(path, tmp_path)
        assert result.status == "done"
        assert FLAG in result.output


def test_strongest_keyed_tone_beats_higher_contrast_bass() -> None:
    """Morse at 500 Hz under a loud rhythmic 161 Hz bass and a steady note.

    The bass has a higher on/off contrast than the Morse carrier, so picking the
    highest-contrast candidate decodes the bass instead of the message. The
    dominant spectral peak (500 Hz) is the keyed tone and must win.
    """
    signal = _morse_signal(FLAG, tone=500.0, amp=0.5)
    t = np.arange(len(signal)) / RATE
    bass = 0.4 * np.sin(2 * np.pi * 161 * t) * (np.sin(2 * np.pi * 4 * t) > 0)
    steady = 0.15 * np.sin(2 * np.pi * 1200 * t)
    mixed = signal + bass + steady

    tone = detect_tone(mixed, RATE)
    assert tone is not None
    assert abs(tone[0] - 500.0) < 40.0

    text, _runs, detected = _decode_audio(mixed)
    assert detected is not None and abs(detected - 500.0) < 40.0
    assert FLAG in text


def test_clean_tone_only_still_decodes() -> None:
    """No music: the tone is found and decoded instead of regressing."""
    text, _runs, tone = _decode_audio(_morse_signal("SOS HELLO", tone=700.0))
    assert text == "SOS HELLO"
    assert tone is not None and abs(tone - 700.0) < 40.0


def test_dash_dominant_text_keeps_the_minimum_unit() -> None:
    """`TTTTE` (four dashes, one dot): the dot must stay the shortest run.

    A median-of-runs estimate lands on ~2 units here and decodes every dash as
    a dot ("5"); the minimum key-down run is the dot.
    """
    samples = _morse_signal("TTTTE", tone=700.0)
    text, _runs, tone = _decode_audio(samples)
    assert text == "TTTTE"
    assert tone is not None
    assert decode_morse(samples, RATE)[0] == "TTTTE"


def test_silence_and_short_input_are_graceful() -> None:
    """No tone at all: no crash, and the broadband fallback is still used."""
    empty, empty_runs = _decode_audio(np.zeros(0, dtype="float32"))[:2]
    assert empty == "" and empty_runs == []

    silence, _runs, tone = _decode_audio(np.zeros(RATE, dtype="float32"))
    assert silence == ""
    assert tone is None

    noise = np.random.default_rng(2).standard_normal(RATE // 2).astype("float32")
    text, runs, _tone = _decode_audio(noise)
    assert isinstance(text, str)
    assert isinstance(runs, list)


@pytest.mark.skipif(which("ffmpeg") is None, reason="ffmpeg not installed")
def test_analyzer_reads_wav(tmp_path: Path) -> None:
    """The analyzer path (ffmpeg gate + WAV reader) also sees the decoded text."""
    path = tmp_path / "clean.wav"
    _write_wav(path, _morse_signal("SOS HELLO", tone=700.0))
    result = _run_analyzer(path, tmp_path)
    assert result.status == "done"
    assert "SOS HELLO" in result.output
