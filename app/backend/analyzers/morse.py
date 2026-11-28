"""Morse decoders: audio (on/off envelope) and text (. and -), plus layer chain."""
from __future__ import annotations

import re
import wave
from pathlib import Path

from .base import Analyzer, ToolContext, ToolResult, which
from .registry import register
from .util import AV_EXT


MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
    "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
    "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
    "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5",
    "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-...-": "=", ".-.-.": "+",
    "-....-": "-", "---...": ":", "-.-.-.": ";", "-.--.": "(", "-.--.-": ")", ".-..-.": '"',
    "..--.-": "_",
}

# Tone isolation (before the on/off envelope): a Morse carrier is a narrow
# peak that is *keyed*, while music/noise is either broadband or continuous.
# Budgets keep the FFT work bounded on long recordings.
TONE_SEGMENT_S = 0.5          # spectrum window
TONE_MAX_SEGMENTS = 8         # windows averaged over the file
TONE_MAX_CANDIDATES = 8       # bands tried for the keying test
TONE_MIN_HZ = 60.0
TONE_MAX_HZ = 6000.0
TONE_MIN_PROMINENCE = 6.0     # peak vs the band median (tonal vs broadband)
TONE_MIN_CONTRAST = 3.0       # p95/p15 of the band envelope (keyed vs steady)
TONE_MIN_TRANSITIONS = 4      # at least two symbols
MAX_TONE_SAMPLES = 2_000_000  # above this, keep the old broadband path


def _read_wav_mono(path: Path):
    import numpy as np
    with wave.open(str(path), "rb") as w:
        ch, width, rate, n = w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getnframes()
        raw = w.readframes(n)
    if width == 2:
        data = np.frombuffer(raw, dtype="<i2").astype("float32")
    elif width == 1:
        data = (np.frombuffer(raw, dtype="u1").astype("float32") - 128.0)
    else:
        data = np.frombuffer(raw, dtype="<i4").astype("float32")
    if ch > 1:
        data = data.reshape(-1, ch).mean(axis=1)
    return data, rate


def decode_envelope(env, rate: int) -> tuple[str, list]:
    """Dot/dash decode of an on/off envelope (the run-length logic)."""
    import numpy as np
    if len(env) == 0:
        return "", []
    win = max(1, int(0.005 * rate))  # 5 ms smoothing
    env = np.convolve(env, np.ones(win) / win, mode="same")
    peak = float(env.max())
    if peak <= 0:
        return "", []
    on = env > 0.2 * peak
    # runs of on/off
    # run-length encoding, vectorised (was a per-sample Python loop)
    edges = np.flatnonzero(np.diff(on.astype(np.int8))) + 1
    starts = np.concatenate(([0], edges))
    lengths = np.diff(np.concatenate((starts, [len(on)])))
    runs: list[tuple[bool, float]] = [(bool(on[s]), int(n) / rate) for s, n in zip(starts, lengths, strict=False)]
    # drop leading/trailing silence
    while runs and not runs[0][0]:
        runs.pop(0)
    while runs and not runs[-1][0]:
        runs.pop()
    on_durs = sorted(d for s, d in runs if s)
    if not on_durs:
        return "", []
    # The dot is the median of the shortest half of the key-down runs: a
    # single glitch can't drag it down (unlike first/min) while dashes, ~3x
    # longer, stay in the upper half.
    half = on_durs[: max(1, len(on_durs) // 2)]
    unit = max(float(np.median(half)), 1e-3)
    text = ""
    symbol = ""
    for is_on, dur in runs:
        if is_on:
            symbol += "." if dur < 2 * unit else "-"
        else:
            if dur < 2 * unit:
                continue                       # intra-character
            elif dur < 5 * unit:               # inter-character
                text += MORSE.get(symbol, "?")
                symbol = ""
            else:                              # word gap
                text += MORSE.get(symbol, "?") + " "
                symbol = ""
    if symbol:
        text += MORSE.get(symbol, "?")
    return text.strip(), runs


def decode_morse(samples, rate: int) -> tuple[str, list]:
    """Broadband envelope decode (the pre-tone-isolation behaviour)."""
    import numpy as np
    return decode_envelope(np.abs(samples), rate)


def _spectrum_candidates(samples, rate: int) -> list[tuple[float, float]]:
    """Strong narrowband spectral peaks, strongest first (at most 8)."""
    import numpy as np
    n = len(samples)
    seg = min(n, int(TONE_SEGMENT_S * rate))
    if seg < max(64, int(0.04 * rate)):
        return []
    count = min(TONE_MAX_SEGMENTS, max(1, n // seg))
    starts = np.linspace(0, max(0, n - seg), count).astype(int)
    nfft = seg * 4                       # finer bins for a cleaner bandpass
    spec = np.zeros(nfft // 2 + 1)
    window = np.hanning(seg)
    for start in starts:
        chunk = samples[start:start + seg].astype("float64")
        chunk -= chunk.mean()
        spec += np.abs(np.fft.rfft(chunk * window, n=nfft))
    freqs = np.fft.rfftfreq(nfft, 1.0 / rate)
    lo = max(TONE_MIN_HZ, 8.0 * rate / nfft)
    hi = min(TONE_MAX_HZ, 0.45 * rate)
    band = np.flatnonzero((freqs >= lo) & (freqs <= hi))
    if len(band) < 3:
        return []
    median = float(np.median(spec[band])) + 1e-9
    peaks = [(float(spec[i]), int(i)) for j, i in enumerate(band[1:-1], start=1)
             if spec[i] >= spec[band[j - 1]] and spec[i] >= spec[band[j + 1]]
             and spec[i] >= TONE_MIN_PROMINENCE * median]
    peaks.sort(reverse=True)
    out: list[tuple[float, float]] = []
    for power, index in peaks:
        freq = float(freqs[index])
        if any(abs(freq - seen) < max(10.0, 0.03 * freq) for seen, _ in out):
            continue                 # keying sidebands of an accepted peak
        # parabolic refinement on the log magnitude
        a, b, c = (float(np.log(spec[index + delta] + 1e-9)) for delta in (-1, 0, 1))
        denom = a - 2 * b + c
        if abs(denom) > 1e-12:
            freq += 0.5 * (a - c) / denom * (freqs[1] - freqs[0])
        out.append((freq, power))
        if len(out) >= TONE_MAX_CANDIDATES:
            break
    return out


def _band_envelope(samples, rate: int, freq: float):
    """Analytic-signal magnitude in a narrow band around `freq`."""
    import numpy as np
    n = len(samples)
    bandwidth = min(max(20.0, 0.05 * freq), 60.0, 0.8 * freq)
    # Zero-pad so the circular FFT filter does not wrap the first symbol onto
    # the end of the file (that showed up as a spurious short "dot").
    pad = min(n, max(1, int(0.1 * rate)))
    padded = np.concatenate((np.zeros(pad), samples.astype("float64"), np.zeros(pad)))
    spectrum = np.fft.fft(padded)
    freqs = np.fft.fftfreq(len(padded), 1.0 / rate)
    keep = np.abs(freqs - freq) <= bandwidth
    spectrum[~keep] = 0
    spectrum[keep] *= 2.0                # analytic signal: positive band only
    return np.abs(np.fft.ifft(spectrum))[pad:pad + n]


def _keying(env) -> tuple[float, int]:
    """(contrast, transitions): keyed on/off vs a steady/broadband signal."""
    import numpy as np
    if len(env) < 8:
        return 0.0, 0
    ordered = np.sort(env)
    high = float(ordered[int(0.95 * (len(ordered) - 1))])
    low = float(ordered[int(0.15 * (len(ordered) - 1))])
    threshold = 0.3 * float(ordered[int(0.99 * (len(ordered) - 1))])
    on = env > threshold
    return high / (low + 1e-12), int(np.count_nonzero(np.diff(on.astype(np.int8))))


def detect_tone(samples, rate: int):
    """(frequency, envelope) of the most likely keyed narrowband tone, or None.

    A pure note (steady) or broadband music does not pass: the candidate must
    be much stronger than the band median *and* be keyed on/off like Morse.
    """
    best = None
    for freq, _power in _spectrum_candidates(samples, rate):
        env = _band_envelope(samples, rate, freq)
        contrast, transitions = _keying(env)
        if transitions >= TONE_MIN_TRANSITIONS and contrast >= TONE_MIN_CONTRAST:
            if best is None or contrast > best[0]:
                best = (contrast, freq, env)
    return None if best is None else (best[1], best[2])


def decode_audio(samples, rate: int) -> tuple[str, list, float | None]:
    """Tone-isolated Morse decode, falling back to the broadband envelope.

    Returns (text, runs, detected_frequency_or_None).
    """
    if 0 < len(samples) <= MAX_TONE_SAMPLES:
        tone = detect_tone(samples, rate)
        if tone is not None:
            freq, env = tone
            text, runs = decode_envelope(env, rate)
            if any(ch.isalnum() for ch in text):
                return text, runs, freq
    text, runs = decode_morse(samples, rate)
    return text, runs, None


class MorseAnalyzer(Analyzer):
    name = "morse"
    category = "radio"
    description = "Decode Morse code from audio (on/off envelope)."
    accepts = AV_EXT
    display_order = 420

    def run(self, ctx: ToolContext) -> ToolResult:
        if not which("ffmpeg"):
            return ToolResult(self.name, status="skipped", summary="ffmpeg not installed")
        wav = ctx.sub(self.name) / "audio.wav"
        if str(ctx.input).lower().endswith(".wav"):
            wav = ctx.input
        else:
            ctx.run(["ffmpeg", "-y", "-i", str(ctx.input), "-ac", "1", "-ar", "8000", str(wav)],
                    timeout=300)
        try:
            samples, rate = _read_wav_mono(wav)
        except Exception as exc:
            return ToolResult(self.name, status="error", summary=f"read wav: {exc}")
        text, runs, tone = decode_audio(samples, rate)
        header = f"decoded: {text}\n"
        if tone is not None:
            header += f"tone: {tone:.0f} Hz (isolated)\n"
        out = header + "\n" + "\n".join(
            f"{'ON ' if s else 'off'} {d*1000:.1f} ms" for s, d in runs[:200])
        return ToolResult(self.name, status="done", output=out,
                          summary=f"Morse: {text[:60]}" if text else "no Morse")


register(MorseAnalyzer())


def decode_text_morse(text: str) -> str:
    words: list[str] = []
    word: list[str] = []
    for tok in re.split(r"\s+", text.strip()):
        if tok in ("/", "|", "//"):
            words.append("".join(word))
            word = []
            continue
        ch = MORSE.get(tok)
        if ch:
            word.append(ch)
    if word:
        words.append("".join(word))
    return " ".join(w for w in words if w)


class MorseTextAnalyzer(Analyzer):
    name = "morse-text"
    category = "radio"
    description = ("Decode text Morse (. and -) from a text file, then try nested "
                   "encodings (hex/binary/base64/rot13).")
    accepts = (".txt", ".md", ".dat")
    display_order = 422

    def run(self, ctx: ToolContext) -> ToolResult:
        text = ctx.input.read_text(errors="replace")
        probe = text.strip()[:2000]
        if not probe or not re.fullmatch(r"[\s.\-/|,A-Za-z0-9]+", probe) or probe.count(".") + probe.count("-") < 3:
            return ToolResult(self.name, status="skipped", summary="does not look like Morse")
        decoded = decode_text_morse(text.replace(",", " "))
        lines = [f"morse: {decoded}"]
        try:
            from .decode import chain
            lines += chain(decoded.encode())
        except Exception:
            pass
        return ToolResult(self.name, status="done", output="\n".join(lines[:200]),
                          summary=f"Morse: {decoded[:60]}")


register(MorseTextAnalyzer())
