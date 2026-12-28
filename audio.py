"""Audio for calls. Standard library and ctypes only.

- Capture and playback: ALSA on Linux (libasound), winmm on Windows (built in).
- Codec: IMA ADPCM, 4 bits per sample, every frame can be decoded alone.
  Constant bit rate, so the size of a frame never shows who speaks.
- Noise suppression: a gate in pure Python. A spectral method is used if numpy is installed.
- Jitter buffer: reorders frames and hides lost frames.

Self test: python audio.py --list | --tone | --loopback 5"""
import array
import ctypes
import ctypes.util
import math
import struct
import sys
import threading
import time

IS_WINDOWS = sys.platform.startswith("win")


class AudioError(RuntimeError):
    pass


# ---------------- codec ----------------

_STEP = [7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88,
         97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658,
         724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660,
         4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818,
         18500, 20350, 22385, 24623, 27086, 29794, 32767]
_IDX = (-1, -1, -1, -1, 2, 4, 6, 8)


class AdpcmCodec:
    """Frame = 4 bytes of state (predictor, step index) + 2 samples per byte.
    A lost frame does not damage the next one."""

    def __init__(self):
        self.pred = 0
        self.index = 0

    def encode(self, samples) -> bytes:
        samples = list(samples)
        if len(samples) % 2:
            samples.append(samples[-1] if samples else 0)
        head = struct.pack("<hBB", self.pred, self.index, 0)
        pred, index = self.pred, self.index
        out = bytearray()
        low = None
        step_tab, idx_tab = _STEP, _IDX
        for s in samples:
            step = step_tab[index]
            diff = s - pred
            code = 0
            if diff < 0:
                code, diff = 8, -diff
            t = step
            if diff >= t:
                code |= 4
                diff -= t
            t >>= 1
            if diff >= t:
                code |= 2
                diff -= t
            t >>= 1
            if diff >= t:
                code |= 1
            dq = step >> 3
            if code & 4:
                dq += step
            if code & 2:
                dq += step >> 1
            if code & 1:
                dq += step >> 2
            pred += -dq if code & 8 else dq
            pred = 32767 if pred > 32767 else -32768 if pred < -32768 else pred
            index += idx_tab[code & 7]
            index = 0 if index < 0 else 88 if index > 88 else index
            if low is None:
                low = code
            else:
                out.append(low | (code << 4))
                low = None
        self.pred, self.index = pred, index
        return head + bytes(out)

    @staticmethod
    def decode(frame: bytes) -> array.array:
        if len(frame) < 4:
            raise ValueError("short audio frame")
        pred, index, _ = struct.unpack_from("<hBB", frame)
        if index > 88:
            raise ValueError("bad audio frame")
        out = array.array("h")
        step_tab, idx_tab = _STEP, _IDX
        for b in frame[4:]:
            for code in (b & 15, b >> 4):
                step = step_tab[index]
                dq = step >> 3
                if code & 4:
                    dq += step
                if code & 2:
                    dq += step >> 1
                if code & 1:
                    dq += step >> 2
                pred += -dq if code & 8 else dq
                pred = 32767 if pred > 32767 else -32768 if pred < -32768 else pred
                index += idx_tab[code & 7]
                index = 0 if index < 0 else 88 if index > 88 else index
                out.append(pred)
        return out


# ---------------- noise suppression ----------------

def _clip(values) -> array.array:
    return array.array("h", (32767 if v > 32767 else -32768 if v < -32768 else int(v) for v in values))


class GateNoise:
    """Pure Python. High-pass filter, then an adaptive noise gate. Light, but it cannot
    remove noise while somebody speaks."""

    def __init__(self, rate: int, frame: int):
        self.x1 = 0.0
        self.y1 = 0.0
        self.floor = 150.0
        self.gain = 1.0
        self.K = 2.5          # how far above the floor a frame must be to count as speech

    def process(self, samples) -> array.array:
        out, x1, y1 = [], self.x1, self.y1
        for x in samples:
            y1 = x - x1 + 0.995 * y1        # removes hum and rumble below about 100 Hz
            x1 = x
            out.append(y1)
        self.x1, self.y1 = x1, y1
        n = len(out) or 1
        rms = math.sqrt(sum(v * v for v in out) / n)
        # the floor follows quiet frames down quickly and goes up slowly
        self.floor = rms if rms < self.floor else min(rms, self.floor * 1.004 + 0.5)
        target = 1.0 if rms > self.floor * self.K + 60 else 0.12
        new = self.gain + (target - self.gain) * (0.8 if target > self.gain else 0.5)
        step = (new - self.gain) / n
        g = self.gain
        for i in range(len(out)):
            g += step
            out[i] *= g
        self.gain = new
        return _clip(out)


class SpectralNoise:
    """Spectral subtraction with overlap-add. It needs numpy.
    The noise level of every frequency is an average over frames that look like noise.
    A frame looks like noise when its energy is close to the lowest energy seen lately.
    Noise-only frames are cut hard. Speech frames lose the noise between the harmonics."""

    BETA = 2.2      # how much of the noise estimate is taken away
    FLOOR = 0.08    # the least gain, so the sound is never cut to nothing
    VOICE = 1.5     # a frame is speech when its energy is this many times the lowest energy
    QUIET = 0.25    # extra gain for frames that are only noise

    def __init__(self, rate: int, frame: int):
        import numpy as np
        self.np = np
        self.n = frame
        self.win = np.sin(np.pi * (np.arange(2 * frame) + 0.5) / (2 * frame)).astype(np.float32)
        self.prev = np.zeros(frame, np.float32)
        self.tail = np.zeros(frame, np.float32)
        self.smooth = self.noise = self.gprev = None
        self.e_noise = 0.0

    def process(self, samples) -> array.array:
        np = self.np
        x = np.asarray(samples, dtype=np.float32)
        if len(x) != self.n:
            raise ValueError("wrong frame size")
        spec = np.fft.rfft(np.concatenate([self.prev, x]) * self.win)
        mag2 = (spec.real ** 2 + spec.imag ** 2).astype(np.float32) + 1e-6
        energy = float(mag2.sum())
        if self.noise is None:
            self.smooth, self.noise, self.gprev, self.e_noise = mag2.copy(), mag2.copy(), np.ones_like(mag2), energy
        self.smooth = 0.6 * self.smooth + 0.4 * mag2
        self.e_noise = energy if energy < self.e_noise else self.e_noise * 1.005
        voice = energy >= self.VOICE * self.e_noise
        if not voice:
            self.noise = 0.9 * self.noise + 0.1 * mag2
        gain = np.sqrt(np.maximum(1.0 - self.BETA * self.noise / self.smooth, self.FLOOR))
        if not voice:
            gain = gain * self.QUIET
        gain = np.maximum(np.maximum(gain, self.gprev * 0.6), self.FLOOR * 0.5)
        self.gprev = gain
        block = np.fft.irfft(spec * gain, 2 * self.n).astype(np.float32) * self.win
        out = self.tail + block[:self.n]
        self.tail, self.prev = block[self.n:], x
        return array.array("h", np.clip(out, -32768, 32767).astype(np.int16).tobytes())


STRENGTH = {"low": 0.75, "medium": 1.0, "high": 1.4}


def set_strength(sup, strength: str) -> None:
    k = STRENGTH.get(strength, 1.0)
    if isinstance(sup, GateNoise):
        sup.K = 2.5 * k
    elif isinstance(sup, SpectralNoise):
        sup.BETA = 2.2 * k


def make_noise_suppressor(mode: str, rate: int, frame: int, strength: str = "medium"):
    """Returns (suppressor or None, note). Spectral falls back to the gate when numpy is missing."""
    if mode == "off":
        return None, ""
    note = ""
    try:
        sup = SpectralNoise(rate, frame) if mode == "spectral" else GateNoise(rate, frame)
    except ImportError:
        sup, note = GateNoise(rate, frame), "numpy is not installed, the simple gate is used"
    set_strength(sup, strength)
    return sup, note


def dbfs(rms: float) -> float:
    return 20 * math.log10(max(rms, 1.0) / 32768)


def _rms(samples) -> float:
    return math.sqrt(sum(v * v for v in samples) / max(1, len(samples)))


class MicChain:
    """Microphone chain: gain, noise suppression, automatic gain control, limiter.
    Every setting can change during a call."""

    TARGET = 3000.0    # level the automatic gain control aims at, about -20 dBFS

    def __init__(self, rate: int, frame: int, opts: dict):
        self.rate, self.frame = rate, frame
        self.gain = float(opts.get("input_gain", 1.0))
        self.agc = bool(opts.get("agc", True))
        self.noise, self.note = make_noise_suppressor(opts.get("noise", "gate"), rate, frame,
                                                      opts.get("noise_strength", "medium"))
        self.agc_gain = 1.0
        self.floor = None
        self.db = -90.0

    def set_noise(self, mode: str, strength: str) -> str:
        self.noise, note = make_noise_suppressor(mode, self.rate, self.frame, strength)
        return note

    def process(self, samples) -> array.array:
        if self.gain != 1.0:
            samples = _clip([v * self.gain for v in samples])
        if self.noise:
            samples = self.noise.process(samples)
        if self.agc:
            samples = self._agc(samples)
        self.db = dbfs(_rms(samples))
        return samples

    def _agc(self, samples) -> array.array:
        rms = _rms(samples)
        # the floor follows quiet frames down at once and rises slowly, so speech stays above it
        self.floor = rms if self.floor is None or rms < self.floor else min(rms, self.floor * 1.002 + 0.05)
        if rms > max(self.floor * 2.0, 120.0):         # only speech moves the gain, never silence
            want = min(max(self.TARGET / rms, 0.3), 10.0)
            self.agc_gain += (want - self.agc_gain) * (0.3 if want < self.agc_gain else 0.03)
        g = self.agc_gain
        return _clip([v * g for v in samples]) if abs(g - 1.0) > 0.01 else samples


# ---------------- jitter buffer ----------------

class JitterBuffer:
    """Frames can arrive late, twice or out of order. A lost frame is hidden by a fading copy of the last one."""

    def __init__(self, frame_samples: int, target: int = 4, limit: int = 25):
        self.frame_samples, self.target, self.limit = frame_samples, target, limit
        self.frames = {}
        self.next = None
        self.started = False
        self.last = array.array("h", [0] * frame_samples)
        self.lock = threading.Lock()
        self.lost = self.late = self.underruns = self.waiting = 0

    def push(self, seq: int, samples) -> None:
        with self.lock:
            if self.next is None:
                self.next = seq
            if seq < self.next:
                self.late += 1
                return
            self.frames[seq] = samples
            if len(self.frames) > self.limit:       # far behind: jump forward to keep the delay low
                keep = sorted(self.frames)[-self.target:]
                self.next = keep[0]
                self.frames = {k: v for k, v in self.frames.items() if k >= self.next}

    def pop(self) -> array.array:
        with self.lock:
            if not self.started:
                if len(self.frames) < self.target:
                    return array.array("h", [0] * self.frame_samples)
                self.started = True
            frame = self.frames.pop(self.next, None)
            if frame is not None:
                self.next += 1
                self.waiting = 0
                self.last = frame
                return frame
            if any(k > self.next for k in self.frames):    # a later frame exists: this one is lost
                self.lost += 1
                self.next += 1
                self.last = array.array("h", (int(v * 0.6) for v in self.last))
                return self.last
            self.underruns += 1
            self.waiting += 1
            if self.waiting > 10:                          # the sender stopped: buffer again
                self.started = False
                self.waiting = 0
            return array.array("h", [0] * self.frame_samples)


# ---------------- backends ----------------

class SyntheticCapture:
    """A fake microphone for tests: a tone and optional noise, paced like a real device."""

    def __init__(self, rate, frame, tone=440.0, amp=8000, noise=0, realtime=True):
        self.rate, self.frame, self.tone, self.amp, self.noise = rate, frame, tone, amp, noise
        self.realtime, self.t, self.next_time = realtime, 0, time.monotonic()
        self._rng = __import__("random").Random(1)

    def read(self) -> bytes:
        if self.realtime:
            self.next_time += self.frame / self.rate
            delay = self.next_time - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        out = array.array("h")
        for i in range(self.frame):
            v = self.amp * math.sin(2 * math.pi * self.tone * (self.t + i) / self.rate)
            if self.noise:
                v += self._rng.gauss(0, self.noise)
            out.append(max(-32768, min(32767, int(v))))
        self.t += self.frame
        return out.tobytes()

    def close(self):
        pass


class SyntheticPlayback:
    def __init__(self, rate, frame, realtime=True):
        self.rate, self.frame, self.realtime = rate, frame, realtime
        self.data = bytearray()
        self.lock = threading.Lock()
        self.next_time = time.monotonic()

    def write(self, pcm: bytes) -> None:
        if self.realtime:
            self.next_time += len(pcm) / 2 / self.rate
            delay = self.next_time - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        with self.lock:
            self.data += pcm

    def close(self):
        pass


class AlsaPCM:
    """Linux. Talks to libasound with ctypes. Device names: default, plughw:1,0, pulse, null."""
    CAPTURE, PLAYBACK = 1, 0

    def __init__(self, direction: int, rate: int, device: str = "default", latency_us: int = 60000):
        name = ctypes.util.find_library("asound") or "libasound.so.2"
        try:
            self.lib = ctypes.CDLL(name)
        except OSError:
            raise AudioError("libasound is missing. Install it: sudo apt install libasound2") from None
        lib = self.lib
        lib.snd_pcm_open.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
        lib.snd_pcm_set_params.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_uint,
                                           ctypes.c_uint, ctypes.c_int, ctypes.c_uint]
        lib.snd_pcm_readi.argtypes = lib.snd_pcm_writei.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
        lib.snd_pcm_readi.restype = lib.snd_pcm_writei.restype = ctypes.c_long
        lib.snd_pcm_recover.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        lib.snd_pcm_close.argtypes = [ctypes.c_void_p]
        lib.snd_strerror.restype = ctypes.c_char_p
        self.pcm = ctypes.c_void_p()
        err = lib.snd_pcm_open(ctypes.byref(self.pcm), device.encode(), direction, 0)
        if err < 0:
            raise AudioError("cannot open audio device %r: %s" % (device, lib.snd_strerror(err).decode()))
        err = lib.snd_pcm_set_params(self.pcm, 2, 3, 1, rate, 1, latency_us)   # S16_LE, interleaved, mono, resample
        if err < 0:
            lib.snd_pcm_close(self.pcm)
            raise AudioError("audio device %r refuses %d Hz mono: %s" % (device, rate, lib.snd_strerror(err).decode()))
        self.closed = False

    def read_frames(self, frames: int) -> bytes:
        buf = ctypes.create_string_buffer(frames * 2)
        done = 0
        while done < frames and not self.closed:
            n = self.lib.snd_pcm_readi(self.pcm, ctypes.byref(buf, done * 2), frames - done)
            if n < 0:
                if self.lib.snd_pcm_recover(self.pcm, int(n), 1) < 0:
                    raise AudioError("audio capture failed")
                continue
            done += n
        return buf.raw

    def write_pcm(self, data: bytes) -> None:
        frames, done = len(data) // 2, 0
        buf = ctypes.create_string_buffer(data, len(data))
        while done < frames and not self.closed:
            n = self.lib.snd_pcm_writei(self.pcm, ctypes.byref(buf, done * 2), frames - done)
            if n < 0:
                if self.lib.snd_pcm_recover(self.pcm, int(n), 1) < 0:
                    raise AudioError("audio playback failed")
                continue
            done += n

    def close(self):
        if not self.closed:
            self.closed = True
            self.lib.snd_pcm_close(self.pcm)


class AlsaCapture:
    def __init__(self, rate, frame, device="default"):
        self.frame, self.pcm = frame, AlsaPCM(AlsaPCM.CAPTURE, rate, device)

    def read(self) -> bytes:
        return self.pcm.read_frames(self.frame)

    def close(self):
        self.pcm.close()


class AlsaPlayback:
    def __init__(self, rate, frame, device="default"):
        self.pcm = AlsaPCM(AlsaPCM.PLAYBACK, rate, device)

    def write(self, pcm: bytes) -> None:
        self.pcm.write_pcm(pcm)

    def close(self):
        self.pcm.close()


def _winmm():
    """Windows. winmm.dll is part of Windows. Structures follow the Win32 documentation."""
    from ctypes import wintypes
    mm = ctypes.WinDLL("winmm")

    class WAVEFORMATEX(ctypes.Structure):
        _fields_ = [("wFormatTag", wintypes.WORD), ("nChannels", wintypes.WORD),
                    ("nSamplesPerSec", wintypes.DWORD), ("nAvgBytesPerSec", wintypes.DWORD),
                    ("nBlockAlign", wintypes.WORD), ("wBitsPerSample", wintypes.WORD), ("cbSize", wintypes.WORD)]

    class WAVEHDR(ctypes.Structure):
        pass

    WAVEHDR._fields_ = [("lpData", ctypes.c_void_p), ("dwBufferLength", wintypes.DWORD),
                        ("dwBytesRecorded", wintypes.DWORD), ("dwUser", ctypes.c_size_t),
                        ("dwFlags", wintypes.DWORD), ("dwLoops", wintypes.DWORD),
                        ("lpNext", ctypes.c_void_p), ("reserved", ctypes.c_size_t)]
    return mm, WAVEFORMATEX, WAVEHDR


WHDR_DONE = 0x1
WAVE_MAPPER = 0xFFFFFFFF


class _WinBase:
    def __init__(self, rate, frame, count, device):
        if not IS_WINDOWS:
            raise AudioError("winmm exists only on Windows")
        self.mm, fmt_t, self.hdr_t = _winmm()
        self.size = frame * 2
        self.fmt = fmt_t(1, 1, rate, rate * 2, 2, 16, 0)
        self.device = WAVE_MAPPER if device in (None, "", "default") else int(device)
        self.handle = ctypes.c_void_p()
        self.bufs = [ctypes.create_string_buffer(self.size) for _ in range(count)]
        self.hdrs = []
        self.pos = 0
        self.closed = False

    def _check(self, code, what):
        if code != 0:
            raise AudioError("winmm %s failed with code %d" % (what, code))


class WinCapture(_WinBase):
    def __init__(self, rate, frame, device=None):
        super().__init__(rate, frame, 6, device)
        mm = self.mm
        self._check(mm.waveInOpen(ctypes.byref(self.handle), self.device, ctypes.byref(self.fmt), 0, 0, 0), "waveInOpen")
        for buf in self.bufs:
            h = self.hdr_t()
            h.lpData, h.dwBufferLength = ctypes.addressof(buf), self.size
            self._check(mm.waveInPrepareHeader(self.handle, ctypes.byref(h), ctypes.sizeof(h)), "waveInPrepareHeader")
            self._check(mm.waveInAddBuffer(self.handle, ctypes.byref(h), ctypes.sizeof(h)), "waveInAddBuffer")
            self.hdrs.append(h)
        self._check(mm.waveInStart(self.handle), "waveInStart")

    def read(self) -> bytes:
        h = self.hdrs[self.pos]
        while not (h.dwFlags & WHDR_DONE):
            if self.closed:
                return b"\0" * self.size
            time.sleep(0.002)
        data = ctypes.string_at(h.lpData, self.size)
        h.dwBytesRecorded = 0
        self.mm.waveInAddBuffer(self.handle, ctypes.byref(h), ctypes.sizeof(h))
        self.pos = (self.pos + 1) % len(self.hdrs)
        return data

    def close(self):
        if not self.closed:
            self.closed = True
            mm = self.mm
            mm.waveInStop(self.handle)
            mm.waveInReset(self.handle)
            for h in self.hdrs:
                mm.waveInUnprepareHeader(self.handle, ctypes.byref(h), ctypes.sizeof(h))
            mm.waveInClose(self.handle)


class WinPlayback(_WinBase):
    def __init__(self, rate, frame, device=None):
        super().__init__(rate, frame, 8, device)
        mm = self.mm
        self._check(mm.waveOutOpen(ctypes.byref(self.handle), self.device, ctypes.byref(self.fmt), 0, 0, 0), "waveOutOpen")
        for buf in self.bufs:
            h = self.hdr_t()
            h.lpData, h.dwBufferLength = ctypes.addressof(buf), self.size
            self._check(mm.waveOutPrepareHeader(self.handle, ctypes.byref(h), ctypes.sizeof(h)), "waveOutPrepareHeader")
            h.dwFlags |= WHDR_DONE          # a buffer that was never queued counts as free
            self.hdrs.append(h)

    def write(self, pcm: bytes) -> None:
        pcm = pcm[:self.size].ljust(self.size, b"\0")
        while not self.closed:
            h = self.hdrs[self.pos]
            if h.dwFlags & WHDR_DONE:
                ctypes.memmove(h.lpData, pcm, self.size)
                h.dwFlags &= ~WHDR_DONE
                self._check(self.mm.waveOutWrite(self.handle, ctypes.byref(h), ctypes.sizeof(h)), "waveOutWrite")
                self.pos = (self.pos + 1) % len(self.hdrs)
                return
            time.sleep(0.002)               # all buffers are busy: this paces the caller like a real device

    def close(self):
        if not self.closed:
            self.closed = True
            mm = self.mm
            mm.waveOutReset(self.handle)
            for h in self.hdrs:
                mm.waveOutUnprepareHeader(self.handle, ctypes.byref(h), ctypes.sizeof(h))
            mm.waveOutClose(self.handle)


def pick_backend(name: str) -> str:
    if name == "auto":
        return "winmm" if IS_WINDOWS else "alsa"
    return name


def open_capture(backend: str, rate: int, frame: int, device=None, **synthetic):
    backend = pick_backend(backend)
    if backend == "alsa":
        return AlsaCapture(rate, frame, device or "default")
    if backend == "winmm":
        return WinCapture(rate, frame, device)
    if backend == "synthetic":
        return SyntheticCapture(rate, frame, **synthetic)
    raise AudioError("unknown audio backend %r" % backend)


def open_playback(backend: str, rate: int, frame: int, device=None, **synthetic):
    backend = pick_backend(backend)
    if backend == "alsa":
        return AlsaPlayback(rate, frame, device or "default")
    if backend == "winmm":
        return WinPlayback(rate, frame, device)
    if backend == "synthetic":
        return SyntheticPlayback(rate, frame, **synthetic)
    raise AudioError("unknown audio backend %r" % backend)


# ---------------- devices: names and numbers ----------------

_ALSA_KEEP = ("sysdefault", "plughw", "front")
_ALSA_NAMES = ("default", "pulse", "pipewire", "jack")


def _alsa_device_lists() -> dict:
    out = {"input": [], "output": []}
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("asound") or "libasound.so.2")
        libc = ctypes.CDLL(None)
    except OSError:
        return out
    lib.snd_device_name_get_hint.restype = ctypes.c_void_p
    lib.snd_device_name_get_hint.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    libc.free.argtypes = [ctypes.c_void_p]
    hints = ctypes.c_void_p()
    if lib.snd_device_name_hint(-1, b"pcm", ctypes.byref(hints)) < 0 or not hints.value:
        return out
    ptrs = ctypes.cast(hints, ctypes.POINTER(ctypes.c_void_p))

    def get(hint, key):
        raw = lib.snd_device_name_get_hint(hint, key)
        if not raw:
            return None
        text = ctypes.string_at(raw).decode(errors="replace")
        libc.free(raw)
        return text

    i = 0
    while ptrs[i]:
        name, desc, io = get(ptrs[i], b"NAME"), get(ptrs[i], b"DESC"), get(ptrs[i], b"IOID")
        i += 1
        if not name or not (name in _ALSA_NAMES or name.startswith(_ALSA_KEEP)):
            continue
        label = (desc or name).splitlines()[0]
        for kind in ("input", "output"):
            if io is None or io.lower() == kind:
                out[kind].append({"id": name, "name": label})
    lib.snd_device_name_free_hint(hints)
    for kind in out:
        if not any(d["id"] == "default" for d in out[kind]):
            out[kind].insert(0, {"id": "default", "name": "System default"})
    return out


def _windows_device_lists() -> dict:
    from ctypes import wintypes
    mm, _, _ = _winmm()

    class InCaps(ctypes.Structure):
        _fields_ = [("wMid", wintypes.WORD), ("wPid", wintypes.WORD), ("vDriverVersion", wintypes.UINT),
                    ("szPname", ctypes.c_wchar * 32), ("dwFormats", wintypes.DWORD),
                    ("wChannels", wintypes.WORD), ("wReserved1", wintypes.WORD)]

    class OutCaps(ctypes.Structure):
        _fields_ = [("wMid", wintypes.WORD), ("wPid", wintypes.WORD), ("vDriverVersion", wintypes.UINT),
                    ("szPname", ctypes.c_wchar * 32), ("dwFormats", wintypes.DWORD),
                    ("wChannels", wintypes.WORD), ("wReserved1", wintypes.WORD), ("dwSupport", wintypes.DWORD)]

    out = {"input": [{"id": "default", "name": "Windows default"}],
           "output": [{"id": "default", "name": "Windows default"}]}
    for kind, count, caps, struct_t in (("input", mm.waveInGetNumDevs, mm.waveInGetDevCapsW, InCaps),
                                        ("output", mm.waveOutGetNumDevs, mm.waveOutGetDevCapsW, OutCaps)):
        for i in range(count()):
            c = struct_t()
            caps(i, ctypes.byref(c), ctypes.sizeof(c))
            out[kind].append({"id": str(i), "name": c.szPname})
    return out


def device_lists() -> dict:
    """{"input": [{"id", "name"}], "output": [...]}. The first entry is the system default."""
    if IS_WINDOWS:
        return _windows_device_lists()
    return _alsa_device_lists()


def list_devices() -> list:
    """Text lines for people."""
    lists = device_lists()
    lines = []
    for kind in ("input", "output"):
        lines.append("%s devices:" % kind.capitalize())
        lines += ["  %d  %s  (%s)" % (i, d["name"], d["id"]) for i, d in enumerate(lists[kind])]
    return lines


# ---------------- one call: threads, codec, noise, jitter ----------------

class CallAudio:
    """Microphone to frames, frames to speaker.

    Each sound device is opened, used and closed by one thread only. ALSA and its
    PulseAudio and PipeWire plugins crash when another thread closes a device in use.
    stop() only asks the threads to end and waits for them."""

    def __init__(self, opts: dict, send, rate: int):
        self.rate = rate
        self.frame = rate * opts.get("frame_ms", 20) // 1000
        self.opts, self.send = opts, send
        self.codec = AdpcmCodec()
        self.chain = MicChain(rate, self.frame, opts)
        self.note = self.chain.note
        self.volume = float(opts.get("output_volume", 1.0))
        self.jitter = JitterBuffer(self.frame, max(2, opts.get("jitter_ms", 80) // opts.get("frame_ms", 20)))
        self.muted = False
        self.running = False
        self.sent = self.received = self.bad = 0
        self.in_db = self.out_db = -90.0
        self.threads = []
        self.cap = self.play = None
        self.error = None
        self._open_errors = []
        self._opened = {"cap": threading.Event(), "play": threading.Event()}
        self._synthetic = opts.get("synthetic", {})

    def start(self):
        self.running = True
        for name, target in (("cap", self._capture_loop), ("play", self._play_loop)):
            t = threading.Thread(target=target, name="audio-" + name, daemon=True)
            t.start()
            self.threads.append(t)
        for ev in self._opened.values():
            if not ev.wait(10):
                self._open_errors.append(AudioError("the audio device did not open in time"))
        if self._open_errors:
            self.stop()
            raise self._open_errors[0]

    def _capture_loop(self):
        o, dev = self.opts, None
        try:
            dev = open_capture(o.get("backend", "auto"), self.rate, self.frame, o.get("input"),
                               **self._synthetic.get("cap", {}))
        except Exception as exc:
            self._open_errors.append(exc)
            self._opened["cap"].set()
            return
        self.cap = dev          # a reference for tests only. Other threads never call it.
        self._opened["cap"].set()
        try:
            while self.running:
                samples = array.array("h")
                samples.frombytes(dev.read())
                if self.muted:
                    samples = array.array("h", [0] * self.frame)    # keep a constant rate: mute is not visible
                    self.in_db = -90.0
                else:
                    samples = self.chain.process(samples)
                    self.in_db = self.chain.db
                self.send(self.codec.encode(samples))
                self.sent += 1
        except Exception as exc:
            self.error = exc
            self.running = False
        finally:
            dev.close()

    def _play_loop(self):
        o, dev = self.opts, None
        try:
            dev = open_playback(o.get("backend", "auto"), self.rate, self.frame, o.get("output"),
                                **self._synthetic.get("play", {}))
        except Exception as exc:
            self._open_errors.append(exc)
            self._opened["play"].set()
            return
        self.play = dev         # a reference for tests only. Other threads never call it.
        self._opened["play"].set()
        try:
            while self.running:
                samples = self.jitter.pop()
                if self.volume != 1.0:
                    samples = _clip([v * self.volume for v in samples])
                self.out_db = dbfs(_rms(samples))
                dev.write(samples.tobytes())
        except Exception as exc:
            self.error = exc
            self.running = False
        finally:
            dev.close()

    def feed(self, seq: int, payload: bytes) -> None:
        try:
            samples = AdpcmCodec.decode(payload)
        except ValueError:
            self.bad += 1
            return
        if len(samples) != self.frame:
            self.bad += 1
            return
        self.received += 1
        self.jitter.push(seq, samples)

    def stats(self) -> dict:
        j = self.jitter
        return {"sent": self.sent, "received": self.received, "lost": j.lost, "late": j.late,
                "underruns": j.underruns, "bad": self.bad,
                "in_db": round(self.in_db, 1), "out_db": round(self.out_db, 1)}

    def stop(self):
        self.running = False
        for t in self.threads:
            t.join(timeout=3)       # each thread closes its own device before it ends


# ---------------- tests of the voice settings, without a call ----------------

def _frame_of(opts: dict) -> int:
    return opts["rate"] * opts.get("frame_ms", 20) // 1000


def measure_level(opts: dict, seconds: float = 3.0, on_level=None) -> list:
    """Microphone level in dBFS every 0.25 s, after the gain. Speak to set the gain."""
    frame, synth = _frame_of(opts), opts.get("synthetic", {})
    dev = open_capture(opts.get("backend", "auto"), opts["rate"], frame, opts.get("input"), **synth.get("cap", {}))
    gain, levels, per = float(opts.get("input_gain", 1.0)), [], max(1, int(0.25 * opts["rate"] / frame))
    try:
        for _ in range(int(seconds * opts["rate"] / frame / per)):
            peak = 0.0
            for _ in range(per):
                s = array.array("h")
                s.frombytes(dev.read())
                peak = max(peak, _rms([v * gain for v in s]))
            levels.append(round(dbfs(peak), 1))
            if on_level:
                on_level(levels[-1])
    finally:
        dev.close()
    return levels


def record_test(opts: dict, seconds: float = 3.0) -> dict:
    """Record with the whole chain (gain, noise suppression, AGC, codec), then play it back."""
    rate, frame, synth = opts["rate"], _frame_of(opts), opts.get("synthetic", {})
    chain, codec, frames = MicChain(rate, frame, opts), AdpcmCodec(), []
    cap = open_capture(opts.get("backend", "auto"), rate, frame, opts.get("input"), **synth.get("cap", {}))
    try:
        for _ in range(int(seconds * rate / frame)):
            s = array.array("h")
            s.frombytes(cap.read())
            frames.append(AdpcmCodec.decode(codec.encode(chain.process(s))))
    finally:
        cap.close()
    vol = float(opts.get("output_volume", 1.0))
    play = open_playback(opts.get("backend", "auto"), rate, frame, opts.get("output"), **synth.get("play", {}))
    try:
        for f in frames:
            play.write((_clip([v * vol for v in f]) if vol != 1.0 else f).tobytes())
    finally:
        play.close()
    allv = [v for f in frames for v in f]
    return {"rms_db": round(dbfs(_rms(allv)), 1), "peak_db": round(dbfs(max([abs(v) for v in allv] or [0])), 1),
            "seconds": seconds}


def play_tone(opts: dict, seconds: float = 1.5) -> None:
    rate, frame, synth = opts["rate"], _frame_of(opts), opts.get("synthetic", {})
    play = open_playback(opts.get("backend", "auto"), rate, frame, opts.get("output"), **synth.get("play", {}))
    tone, vol = SyntheticCapture(rate, frame, realtime=False), float(opts.get("output_volume", 1.0))
    try:
        for _ in range(int(seconds * rate / frame)):
            s = array.array("h")
            s.frombytes(tone.read())
            play.write(_clip([v * vol for v in s]).tobytes())
    finally:
        play.close()


def _selftest():
    import argparse
    ap = argparse.ArgumentParser(description="Audio self test")
    ap.add_argument("--list", action="store_true", help="list devices")
    ap.add_argument("--tone", action="store_true", help="play a 440 Hz tone for 2 seconds")
    ap.add_argument("--loopback", type=float, metavar="SECONDS", help="mic -> noise -> codec -> speaker")
    ap.add_argument("--level", action="store_true", help="show the microphone level for 3 seconds")
    ap.add_argument("--test", action="store_true", help="record 3 seconds with all settings and play them back")
    ap.add_argument("--gain", type=float, default=1.0)
    ap.add_argument("--volume", type=float, default=1.0)
    ap.add_argument("--rate", type=int, default=16000, choices=(8000, 16000))
    ap.add_argument("--noise", default="gate", choices=("off", "gate", "spectral"))
    ap.add_argument("--backend", default="auto", choices=("auto", "alsa", "winmm"))
    ap.add_argument("--input")
    ap.add_argument("--output")
    args = ap.parse_args()
    frame = args.rate // 50
    opts = {"rate": args.rate, "frame_ms": 20, "noise": args.noise, "backend": args.backend,
            "input": args.input, "output": args.output, "input_gain": args.gain, "output_volume": args.volume}
    if args.list:
        print("\n".join(list_devices()))
    if args.level:
        print("Speak. Levels in dBFS (0 is the loudest, about -20 is good):")
        measure_level(opts, 3.0, lambda db: print("  %6.1f dB  %s" % (db, "#" * max(0, int((db + 70) / 2)))))
    if args.test:
        print("Recording 3 seconds. Speak.")
        print(record_test(opts, 3.0))
    if args.tone:
        play = open_playback(args.backend, args.rate, frame, args.output)
        tone = SyntheticCapture(args.rate, frame, realtime=False)
        for _ in range(100):
            play.write(tone.read())
        play.close()
    if args.loopback:
        cap = open_capture(args.backend, args.rate, frame, args.input)
        play = open_playback(args.backend, args.rate, frame, args.output)
        ns, note = make_noise_suppressor(args.noise, args.rate, frame)
        if note:
            print(note)
        codec = AdpcmCodec()
        print("Speak now. Use a headset, there is no echo cancellation.")
        for _ in range(int(args.loopback * 50)):
            s = array.array("h")
            s.frombytes(cap.read())
            if ns:
                s = ns.process(s)
            play.write(AdpcmCodec.decode(codec.encode(s)).tobytes())
        cap.close()
        play.close()


if __name__ == "__main__":
    _selftest()
