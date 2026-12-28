"""Shared code: packing, masked handshake framing, padded secure channel."""
import asyncio
import collections
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import socket
import struct
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTO = b"secchat-v3"
MAX_FRAME = 4 * 1024 * 1024
AES_BITS = (128, 192, 256)
RSA_BITS = (2048, 3072, 4096)
PAD_LEVELS = ("off", "low", "high")
COVER_LEVELS = ("off", "low", "medium", "high")
DIR_POW_BITS = 20   # work to publish a directory record
REQ_POW_BITS = 18   # work to send a connection request
BUCKETS = (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072,
           262144, 524288, 1048576, 2097152)
ID_RE = re.compile(r"^[0-9a-f]{32}$")      # user ID: 128 bits
TAG_RE = re.compile(r"^[0-9a-f]{16}$")     # node ID, file ID, stream ID: 64 bits are enough

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
SHA256 = hashes.SHA256()


class ServerKeyError(ConnectionError):
    """The server key does not match the pinned fingerprint."""


def pack(*parts: bytes) -> bytes:
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def unpack(data: bytes) -> list:
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise ValueError("bad pack")
        (n,) = struct.unpack_from(">I", data, i)
        i += 4
        if i + n > len(data):
            raise ValueError("bad pack")
        out.append(data[i:i + n])
        i += n
    return out


def pub_pem(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def pub_der(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def load_pub(pem: bytes):
    pub = serialization.load_pem_public_key(pem)
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
        raise ValueError("bad public key")
    return pub


def fingerprint(pub) -> str:
    return hashlib.sha256(pub_der(pub)).hexdigest()


def node_id(pub) -> str:
    """Node ID: the first 16 hex digits of the node key fingerprint. Nodes are also pinned by the full fingerprint."""
    return fingerprint(pub)[:16]


def user_id(pub) -> str:
    """User ID: the first 32 hex digits (128 bits) of the public key fingerprint."""
    return fingerprint(pub)[:32]


def valid_id(value) -> bool:
    return isinstance(value, str) and ID_RE.match(value) is not None


def valid_tag(value) -> bool:
    return isinstance(value, str) and TAG_RE.match(value) is not None


def pow_ok(data: bytes, nonce: bytes, bits: int) -> bool:
    """Proof of work check. It is cheap for the receiver and costly for a sender."""
    return int.from_bytes(hashlib.sha256(nonce + data).digest(), "big") >> (256 - bits) == 0


def pow_solve(data: bytes, bits: int) -> bytes:
    i = secrets.randbits(48)
    while True:
        nonce = i.to_bytes(8, "big")
        if pow_ok(data, nonce, bits):
            return nonce
        i += 1


class SizeModel:
    """Remembers how big the real frames of a link were. Dummy frames draw their sizes from the same
    distribution, so an observer cannot tell a dummy frame from a real one by its size."""

    DEFAULT = ((100, 0.20), (450, 0.30), (1100, 0.28), (2400, 0.14), (9000, 0.08))   # used until real frames are known

    def __init__(self):
        self.recent = collections.deque(maxlen=400)

    def note(self, n: int) -> None:
        self.recent.append(n)

    def draw(self, rng) -> int:
        if len(self.recent) >= 30 and rng.random() < 0.85:
            n = rng.choice(self.recent)
        else:
            x, n = rng.random(), self.DEFAULT[-1][0]
            for size, weight in self.DEFAULT:
                x -= weight
                if x <= 0:
                    n = size
                    break
        return max(0, int(n * rng.uniform(0.9, 1.1)))


class RateModel:
    """Times of dummy frames. A Poisson process whose rate drifts, with now and then a short burst.
    There is no fixed period an observer could look for."""

    RATES = {"off": 0.0, "low": 0.3, "medium": 1.5, "high": 4.0}     # frames per second, on average

    def __init__(self):
        self.mult = 1.0
        self.burst = 0

    def delay(self, level: str, rng, busy: bool = False):
        """Seconds to wait for the next dummy frame, or None when the level is off.
        While the link is busy with real data the rate falls to a quarter."""
        base = self.RATES[level]
        if not base:
            return None
        if self.burst:
            self.burst -= 1
            return rng.uniform(0.03, 0.25)
        self.mult = 1.0 + (self.mult * math.exp(rng.gauss(0, 0.2)) - 1.0) * 0.96     # drifts, but returns to 1
        self.mult = min(2.5, max(0.3, self.mult))
        if rng.random() < 0.03:
            self.burst = rng.randint(3, 12)
        return rng.expovariate(base * self.mult * (0.25 if busy else 1.0))


class TokenBucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens = burst
        self.stamp = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def padded_total(n: int, level: str) -> int:
    """Size of a frame after padding. The size no longer shows the content size."""
    if level == "off":
        return n
    base = next((b for b in BUCKETS if n <= b), -(-n // 65536) * 65536)
    if level == "high":
        base += secrets.randbelow(base // 8 + 1)
    return max(n, min(base, MAX_FRAME - 64))


# ---- handshake framing: no fixed bytes, random length, masked header ----

def _x2(value: int, mask_raw: bytes, label: bytes) -> bytes:
    """Hide a 16-bit value. Each field gets its own mask, so no byte repeats."""
    mask = int.from_bytes(hashlib.sha256(label + mask_raw).digest()[:2], "big")
    return (value ^ mask).to_bytes(2, "big")


def _un2(data: bytes, mask_raw: bytes, label: bytes) -> int:
    mask = int.from_bytes(hashlib.sha256(label + mask_raw).digest()[:2], "big")
    return int.from_bytes(data, "big") ^ mask


async def hs_write(writer, data: bytes) -> None:
    mask = os.urandom(2)
    body = _x2(len(data), mask, b"in") + data + os.urandom(secrets.randbelow(193))
    writer.write(mask + _x2(len(body), mask, b"out") + body)
    await writer.drain()


async def hs_read(reader) -> bytes:
    head = await reader.readexactly(4)
    mask = head[:2]
    total = _un2(head[2:4], mask, b"out")
    if total < 2:
        raise ValueError("bad handshake frame")
    body = await reader.readexactly(total)
    n = _un2(body[:2], mask, b"in")
    if n > total - 2:
        raise ValueError("bad handshake frame")
    return body[2:2 + n]


class SecureChannel:
    """AES-GCM channel. One key and one counter per direction.
    The length header is masked. Every frame is padded and carries random bytes."""

    def __init__(self, reader, writer, send_key, recv_key, send_lk, recv_lk, pad="high"):
        self.reader, self.writer = reader, writer
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._slk, self._rlk = send_lk, recv_lk
        self._sn = 0
        self._rn = 0
        self._lock = asyncio.Lock()
        self.pad = pad
        self.sizes = SizeModel()
        self._load, self._load_t = 0.0, time.monotonic()
        self.frames_sent = self.frames_recv = self.bytes_sent = self.bytes_recv = 0

    @staticmethod
    def _nonce(n: int) -> bytes:
        return b"\0\0\0\0" + n.to_bytes(8, "big")

    @staticmethod
    def _mask(key: bytes, n: int) -> bytes:
        return hmac.new(key, n.to_bytes(8, "big"), hashlib.sha256).digest()[:4]

    def busy(self) -> bool:
        """True while real data flows fast. Dummy frames then slow down."""
        return self._load * math.exp(-(time.monotonic() - self._load_t)) > 30000

    async def send(self, header: dict, body: bytes = b"", cover: bool = False) -> None:
        real = pack(json.dumps(header, separators=(",", ":")).encode(), body)
        n = len(real) + 4
        if n > MAX_FRAME - 64:
            raise ValueError("frame too large")
        plain = struct.pack(">I", len(real)) + real + os.urandom(padded_total(n, self.pad) - n)
        if not cover:
            self.sizes.note(len(body))
            now = time.monotonic()
            self._load = self._load * math.exp(-(now - self._load_t)) + len(real)
            self._load_t = now
        async with self._lock:
            ct = self._send.encrypt(self._nonce(self._sn), plain, None)
            mask = self._mask(self._slk, self._sn)
            self._sn += 1
            head = bytes(a ^ b for a, b in zip(struct.pack(">I", len(ct)), mask))
            self.writer.write(head + ct)
            self.frames_sent += 1
            self.bytes_sent += 4 + len(ct)
            await asyncio.wait_for(self.writer.drain(), 30)

    async def recv(self):
        head = await self.reader.readexactly(4)
        mask = self._mask(self._rlk, self._rn)
        (n,) = struct.unpack(">I", bytes(a ^ b for a, b in zip(head, mask)))
        if n > MAX_FRAME:
            raise ValueError("frame too large")
        ct = await self.reader.readexactly(n)
        self.frames_recv += 1
        self.bytes_recv += 4 + n
        plain = self._recv.decrypt(self._nonce(self._rn), ct, None)
        self._rn += 1
        (m,) = struct.unpack_from(">I", plain, 0)
        parts = unpack(plain[4:4 + m])
        if len(parts) != 2:
            raise ValueError("bad frame")
        return json.loads(parts[0]), parts[1]

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:
            pass


def _raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _hs_key(shared: bytes, hello: bytes, s_eph: bytes) -> bytes:
    salt = hashlib.sha256(hello + s_eph).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=PROTO + b"-hs").derive(shared)


def _derive(shared: bytes, hello: bytes, s_eph: bytes, klen: int):
    salt = hashlib.sha256(hello + s_eph).digest()
    okm = HKDF(algorithm=hashes.SHA256(), length=2 * klen + 64, salt=salt, info=PROTO).derive(shared)
    return (okm[:klen], okm[klen:2 * klen],
            okm[2 * klen:2 * klen + 32], okm[2 * klen + 32:])


async def client_handshake(reader, writer, bits: int, trust, pad: str = "high"):
    """X25519 makes the session keys. The RSA signature of the server stops forgery.
    The server key travels encrypted, so no key header is visible on the wire.
    trust(fp) -> bool decides if the server fingerprint is accepted."""
    eph = x25519.X25519PrivateKey.generate()
    rnd = os.urandom(32)
    hello = _raw(eph.public_key()) + rnd + bytes([(bits // 8) ^ rnd[0]])
    await hs_write(writer, hello)
    data = await hs_read(reader)
    if len(data) < 32 + 12 + 16:
        raise ConnectionError("bad server hello")
    s_eph, nonce, ct = data[:32], data[32:44], data[44:]
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(s_eph))
    parts = unpack(AESGCM(_hs_key(shared, hello, s_eph)).decrypt(nonce, ct, None))
    if len(parts) != 2:
        raise ConnectionError("bad server hello")
    s_pub = load_pub(parts[0])
    s_pub.verify(parts[1], PROTO + hello + s_eph, PSS, SHA256)
    fp = fingerprint(s_pub)
    if not trust(fp):
        raise ServerKeyError("server key rejected: %s" % fp)
    c2s, s2c, c2s_lk, s2c_lk = _derive(shared, hello, s_eph, bits // 8)
    return SecureChannel(reader, writer, c2s, s2c, c2s_lk, s2c_lk, pad), fp


async def server_handshake(reader, writer, priv, pad: str = "high"):
    hello = await hs_read(reader)
    if len(hello) != 65:
        raise ValueError("bad client hello")
    klen = hello[64] ^ hello[32]
    if klen * 8 not in AES_BITS:
        raise ValueError("bad client hello")
    eph = x25519.X25519PrivateKey.generate()
    s_eph = _raw(eph.public_key())
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(hello[:32]))
    sig = priv.sign(PROTO + hello + s_eph, PSS, SHA256)
    nonce = os.urandom(12)
    ct = AESGCM(_hs_key(shared, hello, s_eph)).encrypt(
        nonce, pack(pub_pem(priv.public_key()), sig), None)
    await hs_write(writer, s_eph + nonce + ct)
    c2s, s2c, c2s_lk, s2c_lk = _derive(shared, hello, s_eph, klen)
    return SecureChannel(reader, writer, s2c, c2s, s2c_lk, c2s_lk, pad)


def mac16(key: bytes, label: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, label + b"".join(parts), hashlib.sha256).digest()[:16]


def p2p_keys(key: bytes, rand_d: bytes, rand_a: bytes):
    """Keys of a direct link. They come from the secret of the peer connection."""
    okm = HKDF(algorithm=hashes.SHA256(), length=128, salt=hashlib.sha256(rand_d + rand_a).digest(),
               info=PROTO + b"-p2p").derive(key)
    return okm[:32], okm[32:64], okm[64:96], okm[96:]


def local_ips() -> list:
    """Addresses of this computer. No packet leaves the machine."""
    ips = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ips.append(sock.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except OSError:
        pass
    return ips or ["127.0.0.1"]
