"""End-to-end crypto between clients. Nodes never see these keys.
Sealed sender: the sender key and the signature are inside the ciphertext."""
import hashlib
import hmac
import os
import struct
from collections import OrderedDict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from common import OAEP, PSS, SHA256, fingerprint, load_pub, pack, padded_total, unpack


def pad_plain(data: bytes, level: str) -> bytes:
    """Length prefix, data, random padding. Stored blobs fall into size buckets."""
    n = len(data) + 4
    return struct.pack(">I", len(data)) + data + os.urandom(padded_total(n, level) - n)


def unpad_plain(plain: bytes) -> bytes:
    (m,) = struct.unpack_from(">I", plain, 0)
    if 4 + m > len(plain):
        raise ValueError("bad padding")
    return plain[4:4 + m]


def _sig_input(to_fp: bytes, kind: bytes, data: bytes) -> bytes:
    return b"secchat-sealed|" + to_fp + b"|" + kind + b"|" + data


def seal_anon(kind: bytes, data: bytes, my_priv, my_pem: bytes, to_pub, aes_bits: int, pad: str = "high") -> bytes:
    """Highest level. New AES key per message. RSA-OAEP wraps the key.
    The sender RSA key and its PSS signature are inside the encrypted part,
    so a node sees a random blob and no sender."""
    key, nonce = os.urandom(aes_bits // 8), os.urandom(12)
    to_fp = fingerprint(to_pub).encode()
    sig = my_priv.sign(_sig_input(to_fp, kind, data), PSS, SHA256)
    plain = pad_plain(pack(kind, data, my_pem, sig), pad)
    ct = AESGCM(key).encrypt(nonce, plain, to_fp)
    return to_pub.encrypt(key, OAEP) + nonce + ct


def unseal_anon(blob: bytes, my_priv, my_pub):
    """Returns kind, data and the verified sender public key."""
    r = my_priv.key_size // 8
    if len(blob) < r + 12 + 16:
        raise ValueError("bad sealed message")
    key = my_priv.decrypt(blob[:r], OAEP)
    to_fp = fingerprint(my_pub).encode()
    parts = unpack(unpad_plain(AESGCM(key).decrypt(blob[r:r + 12], blob[r + 12:], to_fp)))
    if len(parts) != 4:
        raise ValueError("bad sealed message")
    kind, data, pem, sig = parts
    spub = load_pub(pem)
    spub.verify(sig, _sig_input(to_fp, kind, data), PSS, SHA256)
    return kind, data, spub


def derive_conn_key(shared: bytes, id_a: str, eph_a: bytes, id_b: str, eph_b: bytes) -> bytes:
    """Session key of one peer connection. Both sides get the same key."""
    items = sorted([id_a.encode() + eph_a, id_b.encode() + eph_b])
    salt = hashlib.sha256(b"".join(items)).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"secchat-conn-v3").derive(shared)


def conn_seal(key: bytes, plain: bytes, pad: str = "high") -> bytes:
    """Frame inside an open peer connection. Random-looking, padded to a size bucket."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, pad_plain(plain, pad), None)


def conn_open(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 28:
        raise ValueError("short frame")
    return unpad_plain(AESGCM(key).decrypt(blob[:12], blob[12:], None))


def _nonce(index: int) -> bytes:
    return b"\0\0\0\0" + index.to_bytes(8, "big")


def seal_chunk(key: bytes, ident: bytes, index: int, data: bytes, extra: bytes = b"") -> bytes:
    """Fast level for files and streams. One key per file or stream.
    The nonce is the chunk number, so a nonce never repeats."""
    return AESGCM(key).encrypt(_nonce(index), data, ident + index.to_bytes(8, "big") + extra)


def open_chunk(key: bytes, ident: bytes, index: int, ct: bytes, extra: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(_nonce(index), ct, ident + index.to_bytes(8, "big") + extra)


# ---- Double Ratchet for the messages inside a connection ----
# Every message has its own key. A key is deleted after use, so a stolen state
# cannot open old messages. A new DH step on every change of direction heals
# the channel after a leak. Reordering, loss and replay are handled.

MAX_SKIP = 2000
HDR_LEN = 48


def derive_bulk_key(sk: bytes) -> bytes:
    """Key for bulk frames (chunks, stream frames, cover). The secrets they carry are
    inside ratcheted messages, so this layer only hides labels."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"secchat-bulk-v3").derive(sk)


def _hk(sk: bytes, label: bytes, n: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=None, info=b"secchat-rt-" + label).derive(sk)


def _kdf_rk(rk: bytes, dh_out: bytes):
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=rk, info=b"secchat-rk").derive(dh_out)
    return okm[:32], okm[32:]


def _kdf_ck(ck: bytes):
    return hmac.new(ck, b"\x01", hashlib.sha256).digest(), hmac.new(ck, b"\x02", hashlib.sha256).digest()


def _mk_keys(mk: bytes):
    okm = HKDF(algorithm=hashes.SHA256(), length=44, salt=None, info=b"secchat-mk").derive(mk)
    return okm[:32], okm[32:]


class Ratchet:
    """The initiator is the side that sent the connection request.
    my_priv is the X25519 key that was used for the connection key. peer_pub is the key of the peer."""

    def __init__(self, sk: bytes, my_priv, peer_pub: bytes, initiator: bool):
        self.rk = _hk(sk, b"root")
        self.hk = _hk(sk, b"hdr")
        a2b, b2a = _hk(sk, b"a2b"), _hk(sk, b"b2a")
        self.dhr = peer_pub
        self.ns = self.nr = self.pn = 0
        self.skipped = OrderedDict()
        if initiator:
            self.dhs = x25519.X25519PrivateKey.generate()
            self.rk, self.cks = _kdf_rk(self.rk, self.dhs.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub)))
            self.ckr = b2a
        else:
            self.dhs = my_priv
            self.cks, self.ckr = b2a, a2b

    def to_dict(self) -> dict:
        return {"rk": self.rk.hex(), "hk": self.hk.hex(), "dhs": self.dhs.private_bytes_raw().hex(),
                "dhr": self.dhr.hex(), "cks": self.cks.hex(), "ckr": self.ckr.hex(),
                "ns": self.ns, "nr": self.nr, "pn": self.pn,
                "skipped": [[dh.hex(), n, mk.hex()] for (dh, n), mk in self.skipped.items()]}

    @classmethod
    def from_dict(cls, d: dict):
        r = object.__new__(cls)
        r.rk, r.hk = bytes.fromhex(d["rk"]), bytes.fromhex(d["hk"])
        r.dhs = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(d["dhs"]))
        r.dhr, r.cks, r.ckr = bytes.fromhex(d["dhr"]), bytes.fromhex(d["cks"]), bytes.fromhex(d["ckr"])
        r.ns, r.nr, r.pn = int(d["ns"]), int(d["nr"]), int(d["pn"])
        r.skipped = OrderedDict(((bytes.fromhex(a), int(n)), bytes.fromhex(b)) for a, n, b in d["skipped"])
        return r

    def skip_sending(self, count: int) -> None:
        """After a restart. The saved state can be a little old, so some message keys may have been used
        before the stop. Skip ahead on the sending chain, and a key is never used twice.
        The peer keeps the skipped keys for a while, up to MAX_SKIP."""
        for _ in range(count):
            _, self.cks = _kdf_ck(self.cks)
        self.ns += count

    def _clone(self):
        c = object.__new__(Ratchet)
        c.__dict__.update(self.__dict__)
        c.skipped = OrderedDict(self.skipped)
        return c

    def _header(self, dh: bytes, pn: int, n: int) -> bytes:
        salt = os.urandom(8)
        mask = hmac.new(self.hk, dh + salt, hashlib.sha256).digest()[:8]
        return dh + salt + bytes(a ^ b for a, b in zip(struct.pack(">II", pn, n), mask))

    def encrypt(self, plain: bytes, pad: str = "high") -> bytes:
        mk, self.cks = _kdf_ck(self.cks)
        hdr = self._header(self.dhs.public_key().public_bytes_raw(), self.pn, self.ns)
        self.ns += 1
        key, nonce = _mk_keys(mk)
        return hdr + AESGCM(key).encrypt(nonce, pad_plain(plain, pad), hdr)

    def _skip(self, dh: bytes, until: int):
        if self.nr + MAX_SKIP < until:
            raise ValueError("too many skipped messages")
        while self.nr < until:
            mk, self.ckr = _kdf_ck(self.ckr)
            self.skipped[(dh, self.nr)] = mk
            self.nr += 1
        while len(self.skipped) > MAX_SKIP:
            self.skipped.popitem(last=False)

    def _dh_step(self, dh: bytes):
        self.pn, self.ns, self.nr, self.dhr = self.ns, 0, 0, dh
        peer = x25519.X25519PublicKey.from_public_bytes(dh)
        self.rk, self.ckr = _kdf_rk(self.rk, self.dhs.exchange(peer))
        self.dhs = x25519.X25519PrivateKey.generate()
        self.rk, self.cks = _kdf_rk(self.rk, self.dhs.exchange(peer))

    def decrypt(self, blob: bytes) -> bytes:
        """The state changes only if the message is authentic. A forged blob changes nothing."""
        if len(blob) < HDR_LEN + 16:
            raise ValueError("short ratchet message")
        hdr, ct = blob[:HDR_LEN], blob[HDR_LEN:]
        dh, salt = hdr[:32], hdr[32:40]
        mask = hmac.new(self.hk, dh + salt, hashlib.sha256).digest()[:8]
        pn, n = struct.unpack(">II", bytes(a ^ b for a, b in zip(hdr[40:], mask)))
        st = self._clone()
        mk = st.skipped.pop((dh, n), None)
        if mk is None:
            if dh != st.dhr:
                st._skip(st.dhr, pn)
                st._dh_step(dh)
            st._skip(dh, n)
            mk, st.ckr = _kdf_ck(st.ckr)
            st.nr += 1
        key, nonce = _mk_keys(mk)
        plain = unpad_plain(AESGCM(key).decrypt(nonce, ct, hdr))
        self.__dict__.update(st.__dict__)
        return plain
