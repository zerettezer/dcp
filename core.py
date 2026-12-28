"""Client engine v3. Most programs should use api.py instead of this module.

Network model
- The client keeps links to a few nodes. A node sees an anonymous connection.
- Each contact gets its own mailbox (a random token). Nodes never see IDs or keys.
- Messages are sealed to the receiver key and carry the sender inside (sealed sender).
- When both sides allow it, peers also open a direct TCP link and use it first."""
import asyncio
import base64
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import time
from collections import OrderedDict
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common import (AES_BITS, COVER_LEVELS, DIR_POW_BITS, PAD_LEVELS, RateModel, PROTO, PSS, REQ_POW_BITS, RSA_BITS, SHA256, SecureChannel,
                    ServerKeyError, TokenBucket, client_handshake, fingerprint, hs_read, hs_write, load_pub,
                    local_ips, mac16, p2p_keys, pack, pow_ok, pow_solve, pub_der, pub_pem, unpack, user_id,
                    valid_id, valid_tag)
from e2e import (Ratchet, conn_open, conn_seal, derive_bulk_key, derive_conn_key, open_chunk, pad_plain,
                 seal_anon, seal_chunk, unpad_plain, unseal_anon)

DEFAULT_CFG = {
    "servers": [],               # [{"host": "ip:port", "fp": null}] pinned on first use
    "home_nodes": 2,             # how many nodes to use at the same time
    "nickname": "",
    "rsa_bits": 3072,            # identity key size: 2048, 3072 or 4096
    "auto_accept_streams": False,
    "directory": True,           # publish a blinded record so others can find you by ID
    "levels": {
        "transport": {"aes_bits": 256},               # link to a node
        "text": {"aes_bits": 256},                    # highest level
        "file": {"aes_bits": 192, "chunk_kb": 64},    # medium level
        "stream": {"aes_bits": 128},                  # your choice
    },
    "privacy": {"padding": "high", "cover": "medium", "p2p": "on", "rotate_h": 24},
    "call": {"rate": 16000, "frame_ms": 20, "noise": "spectral", "noise_strength": "medium",
             "input_gain": 1.0, "output_volume": 1.0, "agc": True, "backend": "auto",
             "input": None, "output": None, "jitter_ms": 80, "ring_s": 45},
    "p2p": {"port": 0, "loopback": False},
    "reconnect": {"min_s": 1, "max_s": 60},
    "history": {"save": True, "limit": 1000},   # chats are saved in the encrypted profile
    "notify": {"ring": True, "message": True, "files": True, "ring_repeat_s": 3, "ring_file": ""},
    "previews": {"links": True},
    "files": {"auto_types": [], "auto_peers": [], "auto_max_mb": 200,
              "anon_name": False, "anon_meta": False, "anon_hash": False, "download_dir": ""},
}
IDLE_TIMEOUT = 45
RETRY_S = 8
GIVE_UP_S = 600
OUT_REQUEST_S = 120
IN_REQUEST_S = 600
MAX_UNACKED = 500
MAX_PENDING_IN = 32
BOX_LOSS_S = 60          # a mailbox node stays down this long: move the mailbox
BOX_GRACE_S = 120        # an old mailbox stays open this long after a rotation
DIR_EVERY_S = 6 * 3600
P2P_RETRY_S = 60
MAX_HOPS = 6
RESTORE_SKIP = 200     # sending keys skipped after a restart


def _merge(base: dict, user: dict) -> None:
    for key, val in user.items():
        if isinstance(val, dict) and isinstance(base.get(key), dict):
            _merge(base[key], val)
        else:
            base[key] = val


def load_cfg(vault) -> dict:
    cfg = copy.deepcopy(DEFAULT_CFG)
    user = vault.read("config")
    if user:
        if "server" in user:   # old single-server config
            user.setdefault("servers", [{"host": user["server"], "fp": user.get("server_fp")}])
            user.pop("server"), user.pop("server_fp", None)
        _merge(cfg, user)
    check_cfg(cfg)
    return cfg


def check_cfg(cfg: dict) -> None:
    if cfg["rsa_bits"] not in RSA_BITS:
        raise ValueError("rsa_bits must be one of %s" % (RSA_BITS,))
    for name, level in cfg["levels"].items():
        if level["aes_bits"] not in AES_BITS:
            raise ValueError("levels.%s.aes_bits must be one of %s" % (name, AES_BITS))
    if not 1 <= cfg["levels"]["file"]["chunk_kb"] <= 1024:
        raise ValueError("levels.file.chunk_kb must be 1..1024")
    if cfg["privacy"]["padding"] not in PAD_LEVELS:
        raise ValueError("privacy.padding must be one of %s" % (PAD_LEVELS,))
    if cfg["privacy"]["cover"] not in COVER_LEVELS:
        raise ValueError("privacy.cover must be one of %s" % (COVER_LEVELS,))
    if cfg["privacy"]["p2p"] not in ("on", "off"):
        raise ValueError("privacy.p2p must be on or off")
    call = cfg["call"]
    if call["rate"] not in (8000, 16000) or call["frame_ms"] not in (10, 20, 40):
        raise ValueError("call.rate must be 8000 or 16000 and call.frame_ms 10, 20 or 40")
    if call["noise"] not in ("off", "gate", "spectral") or call["backend"] not in ("auto", "alsa", "winmm", "synthetic"):
        raise ValueError("call.noise: off, gate or spectral. call.backend: auto, alsa or winmm")
    if call["noise_strength"] not in ("low", "medium", "high"):
        raise ValueError("call.noise_strength must be low, medium or high")
    if not 0.1 <= float(call["input_gain"]) <= 8 or not 0 <= float(call["output_volume"]) <= 3:
        raise ValueError("call.input_gain must be 0.1 to 8 and call.output_volume 0 to 3")
    if not isinstance(call["agc"], bool) or not 20 <= int(call["jitter_ms"]) <= 500:
        raise ValueError("call.agc must be true or false and call.jitter_ms 20 to 500")
    hist = cfg["history"]
    if not isinstance(hist["save"], bool) or not 50 <= int(hist["limit"]) <= 20000:
        raise ValueError("history.save must be true or false and history.limit 50 to 20000")
    notify = cfg["notify"]
    for key in ("ring", "message", "files"):
        if not isinstance(notify.get(key), bool):
            raise ValueError("notify.%s must be true or false" % key)
    if not 1 <= int(notify.get("ring_repeat_s", 0)) <= 30:
        raise ValueError("notify.ring_repeat_s must be 1 to 30")
    if not isinstance(notify.get("ring_file", ""), str):
        raise ValueError("notify.ring_file must be a path string")
    if not isinstance(cfg["previews"].get("links"), bool):
        raise ValueError("previews.links must be true or false")
    files = cfg["files"]
    types = files.get("auto_types")
    if not isinstance(types, list) or any(not isinstance(t, str) or not re.fullmatch(r"[a-z0-9]{1,10}", t)
                                          for t in types):
        raise ValueError("files.auto_types must be a list of lower-case extensions")
    peers = files.get("auto_peers")
    if not isinstance(peers, list) or any(not valid_id(p) for p in peers):
        raise ValueError("files.auto_peers must be a list of IDs")
    if not 0 <= int(files.get("auto_max_mb", 0)) <= 1000000:
        raise ValueError("files.auto_max_mb must be 0 to 1000000")
    for key in ("anon_name", "anon_meta", "anon_hash"):
        if not isinstance(files.get(key), bool):
            raise ValueError("files.%s must be true or false" % key)
    if not isinstance(files.get("download_dir", ""), str):
        raise ValueError("files.download_dir must be a path string")
    for srv in cfg["servers"]:
        if ":" not in srv.get("host", ""):
            raise ValueError("server host must look like HOST:PORT")


def save_cfg(vault, cfg: dict) -> None:
    vault.write("config", cfg)


def load_identity(vault, home: Path, passphrase: bytes, bits: int):
    """The private key is stored inside the vault. An old identity.pem is moved into it."""
    data = vault.read("identity")
    if data:
        return serialization.load_pem_private_key(data["pem"].encode(), None)
    old = Path(home) / "identity.pem"
    if old.exists():
        priv = serialization.load_pem_private_key(old.read_bytes(), passphrase)
    else:
        priv = rsa.generate_private_key(65537, bits)
    pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()
    vault.write("identity", {"pem": pem})
    old.unlink(missing_ok=True)
    return priv


_CTRL = re.compile("[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def clean_text(text, limit: int = 32) -> str:
    """Remove control and direction-override characters from peer-supplied text."""
    return _CTRL.sub("", str(text))[:limit]


_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}


def safe_name(name: str) -> str:
    """A file name that is safe on Linux and on Windows."""
    name = os.path.basename(str(name).replace("\\", "/")).strip().lstrip(".")
    name = re.sub(r"[^\w.\- ]", "_", name)[:120].rstrip(". ")
    if name.split(".")[0].upper() in _WIN_RESERVED:
        name = "_" + name
    return name or "file"


def unique_download(folder: Path, name: str) -> Path:
    """name, or name (1).ext, name (2).ext ... when it is taken. A .part name counts as taken."""
    final = Path(folder) / name
    if not final.exists() and not final.with_name(final.name + ".part").exists():
        return final
    stem, suffix = final.stem, final.suffix
    for number in range(1, 10000):
        candidate = final.with_name("%s (%d)%s" % (stem, number, suffix))
        if not candidate.exists() and not candidate.with_name(candidate.name + ".part").exists():
            return candidate
    raise OSError("too many files with the same name")


def _ranges(missing: list) -> list:
    out = []
    for i in missing:
        if out and out[-1][1] == i:
            out[-1][1] = i + 1
        else:
            out.append([i, i + 1])
    return out


def _hash_chunks(path: Path, chunk: int, progress=None):
    """SHA-256 of every chunk, read once. Used to detect a file that changes during a transfer.
    progress(done_bytes, total_bytes) is called about four times a second."""
    hashes, size, last = [], 0, 0.0
    total = Path(path).stat().st_size
    with open(path, "rb") as fh:
        while True:
            data = fh.read(chunk)
            if not data and hashes:
                break
            hashes.append(hashlib.sha256(data).digest())
            size += len(data)
            if progress and time.monotonic() - last >= 0.25:
                last = time.monotonic()
                progress(size, total)
            if not data:
                break
    return hashes, size


class FileChanged(Exception):
    pass


def valid_ref(ref) -> bool:
    """A mailbox address: node ID, a hint to reach the node, and the token."""
    return (isinstance(ref, dict) and valid_tag(ref.get("node")) and isinstance(ref.get("addr"), str)
            and re.fullmatch(r"[0-9a-f]{32}", ref["addr"]) is not None
            and isinstance(ref.get("host", ""), str) and len(ref.get("host", "")) < 256
            and (ref.get("fp") is None or re.fullmatch(r"[0-9a-f]{64}", str(ref["fp"])) is not None))


# ---- contact cards and the blinded directory ----

def make_card(priv, pem: bytes, nick: str, intro: dict) -> str:
    """A signed card. It holds the public key and the intro mailbox. Share it out of band."""
    body = {"v": 3, "id": user_id(priv.public_key()), "pub": pem.decode(), "nick": nick,
            "intro": intro, "ts": int(time.time())}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    sig = priv.sign(raw, PSS, SHA256)
    return "secchat:" + base64.urlsafe_b64encode(pack(raw, sig)).decode().rstrip("=")


def parse_card(text: str):
    """Returns (card dict, public key). It checks the signature and that the ID matches the key."""
    text = text.strip()
    if not text.startswith("secchat:"):
        raise ValueError("not a contact card")
    data = text[8:]
    parts = unpack(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
    if len(parts) != 2:
        raise ValueError("bad card")
    body = json.loads(parts[0])
    pub = load_pub(body["pub"].encode())
    pub.verify(parts[1], parts[0], PSS, SHA256)
    if user_id(pub) != body.get("id") or not valid_ref(body.get("intro")):
        raise ValueError("bad card")
    return body, pub


def dir_keys(peer_id: str):
    """Slow hash of an ID. Nodes store records under the first key and cannot read them.
    Only a person who knows the ID can compute both keys."""
    out = Scrypt(salt=b"secchat-dir-v3", length=64, n=2 ** 15, r=8, p=1).derive(peer_id.encode())
    return out[:32], out[32:]


class Box:
    """A mailbox that I own. Messages for me arrive here."""
    __slots__ = ("addr", "priv", "node", "host", "fp", "owner")

    def __init__(self, addr, priv, node, host, fp, owner):
        self.addr, self.priv, self.node, self.host, self.fp, self.owner = addr, priv, node, host, fp, owner

    def ref(self) -> dict:
        return {"node": self.node, "host": self.host, "fp": self.fp, "addr": self.addr}


class NodeLink:
    """One link to one node, with its own reconnect loop."""

    def __init__(self, client, host, fp):
        self.client, self.host, self.fp = client, host, fp
        self.node = fp[:16] if fp else None
        self.chan = None
        self.online = False
        self.challenge = b""
        self.you = None
        self.pending = {}

    async def open(self, trust_cb):
        cl = self.client
        h, p = self.host.rsplit(":", 1)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(h, int(p)), 15)
        pinned = self.fp

        def trust(fp):
            return fp == pinned if pinned else bool(trust_cb and trust_cb(fp))

        try:
            chan, fp = await client_handshake(reader, writer, cl.cfg["levels"]["transport"]["aes_bits"],
                                              trust, cl.cfg["privacy"]["padding"])
            hdr, _ = await asyncio.wait_for(chan.recv(), 10)
            if hdr.get("t") != "hello" or hdr.get("node") != fp[:16]:
                raise ConnectionError("bad node hello")
            await chan.send({"t": "hi"})
        except BaseException:
            writer.close()
            raise
        self.fp, self.node = fp, fp[:16]
        self.challenge = bytes.fromhex(hdr["challenge"])
        self.you = hdr.get("you")
        self.chan = chan
        self.online = True
        for srv in cl.cfg["servers"]:
            if srv["host"] == self.host:
                srv["fp"] = fp

    async def request(self, hdr: dict, body: bytes = b"", timeout: float = 10):
        rid = os.urandom(6).hex()
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        try:
            await self.chan.send({**hdr, "rid": rid}, body)
            return await asyncio.wait_for(fut, timeout)
        finally:
            self.pending.pop(rid, None)

    def go_offline(self):
        self.online = False
        if self.chan:
            self.chan.close()
        for fut in self.pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("offline"))
        self.pending.clear()


class Conn:
    """One logical connection with one peer. States: out, in, open."""
    __slots__ = ("peer", "pub", "state", "key", "eph", "peer_eph", "nick", "since", "in_box", "out_box",
                 "old_boxes", "direct", "p2p_try", "rotated", "box_lost", "rot_seen", "rot_n",
                 "ratchet", "bulk", "fails", "p2p_in")

    def __init__(self, peer, state, pub, nick=""):
        self.peer, self.state, self.pub, self.nick = peer, state, pub, nick
        self.key = self.eph = self.peer_eph = None
        self.in_box = self.out_box = self.direct = None
        self.old_boxes = []
        self.since = self.rotated = time.monotonic()
        self.p2p_try = self.box_lost = self.p2p_in = self.fails = 0
        self.rot_seen = self.rot_n = 0
        self.ratchet = self.bulk = None


class Stream:
    """Outgoing stream. Call send() for every frame."""

    def __init__(self, client, to, ident, key):
        self.client, self.to, self.ident, self.key = client, to, ident, key
        self.seq = 0

    async def send(self, data: bytes) -> bool:
        """Returns False if the frame was dropped. A stream never waits for a retry."""
        ct = seal_chunk(self.key, self.ident, self.seq, data)
        payload = pack(self.ident, self.seq.to_bytes(8, "big"), ct)
        self.seq += 1
        try:
            await self.client._send_frame(self.client._need_open(self.to), b"sframe", payload, live=True)
            return True
        except (ConnectionError, OSError, asyncio.TimeoutError):
            return False

    async def close(self) -> None:
        await self.client._send_sealed_conn(self.client._need_open(self.to), b"send", {"sid": self.ident.hex()})


class Client:
    def __init__(self, priv, cfg: dict, home: Path, on_event, vault):
        self.priv, self.cfg, self.home, self.on_event, self.vault = priv, cfg, home, on_event, vault
        self.pub = priv.public_key()
        self.pem = pub_pem(self.pub)
        self.id = user_id(self.pub)
        self.fp = fingerprint(self.pub)
        self.downloads = home / "downloads"
        self.auto_accept = lambda peer: False
        servers = cfg["servers"]
        chosen = random.sample(servers, min(cfg["home_nodes"], len(servers)))
        self.links = [NodeLink(self, s["host"], s.get("fp")) for s in chosen]
        self.boxes = {}
        self.intro = None
        self.cards = vault.read("cards") or {}
        self.conns = {}
        self.unacked = OrderedDict()
        self.out_files, self.in_files, self.in_streams = {}, {}, {}
        self.out_declines = {}                # fid -> peer, declines that wait for a path to the peer
        self.p2p_port = 0
        self._p2p_server = None
        self._box_q = {}
        self._peer_q = {}
        self._tasks = set()
        self._seen = OrderedDict()
        self._pre_limit = {}
        self._intro_limit = TokenBucket(2, 20)
        self._accept_limit = TokenBucket(5, 20)
        self._dial_limit = TokenBucket(0.2, 6)
        self._last_dir = 0
        self._card = None
        self.state_version = 0          # grows when something that must be saved changes
        self._publishing = False
        self._trust_cb = None
        self._rng = random.SystemRandom()

    @property
    def online(self) -> bool:
        return any(link.online for link in self.links)

    # ---- start and stop ----

    async def connect(self, trust_cb) -> None:
        """First connection. trust_cb(fp) -> bool is asked once for each unknown node."""
        if not self.links:
            raise ValueError("no servers configured")
        self._trust_cb = trust_cb
        errors = []
        for link in self.links:
            try:
                await link.open(trust_cb)
            except Exception as exc:
                errors.append(exc)
        if not self.online:
            raise errors[0]
        for link in self.links:      # readers must run before the first mailbox is made
            self._spawn(self._link_supervise(link, link.online))
        await self._setup_intro()
        self._spawn(self._quiet(self.publish_directory(True)))

    def start(self) -> None:
        """Start background work. Call this after connect()."""
        self._spawn(self._maintain())
        if self.cfg["privacy"]["p2p"] == "on":
            self._spawn(self._p2p_listen())

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*list(self._tasks), return_exceptions=True)
        for link in self.links:
            link.go_offline()
        for conn in self.conns.values():
            if conn.direct:
                conn.direct.close()
        if self._p2p_server:
            self._p2p_server.close()
        for item in self.in_files.values():
            if item.get("fh") and not item["fh"].closed:
                item["fh"].close()

    def _spawn(self, coro):
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _level(self, name: str) -> int:
        return self.cfg["levels"][name]["aes_bits"]

    def _pad(self) -> str:
        return self.cfg["privacy"]["padding"]

    # ---- links ----

    def _pick_link(self) -> NodeLink:
        live = [link for link in self.links if link.online]
        if not live:
            raise ConnectionError("no node is online")
        return self._rng.choice(live)

    def _link_by_node(self, node: str):
        return next((link for link in self.links if link.node == node), None)

    async def _link_supervise(self, link, connected):
        """Keeps one node link alive. It reconnects with growing, random delays."""
        retry = self.cfg["reconnect"]
        backoff = retry["min_s"]
        while True:
            if not connected:
                try:
                    await link.open(self._trust_cb)
                except ServerKeyError as exc:
                    self.on_event("fatal", {"reason": "%s: %s" % (link.host, exc)})
                    return
                except Exception as exc:
                    delay = backoff * self._rng.uniform(0.7, 1.3)
                    self.on_event("reconnect_failed", {"node": link.host, "reason": repr(exc),
                                                       "retry_in": round(delay, 1)})
                    await asyncio.sleep(delay)
                    backoff = min(backoff * 2, retry["max_s"])
                    continue
            connected = False
            backoff = retry["min_s"]
            self.on_event("node_up", {"node": link.host})
            if sum(1 for lk in self.links if lk.online) == 1:
                self.on_event("online", {})
            self._arm_resume()
            self._spawn(self._link_ready(link))
            tasks = [asyncio.create_task(c) for c in
                     (self._link_reader(link), self._link_pinger(link), self._link_cover(link))]
            reason = None
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                first = next(iter(done))
                reason = None if first.cancelled() else first.exception()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            link.go_offline()
            self.on_event("node_down", {"node": link.host, "reason": repr(reason) if reason else "closed"})
            if not self.online:
                self.on_event("offline", {"reason": repr(reason) if reason else "closed"})
            await asyncio.sleep(backoff * self._rng.uniform(0.7, 1.3))

    async def _link_ready(self, link):
        """After a node link is up: create the mailboxes of this node again, publish the card."""
        try:
            for box in list(self.boxes.values()):
                if box.node == link.node:
                    await self._ensure_box(link, box)
            await self.publish_directory()
        except Exception as exc:
            self.on_event("warn", {"msg": "node setup failed: %r" % (exc,)})

    async def _link_reader(self, link):
        chan = link.chan
        while True:
            hdr, body = await asyncio.wait_for(chan.recv(), IDLE_TIMEOUT)
            fut = link.pending.get(hdr.get("rid"))
            if fut is not None:
                if not fut.done():
                    fut.set_result((hdr, body))
            elif hdr.get("t") == "msg":
                self._on_box_msg(link, hdr.get("addr"), hdr.get("id"), body, bool(hdr.get("live")))

    async def _link_pinger(self, link):
        while True:
            await asyncio.sleep(self._rng.uniform(10, 20))
            await link.chan.send({"t": "ping"})

    async def _link_cover(self, link):
        """Dummy traffic. To the node it looks like a live post to a mailbox. To a peer it is a real
        cover frame in the mailbox of the peer. Sizes follow the real frames of this link, the rate
        drifts and has bursts, and it slows down while real data flows."""
        model = RateModel()
        while True:
            delay = model.delay(self.cfg["privacy"]["cover"], self._rng, link.chan.busy())
            if delay is None:
                await asyncio.sleep(5)
                continue
            await asyncio.sleep(delay)
            size = link.chan.sizes.draw(self._rng)
            peers = [c for c in self.conns.values() if c.state == "open" and c.direct is None]
            if peers and self._rng.random() < 0.4:
                try:    # padding is applied twice on this path, so the payload stays small
                    await self._send_frame(self._rng.choice(peers), b"cover", os.urandom(min(size, 1500)), live=True)
                except (ConnectionError, OSError, asyncio.TimeoutError):
                    pass
            else:
                head = {"t": "post", "node": link.node, "addr": os.urandom(16).hex(), "live": True}
                await link.chan.send(head, os.urandom(size), cover=True)

    def _arm_resume(self):
        """After a reconnect: send unacked texts again and ask for missing file chunks."""
        for m in self.unacked.values():
            m["last"] = 0
        for item in self.in_files.values():
            item["last"] = 0

    # ---- mailboxes ----

    async def _ensure_box(self, link, box):
        pub = box.priv.public_key().public_bytes_raw().hex()
        hdr, _ = await link.request({"t": "mk", "addr": box.addr, "pub": pub})
        if hdr["t"] == "error" and hdr.get("reason") != "exists":
            raise ConnectionError("mailbox refused: %s" % hdr.get("reason"))
        sig = box.priv.sign(PROTO + b"sub" + link.challenge + bytes.fromhex(box.addr))
        hdr, _ = await link.request({"t": "sub", "addr": box.addr, "sig": sig.hex()})
        if hdr["t"] != "ok":
            raise ConnectionError("mailbox subscribe failed: %s" % hdr.get("reason"))

    async def _new_box(self, owner: str, link=None) -> Box:
        link = link or self._pick_link()
        box = Box(os.urandom(16).hex(), ed25519.Ed25519PrivateKey.generate(), link.node, link.host, link.fp, owner)
        self.boxes[box.addr] = box
        try:
            await self._ensure_box(link, box)
        except BaseException:
            self.boxes.pop(box.addr, None)
            raise
        return box

    def _delete_box(self, box):
        """Remove a mailbox. The node is told in the background."""
        self.boxes.pop(box.addr, None)
        task = self._box_q.pop(box.addr, None)
        if task:
            task[1].cancel()
        link = self._link_by_node(box.node)
        if link and link.online:
            async def remove():
                sig = box.priv.sign(PROTO + b"rm" + link.challenge + bytes.fromhex(box.addr))
                await link.request({"t": "rm", "addr": box.addr, "sig": sig.hex()})
            self._spawn(self._quiet(remove()))

    async def _quiet(self, coro):
        try:
            await coro
        except Exception:
            pass

    async def _setup_intro(self):
        """The intro mailbox is public in the card. Others use it to ask for a connection."""
        d = self.vault.read("intro")
        if d:
            box = Box(d["addr"], ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d["priv"])),
                      d["node"], d["host"], d["fp"], "intro")
            link = self._link_by_node(box.node)
            if link is not None:
                self.boxes[box.addr] = box
                if link.online:
                    await self._ensure_box(link, box)
                self.intro = box
                return
            self.on_event("warn", {"msg": "the node of your intro mailbox is not in the server list. "
                                          "A new intro mailbox and a new card were made."})
        box = await self._new_box("intro")
        self.vault.write("intro", {"addr": box.addr, "priv": box.priv.private_bytes_raw().hex(),
                                   "node": box.node, "host": box.host, "fp": box.fp})
        self.intro = box

    def my_card(self) -> str:
        """The card stays the same until the nickname or the intro mailbox changes, so a copied
        card and a saved card are equal."""
        key = (self.cfg["nickname"], self.intro.addr, self.intro.node, self.intro.host)
        if self._card is None or self._card[0] != key:
            self._card = (key, make_card(self.priv, self.pem, self.cfg["nickname"], self.intro.ref()))
        return self._card[1]

    def _save_cards(self):
        self.vault.write("cards", self.cards)

    def import_card(self, text: str) -> str:
        body, pub = parse_card(text)
        self.cards[body["id"]] = text.strip()
        self._save_cards()
        return body["id"]

    # ---- sending to a mailbox ----

    async def _post(self, ref: dict, blob: bytes, live: bool = False, cover: bool = False):
        links = [lk for lk in self.links if lk.online]
        if not links:
            raise ConnectionError("offline")
        self._rng.shuffle(links)
        # prefer a node that is not the node of the mailbox: split knowledge
        links.sort(key=lambda lk: lk.node == ref["node"])
        last = None
        for link in links:
            hdr = {"t": "post", "node": ref["node"], "addr": ref["addr"], "live": live}
            try:
                if live:
                    await link.chan.send(hdr, blob, cover=cover)
                    return
                answer, _ = await link.request(hdr, blob)
                if answer["t"] == "posted":
                    return
                last = answer.get("reason")
            except (ConnectionError, OSError, asyncio.TimeoutError) as exc:
                last = exc
        if ref.get("host") and ref.get("fp"):
            return await self._post_adhoc(ref, blob, live)
        raise ConnectionError("cannot reach the mailbox: %s" % (last,))

    async def _post_adhoc(self, ref, blob, live):
        """No known route: open one short link to the node of the mailbox, post, close."""
        h, p = ref["host"].rsplit(":", 1)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(h, int(p)), 10)
        try:
            chan, fp = await client_handshake(reader, writer, 256, lambda f: f == ref["fp"], self._pad())
            await asyncio.wait_for(chan.recv(), 10)
            await chan.send({"t": "hi"})
            await chan.send({"t": "post", "node": ref["node"], "addr": ref["addr"], "live": live, "rid": "x"}, blob)
            await asyncio.wait_for(chan.recv(), 10)
        finally:
            writer.close()

    async def _to_peer(self, conn, blob: bytes, live: bool = False, cover: bool = False):
        chan = conn.direct
        if chan is not None:
            try:
                await chan.send({"t": "p"}, blob, cover=cover)
                return
            except Exception:
                self._direct_down(conn, chan)
        if not conn.out_box:
            raise ConnectionError("no mailbox for the peer")
        await self._post(conn.out_box, blob, live, cover)

    async def _send_frame(self, conn, typ: bytes, payload: bytes, live: bool = False):
        """ctl and sealed frames go through the ratchet. Bulk frames use the bulk key."""
        if not (conn.direct or self.online):
            raise ConnectionError("offline")     # do not burn ratchet keys while offline
        plain = pack(typ, payload)
        if typ in (b"ctl", b"sealed"):
            blob = conn.ratchet.encrypt(plain, self._pad())
            self._touch()
        else:
            blob = conn_seal(conn.bulk, plain, self._pad())
        await self._to_peer(conn, blob, live, cover=(typ == b"cover"))

    async def _send_ctl(self, conn, data: dict):
        await self._send_frame(conn, b"ctl", json.dumps(data).encode())

    async def _seal_to(self, pub, kind: bytes, data: dict) -> bytes:
        data = {"mid": os.urandom(8).hex(), **data, "ts": time.time()}
        return await asyncio.to_thread(seal_anon, kind, json.dumps(data).encode(), self.priv, self.pem,
                                       pub, self._level("text"), self._pad())

    async def _send_sealed_conn(self, conn, kind: bytes, data: dict):
        await self._send_frame(conn, b"sealed", await self._seal_to(conn.pub, kind, data))

    def _need_open(self, peer) -> Conn:
        conn = self.conns.get(peer)
        if not conn or conn.state != "open":
            raise ConnectionError("no open connection with %s" % peer)
        return conn

    # ---- receiving ----

    def _on_box_msg(self, link, addr, mid, blob, live=False):
        if addr not in self.boxes:
            if not live:
                self._spawn(self._quiet(link.chan.send({"t": "ack", "addr": addr, "ids": [mid]})))
            return
        entry = self._box_q.get(addr)
        if entry is None:
            queue = asyncio.Queue(maxsize=2000)
            entry = self._box_q[addr] = (queue, self._spawn(self._box_worker(addr, queue)))
        try:
            entry[0].put_nowait((link, mid, blob, live))
        except asyncio.QueueFull:
            pass

    async def _box_worker(self, addr, queue):
        while True:
            link, mid, blob, live = await queue.get()
            box = self.boxes.get(addr)
            try:
                if box is not None:
                    await self._handle_box(box, blob)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.on_event("warn", {"msg": "bad data in a mailbox: %r" % (exc,)})
            if live:
                continue
            try:
                await link.chan.send({"t": "ack", "addr": addr, "ids": [mid]})
            except Exception:
                pass

    async def _handle_box(self, box, blob):
        if box.owner == "intro":
            return await self._on_intro(blob)
        conn = self.conns.get(box.owner)
        if conn:
            await self._handle_peer_blob(conn, blob)

    def _enqueue_peer(self, peer, blob):
        queue = self._peer_q.get(peer)
        if queue is None:
            queue = self._peer_q[peer] = asyncio.Queue(maxsize=2000)
            self._spawn(self._peer_worker(peer, queue))
        try:
            queue.put_nowait(blob)
        except asyncio.QueueFull:
            pass

    async def _peer_worker(self, peer, queue):
        while True:
            blob = await queue.get()
            conn = self.conns.get(peer)
            try:
                if conn:
                    await self._handle_peer_blob(conn, blob)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.on_event("warn", {"msg": "bad data from %s: %r" % (peer, exc)})

    async def _handle_peer_blob(self, conn, blob):
        if conn.key:
            plain, ratcheted = None, False
            try:
                plain = conn_open(conn.bulk, blob)
            except (InvalidTag, ValueError):
                pass
            if plain is None and conn.ratchet is not None:
                try:
                    plain, ratcheted = conn.ratchet.decrypt(blob), True
                    self._touch()
                except (InvalidTag, ValueError):
                    pass
            if plain is None:
                conn.fails += 1
                if conn.fails >= 50 and self.conns.get(conn.peer) is conn:
                    self._drop_conn(conn)
                    self.on_event("conn_closed", {"peer": conn.peer, "reason": "desync"})
                return
            conn.fails = 0
            return await self._on_frame(conn, unpack(plain), ratcheted)
        bucket = self._pre_limit.setdefault(conn.peer, TokenBucket(0.5, 5))
        if not bucket.allow():
            return
        kind, payload, spub = await asyncio.to_thread(unseal_anon, blob, self.priv, self.pub)
        if pub_der(spub) != pub_der(conn.pub):
            return
        data = json.loads(payload)
        if kind not in (b"cacc", b"crej") or self._fresh(conn.peer, data) != "new":
            return
        if kind == b"cacc":
            self._on_cacc(conn, data)
        elif self.conns.get(conn.peer) is conn and conn.state == "out":
            self._drop_conn(conn)
            self.on_event("conn_rejected", {"peer": conn.peer})

    async def _on_frame(self, conn, parts, ratcheted):
        typ = parts[0]
        if (typ in (b"ctl", b"sealed")) != ratcheted:
            return                                # a frame type on the wrong layer is dropped
        if typ == b"cover":
            return
        if typ == b"ctl":
            return await self._on_ctl(conn, json.loads(parts[1]))
        if typ == b"chunk":
            return await self._on_chunk(conn, unpack(parts[1]))
        if typ == b"sframe":
            return self._on_sframe(conn, unpack(parts[1]))
        if typ == b"sealed":
            kind, payload, spub = await asyncio.to_thread(unseal_anon, parts[1], self.priv, self.pub)
            if pub_der(spub) != pub_der(conn.pub):
                return
            return await self._on_sealed(conn, kind, json.loads(payload))

    def _fresh(self, src, data) -> str:
        """Replay guard. Returns new, dup or stale."""
        mid, ts = data.get("mid"), data.get("ts")
        if not isinstance(mid, str) or not isinstance(ts, (int, float)) or abs(time.time() - ts) > 600:
            return "stale"
        if (src, mid) in self._seen:
            return "dup"
        self._seen[(src, mid)] = None
        if len(self._seen) > 20000:
            self._seen.popitem(last=False)
        return "new"

    # ---- cards and the directory ----

    async def publish_directory(self, force: bool = False):
        if not self.cfg["directory"] or not self.intro:
            return
        links = [lk for lk in self.links if lk.online]
        if not links or self._publishing or (not force and self._last_dir and time.monotonic() - self._last_dir < 600):
            return
        self._publishing = True
        try:
            await self._publish(links)
        finally:
            self._publishing = False

    async def _publish(self, links):
        card = self.my_card().encode()
        sig = self.priv.sign(card, PSS, SHA256)
        key, enc = await asyncio.to_thread(dir_keys, self.id)
        nonce = os.urandom(12)
        rec = nonce + AESGCM(enc).encrypt(nonce, pad_plain(pack(card, sig), self._pad()), key)
        work = await asyncio.to_thread(pow_solve, key + rec, DIR_POW_BITS)
        mid = os.urandom(8).hex()
        for link in links:
            await link.chan.send({"t": "dput", "key": key.hex(), "mid": mid, "hops": MAX_HOPS,
                                  "pow": work.hex()}, rec)
        self._last_dir = time.monotonic()

    async def find_card(self, peer_id: str):
        """Find a peer by ID only. Nodes see a slow hash of the ID, never the ID."""
        key, enc = await asyncio.to_thread(dir_keys, peer_id)
        best = None
        links = [lk for lk in self.links if lk.online]
        self._rng.shuffle(links)
        for link in links[:2]:
            try:
                hdr, body = await link.request({"t": "dget", "key": key.hex()}, timeout=10)
            except (ConnectionError, asyncio.TimeoutError):
                continue
            for rec in (unpack(body) if hdr.get("t") == "dres" else []):
                try:
                    plain = unpack(unpad_plain(AESGCM(enc).decrypt(rec[:12], rec[12:], key)))
                    card, pub = parse_card(plain[0].decode())
                    pub.verify(plain[1], plain[0], PSS, SHA256)
                except Exception:
                    continue
                if card["id"] == peer_id and (best is None or card["ts"] > best[0]["ts"]):
                    best = (card, plain[0].decode())
        return best

    async def _resolve_card(self, ref: str):
        ref = ref.strip()
        if ref.startswith("secchat:"):
            self.import_card(ref)
            return parse_card(ref)
        ref = ref.lower()
        if not valid_id(ref):
            raise ValueError("use a contact card or a 32 hex digit ID")
        text = self.cards.get(ref)
        if text is None:
            found = await self.find_card(ref)
            if found is None:
                raise LookupError("nobody published a card for %s. Ask for a contact card." % ref)
            text = found[1]
            self.cards[ref] = text
            self._save_cards()
        return parse_card(text)

    # ---- peer connections ----

    def _touch(self):
        self.state_version += 1

    def _box_dict(self, box) -> dict:
        return {"addr": box.addr, "priv": box.priv.private_bytes_raw().hex(), "node": box.node,
                "host": box.host, "fp": box.fp, "owner": box.owner}

    def export_state(self) -> dict:
        """What must survive a restart: open connections with their keys and ratchets, the texts that
        are not acknowledged yet, and the ids of the messages already seen (against repeats)."""
        now = time.monotonic()
        conns = []
        for c in self.conns.values():
            if c.state != "open" or c.ratchet is None or c.in_box is None:
                continue
            conns.append({"peer": c.peer, "pub": pub_pem(c.pub).decode(), "nick": c.nick, "key": c.key.hex(),
                          "bulk": c.bulk.hex(), "ratchet": c.ratchet.to_dict(), "in_box": self._box_dict(c.in_box),
                          "out_box": c.out_box, "rot_seen": c.rot_seen, "rot_n": c.rot_n})
        unacked = [{"mid": mid, "peer": m["peer"], "text": m["text"], "age": now - m["created"]}
                   for mid, m in self.unacked.items()]
        return {"v": 1, "conns": conns, "unacked": unacked, "seen": [[p, mid] for (p, mid) in list(self._seen)[-3000:]]}

    async def import_state(self, state: dict) -> int:
        """Restore the connections. Returns how many were restored."""
        restored = 0
        for item in state.get("conns", []):
            try:
                pub = load_pub(item["pub"].encode())
                if user_id(pub) != item["peer"] or not valid_ref(item["out_box"]):
                    continue
                conn = Conn(item["peer"], "open", pub, clean_text(item.get("nick", "")))
                conn.key, conn.bulk = bytes.fromhex(item["key"]), bytes.fromhex(item["bulk"])
                conn.ratchet = Ratchet.from_dict(item["ratchet"])
                conn.ratchet.skip_sending(RESTORE_SKIP)
                b = item["in_box"]
                box = Box(b["addr"], ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(b["priv"])),
                          b["node"], b["host"], b["fp"], b["owner"])
                conn.in_box, conn.out_box = box, item["out_box"]
                conn.rot_seen, conn.rot_n = int(item.get("rot_seen", 0)), int(item.get("rot_n", 0))
                self.conns[conn.peer] = conn
                self.boxes[box.addr] = box
                link = self._link_by_node(box.node)
                if link and link.online:
                    await self._ensure_box(link, box)
                self._spawn(self._p2p_offer(conn))
                restored += 1
            except Exception as exc:
                self.on_event("warn", {"msg": "could not restore a connection: %r" % (exc,)})
        now = time.monotonic()
        for u in state.get("unacked", []):
            if u["peer"] in self.conns:
                self.unacked[u["mid"]] = {"peer": u["peer"], "text": u["text"], "created": now - float(u["age"]),
                                          "last": 0, "sent": False, "inflight": False}
        for peer, mid in state.get("seen", []):
            self._seen[(peer, mid)] = None
        return restored

    def _drop_conn(self, conn):
        self._touch()
        self.conns.pop(conn.peer, None)
        for box in [conn.in_box] + [b for b, _ in conn.old_boxes]:
            if box:
                self._delete_box(box)
        if conn.direct:
            conn.direct.close()

    async def request_conn(self, ref: str) -> None:
        """ref is an ID or a contact card. The peer must accept."""
        card, pub = await self._resolve_card(ref)
        peer = card["id"]
        if peer == self.id:
            raise ValueError("cannot connect to yourself")
        old = self.conns.get(peer)
        if old and old.state == "open":
            raise ValueError("already connected")
        if old and old.state == "in":
            return await self.accept_conn(peer)
        eph = x25519.X25519PrivateKey.generate()
        conn = Conn(peer, "out", pub, clean_text(card.get("nick", "")))
        conn.eph, conn.out_box = eph, card["intro"]
        conn.in_box = await self._new_box(peer)
        self.conns[peer] = conn
        try:
            blob = await self._seal_to(pub, b"creq", {
                "nick": self.cfg["nickname"], "eph": eph.public_key().public_bytes_raw().hex(),
                "box": conn.in_box.ref(), "card": self.my_card()})
            work = await asyncio.to_thread(pow_solve, blob, REQ_POW_BITS)
            await self._post(conn.out_box, work + blob)
        except BaseException:
            self._drop_conn(conn)
            raise
        self.on_event("conn_requested", {"peer": peer})

    async def _on_intro(self, blob):
        """Cheap checks first. A request must carry proof of work before any RSA work is done."""
        if len(blob) < 8 or not pow_ok(blob[8:], blob[:8], REQ_POW_BITS) or not self._intro_limit.allow():
            return
        kind, payload, spub = await asyncio.to_thread(unseal_anon, blob[8:], self.priv, self.pub)
        data = json.loads(payload)
        if kind == b"creq" and self._fresh(user_id(spub), data) == "new":
            await self._on_creq(user_id(spub), spub, data)

    async def _on_creq(self, src, spub, data):
        nick = clean_text(data.get("nick", ""))
        peer_eph = bytes.fromhex(data["eph"])
        if len(peer_eph) != 32 or not valid_ref(data.get("box")):
            raise ValueError("bad request")
        try:
            card, cpub = parse_card(data["card"])
            if card["id"] == src:
                self.cards[src] = data["card"]
                self._save_cards()
        except Exception:
            pass
        old = self.conns.get(src)
        adopt = False
        if old and old.state == "out":
            if src > self.id:
                return  # both sides asked: the lower ID is the initiator, so we wait for the accept
            adopt = True
        elif not old and sum(1 for c in self.conns.values() if c.state == "in") >= MAX_PENDING_IN:
            return
        if old:
            self._drop_conn(old)
        conn = Conn(src, "in", spub, nick)
        conn.peer_eph, conn.out_box = peer_eph, data["box"]
        self.conns[src] = conn
        self.on_event("conn_request", {"peer": src, "nick": nick, "again": bool(old and old.state == "open")})
        if adopt or self.auto_accept(src):
            await self.accept_conn(src)

    async def accept_conn(self, peer: str) -> None:
        conn = self.conns.get(peer)
        if not conn or conn.state != "in":
            raise ValueError("no pending request from %s" % peer)
        conn.in_box = await self._new_box(peer)
        eph = x25519.X25519PrivateKey.generate()
        my_eph = eph.public_key().public_bytes_raw()
        shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(conn.peer_eph))
        conn.key = derive_conn_key(shared, self.id, my_eph, peer, conn.peer_eph)
        conn.ratchet = Ratchet(conn.key, eph, conn.peer_eph, initiator=False)
        conn.bulk = derive_bulk_key(conn.key)
        conn.state = "open"
        try:
            blob = await self._seal_to(conn.pub, b"cacc", {"nick": self.cfg["nickname"], "eph": my_eph.hex(),
                                                           "box": conn.in_box.ref(), "card": self.my_card()})
            await self._post(conn.out_box, blob)
        except BaseException:
            conn.state, conn.key, conn.ratchet, conn.bulk = "in", None, None, None
            self._delete_box(conn.in_box)
            conn.in_box = None
            raise
        self._after_open(conn)

    def _on_cacc(self, conn, data):
        if conn.state != "out" or not valid_ref(data.get("box")):
            return
        peer_eph = bytes.fromhex(data["eph"])
        if len(peer_eph) != 32:
            raise ValueError("bad accept")
        shared = conn.eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer_eph))
        my_eph = conn.eph.public_key().public_bytes_raw()
        conn.key = derive_conn_key(shared, self.id, my_eph, conn.peer, peer_eph)
        conn.nick = clean_text(data.get("nick", ""))
        conn.ratchet = Ratchet(conn.key, conn.eph, peer_eph, initiator=True)
        conn.bulk = derive_bulk_key(conn.key)
        conn.out_box, conn.state, conn.eph = data["box"], "open", None
        try:
            card, _ = parse_card(data["card"])
            if card["id"] == conn.peer:
                self.cards[conn.peer] = data["card"]
                self._save_cards()
        except Exception:
            pass
        self._after_open(conn)

    def _after_open(self, conn):
        self._touch()
        conn.rotated = time.monotonic()
        self.on_event("conn_open", {"peer": conn.peer, "nick": conn.nick})
        self._spawn(self._p2p_offer(conn))

    async def reject_conn(self, peer: str) -> None:
        conn = self.conns.get(peer)
        if not conn or conn.state != "in":
            raise ValueError("no pending request from %s" % peer)
        self.conns.pop(peer)
        try:
            await self._post(conn.out_box, await self._seal_to(conn.pub, b"crej", {}))
        except Exception:
            pass
        self.on_event("conn_closed", {"peer": peer, "reason": "rejected"})

    async def close_conn(self, peer: str) -> None:
        conn = self.conns.get(peer)
        if not conn:
            raise ValueError("no connection with %s" % peer)
        if conn.state == "open":
            try:
                await self._send_ctl(conn, {"t": "bye"})
            except Exception:
                pass
        self._drop_conn(conn)
        for mid in [m for m, v in self.unacked.items() if v["peer"] == peer]:
            del self.unacked[mid]
            self.on_event("text_status", {"mid": mid, "peer": peer, "status": "failed"})
        self.on_event("conn_closed", {"peer": peer, "reason": "local"})

    async def rotate_conn(self, peer: str) -> None:
        """Move my inbox for this peer to a new mailbox, maybe on another node."""
        conn = self._need_open(peer)
        new = await self._new_box(peer)
        conn.rot_n += 1
        try:
            await self._send_ctl(conn, {"t": "rot", "box": new.ref(), "n": conn.rot_n})
        except BaseException:
            self._delete_box(new)
            raise
        if conn.in_box:
            conn.old_boxes.append((conn.in_box, time.monotonic() + BOX_GRACE_S))
        conn.in_box, conn.rotated, conn.box_lost = new, time.monotonic(), 0
        self._touch()
        self.on_event("rotated", {"peer": peer})

    # ---- upkeep ----

    async def _maintain(self):
        while True:
            await asyncio.sleep(1)
            now = time.monotonic()
            for peer, conn in list(self.conns.items()):
                if conn.state != "open":
                    limit = OUT_REQUEST_S if conn.state == "out" else IN_REQUEST_S
                    if now - conn.since > limit:
                        self._drop_conn(conn)
                        self.on_event("conn_expired", {"peer": peer, "state": conn.state})
                    continue
                for old in [o for o in conn.old_boxes if o[1] < now]:
                    conn.old_boxes.remove(old)
                    self._delete_box(old[0])
                self._check_box_node(conn, now)
                if self.cfg["privacy"]["p2p"] == "on" and conn.direct is None and now - conn.p2p_try > P2P_RETRY_S:
                    conn.p2p_try = now
                    self._spawn(self._p2p_offer(conn))
            for mid, m in list(self.unacked.items()):
                if now - m["created"] > GIVE_UP_S:
                    del self.unacked[mid]
                    self._touch()
                    self.on_event("text_status", {"mid": mid, "peer": m["peer"], "status": "failed"})
                elif not m["inflight"] and (not m["sent"] or now - m["last"] > RETRY_S):
                    m["inflight"] = True
                    self._spawn(self._transmit(mid))
            for fid, item in list(self.in_files.items()):
                if item["state"] == "receiving" and now - item["last"] > 15:
                    item["last"] = now
                    self._spawn(self._request_missing(fid))
            for fid, peer in list(self.out_declines.items()):
                conn = self.conns.get(peer)
                if conn and conn.state == "open" and (self.online or conn.direct):
                    try:
                        await self._send_sealed_conn(conn, b"fdecl", {"fid": fid})
                        del self.out_declines[fid]
                    except (ConnectionError, OSError, asyncio.TimeoutError):
                        pass
            for src in [s for s, b in self._pre_limit.items() if b.tokens >= b.burst]:
                del self._pre_limit[src]
            if self.online and now - self._last_dir > DIR_EVERY_S:
                self._last_dir = now
                self._spawn(self._quiet(self.publish_directory(True)))

    def _check_box_node(self, conn, now):
        """Rotate when the node of my mailbox is down, or when the mailbox is old."""
        box = conn.in_box
        link = self._link_by_node(box.node) if box else None
        if box and (link is None or not link.online):
            conn.box_lost = conn.box_lost or now
            if now - conn.box_lost > BOX_LOSS_S and self.online:
                conn.box_lost = now
                self._spawn(self._quiet(self.rotate_conn(conn.peer)))
        else:
            conn.box_lost = 0
            if now - conn.rotated > self.cfg["privacy"]["rotate_h"] * 3600:
                conn.rotated = now
                self._spawn(self._quiet(self.rotate_conn(conn.peer)))

    # ---- text with acks and retries ----

    def send_text(self, peer: str, text: str) -> str:
        """Queues a text. It is sent now if a path is up, and again until acked."""
        peer = peer.strip().lower()
        self._need_open(peer)
        if len(self.unacked) >= MAX_UNACKED:
            raise RuntimeError("too many unsent messages")
        mid = os.urandom(8).hex()
        self.unacked[mid] = {"peer": peer, "text": text, "created": time.monotonic(),
                             "last": 0, "sent": False, "inflight": False}
        self._touch()
        return mid

    async def _transmit(self, mid):
        m = self.unacked.get(mid)
        if not m:
            return
        try:
            conn = self._need_open(m["peer"])
            if not (self.online or conn.direct):
                return
            m["last"] = time.monotonic()
            await self._send_sealed_conn(conn, b"text", {"text": m["text"], "mid": mid})
            if not m["sent"]:
                m["sent"] = True
                self.on_event("text_status", {"mid": mid, "peer": m["peer"], "status": "sent"})
        except (ConnectionError, LookupError, asyncio.TimeoutError):
            pass
        except Exception as exc:
            self.on_event("warn", {"msg": "send failed: %r" % (exc,)})
        finally:
            m["inflight"] = False

    async def _on_sealed(self, conn, kind, data):
        state = self._fresh(conn.peer, data)
        if kind == b"text":
            if state == "stale":
                return
            await self._send_ctl(conn, {"t": "ack", "mid": data["mid"]})
            if state == "new":
                self.on_event("text", {"peer": conn.peer, "text": str(data["text"]), "mid": data["mid"]})
        elif state != "new":
            return
        elif kind == b"foffer":
            self._on_offer(conn.peer, data)
        elif kind == b"fdecl":
            self._on_declined(conn.peer, data)
        elif kind == b"sstart":
            self._on_sstart(conn.peer, data)
        elif kind == b"send":
            item = self.in_streams.pop(data.get("sid"), None)
            if item and item["from"] == conn.peer:
                self.on_event("stream_end", {"peer": conn.peer, "sid": data["sid"]})

    async def _on_ctl(self, conn, data):
        src, kind = conn.peer, data.get("t")
        if kind == "ack":
            m = self.unacked.get(data.get("mid"))
            if m and m["peer"] == src:
                del self.unacked[data["mid"]]
                self._touch()
                self.on_event("text_status", {"mid": data["mid"], "peer": src, "status": "delivered"})
        elif kind == "bye":
            if self.conns.get(src) is conn:
                self._drop_conn(conn)
                self.on_event("conn_closed", {"peer": src, "reason": "remote"})
        elif kind == "rot":
            if isinstance(data.get("n"), int) and data["n"] > conn.rot_seen and valid_ref(data.get("box")):
                conn.rot_seen, conn.out_box = data["n"], data["box"]
                self._touch()
        elif kind == "p2p":
            cands = [c for c in data.get("c", [])[:6] if isinstance(c, str) and self._cand_ok(c)]
            now = time.monotonic()
            if (self.cfg["privacy"]["p2p"] == "on" and conn.direct is None and cands
                    and now - conn.p2p_in > 20):
                conn.p2p_in = now
                self._spawn(self._p2p_try(conn, cands))
        elif kind == "facc":
            self._on_facc(conn, data)
        elif kind == "callend":
            if isinstance(data.get("cid"), str):
                self.on_event("call_end", {"peer": src, "cid": data["cid"], "code": str(data.get("code", ""))[:16]})
        elif kind == "fabort":
            item = self.in_files.get(data.get("fid"))
            if item and item["from"] == src:
                self._fail_in_file(data["fid"], "the sender stopped the transfer")
        elif kind == "fdone":
            item = self.out_files.get(data.get("fid"))
            if item and item["to"] == src:
                self.on_event("file_delivered", {"peer": src, "fid": data["fid"]})

    # ---- direct peer-to-peer links ----

    async def _p2p_listen(self):
        try:
            server = await asyncio.start_server(self._p2p_accept, "0.0.0.0", self.cfg["p2p"]["port"])
        except OSError as exc:
            self.on_event("warn", {"msg": "p2p listener failed: %r" % (exc,)})
            return
        self._p2p_server = server
        self.p2p_port = server.sockets[0].getsockname()[1]

    def _cand_ok(self, cand: str) -> bool:
        """A peer sends the addresses to dial. Accept only addresses that are safe to try:
        no loopback, no link-local, no reserved range, no low ports.
        A private address is allowed only when it is in the same /24 as one of my own addresses."""
        try:
            host, port = cand.rsplit(":", 1)
            ip, port = ipaddress.ip_address(host), int(port)
        except ValueError:
            return False
        if ip.version != 4 or not 1024 <= port <= 65535:
            return False
        if ip.is_loopback:
            return bool(self.cfg["p2p"]["loopback"])
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
            return False
        if ip.is_private:
            net = ipaddress.ip_network("%s/24" % ip, strict=False)
            return any(ipaddress.ip_address(mine) in net for mine in local_ips())
        return ip.is_global

    def _candidates(self) -> list:
        if not self.p2p_port:
            return []
        ips = list(local_ips())
        for link in self.links:
            if link.online and link.you and link.you.count(":") == 1:
                ips.append(link.you.split(":")[0])
        if self.cfg["p2p"]["loopback"]:
            ips.append("127.0.0.1")
        return ["%s:%d" % (ip, self.p2p_port) for ip in dict.fromkeys(ips)][:6]

    async def _p2p_offer(self, conn):
        conn.p2p_try = time.monotonic()
        cands = self._candidates()
        if cands and conn.state == "open" and conn.direct is None and self.cfg["privacy"]["p2p"] == "on":
            try:
                await self._send_ctl(conn, {"t": "p2p", "c": cands})
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass

    async def _p2p_try(self, conn, cands):
        cands = [c for c in cands if self._dial_limit.allow()]
        results = await asyncio.gather(*(self._p2p_dial(conn, c) for c in cands), return_exceptions=True)
        for chan in results:
            if isinstance(chan, SecureChannel):
                self._adopt_direct(conn, chan)

    async def _p2p_dial(self, conn, cand):
        host, port = cand.rsplit(":", 1)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 5)
        try:
            rand_d = os.urandom(32)
            await hs_write(writer, rand_d + mac16(conn.key, b"p2p-id", rand_d))
            data = await asyncio.wait_for(hs_read(reader), 5)
            rand_a, tag = data[:32], data[32:48]
            if len(data) != 48 or not hmac.compare_digest(tag, mac16(conn.key, b"p2p-ack", rand_d, rand_a)):
                raise ConnectionError("bad peer proof")
            c2s, s2c, c2s_lk, s2c_lk = p2p_keys(conn.key, rand_d, rand_a)
            chan = SecureChannel(reader, writer, c2s, s2c, c2s_lk, s2c_lk, self._pad())
            chan.dialer = self.id
            return chan
        except BaseException:
            writer.close()
            raise

    async def _p2p_accept(self, reader, writer):
        try:
            if not self._accept_limit.allow():
                raise ConnectionError("rate")
            data = await asyncio.wait_for(hs_read(reader), 5)
            if len(data) != 48:
                raise ConnectionError("bad hello")
            rand_d, tag = data[:32], data[32:]
            conn = next((c for c in self.conns.values() if c.state == "open" and c.key
                         and hmac.compare_digest(mac16(c.key, b"p2p-id", rand_d), tag)), None)
            if conn is None:
                raise ConnectionError("unknown peer")
            rand_a = os.urandom(32)
            await hs_write(writer, rand_a + mac16(conn.key, b"p2p-ack", rand_d, rand_a))
            c2s, s2c, c2s_lk, s2c_lk = p2p_keys(conn.key, rand_d, rand_a)
            chan = SecureChannel(reader, writer, s2c, c2s, s2c_lk, c2s_lk, self._pad())
            chan.dialer = conn.peer
            self._adopt_direct(conn, chan)
        except Exception:
            writer.close()

    def _adopt_direct(self, conn, chan):
        """Both sides prefer the link that the peer with the lower ID dialed, so they agree."""
        pref = min(self.id, conn.peer)
        old = conn.direct
        if old is not None and (old.dialer == pref or chan.dialer != pref):
            self._spawn(self._close_later(chan, 5))
            return
        conn.direct = chan
        if old is not None:
            self._spawn(self._close_later(old, 5))
        self._spawn(self._direct_reader(conn, chan))
        self.on_event("p2p_up", {"peer": conn.peer})

    async def _close_later(self, chan, delay):
        await asyncio.sleep(delay)
        chan.close()

    async def _direct_reader(self, conn, chan):
        async def pinger():
            while True:
                await asyncio.sleep(self._rng.uniform(10, 20))
                await chan.send({"t": "ping"})

        async def cover():
            model = RateModel()
            while True:
                delay = model.delay(self.cfg["privacy"]["cover"], self._rng, chan.busy())
                if delay is None:
                    await asyncio.sleep(5)
                    continue
                await asyncio.sleep(delay)
                blob = conn_seal(conn.bulk, pack(b"cover", os.urandom(min(1500, max(16, chan.sizes.draw(self._rng) - 60)))), self._pad())
                await chan.send({"t": "p"}, blob, cover=True)

        ping = asyncio.create_task(pinger())
        dummy = asyncio.create_task(cover())
        try:
            while True:
                hdr, body = await asyncio.wait_for(chan.recv(), IDLE_TIMEOUT)
                if hdr.get("t") == "p":
                    self._enqueue_peer(conn.peer, body)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            ping.cancel()
            dummy.cancel()
            self._direct_down(conn, chan)

    def _direct_down(self, conn, chan):
        chan.close()
        if conn.direct is chan:
            conn.direct = None
            conn.p2p_try = time.monotonic()
            self.on_event("p2p_down", {"peer": conn.peer})

    # ---- files: resumable ----

    async def send_file(self, to: str, path: str) -> str:
        to = to.strip().lower()
        conn = self._need_open(to)
        p = Path(path).expanduser()
        level = self.cfg["levels"]["file"]
        chunk = level["chunk_kb"] * 1024
        loop = asyncio.get_running_loop()

        def progress(done, total):
            loop.call_soon_threadsafe(self.on_event, "file_prepare", {"peer": to, "name": p.name, "bytes": done, "size": total})

        self.on_event("file_prepare", {"peer": to, "name": p.name, "bytes": 0, "size": p.stat().st_size})
        hashes, size = await asyncio.to_thread(_hash_chunks, p, chunk, progress)
        root = hashlib.sha256(b"".join(hashes)).hexdigest()
        fid = os.urandom(8).hex()
        key = os.urandom(level["aes_bits"] // 8)
        n = len(hashes)
        self.out_files[fid] = {"to": to, "path": p, "key": key, "chunk": chunk, "hashes": hashes,
                               "n": n, "size": size, "running": False, "failed": False, "sent": set()}
        await self._send_sealed_conn(conn, b"foffer", {"fid": fid, "name": p.name, "size": size, "chunk": chunk,
                                                       "n": n, "key": key.hex(), "root": root})
        return fid

    def _on_offer(self, src, d):
        fid, size, chunk, n = d.get("fid"), d.get("size"), d.get("chunk"), d.get("n")
        key = bytes.fromhex(d.get("key", ""))
        root = d.get("root")
        ok = (valid_tag(fid) and all(isinstance(v, int) for v in (size, chunk, n))
              and size >= 0 and 0 < chunk <= 1024 * 1024 and n == max(1, -(-size // chunk))
              and len(key) * 8 in AES_BITS and isinstance(root, str) and re.fullmatch(r"[0-9a-f]{64}", root))
        if not ok:
            raise ValueError("bad file offer")
        self.in_files[fid] = {"from": src, "name": safe_name(d.get("name")), "size": size,
                              "chunk": chunk, "n": n, "key": key, "state": "offered", "root": root,
                              "got": set(), "hashes": {}, "fh": None, "last": 0}
        self.on_event("file_offer", {"peer": src, "fid": fid,
                                     "name": self.in_files[fid]["name"], "size": size})

    def _on_declined(self, src, d):
        """The receiver refused an offer. The sender stops waiting and forgets the file."""
        fid = d.get("fid")
        item = self.out_files.get(fid)
        if not item or item["to"] != src or item["running"]:
            return
        del self.out_files[fid]
        self.on_event("file_declined", {"peer": src, "fid": fid, "name": item["path"].name})

    async def decline(self, ident: str) -> None:
        """Decline a file offer before it is accepted. The offer disappears here and on the sender.
        If the peer is offline, the decline is sent when a path comes back."""
        item = self.in_files.get(ident)
        if not item or item["state"] != "offered":
            raise KeyError("no such file offer")
        peer = item["from"]
        del self.in_files[ident]
        try:
            await self._send_sealed_conn(self._need_open(peer), b"fdecl", {"fid": ident})
        except (ConnectionError, LookupError, OSError, asyncio.TimeoutError):
            self.out_declines[ident] = peer

    async def accept(self, ident: str, dest: str = None) -> None:
        """Accept a file (fid) or a stream (sid). dest is the output path of a file."""
        if ident in self.in_files:
            item = self.in_files[ident]
            if item["state"] != "offered":
                return
            if dest:
                final = Path(dest).expanduser()
                final.parent.mkdir(parents=True, exist_ok=True)
            else:
                self.downloads.mkdir(parents=True, exist_ok=True)
                final = unique_download(self.downloads, item["name"])
            item["final"] = final
            item["part"] = final.with_name(final.name + ".part")
            item["fh"] = open(item["part"], "wb+")
            item["state"], item["last"] = "receiving", time.monotonic()
            await self._send_ctl(self._need_open(item["from"]), {"t": "facc", "fid": ident, "missing": None})
        elif ident in self.in_streams:
            self.in_streams[ident]["accepted"] = True
        else:
            raise KeyError("unknown id")

    async def _request_missing(self, fid):
        item = self.in_files.get(fid)
        if not item or item["state"] != "receiving":
            return
        missing = [i for i in range(item["n"]) if i not in item["got"]][:20000]
        try:
            await self._send_ctl(self._need_open(item["from"]),
                                 {"t": "facc", "fid": fid, "missing": _ranges(missing)[:200]})
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass

    def _on_facc(self, conn, d):
        item = self.out_files.get(d.get("fid"))
        if not item or item["to"] != conn.peer or item["running"] or item["failed"]:
            return
        missing = d.get("missing")
        if missing is None:
            missing = [[0, item["n"]]]
        item["running"] = True
        self._spawn(self._push(d["fid"], [(int(a), int(b)) for a, b in missing]))

    async def _push(self, fid, ranges):
        item = self.out_files[fid]
        ident = bytes.fromhex(fid)
        extra = item["n"].to_bytes(8, "big")
        last_emit = 0.0
        try:
            conn = self._need_open(item["to"])
            with open(item["path"], "rb") as fh:
                for start, end in ranges:
                    for i in range(max(0, start), min(end, item["n"])):
                        fh.seek(i * item["chunk"])
                        data = fh.read(item["chunk"])
                        if hashlib.sha256(data).digest() != item["hashes"][i]:
                            raise FileChanged("the file changed during the transfer")
                        ct = seal_chunk(item["key"], ident, i, data, extra)
                        await self._send_frame(conn, b"chunk", pack(ident, i.to_bytes(8, "big"), ct), live=True)
                        item["sent"].add(i)
                        now = time.monotonic()
                        if now - last_emit >= 0.25 or len(item["sent"]) == item["n"]:
                            last_emit = now
                            self.on_event("file_progress", {
                                "fid": fid, "peer": item["to"], "name": item["path"].name, "dir": "out",
                                "done": len(item["sent"]), "total": item["n"], "size": item["size"],
                                "bytes": min(item["size"], len(item["sent"]) * item["chunk"])})
            self.on_event("file_sent", {"fid": fid, "peer": item["to"]})
        except FileChanged as exc:
            item["failed"] = True     # a key and a nonce must never meet two different plaintexts
            self.on_event("file_failed", {"fid": fid, "peer": item["to"], "reason": str(exc)})
            try:
                await self._send_ctl(self._need_open(item["to"]), {"t": "fabort", "fid": fid})
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass
        except Exception as exc:
            self.on_event("file_paused", {"fid": fid, "peer": item["to"], "reason": repr(exc)})
        finally:
            item["running"] = False

    async def _on_chunk(self, conn, parts):
        if len(parts) != 3:
            raise ValueError("bad chunk")
        ident, idx_raw, ct = parts
        src = conn.peer
        item = self.in_files.get(ident.hex())
        if not item or item["from"] != src or item["state"] != "receiving":
            return
        idx = int.from_bytes(idx_raw, "big")
        if idx >= item["n"] or idx in item["got"]:
            return
        data = open_chunk(item["key"], ident, idx, ct, item["n"].to_bytes(8, "big"))
        want = item["chunk"] if idx < item["n"] - 1 else item["size"] - item["chunk"] * (item["n"] - 1)
        if len(data) != want:
            raise ValueError("bad chunk size")
        item["fh"].seek(idx * item["chunk"])
        item["fh"].write(data)
        item["hashes"][idx] = hashlib.sha256(data).digest()
        item["got"].add(idx)
        item["last"] = time.monotonic()
        now = time.monotonic()
        if now - item.get("emit", 0.0) >= 0.25 or len(item["got"]) == item["n"]:
            item["emit"] = now
            self.on_event("file_progress", {
                "fid": ident.hex(), "peer": src, "name": item["name"], "dir": "in", "done": len(item["got"]),
                "total": item["n"], "size": item["size"],
                "bytes": min(item["size"], len(item["got"]) * item["chunk"])})
        if len(item["got"]) == item["n"]:
            item["fh"].close()
            root = hashlib.sha256(b"".join(item["hashes"][i] for i in range(item["n"]))).hexdigest()
            if root != item["root"]:
                self._fail_in_file(ident.hex(), "file hash mismatch")
                return
            os.replace(item["part"], item["final"])
            item["state"] = "done"
            self.on_event("file_done", {"fid": ident.hex(), "peer": src, "path": str(item["final"])})
            try:
                await self._send_ctl(conn, {"t": "fdone", "fid": ident.hex()})
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass

    def _fail_in_file(self, fid: str, reason: str):
        item = self.in_files.get(fid)
        if not item or item["state"] in ("failed", "done"):
            return
        if item.get("fh") and not item["fh"].closed:
            item["fh"].close()
        if item.get("part"):
            item["part"].unlink(missing_ok=True)
        item["state"] = "failed"
        self.on_event("file_failed", {"fid": fid, "peer": item["from"], "reason": reason})

    # ---- streams: live, no retries, no mailbox queue ----

    async def start_stream(self, to: str, meta: dict = None) -> Stream:
        """meta is a small dict for the receiver, for example {"call": true}."""
        to = to.strip().lower()
        conn = self._need_open(to)
        ident = os.urandom(8)
        key = os.urandom(self._level("stream") // 8)
        await self._send_sealed_conn(conn, b"sstart", {"sid": ident.hex(), "key": key.hex(), "meta": meta or {}})
        return Stream(self, to, ident, key)

    def set_sink(self, sid: str, sink) -> None:
        """Deliver the frames of an incoming stream to sink(seq, data) instead of events."""
        self.in_streams[sid]["sink"] = sink

    async def end_call(self, peer: str, cid: str, code: str = "") -> None:
        await self._send_ctl(self._need_open(peer), {"t": "callend", "cid": cid, "code": code})

    def _on_sstart(self, src, d):
        key = bytes.fromhex(d.get("key", ""))
        if not valid_tag(d.get("sid")) or len(key) * 8 not in AES_BITS:
            raise ValueError("bad stream start")
        meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
        if len(json.dumps(meta)) > 300:
            meta = {}
        auto = bool(self.cfg.get("auto_accept_streams")) and not meta.get("call")   # a call always rings
        self.in_streams[d["sid"]] = {"from": src, "key": key, "accepted": auto, "meta": meta}
        self.on_event("stream_offer", {"peer": src, "sid": d["sid"], "meta": meta})

    def _on_sframe(self, conn, parts):
        if len(parts) != 3:
            raise ValueError("bad frame")
        ident, seq_raw, ct = parts
        item = self.in_streams.get(ident.hex())
        if not item or item["from"] != conn.peer or not item["accepted"]:
            return
        seq = int.from_bytes(seq_raw, "big")
        data = open_chunk(item["key"], ident, seq, ct)
        sink = item.get("sink")
        if sink:
            sink(seq, data)
        else:
            self.on_event("stream_frame", {"peer": conn.peer, "sid": ident.hex(), "seq": seq, "data": data})
