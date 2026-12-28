"""Relay node. Nodes form a mesh and route opaque mailbox tokens.

A node never learns user IDs or public keys, and it cannot see who talks to whom:
- clients are anonymous, they only prove they own a mailbox
- a mailbox is a random token, one per contact, and it rotates
- the sender is inside the encrypted blob (sealed sender)
- a sender can post through a node that does not host the mailbox
Everything a node keeps lives in memory and has a TTL."""
import argparse
import asyncio
import collections
import ipaddress
import logging
import os
import random
import time
import urllib.request
from collections import OrderedDict
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from common import (COVER_LEVELS, DIR_POW_BITS, PAD_LEVELS, RateModel, local_ips, pow_ok, PROTO, PSS, RSA_BITS, SHA256, TokenBucket, client_handshake,
                    fingerprint, load_pub, node_id, pack, pub_pem, server_handshake, unpack)

log = logging.getLogger("node")
IDLE_TIMEOUT = 60
MAX_HOPS = 6
BOX_MAX_MSGS = 1000
BOX_MAX_BYTES = 16 * 2 ** 20
MSG_TTL = 7 * 86400
BOX_IDLE_TTL = 30 * 86400
DIR_TTL = 24 * 3600
DIR_MAX_PER_KEY = 8
DIR_MAX_REC = 8192
DIR_MAX_KEYS = 20000
MAX_BOXES = 200000
MAX_BOXES_PER_IP = 500
MAX_CONNS_PER_IP = 100
ANN_EVERY = 30
ROUTE_TTL = 120


def _kb(n: int) -> str:
    return "%.1f KB" % (n / 1024) if n < 1024 * 1024 else "%.1f MB" % (n / 1024 / 1024)


def _hex(value, size):
    if not isinstance(value, str) or len(value) != size * 2:
        raise ValueError("bad field")
    return bytes.fromhex(value)


class Box:
    __slots__ = ("owner", "queue", "bytes", "subs", "last", "ip")

    def __init__(self, owner, ip=""):
        self.owner, self.ip = owner, ip
        self.queue = OrderedDict()   # message id -> (time, blob)
        self.bytes = 0
        self.subs = set()
        self.last = time.time()


class Session:
    """One connection: an anonymous client or a node link."""

    def __init__(self, chan):
        self.chan = chan
        self.kind = None
        self.challenge = os.urandom(32)
        self.boxes = set()
        self.ip = ""
        self.node = None
        self.pending = {}
        self.tasks = []


class Node:
    def __init__(self, priv, pad="high", cover="medium", advertise="", peers=()):
        # cover is a level: off, low, medium or high. True and False are accepted too.
        if isinstance(cover, bool):
            cover = "medium" if cover else "off"
        self.priv, self.pad, self.cover, self.advertise = priv, pad, cover, advertise
        self.stats = collections.Counter()
        self.pem = pub_pem(priv.public_key())
        self.id = node_id(priv.public_key())
        self.peers = list(peers)                       # (host:port, fingerprint)
        self.allowed = {fp for _, fp in self.peers}
        self.boxes = {}
        self.dir = {}                                  # key hex -> list of (time, record)
        self.links = {}                                # node id -> Session
        self.routes = {}                               # node id -> (session, hops, seq, time)
        self.seq = 0
        self.seen = OrderedDict()
        self.ip_conns = {}      # open connections per IP
        self.ip_hs = {}         # new connections per IP over time
        self.ip_boxes = {}      # mailboxes per IP
        self._bg = set()

    def spawn(self, coro):
        task = asyncio.create_task(coro)
        self._bg.add(task)
        task.add_done_callback(self._bg.discard)
        return task

    # ---- connections ----

    async def handle(self, reader, writer):
        sess = None
        peer = writer.get_extra_info("peername") or ("?", 0)
        ip = str(peer[0])
        if not self.ip_hs.setdefault(ip, TokenBucket(1, 30)).allow() or self.ip_conns.get(ip, 0) >= MAX_CONNS_PER_IP:
            self.stats["refused_by_limit"] += 1
            log.warning("refused a connection from %s: too many connections or too many new ones", ip)
            writer.close()          # too many new connections from one address
            return
        self.ip_conns[ip] = self.ip_conns.get(ip, 0) + 1
        self.stats["connections"] += 1
        started, reason = time.monotonic(), "closed by the peer"
        log.debug("connection from %s:%s", ip, peer[1])
        try:
            chan = await asyncio.wait_for(server_handshake(reader, writer, self.priv, self.pad), 10)
            sess = Session(chan)
            sess.ip = ip
            await chan.send({"t": "hello", "challenge": sess.challenge.hex(), "node": self.id,
                             "you": "%s:%s" % (peer[0], peer[1])})
            hdr, _ = await asyncio.wait_for(chan.recv(), 10)
            if hdr.get("t") == "hi":
                sess.kind = "client"
                log.info("client connected from %s (clients now: %d)", ip, sum(1 for _ in self._clients()) + 1)
                await self.client_loop(sess)
            elif hdr.get("t") == "node":
                await self.accept_node(sess, hdr)
            else:
                raise ValueError("bad first message")
        except Exception as exc:
            reason = repr(exc)
            if sess is None:
                self.stats["handshake_failed"] += 1
                log.warning("handshake from %s failed: %s", ip, reason)
        finally:
            self.ip_conns[ip] = self.ip_conns.get(ip, 1) - 1
            if sess is not None and sess.kind:
                log.info("%s from %s closed after %.0f s: in %d frames / %s, out %d frames / %s. Reason: %s",
                         sess.kind, ip, time.monotonic() - started, sess.chan.frames_recv, _kb(sess.chan.bytes_recv),
                         sess.chan.frames_sent, _kb(sess.chan.bytes_sent), reason)
            else:
                log.debug("connection from %s closed after %.1f s: %s", ip, time.monotonic() - started, reason)
            self.drop(sess)
            writer.close()

    def _clients(self):
        seen = set()
        for box in self.boxes.values():
            for sess in box.subs:
                if id(sess) not in seen and sess.kind == "client":
                    seen.add(id(sess))
                    yield sess

    def forget_box(self, addr):
        box = self.boxes.pop(addr, None)
        if box and box.ip:
            self.ip_boxes[box.ip] = max(0, self.ip_boxes.get(box.ip, 1) - 1)
        return box

    def drop(self, sess):
        if not sess:
            return
        for task in sess.tasks:
            task.cancel()
        for addr in sess.boxes:
            box = self.boxes.get(addr)
            if box:
                box.subs.discard(sess)
        if sess.node and self.links.get(sess.node) is sess:
            del self.links[sess.node]
            for nid in [n for n, r in self.routes.items() if r[0] is sess]:
                del self.routes[nid]
            log.info("node link down %s", sess.node)
        for fut in sess.pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("link closed"))

    async def cover_loop(self, sess):
        """Dummy frames that look like the real ones: a pushed message to a client, a forwarded
        post to a node. Sizes follow the real frames of this link. The rate drifts and has bursts."""
        rng, model = random.SystemRandom(), RateModel()
        try:
            while True:
                delay = model.delay(self.cover, rng, sess.chan.busy())
                if delay is None:
                    return
                await asyncio.sleep(delay)
                body = os.urandom(sess.chan.sizes.draw(rng))
                if sess.kind == "node":
                    head = {"t": "fwd", "node": os.urandom(8).hex(), "addr": os.urandom(16).hex(), "live": True, "hops": 1}
                else:
                    head = {"t": "msg", "addr": os.urandom(16).hex(), "id": os.urandom(8).hex()}
                    if rng.random() < 0.5:        # like real traffic: some pushes are stored and acknowledged, some are live
                        head["live"] = True
                await sess.chan.send(head, body, cover=True)
                self.stats["cover_sent"] += 1
        except Exception:
            pass

    # ---- clients ----

    async def client_loop(self, sess):
        if self.cover:
            sess.tasks.append(asyncio.create_task(self.cover_loop(sess)))
        posts, misc, dputs = TokenBucket(200, 400), TokenBucket(20, 60), TokenBucket(0.05, 3)
        while True:
            hdr, body = await asyncio.wait_for(sess.chan.recv(), IDLE_TIMEOUT)
            kind, rid = hdr.get("t"), hdr.get("rid")
            if kind == "post":
                if not posts.allow():
                    await self.reply(sess, rid, "error", reason="rate")
                    continue
                await self.on_post(sess, hdr, body)
            elif kind in ("cover", "ack"):
                if kind == "ack":
                    self.on_ack(sess, hdr)
            elif kind == "ping":
                await sess.chan.send({"t": "pong"})
            elif not misc.allow():
                await self.reply(sess, rid, "error", reason="rate")
            elif kind == "mk":
                await self.on_mk(sess, hdr)
            elif kind == "sub":
                await self.on_sub(sess, hdr)
            elif kind == "rm":
                await self.on_rm(sess, hdr)
            elif kind == "dput":
                if dputs.allow():
                    self.on_dput(hdr, body, None)
            elif kind == "dget":
                await self.on_dget(sess, hdr)
            else:
                raise ValueError("unknown message")

    async def reply(self, sess, rid, kind, body=b"", **extra):
        if rid is not None:
            await sess.chan.send({"t": kind, "rid": rid, **extra}, body)

    async def on_mk(self, sess, hdr):
        rid = hdr.get("rid")
        try:
            addr, owner = _hex(hdr.get("addr"), 16).hex(), _hex(hdr.get("pub"), 32)
            ed25519.Ed25519PublicKey.from_public_bytes(owner)
        except ValueError:
            return await self.reply(sess, rid, "error", reason="bad")
        if addr in self.boxes:
            return await self.reply(sess, rid, "error", reason="exists")
        if len(self.boxes) >= MAX_BOXES or self.ip_boxes.get(sess.ip, 0) >= MAX_BOXES_PER_IP:
            return await self.reply(sess, rid, "error", reason="full")
        self.boxes[addr] = Box(owner, sess.ip)
        self.ip_boxes[sess.ip] = self.ip_boxes.get(sess.ip, 0) + 1
        self.stats["boxes_created"] += 1
        await self.reply(sess, rid, "ok")

    def _owner_ok(self, sess, hdr, label):
        box = self.boxes.get(hdr.get("addr"))
        if not box:
            return None
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(box.owner).verify(
                bytes.fromhex(hdr.get("sig", "")),
                PROTO + label + sess.challenge + bytes.fromhex(hdr["addr"]))
        except (InvalidSignature, ValueError):
            return None
        return box

    async def on_sub(self, sess, hdr):
        rid = hdr.get("rid")
        box = self._owner_ok(sess, hdr, b"sub")
        if box is None:
            return await self.reply(sess, rid, "error", reason="denied")
        box.subs.add(sess)
        sess.boxes.add(hdr["addr"])
        box.last = time.time()
        await self.reply(sess, rid, "ok")
        for mid, (_, blob) in list(box.queue.items()):
            self.spawn(self.push(sess, hdr["addr"], mid, blob))

    async def on_rm(self, sess, hdr):
        box = self._owner_ok(sess, hdr, b"rm")
        if box is None:
            return await self.reply(sess, hdr.get("rid"), "error", reason="denied")
        for other in box.subs:
            other.boxes.discard(hdr["addr"])
        self.forget_box(hdr["addr"])
        await self.reply(sess, hdr.get("rid"), "ok")

    def on_ack(self, sess, hdr):
        addr = hdr.get("addr")
        box = self.boxes.get(addr)
        if box and sess in box.subs:
            for mid in hdr.get("ids", [])[:100]:
                item = box.queue.pop(mid, None)
                if item:
                    box.bytes -= len(item[1])

    async def push(self, sess, addr, mid, blob, live=False):
        """A live push is not stored, so the client does not acknowledge it."""
        try:
            head = {"t": "msg", "addr": addr, "id": mid}
            if live:
                head["live"] = True
            await sess.chan.send(head, blob)
        except Exception:
            pass

    def deliver(self, addr, blob, live):
        """Put a blob into a local mailbox. A missing mailbox drops it without any answer."""
        box = self.boxes.get(addr)
        if box is None:
            self.stats["posts_to_nothing"] += 1       # a dummy frame, or a mailbox that is gone
            return
        self.stats["delivered_live" if live else "delivered_stored"] += 1
        box.last = time.time()
        mid = os.urandom(8).hex()
        if live:
            for sess in list(box.subs):
                self.spawn(self.push(sess, addr, mid, blob, True))
            return
        box.queue[mid] = (time.time(), blob)
        box.bytes += len(blob)
        while len(box.queue) > BOX_MAX_MSGS or box.bytes > BOX_MAX_BYTES:
            _, old = box.queue.popitem(last=False)
            box.bytes -= len(old[1])
        for sess in list(box.subs):
            self.spawn(self.push(sess, addr, mid, blob))

    async def on_post(self, sess, hdr, body):
        rid = hdr.get("rid")
        try:
            dest, addr = _hex(hdr.get("node"), 8).hex(), _hex(hdr.get("addr"), 16).hex()
        except ValueError:
            return await self.reply(sess, rid, "error", reason="bad")
        live = bool(hdr.get("live"))
        self.stats["posts"] += 1
        if dest == self.id:
            self.deliver(addr, body, live)
        else:
            self.stats["forwarded"] += 1
            route = self.routes.get(dest)
            if route is None:
                return await self.reply(sess, rid, "error", reason="noroute")
            try:
                await route[0].chan.send({"t": "fwd", "node": dest, "addr": addr, "live": live,
                                          "hops": MAX_HOPS}, body)
            except Exception:
                return await self.reply(sess, rid, "error", reason="noroute")
        await self.reply(sess, rid, "posted")

    # ---- directory (blinded: a key is a slow hash of an ID, a record is encrypted) ----

    def on_dput(self, hdr, body, origin):
        mid = hdr.get("mid")
        if not isinstance(mid, str) or mid in self.seen or len(body) > DIR_MAX_REC:
            return
        self.seen[mid] = None
        if len(self.seen) > 50000:
            self.seen.popitem(last=False)
        key = _hex(hdr.get("key"), 32).hex()
        try:
            work = bytes.fromhex(hdr.get("pow", ""))
        except ValueError:
            return
        if not pow_ok(bytes.fromhex(key) + body, work, DIR_POW_BITS):
            self.stats["dir_rejected_pow"] += 1
            return                  # a record needs proof of work
        self.stats["dir_stored"] += 1
        if key not in self.dir and len(self.dir) >= DIR_MAX_KEYS:
            return
        items = [(t, r) for t, r in self.dir.get(key, []) if r != body]
        items.append((time.time(), body))
        self.dir[key] = items[-DIR_MAX_PER_KEY:]
        hops = min(int(hdr.get("hops", 0)), MAX_HOPS) - 1
        if hops > 0:
            for sess in list(self.links.values()):
                if sess is not origin:
                    self.spawn(sess.chan.send({"t": "dput", "key": key, "mid": mid, "hops": hops,
                                               "pow": hdr["pow"]}, body))

    async def on_dget(self, sess, hdr):
        key = _hex(hdr.get("key"), 32).hex()
        records = [r for _, r in self.dir.get(key, [])]
        asks = []
        for link in list(self.links.values()):
            asks.append(self.link_request(link, {"t": "nget", "key": key}))
        for result in await asyncio.gather(*asks, return_exceptions=True):
            if isinstance(result, tuple):
                records.extend(r for r in unpack(result[1]) if r not in records)
        await self.reply(sess, hdr.get("rid"), "dres", pack(*records[:DIR_MAX_PER_KEY * 2]))

    async def link_request(self, link, hdr, body=b"", timeout=3):
        rid = os.urandom(6).hex()
        fut = asyncio.get_running_loop().create_future()
        link.pending[rid] = fut
        try:
            await link.chan.send({**hdr, "rid": rid}, body)
            return await asyncio.wait_for(fut, timeout)
        finally:
            link.pending.pop(rid, None)

    # ---- node mesh ----

    def register_link(self, sess, nid):
        old = self.links.get(nid)
        sess.node = nid
        self.links[nid] = sess
        self.routes[nid] = (sess, 1, 0, time.time())
        if old and old is not sess:
            old.node = None
            old.tasks.append(asyncio.create_task(self._close_later(old)))
        log.info("node link up %s", nid)
        self.spawn(self.announce_all(sess))

    async def _close_later(self, sess):
        sess.chan.close()

    async def accept_node(self, sess, hdr):
        pub = load_pub(hdr["pub"].encode())
        if fingerprint(pub) not in self.allowed:
            raise PermissionError("node not allowed")
        pub.verify(bytes.fromhex(hdr["sig"]), PROTO + b"node" + sess.challenge, PSS, SHA256)
        sess.kind = "node"
        await sess.chan.send({"t": "nok", "node": self.id})
        self.register_link(sess, node_id(pub))
        await self.node_loop(sess)

    async def dial(self, host, fp):
        h, p = host.rsplit(":", 1)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(h, int(p)), 10)
        sess = None
        try:
            chan, _ = await client_handshake(reader, writer, 256, lambda f: f == fp, self.pad)
            sess = Session(chan)
            hdr, _ = await asyncio.wait_for(chan.recv(), 10)
            if hdr.get("node") != fp[:16]:
                raise ConnectionError("wrong node id")
            sig = self.priv.sign(PROTO + b"node" + bytes.fromhex(hdr["challenge"]), PSS, SHA256)
            await chan.send({"t": "node", "pub": self.pem.decode(), "sig": sig.hex()})
            ans, _ = await asyncio.wait_for(chan.recv(), 10)
            if ans.get("t") != "nok":
                raise ConnectionError("link refused")
            sess.kind = "node"
            self.register_link(sess, fp[:16])
            await self.node_loop(sess)
        finally:
            self.drop(sess)
            writer.close()

    async def dial_loop(self, host, fp):
        backoff = 1.0
        while True:
            started = time.monotonic()
            try:
                await self.dial(host, fp)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.debug("dial %s failed: %r", host, exc)
            backoff = 1.0 if time.monotonic() - started > 30 else min(backoff * 2, 30)
            await asyncio.sleep(backoff * random.uniform(0.7, 1.3))

    async def node_loop(self, sess):
        if self.cover:
            sess.tasks.append(asyncio.create_task(self.cover_loop(sess)))
        while True:
            hdr, body = await asyncio.wait_for(sess.chan.recv(), IDLE_TIMEOUT)
            kind = hdr.get("t")
            if kind == "ann":
                await self.on_ann(sess, hdr)
            elif kind == "fwd":
                await self.on_fwd(hdr, body)
            elif kind == "dput":
                self.on_dput(hdr, body, sess)
            elif kind == "nget":
                recs = [r for _, r in self.dir.get(hdr.get("key"), [])]
                await sess.chan.send({"t": "nres", "rid": hdr.get("rid")}, pack(*recs))
            elif kind == "nres":
                fut = sess.pending.get(hdr.get("rid"))
                if fut and not fut.done():
                    fut.set_result((hdr, body))
            elif kind == "ping":
                await sess.chan.send({"t": "pong"})

    async def on_fwd(self, hdr, body):
        dest, addr = hdr.get("node"), hdr.get("addr")
        if dest == self.id:
            self.deliver(addr, body, bool(hdr.get("live")))
            return
        hops = int(hdr.get("hops", 0)) - 1
        route = self.routes.get(dest)
        if route and hops > 0:
            await route[0].chan.send({**hdr, "hops": hops}, body)

    async def announce_all(self, sess):
        try:
            await sess.chan.send({"t": "ann", "origin": self.id, "seq": self.seq, "hops": 0})
            for origin, (via, hops, seq, _) in list(self.routes.items()):
                if via is not sess and hops < MAX_HOPS:
                    await sess.chan.send({"t": "ann", "origin": origin, "seq": seq, "hops": hops})
        except Exception:
            pass

    async def on_ann(self, sess, hdr):
        origin, seq, hops = hdr.get("origin"), hdr.get("seq"), hdr.get("hops")
        if origin == self.id or not isinstance(seq, int) or not isinstance(hops, int):
            return
        _hex(origin, 8)
        prev = self.routes.get(origin)
        if prev and not (seq > prev[2] or (seq == prev[2] and hops + 1 < prev[1])):
            if prev[0] is sess:
                self.routes[origin] = (sess, prev[1], prev[2], time.time())
            return
        self.routes[origin] = (sess, hops + 1, seq, time.time())
        if hops + 1 < MAX_HOPS:
            for other in list(self.links.values()):
                if other is not sess:
                    self.spawn(other.chan.send({"t": "ann", "origin": origin, "seq": seq, "hops": hops + 1}))

    def log_stats(self):
        queued = sum(len(b.queue) for b in self.boxes.values())
        queued_bytes = sum(b.bytes for b in self.boxes.values())
        s = self.stats
        log.info("stats: clients %d, node links %d, mailboxes %d, queued %d (%s), directory keys %d | since start: "
                 "connections %d, posts %d (forwarded %d, delivered live %d / stored %d, to nothing %d), "
                 "directory stored %d / refused %d, dummy frames sent %d, refused by limits %d",
                 sum(1 for _ in self._clients()), len(self.links), len(self.boxes), queued, _kb(queued_bytes),
                 len(self.dir), s["connections"], s["posts"], s["forwarded"], s["delivered_live"],
                 s["delivered_stored"], s["posts_to_nothing"], s["dir_stored"], s["dir_rejected_pow"],
                 s["cover_sent"], s["refused_by_limit"] + s["handshake_failed"])
        if self.routes:
            log.debug("routes: %s", ", ".join("%s via %s (%d hops)" % (nid, r[0].node, r[1]) for nid, r in self.routes.items()))

    async def upkeep(self):
        while True:
            await asyncio.sleep(ANN_EVERY)
            self.log_stats()
            now = time.time()
            self.seq += 1
            for sess in list(self.links.values()):
                self.spawn(sess.chan.send({"t": "ann", "origin": self.id, "seq": self.seq, "hops": 0}))
            for nid in [n for n, r in self.routes.items() if now - r[3] > ROUTE_TTL and n not in self.links]:
                del self.routes[nid]
            for addr, box in list(self.boxes.items()):
                for mid in [m for m, (t, _) in box.queue.items() if now - t > MSG_TTL]:
                    box.bytes -= len(box.queue.pop(mid)[1])
                if not box.subs and now - box.last > BOX_IDLE_TTL:
                    self.forget_box(addr)
            for ip in [i for i, b in self.ip_hs.items() if b.tokens >= b.burst and not self.ip_conns.get(i)]:
                del self.ip_hs[ip]
                self.ip_conns.pop(ip, None)
            for key in list(self.dir):
                self.dir[key] = [(t, r) for t, r in self.dir[key] if now - t < DIR_TTL]
                if not self.dir[key]:
                    del self.dir[key]


def public_ip():
    """Public IP. This asks an outside service. It returns None on failure."""
    for url in ("https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                text = resp.read(64).decode().strip()
            ipaddress.ip_address(text)
            return text
        except Exception:
            continue
    return None


def load_or_create_key(path: Path, bits: int):
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), None)
    priv = rsa.generate_private_key(65537, bits)
    path.write_bytes(priv.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    os.chmod(path, 0o600)
    return priv


def parse_peer(text: str):
    host, fp = text.rsplit("@", 1)
    if len(fp) != 64:
        raise argparse.ArgumentTypeError("use HOST:PORT@FINGERPRINT")
    return host, fp.lower()


async def main():
    ap = argparse.ArgumentParser(description="Secure chat relay node")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=19900)
    ap.add_argument("--key", default="node_key.pem")
    ap.add_argument("--bits", type=int, default=3072, choices=RSA_BITS)
    ap.add_argument("--peer", action="append", type=parse_peer, default=[], metavar="HOST:PORT@FP",
                    help="another node. Both nodes must list each other. Repeat for more nodes.")
    ap.add_argument("--padding", default="high", choices=PAD_LEVELS)
    ap.add_argument("--cover", default="medium", choices=COVER_LEVELS,
                    help="dummy traffic per link: off, low (0.3 frames/s), medium (1.5/s), high (4/s)")
    ap.add_argument("--no-cover", action="store_true", help="same as --cover off")
    ap.add_argument("--no-public-ip", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="log only the important lines")
    ap.add_argument("-v", "--verbose", action="store_true", help="kept for old scripts. Verbose is the default now")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO if args.quiet else logging.DEBUG,
                        format="%(asctime)s %(levelname)-5s %(message)s")
    priv = load_or_create_key(Path(args.key), args.bits)
    fp = fingerprint(priv.public_key())
    print("Node fingerprint:", fp)
    node = Node(priv, args.padding, "off" if args.no_cover else args.cover, peers=args.peer)
    log.info("cover traffic: %s, padding: %s, log level: %s (-q for less)", node.cover, args.padding,
             "info" if args.quiet else "debug")
    srv = await asyncio.start_server(node.handle, args.host, args.port)
    port = srv.sockets[0].getsockname()[1]
    hosts = local_ips() if args.host in ("0.0.0.0", "") else [args.host]
    for ip in hosts:
        log.info("listening on %s:%s (local address)", ip, port)
        print("Peer string for other nodes: %s:%s@%s" % (ip, port, fp))
    for host, peer_fp in args.peer:
        if peer_fp[:16] > node.id:      # the node with the smaller ID dials
            node.spawn(node.dial_loop(host, peer_fp))
    node.spawn(node.upkeep())
    if not args.no_public_ip:
        pub = await asyncio.to_thread(public_ip)
        if pub:
            log.info("public IP: %s:%s (forward this port on the router)", pub, port)
        else:
            log.info("could not find the public IP")
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
