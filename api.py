"""Public API of the client.

1. SecChatAPI    - Python API. The TUI uses it too.
2. LocalAPIServer - the same API over JSON lines on 127.0.0.1, for any language.
See API.md for the full list of methods and events."""
import asyncio
import base64
import hmac
import json
import os
import re
import time
from collections import deque
from pathlib import Path

from common import AES_BITS, COVER_LEVELS, PAD_LEVELS, ID_RE, valid_id
from common import fingerprint
from calls import CallManager
from fmt import human_size, human_speed, human_time
from core import Client, check_cfg, load_cfg, load_identity, parse_card, save_cfg
from store import Vault

NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")
RESERVED = {"system", "me"}


class Contacts:
    """Local address book. It maps names to IDs. It is stored encrypted in the vault."""

    def __init__(self, vault):
        self.vault = vault
        self.items = vault.read("contacts") or {}  # id -> {"name": str, "auto_accept": bool}

    def _save(self):
        self.vault.write("contacts", self.items)

    def by_name(self, name: str):
        for pid, item in self.items.items():
            if item["name"].lower() == name.lower():
                return pid
        return None

    def add(self, name: str, pid: str, auto_accept: bool = False):
        if not NAME_RE.match(name) or ID_RE.match(name) or name.lower() in RESERVED:
            raise ValueError("bad name: use 1-32 letters, digits, _ . -  and not an ID")
        if not valid_id(pid):
            raise ValueError("ID must be 32 lowercase hex digits")
        owner = self.by_name(name)
        if owner and owner != pid:
            raise ValueError("name %s is already used" % name)
        self.items[pid] = {"name": name, "auto_accept": bool(auto_accept)}
        self._save()

    def remove(self, pid: str):
        if self.items.pop(pid, None) is None:
            raise KeyError("no such contact")
        self._save()

    def rename(self, pid: str, name: str):
        item = self.items[pid]
        self.add(name, pid, item["auto_accept"])


class Chat:
    def __init__(self, peer: str, touch=None, limit: int = 1000):
        self.peer = peer
        self.lines = deque(maxlen=limit)
        self.unread = 0
        self.updated = time.time()
        self.touch = touch or (lambda: None)

    def add(self, kind: str, text: str, me: bool = False, mid=None, status=None, **extra):
        line = {"kind": kind, "text": text, "me": me, "mid": mid, "status": status, "time": time.time()}
        line.update(extra)
        self.lines.append(line)
        self.updated = line["time"]
        self.touch()
        return line


class SecChatAPI:
    def __init__(self, home: Path, cfg: dict, priv, vault):
        self.home, self.cfg, self.vault = home, cfg, vault
        self.contacts = Contacts(vault)
        self.client = Client(priv, cfg, home, self._on_engine, vault)
        if cfg["files"].get("download_dir"):
            self.client.downloads = Path(cfg["files"]["download_dir"]).expanduser()
        self.client.auto_accept = self._auto_accept
        self.calls = CallManager(self)
        self.id, self.fingerprint = self.client.id, self.client.fp
        self.chats = {}
        self.system = deque(maxlen=500)
        self._forgotten = set()          # chats the user deleted. Late events must not bring them back
        self._chats_dirty = False
        self._saved_version = -1
        self._persist_task = None
        self._load_chats()
        self.status_text = "offline"
        self._listeners = []
        self._streams = {}
        self._xfer = {}                  # file transfers shown on screen: speed, ETA, state
        self._now = time.monotonic       # a test can replace the clock

    # ---- lifecycle ----

    async def start(self, trust_cb=None) -> None:
        """Connect to the server and start all background work.
        trust_cb(fp) -> bool is asked once if the server key is not pinned yet."""
        await self.client.connect(trust_cb)
        self.save_config()
        restored = 0
        state = self.vault.read("conns")
        if state:
            restored = await self.client.import_state(state)
            for peer in self.client.conns:
                self._note(peer, "connection restored after the restart")
            self._fix_statuses()
        self.status_text = "online"
        self.client.start()
        self._persist_task = asyncio.ensure_future(self._persist_loop())
        if restored:
            self._system("Restored %d connection(s). Your chats and unsent messages are back." % restored)

    async def stop(self) -> None:
        if self._persist_task:
            self._persist_task.cancel()
        await self._save_all()
        await self.client.close()

    # ---- saving the state: connections, ratchets, chats ----

    def _touch_chats(self) -> None:
        self._chats_dirty = True

    def _chat_limit(self) -> int:
        return int(self.cfg["history"]["limit"])

    def _load_chats(self) -> None:
        if not self.cfg["history"]["save"]:
            return
        for peer, item in (self.vault.read("chats") or {}).items():
            if not valid_id(peer):
                continue
            chat = Chat(peer, self._touch_chats, self._chat_limit())
            chat.lines.extend(item.get("lines", []))
            chat.unread, chat.updated = int(item.get("unread", 0)), float(item.get("updated", time.time()))
            self.chats[peer] = chat

    def _fix_statuses(self) -> None:
        """A message that was queued or sent but is no longer waiting for an ack will not arrive."""
        for chat in self.chats.values():
            for line in chat.lines:
                if line.get("me") and line.get("status") in ("queued", "sent") and line.get("mid") not in self.client.unacked:
                    line["status"] = "failed"
        self._chats_dirty = True

    async def _persist_loop(self) -> None:
        while True:
            await asyncio.sleep(1)
            try:
                await self._save_all()
            except Exception as exc:
                self._system("Warning: could not save the state: %r" % (exc,))

    async def _save_all(self) -> None:
        version = self.client.state_version
        if version != self._saved_version:
            await asyncio.to_thread(self.vault.write, "conns", self.client.export_state())
            self._saved_version = version
        if self._chats_dirty:
            self._chats_dirty = False
            if self.cfg["history"]["save"]:
                limit = self._chat_limit()
                data = {peer: {"lines": list(chat.lines)[-limit:], "unread": chat.unread, "updated": chat.updated}
                        for peer, chat in self.chats.items()}
                await asyncio.to_thread(self.vault.write, "chats", data)
            else:
                await asyncio.to_thread(self.vault.delete, "chats")

    def set_history(self, save: bool = None, limit: int = None) -> None:
        """Chats are saved in the encrypted profile. Turning it off removes the saved chats."""
        if save is not None:
            self.cfg["history"]["save"] = bool(save)
        if limit is not None:
            self.cfg["history"]["limit"] = int(limit)
        check_cfg(self.cfg)
        for chat in self.chats.values():
            chat.lines = deque(chat.lines, maxlen=self._chat_limit())
        self.save_config()
        self._chats_dirty = True

    def clear_chat(self, ref: str = None) -> None:
        """Empty the screen and the saved history of one chat. Without ref the system messages are cleared."""
        if ref is None or ref == "system":
            self.system.clear()
            return
        self._chat(self.resolve(ref)).lines.clear()
        self._chats_dirty = True

    async def remove_chat(self, ref: str) -> None:
        """Close the connection and remove the chat with its saved history."""
        peer = self.resolve(ref)
        if peer in self.client.conns:
            await self.close(peer)
        self._forgotten.add(peer)
        self.chats.pop(peer, None)
        self._chats_dirty = True

    def save_config(self) -> None:
        save_cfg(self.vault, self.cfg)

    def info(self) -> dict:
        return {"id": self.id, "fingerprint": self.fingerprint, "nickname": self.cfg["nickname"],
                "servers": [s["host"] for s in self.cfg["servers"]], "status": self.status_text,
                "levels": self.cfg["levels"], "privacy": self.cfg["privacy"],
                "p2p_port": self.client.p2p_port, "call": self.cfg["call"]}

    def my_card(self) -> str:
        """Your contact card. Give it to a peer out of band. It holds your key and your intro mailbox."""
        return self.client.my_card()

    def nodes(self) -> list:
        """State of the node links."""
        return [{"host": link.host, "node": link.node, "online": link.online, "your_address": link.you}
                for link in self.client.links]

    async def find(self, ref: str) -> dict:
        """Look up an ID in the blinded directory. Nodes never see the ID."""
        peer = self.resolve(ref)
        found = await self.client.find_card(peer)
        if not found:
            raise LookupError("no card published for %s" % peer)
        card, _ = parse_card(found[1])
        pub = parse_card(found[1])[1]
        return {"id": peer, "nick": card.get("nick", ""), "fingerprint": fingerprint(pub)}

    async def rotate(self, ref: str) -> None:
        """Move your mailbox for this peer to a new one."""
        await self.client.rotate_conn(self.resolve(ref))

    # ---- events ----

    def add_listener(self, callback):
        """callback(event: dict) runs for every event."""
        self._listeners.append(callback)

    def remove_listener(self, callback):
        if callback in self._listeners:
            self._listeners.remove(callback)

    def subscribe(self) -> asyncio.Queue:
        """Returns a queue that receives every event."""
        queue = asyncio.Queue(maxsize=5000)

        def push(event):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

        queue._push = push
        self.add_listener(push)
        return queue

    def unsubscribe(self, queue) -> None:
        self.remove_listener(queue._push)

    def _emit(self, type_: str, **data) -> None:
        event = {"type": type_, **data}
        for callback in list(self._listeners):
            try:
                callback(event)
            except Exception:
                pass

    # ---- names ----

    def resolve(self, ref: str) -> str:
        """Name or ID -> ID."""
        ref = ref.strip()
        if ref.startswith("secchat:"):
            return self.client.import_card(ref)
        if valid_id(ref.lower()):
            return ref.lower()
        pid = self.contacts.by_name(ref)
        if not pid:
            raise KeyError("unknown name or ID: %s" % ref)
        return pid

    def display_name(self, peer: str) -> str:
        item = self.contacts.items.get(peer)
        if item:
            return item["name"]
        conn = self.client.conns.get(peer)
        if conn and conn.nick:
            return "%s (%s)" % (conn.nick, peer[:6])
        return peer

    def list_contacts(self) -> list:
        return [{"id": pid, **item} for pid, item in sorted(self.contacts.items.items(),
                                                            key=lambda kv: kv[1]["name"].lower())]

    def add_contact(self, name: str, peer: str, auto_accept: bool = False) -> None:
        self.contacts.add(name, self.resolve(peer), auto_accept)
        self._emit("contacts")

    def remove_contact(self, ref: str) -> None:
        self.contacts.remove(self.resolve(ref))
        self._emit("contacts")

    def rename_contact(self, ref: str, new_name: str) -> None:
        self.contacts.rename(self.resolve(ref), new_name)
        self._emit("contacts")

    def _auto_accept(self, peer: str) -> bool:
        item = self.contacts.items.get(peer)
        return bool(item and item["auto_accept"])

    # ---- chats and connections ----

    def _chat(self, peer: str) -> Chat:
        if peer not in self.chats:
            self.chats[peer] = Chat(peer, self._touch_chats, self._chat_limit())
        return self.chats[peer]

    def _note(self, peer: str, text: str, unread: bool = False, **extra) -> None:
        if peer in self._forgotten:
            return
        chat = self._chat(peer)
        chat.add("note", text, **extra)
        if unread:
            chat.unread += 1
        self._emit("note", peer=peer, name=self.display_name(peer), text=text)

    def _system(self, text: str) -> None:
        self.system.append({"kind": "note", "text": text, "me": False, "mid": None,
                            "status": None, "time": time.time()})
        self._emit("system", text=text)

    def chat_list(self) -> list:
        out = []
        for peer, chat in self.chats.items():
            conn = self.client.conns.get(peer)
            out.append({"peer": peer, "name": self.display_name(peer),
                        "state": conn.state if conn else "closed",
                        "p2p": bool(conn and conn.direct),
                        "unread": chat.unread, "updated": chat.updated})
        return sorted(out, key=lambda c: -c["updated"])

    def history(self, ref: str, limit: int = 100) -> list:
        return list(self._chat(self.resolve(ref)).lines)[-limit:]

    def mark_read(self, peer: str) -> None:
        if peer in self.chats and self.chats[peer].unread:
            self.chats[peer].unread = 0
            self._chats_dirty = True

    async def connect(self, ref: str) -> None:
        """Ask a peer for a connection. ref is a name, an ID or a contact card.
        The peer must accept. An ID alone works if the peer published a card."""
        peer = self.resolve(ref)
        self._forgotten.discard(peer)
        self._chat(peer)
        await self.client.request_conn(peer)

    async def accept(self, ref: str, save_as: str = None) -> None:
        """Accept the connection request of a peer. save_as saves the peer as a contact."""
        peer = self.resolve(ref)
        self._forgotten.discard(peer)
        if save_as:
            self.contacts.add(save_as, peer)
        await self.client.accept_conn(peer)

    async def reject(self, ref: str) -> None:
        await self.client.reject_conn(self.resolve(ref))

    async def close(self, ref: str) -> None:
        """Close the connection with a peer."""
        await self.client.close_conn(self.resolve(ref))

    # ---- messages, files, streams ----

    async def send_text(self, ref: str, text: str) -> str:
        """Returns the message ID. Status events follow: sent, delivered or failed."""
        peer = self.resolve(ref)
        self._forgotten.discard(peer)
        mid = self.client.send_text(peer, text)
        self._chat(peer).add("msg", text, me=True, mid=mid, status="queued")
        self._emit("message_status", peer=peer, mid=mid, status="queued")
        return mid

    async def send_file(self, ref: str, path: str) -> str:
        peer = self.resolve(ref)
        self._forgotten.discard(peer)
        fid = await self.client.send_file(peer, path)
        prep = self._xfer.pop("prep:%s:%s" % (peer, Path(path).name), None)
        size = prep["size"] if prep else Path(path).stat().st_size
        self._xf("out:" + fid, dir="out", peer=peer, name=Path(path).name, size=size, state="offered")
        self._note(peer, "offered file %s, %s (id %s). Waiting for the peer to accept." %
                   (Path(path).name, human_size(size), fid),
                   path=str(Path(path).expanduser()), size=size, fid=fid)
        return fid

    async def accept_file(self, ident: str, path: str = None) -> None:
        """Accept a file offer (fid). path is the output file, by default downloads/<name>."""
        await self.client.accept(ident, path)

    async def reject_file(self, ident: str) -> None:
        """Decline a file offer (fid). The sender stops waiting for an answer."""
        item = self.client.in_files.get(ident)
        peer, name = (item["from"], item["name"]) if item else (None, None)
        await self.client.decline(ident)
        t = self._xfer.get("in:" + ident)
        if t:
            t["state"], t["done_at"] = "declined", self._now()
        if peer:
            self._note(peer, "declined the file offer %s" % name, fid=ident)
        self._emit("file_declined", peer=peer, fid=ident, name=name, dir="in")

    def transfers(self) -> dict:
        c = self.client
        return {
            "incoming": [{"fid": k, "peer": v["from"], "name": v["name"], "size": v["size"],
                          "state": v["state"], "done": len(v["got"]), "total": v["n"]}
                         for k, v in c.in_files.items()],
            "outgoing": [{"fid": k, "peer": v["to"], "name": v["path"].name, "size": v["size"],
                          "running": v["running"], "total": v["n"]} for k, v in c.out_files.items()],
            "streams": [{"sid": k, "peer": v["from"], "accepted": v["accepted"]}
                        for k, v in c.in_streams.items()],
        }

    async def start_stream(self, ref: str) -> str:
        """Returns a stream ID. Use stream_send and stream_close with it."""
        stream = await self.client.start_stream(self.resolve(ref))
        sid = stream.ident.hex()
        self._streams[sid] = stream
        return sid

    async def stream_send(self, sid: str, data: bytes) -> bool:
        """False means the frame was dropped. Streams never retry."""
        return await self._streams[sid].send(data)

    async def stream_close(self, sid: str) -> None:
        stream = self._streams.pop(sid)
        await stream.close()

    # ---- voice calls ----

    async def call(self, ref: str) -> str:
        """Ring a peer. The peer must have an open connection with you. Returns the call ID."""
        peer = self.resolve(ref)
        self._forgotten.discard(peer)
        return await self.calls.call(peer)

    async def accept_call(self, cid: str = None) -> None:
        """Answer the incoming call. Without cid the ringing call is answered."""
        await self.calls.accept_call(cid)

    async def reject_call(self, cid: str = None) -> None:
        await self.calls.reject_call(cid)

    async def hangup(self, ref: str = None) -> None:
        """End a call. ref is a call ID, a name or an ID. Without ref the current call ends."""
        await self.calls.hangup(ref)

    def mute(self, on: bool = True) -> None:
        self.calls.mute(on)

    def set_call_option(self, name: str, value) -> None:
        """Voice settings. These apply at once, also during a call: input_gain (0.1 to 8),
        output_volume (0 to 3), agc (true or false), noise (off, gate, spectral),
        noise_strength (low, medium, high). These apply to the next call: rate (8000 or 16000),
        frame_ms, backend, input, output, jitter_ms, ring_s."""
        self.calls.set_option(name, value)

    def voice_settings(self) -> dict:
        """Numbered input and output devices (the current one is marked) and all call options."""
        return self.calls.voice_settings()

    def set_voice_device(self, kind: str, choice) -> str:
        """kind is input or output. choice is the number from voice_settings, a device id or default."""
        return self.calls.set_device(kind, choice)

    async def mic_level(self, seconds: float = 3.0, on_level=None) -> list:
        """Microphone level in dBFS every 0.25 s. Speak, and set input_gain so that speech is near -20.
        on_level(db) is called for each value. It is not available during a call."""
        loop = asyncio.get_running_loop()
        cb = (lambda db: loop.call_soon_threadsafe(on_level, db)) if on_level else None
        return await asyncio.to_thread(self.calls.mic_level, seconds, cb)

    async def voice_test(self, seconds: float = 3.0) -> dict:
        """Record with all voice settings and play it back. It is not available during a call."""
        return await asyncio.to_thread(self.calls.voice_test, seconds)

    async def play_test_tone(self) -> None:
        await asyncio.to_thread(self.calls.tone)

    def call_info(self):
        """The current call as a dict, or None."""
        return self.calls.info()

    # ---- settings ----

    def set_level(self, name: str, aes_bits: int) -> None:
        if name not in self.cfg["levels"]:
            raise ValueError("name must be one of %s" % list(self.cfg["levels"]))
        if aes_bits not in AES_BITS:
            raise ValueError("aes_bits must be one of %s" % (AES_BITS,))
        self.cfg["levels"][name]["aes_bits"] = aes_bits
        self.save_config()

    def set_privacy(self, name: str, level: str) -> None:
        """name is padding, cover or p2p. level is off, low or high (p2p: on or off).
        Cover applies at once. Padding applies from the next connection.
        p2p applies after a restart."""
        ok = ((name == "padding" and level in PAD_LEVELS) or (name == "cover" and level in COVER_LEVELS)
              or (name == "p2p" and level in ("on", "off")))
        if not ok:
            raise ValueError("padding: %s. cover: %s. p2p: on or off" % (PAD_LEVELS, COVER_LEVELS))
        self.cfg["privacy"][name] = level
        if name == "padding":
            for link in self.client.links:
                if link.chan:
                    link.chan.pad = level
        self.save_config()

    def set_nickname(self, nickname: str) -> None:
        self.cfg["nickname"] = nickname[:32]
        self.save_config()

    def set_download_dir(self, path: str) -> None:
        """Folder for received files and streams. An empty path uses <profile>/downloads."""
        path = str(path).strip()
        if path:
            target = Path(path).expanduser().absolute()
            target.mkdir(parents=True, exist_ok=True)
            self.cfg["files"]["download_dir"] = str(target)
            self.client.downloads = target
        else:
            self.cfg["files"]["download_dir"] = ""
            self.client.downloads = self.home / "downloads"
        self.save_config()

    # ---- transfer statistics ----

    def _xf(self, key: str, **fields) -> dict:
        t = self._xfer.setdefault(key, {"key": key, "t0": self._now(), "last_t": self._now(), "last_b": 0,
                                        "speed": None, "bytes": 0, "size": 0, "state": "", "done_at": None,
                                        "dir": "", "peer": "", "name": ""})
        t.update(fields)
        return t

    def _xf_progress(self, key: str, nbytes: int, **fields) -> dict:
        """Speed is a moving average of the last seconds. ETA comes from that speed."""
        t = self._xf(key, **fields)
        now = self._now()
        dt = now - t["last_t"]
        if dt > 0 and nbytes >= t["last_b"]:
            inst = (nbytes - t["last_b"]) / dt
            t["speed"] = inst if t["speed"] is None else 0.7 * t["speed"] + 0.3 * inst
            t["last_t"], t["last_b"] = now, nbytes
        t["bytes"] = nbytes
        return t

    def _xf_view(self, t: dict) -> dict:
        now = self._now()
        stalled = t["state"] in ("sending", "receiving") and now - t["last_t"] > 3
        speed = 0.0 if stalled or t["speed"] is None else t["speed"]
        left = max(0, t["size"] - t["bytes"])
        eta = (left / speed) if speed > 1 and t["state"] in ("sending", "receiving", "hashing") else None
        if t["state"] == "hashing" and t["speed"]:
            eta = left / t["speed"]
        return {"key": t["key"], "dir": t["dir"], "peer": t["peer"], "name": t["name"], "size": t["size"],
                "bytes": t["bytes"], "percent": (100.0 * t["bytes"] / t["size"]) if t["size"] else 100.0,
                "speed": speed, "eta": eta, "state": t["state"], "stalled": stalled,
                "elapsed": (t["done_at"] or now) - t["t0"]}

    def transfer_list(self) -> list:
        """Active transfers and the ones that ended in the last 8 seconds. Sizes are in bytes,
        speed in bytes per second, eta in seconds (None if unknown)."""
        now = self._now()
        for key in [k for k, t in self._xfer.items() if t["done_at"] and now - t["done_at"] > 8]:
            del self._xfer[key]
        return [self._xf_view(t) for t in self._xfer.values()]

    # ---- engine events -> chats and API events ----

    def _on_engine(self, kind: str, info: dict) -> None:
        peer = info.get("peer")
        if peer and kind in ("text", "conn_request", "conn_open", "file_offer"):
            self._forgotten.discard(peer)
        name = self.display_name(peer) if peer else None
        if kind == "text":
            chat = self._chat(peer)
            chat.add("msg", info["text"], mid=info["mid"])
            chat.unread += 1
            self._emit("message", peer=peer, name=name, text=info["text"], mid=info["mid"])
        elif kind == "text_status":
            chat = self.chats.get(peer)
            for line in (chat.lines if chat else []):
                if line["mid"] == info["mid"]:
                    line["status"] = info["status"]
                    self._chats_dirty = True
            self._emit("message_status", peer=peer, mid=info["mid"], status=info["status"])
        elif kind == "conn_request":
            self._note(peer, "%s wants to connect. Use /accept or /reject." % name, unread=True)
            self._system("Connection request from %s (%s). Use /accept %s" % (name, peer, peer))
            self._emit("conn_request", peer=peer, name=name, nick=info["nick"])
        elif kind == "conn_requested":
            self._note(peer, "connection requested, waiting for %s" % name)
            self._emit("conn_requested", peer=peer, name=name)
        elif kind == "conn_open":
            self._note(peer, "connected with %s" % name)
            self._emit("conn_open", peer=peer, name=name)
        elif kind in ("conn_closed", "conn_rejected", "conn_expired"):
            self.calls.on_conn_closed(peer)
            text = {"conn_closed": "connection closed (%s)" % info.get("reason"),
                    "conn_rejected": "connection rejected by the peer",
                    "conn_expired": "connection request expired"}[kind]
            self._note(peer, text)
            self._emit(kind, peer=peer, name=name, reason=info.get("reason"))
        elif kind == "peer_offline":
            self._note(peer, "peer is offline, messages wait and are retried")
            self._emit("peer_offline", peer=peer, name=name)
        elif kind == "file_prepare":
            key = "prep:%s:%s" % (peer, info["name"])
            self._xf_progress(key, info["bytes"], dir="out", peer=peer, name=info["name"], size=info["size"],
                              state="hashing")
            self._emit("file_prepare", peer=peer, name=name, file=info["name"], bytes=info["bytes"], size=info["size"])
        elif kind == "file_offer":
            self._xf("in:" + info["fid"], dir="in", peer=peer, name=info["name"], size=info["size"], state="offered")
            self._note(peer, "file offer: %s, %s. Use /get %s to accept or /drop %s to decline." %
                       (info["name"], human_size(info["size"]), info["fid"], info["fid"]), unread=True,
                       fid=info["fid"])
            self._emit("file_offer", peer=peer, name=name, fid=info["fid"], file=info["name"], size=info["size"])
        elif kind == "file_progress":
            key = ("in:" if info["dir"] == "in" else "out:") + info["fid"]
            t = self._xf_progress(key, info["bytes"], dir=info["dir"], peer=peer, name=info["name"],
                                  size=info["size"], state="receiving" if info["dir"] == "in" else "sending")
            v = self._xf_view(t)
            self._emit("file_progress", **info, percent=round(v["percent"], 1), speed=v["speed"], eta=v["eta"])
        elif kind == "file_declined":
            t = self._xfer.get("out:" + info["fid"])
            if t:
                t["state"], t["done_at"] = "declined", self._now()
            self._note(peer, "the peer declined the file %s" % info.get("name"), fid=info.get("fid"))
            self._emit("file_declined", **info, dir="out")
        elif kind in ("file_done", "file_sent", "file_delivered", "file_paused", "file_failed"):
            t = self._xfer.get(("in:" if kind == "file_done" else "out:") + str(info.get("fid")))
            summary = ""
            label = t["name"] if t and t.get("name") else info.get("fid")
            if t and kind in ("file_done", "file_sent", "file_delivered"):
                if kind != "file_sent":
                    t["state"], t["done_at"] = "done", self._now()
                else:
                    t["state"] = "sent"
                took = max(0.001, self._now() - t["t0"])
                summary = " (%s in %s, %s)" % (human_size(t["size"]), human_time(took), human_speed(t["size"] / took))
            elif t and kind in ("file_paused", "file_failed"):
                t["state"] = "paused" if kind == "file_paused" else "failed"
                t["done_at"] = self._now() if kind == "file_failed" else None
            text = {"file_done": "file received: %s%s" % (info.get("path"), summary),
                    "file_failed": "file %s failed: %s" % (label, info.get("reason")),
                    "file_sent": "file %s: all chunks sent%s" % (label, summary),
                    "file_delivered": "file %s: delivered%s" % (label, summary),
                    "file_paused": "file %s paused, it resumes when the link is back" % label}[kind]
            extra = {"fid": info.get("fid")}
            if kind == "file_done" and t:
                extra.update(path=info["path"], size=t["size"])
            self._note(peer, text, **extra)
            self._emit(kind, **info)
        elif kind == "stream_offer":
            if (info.get("meta") or {}).get("call"):
                self.calls.on_offer(info)
            else:
                self._note(peer, "stream offer. Use /get %s" % info["sid"], unread=True)
                self._emit("stream_offer", peer=peer, name=name, sid=info["sid"])
        elif kind == "call_end":
            self.calls.on_remote_end(info)
        elif kind == "stream_frame":
            self._emit("stream_frame", **info)
        elif kind == "stream_end":
            if not self.calls.on_stream_end(info):
                self._note(peer, "stream %s ended" % info["sid"])
                self._emit("stream_end", **info)
        elif kind == "online":
            self.status_text = "online"
            self._emit("status", status="online")
        elif kind == "offline":
            self.status_text = "offline"
            self._system("All node links are down. Reconnecting...")
            self._emit("status", status="offline")
        elif kind == "node_up":
            self._system("Node link up: %s" % info["node"])
            self._emit("node_up", **info)
        elif kind == "node_down":
            self._system("Node link down: %s" % info["node"])
            self._emit("node_down", **info)
        elif kind == "reconnect_failed":
            self._system("Reconnect to %s failed. Next try in %.0f s" % (info["node"], info["retry_in"]))
        elif kind == "p2p_up":
            self._note(peer, "direct peer-to-peer link is up")
            self._emit("p2p_up", peer=peer, name=name)
        elif kind == "p2p_down":
            self._note(peer, "direct link is down, using the nodes")
            self._emit("p2p_down", peer=peer, name=name)
        elif kind == "rotated":
            self._note(peer, "your mailbox for this peer was rotated")
        elif kind == "fatal":
            self.status_text = "fatal"
            self._system("STOPPED: %s" % info["reason"])
            self._emit("status", status="fatal", reason=info["reason"])
        elif kind == "warn":
            self._system("Warning: %s" % info["msg"])


def load_api(home, passphrase: bytes, servers=None, rsa_bits: int = None) -> SecChatAPI:
    """Open or create a profile in home and return the API object.
    servers is a list of "HOST:PORT" or "HOST:PORT@FINGERPRINT" strings."""
    home = Path(home).expanduser()
    vault = Vault(home, passphrase)          # raises WrongPassword
    vault.migrate_plain()
    cfg = load_cfg(vault)
    if isinstance(servers, str):
        servers = [servers]
    if servers:
        cfg["servers"] = []
        for item in servers:
            host, _, fp = item.partition("@")
            cfg["servers"].append({"host": host, "fp": fp.lower() or None})
    if rsa_bits:
        cfg["rsa_bits"] = rsa_bits
    check_cfg(cfg)
    priv = load_identity(vault, home, passphrase, cfg["rsa_bits"])
    return SecChatAPI(home, cfg, priv, vault)


# ---------------- local JSON API ----------------

def _json_default(obj):
    if isinstance(obj, (bytes, bytearray)):
        return base64.b64encode(obj).decode()
    raise TypeError(type(obj))


class LocalAPIServer:
    """JSON lines over TCP, bound to 127.0.0.1 only. The first request must be auth.

    Request:  {"id": 1, "method": "send_text", "params": {"ref": "alice", "text": "hi"}}
    Response: {"id": 1, "result": ...}  or  {"id": 1, "error": "..."}
    Events:   {"event": {...}}  after a subscribe request."""

    METHODS = ("info", "my_card", "nodes", "find", "rotate", "list_contacts", "add_contact", "remove_contact", "rename_contact",
               "chat_list", "history", "mark_read", "connect", "accept", "reject", "close",
               "call", "accept_call", "reject_call", "hangup", "mute", "set_call_option", "call_info",
               "transfer_list", "clear_chat", "remove_chat", "set_history", "voice_settings", "set_voice_device", "mic_level", "voice_test", "play_test_tone", "send_text", "send_file", "accept_file", "reject_file", "transfers", "start_stream",
               "stream_send", "stream_close", "set_level", "set_privacy", "set_nickname", "set_download_dir")

    def __init__(self, api: SecChatAPI, host: str = "127.0.0.1", port: int = 0):
        self.api, self.host, self.port = api, host, port
        self.token_path = api.home / "api_token"
        self.token = os.urandom(24).hex()       # new for every run, and the file is removed on exit
        fd = os.open(self.token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(self.token)
        self._server = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._client, self.host, self.port, limit=1 << 23)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        self.token_path.unlink(missing_ok=True)
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _call(self, method: str, params: dict):
        if method not in self.METHODS:
            raise ValueError("unknown method")
        if method == "stream_send":
            params = {**params, "data": base64.b64decode(params["data"])}
        func = getattr(self.api, method)
        result = func(**params)
        if asyncio.iscoroutine(result):
            result = await result
        return result

    async def _client(self, reader, writer):
        queue, pump, authed = None, None, False

        async def reply(obj):
            writer.write(json.dumps(obj, default=_json_default).encode() + b"\n")
            await writer.drain()

        async def pump_events():
            while True:
                await reply({"event": await queue.get()})

        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                rid = None
                try:
                    req = json.loads(line)
                    rid, method, params = req.get("id"), req["method"], req.get("params") or {}
                    if not authed:
                        if method != "auth" or not hmac.compare_digest(str(params.get("token", "")), self.token):
                            await reply({"id": rid, "error": "auth required"})
                            break
                        authed = True
                        await reply({"id": rid, "result": "ok"})
                    elif method == "subscribe":
                        if queue is None:
                            queue = self.api.subscribe()
                            pump = asyncio.create_task(pump_events())
                        await reply({"id": rid, "result": "ok"})
                    else:
                        await reply({"id": rid, "result": await self._call(method, params)})
                except (ConnectionError, asyncio.CancelledError):
                    raise
                except Exception as exc:
                    await reply({"id": rid, "error": "%s: %s" % (type(exc).__name__, exc)})
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            if pump:
                pump.cancel()
            if queue:
                self.api.unsubscribe(queue)
            writer.close()
