"""Voice calls on top of the stream layer.

A call is two live streams, one in each direction, plus a few control messages.
The streams use the stream encryption level (AES 128, 192 or 256) and the ratcheted
messages carry their keys. Frames have a constant size and a constant rate, so the
traffic does not show who is speaking and when."""
import asyncio
import time

from audio import CallAudio, device_lists, measure_level, play_tone, record_test

RATES = (8000, 16000)


class Call:
    def __init__(self, cid: str, peer: str, role: str, rate: int):
        self.cid, self.peer, self.role, self.rate = cid, peer, role, rate
        self.state = "ringing_out" if role == "caller" else "ringing_in"
        self.out = None            # my outgoing stream
        self.in_sid = None         # the incoming stream
        self.audio = None
        self.queue = None
        self.tasks = []
        self.timer = None
        self.started = 0.0
        self.failures = 0

    def sink(self, seq: int, data: bytes) -> None:
        if self.audio is not None:
            self.audio.feed(seq, data)


class CallManager:
    def __init__(self, api):
        self.api, self.client = api, api.client
        self.calls = {}
        self.synthetic = None      # tests: fake microphone and speaker

    # ---- helpers ----

    def opts(self) -> dict:
        opts = dict(self.api.cfg["call"])
        if self.synthetic:
            opts["synthetic"], opts["backend"] = self.synthetic, "synthetic"
        return opts

    def _busy(self) -> bool:
        return any(c.state != "ended" for c in self.calls.values())

    def _find(self, ref):
        if ref is None:
            return next((c for c in self.calls.values() if c.state != "ended"), None)
        if ref in self.calls:
            return self.calls[ref]
        try:
            peer = self.api.resolve(ref)
        except KeyError:
            return None
        return next((c for c in self.calls.values() if c.peer == peer and c.state != "ended"), None)

    def _name(self, peer: str) -> str:
        return self.api.display_name(peer)

    def _emit(self, kind: str, call: Call, **extra) -> None:
        self.api._emit(kind, peer=call.peer, name=self._name(call.peer), cid=call.cid, **extra)

    # ---- starting ----

    async def call(self, peer: str) -> str:
        """Ring a peer. Returns the call ID."""
        if self._busy():
            raise RuntimeError("you are already in a call")
        opts = self.opts()
        stream = await self.client.start_stream(peer, {"call": True, "rate": opts["rate"]})
        call = Call(stream.ident.hex(), peer, "caller", opts["rate"])
        call.out = stream
        self.calls[call.cid] = call
        self._arm_timer(call, opts["ring_s"])
        self.api._note(peer, "calling...", cid=call.cid)
        self._emit("call_ringing", call)
        return call.cid

    def _arm_timer(self, call: Call, seconds: float) -> None:
        call.timer = asyncio.get_running_loop().call_later(
            seconds, lambda: asyncio.ensure_future(self._timeout(call)))

    async def _timeout(self, call: Call) -> None:
        if call.state in ("ringing_out", "ringing_in"):
            await self._end(call, "no answer" if call.role == "caller" else "missed call", notify=True, code="timeout")

    def on_offer(self, info: dict) -> None:
        """An incoming stream with meta.call. It is either a new call or the answer to my call."""
        peer, sid, meta = info["peer"], info["sid"], info.get("meta") or {}
        answer = meta.get("answer")
        if answer:
            call = self.calls.get(answer)
            if call and call.peer == peer and call.state == "ringing_out":
                call.in_sid = sid
                self.client.set_sink(sid, call.sink)
                asyncio.ensure_future(self._answered(call))
            return
        if meta.get("rate") not in RATES or self._busy():
            asyncio.ensure_future(self._refuse(peer, sid))
            return
        call = Call(sid, peer, "callee", meta["rate"])
        call.in_sid = sid
        self.client.set_sink(sid, call.sink)
        self.calls[sid] = call
        self._arm_timer(call, self.opts()["ring_s"])
        self.api._note(peer, "incoming call. Use /answer or /decline", unread=True, cid=call.cid)
        self._emit("call_incoming", call)

    async def _refuse(self, peer: str, sid: str) -> None:
        self.client.in_streams.pop(sid, None)
        try:
            await self.client.end_call(peer, sid, "busy")
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass

    async def _answered(self, call: Call) -> None:
        try:
            await self.client.accept(call.in_sid)
            await self._activate(call)
        except Exception as exc:
            await self._end(call, "error: %s" % exc, notify=True)

    async def accept_call(self, cid: str = None) -> None:
        call = self._find(cid) if cid else next((c for c in self.calls.values() if c.state == "ringing_in"), None)
        if not call or call.state != "ringing_in":
            raise ValueError("no incoming call")
        await self.client.accept(call.in_sid)
        call.out = await self.client.start_stream(call.peer, {"call": True, "answer": call.cid, "rate": call.rate})
        await self._activate(call)

    async def reject_call(self, cid: str = None) -> None:
        call = self._find(cid) if cid else next((c for c in self.calls.values() if c.state == "ringing_in"), None)
        if not call or call.state != "ringing_in":
            raise ValueError("no incoming call")
        await self._end(call, "declined", notify=True, code="declined")

    # ---- active call ----

    async def _activate(self, call: Call) -> None:
        if call.timer:
            call.timer.cancel()
        loop = asyncio.get_running_loop()
        call.queue = asyncio.Queue(maxsize=6)
        opts = self.opts()
        opts["noise"] = self.api.cfg["call"]["noise"]

        def tx(payload: bytes) -> None:                 # runs in the capture thread
            loop.call_soon_threadsafe(self._enqueue, call, payload)

        audio = CallAudio(opts, tx, call.rate)
        try:
            await asyncio.to_thread(audio.start)
        except Exception as exc:
            await self._end(call, "audio error: %s" % exc, notify=True)
            raise
        if audio.note:
            self.api._system("Noise suppression: %s" % audio.note)
        call.audio, call.state, call.started = audio, "active", time.monotonic()
        call.tasks = [asyncio.create_task(self._send_loop(call)), asyncio.create_task(self._monitor(call))]
        self.api._note(call.peer, "call started", cid=call.cid)
        self._emit("call_active", call)

    def _enqueue(self, call: Call, payload: bytes) -> None:
        if call.queue is None:
            return
        if call.queue.full():
            call.queue.get_nowait()                     # real time: an old frame is worth nothing
        call.queue.put_nowait(payload)

    async def _send_loop(self, call: Call) -> None:
        while True:
            payload = await call.queue.get()
            if await call.out.send(payload):
                call.failures = 0
            else:
                call.failures += 1
                if call.failures > 250:                  # five seconds without a path
                    asyncio.ensure_future(self._end(call, "connection lost", notify=False))
                    return

    async def _monitor(self, call: Call) -> None:
        tick = 0
        while True:
            await asyncio.sleep(1)
            tick += 1
            if call.audio.error is not None:
                asyncio.ensure_future(self._end(call, "audio error: %s" % call.audio.error, notify=True))
                return
            if tick % 5 == 0:
                self._emit("call_stats", call, **call.audio.stats())

    # ---- ending ----

    async def hangup(self, ref: str = None) -> None:
        call = self._find(ref)
        if not call:
            raise ValueError("no call")
        await self._end(call, "hung up", notify=True, code="hangup")

    async def _end(self, call: Call, reason: str, notify: bool, code: str = "") -> None:
        if call.state == "ended":
            return
        was = call.state
        call.state = "ended"
        if call.timer:
            call.timer.cancel()
        for task in call.tasks:
            if task is not asyncio.current_task():
                task.cancel()
        stats = call.audio.stats() if call.audio else {}
        if call.audio:
            await asyncio.to_thread(call.audio.stop)
        if notify:
            try:
                await self.client.end_call(call.peer, call.cid, code)
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass
        if call.out and was == "active":
            try:
                await call.out.close()
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass
        if call.in_sid:
            self.client.in_streams.pop(call.in_sid, None)
        self.calls.pop(call.cid, None)
        seconds = round(time.monotonic() - call.started) if call.started else 0
        self.api._note(call.peer, "call ended (%s), %d s" % (reason, seconds), cid=call.cid)
        self._emit("call_ended", call, reason=reason, seconds=seconds, **stats)

    def on_remote_end(self, info: dict) -> None:
        call = self.calls.get(info["cid"])
        if call and call.peer == info["peer"]:
            reason = {"declined": "declined by the peer", "busy": "the peer is busy",
                      "timeout": "the peer did not answer"}.get(info.get("code"))
            if reason is None:
                reason = "the peer ended the call" if call.state == "active" else "the peer cancelled the call"
            asyncio.ensure_future(self._end(call, reason, notify=False))

    def on_stream_end(self, info: dict) -> bool:
        matched = False
        for call in list(self.calls.values()):
            if call.in_sid == info["sid"] and call.peer == info["peer"]:
                matched = True
                asyncio.ensure_future(self._end(call, "the peer ended the call", notify=False))
        return matched

    def on_conn_closed(self, peer: str) -> None:
        for call in list(self.calls.values()):
            if call.peer == peer:
                asyncio.ensure_future(self._end(call, "connection closed", notify=False))

    # ---- controls ----

    def mute(self, on: bool = True) -> None:
        call = self._find(None)
        if not call or not call.audio:
            raise ValueError("no active call")
        call.audio.muted = bool(on)
        self._emit("call_mute", call, muted=bool(on))

    LIVE = ("input_gain", "output_volume", "agc", "noise", "noise_strength")

    def set_option(self, name: str, value) -> None:
        """input_gain, output_volume, agc, noise and noise_strength apply at once.
        The other options apply to the next call."""
        cfg = self.api.cfg["call"]
        if name not in cfg:
            raise ValueError("options: %s" % ", ".join(cfg))
        old = cfg[name]
        cfg[name] = value
        try:
            from core import check_cfg
            check_cfg(self.api.cfg)
        except (ValueError, TypeError):
            cfg[name] = old
            raise
        self.api.save_config()
        call = self._find(None)
        if name in self.LIVE and call and call.audio:
            audio = call.audio
            if name == "input_gain":
                audio.chain.gain = float(value)
            elif name == "output_volume":
                audio.volume = float(value)
            elif name == "agc":
                audio.chain.agc = bool(value)
            else:
                note = audio.chain.set_noise(cfg["noise"], cfg["noise_strength"])
                if note:
                    self.api._system("Noise suppression: " + note)

    # ---- sound devices and tests (only when no call uses the devices) ----

    def _need_idle(self) -> None:
        if self._busy():
            raise RuntimeError("hang up first: the sound devices are in use")

    def voice_settings(self) -> dict:
        lists = device_lists()
        cfg = self.api.cfg["call"]
        out = {"options": dict(cfg), "devices": {}}
        for kind in ("input", "output"):
            current = cfg[kind] or "default"
            out["devices"][kind] = [{"index": i, "id": d["id"], "name": d["name"], "current": d["id"] == current}
                                    for i, d in enumerate(lists[kind])]
        return out

    def set_device(self, kind: str, choice) -> str:
        """choice is the number from the list, a device id, or default."""
        if kind not in ("input", "output"):
            raise ValueError("kind is input or output")
        lists = device_lists()[kind]
        text = str(choice).strip()
        if text.isdigit() and int(text) < len(lists):
            device = lists[int(text)]["id"]
        elif text == "default" or any(d["id"] == text for d in lists):
            device = text
        else:
            raise ValueError("no such device. Use a number from /voice")
        self.set_option(kind, None if device == "default" else device)
        return device

    def mic_level(self, seconds: float = 3.0, on_level=None) -> list:
        self._need_idle()
        return measure_level(self.opts(), seconds, on_level)

    def voice_test(self, seconds: float = 3.0) -> dict:
        self._need_idle()
        return record_test(self.opts(), seconds)

    def tone(self) -> None:
        self._need_idle()
        play_tone(self.opts())

    def info(self):
        call = self._find(None)
        if not call:
            return None
        return {"cid": call.cid, "peer": call.peer, "name": self._name(call.peer), "state": call.state,
                "role": call.role, "rate": call.rate,
                "seconds": round(time.monotonic() - call.started) if call.started else 0,
                "muted": bool(call.audio and call.audio.muted),
                **(call.audio.stats() if call.audio else {})}
