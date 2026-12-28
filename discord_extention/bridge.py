"""Local bridge between the Discord overlay and the SecChat local JSON API.

The browser cannot open a raw TCP socket, so this process keeps the TCP
connection to SecChat (127.0.0.1:7777), queues the events and serves them
to the overlay over HTTP. SecChat itself is not modified and is not imported.

Run: python bridge.py [--home ~/.secchat] [--api-port 7777] [--port 3000]
"""
import argparse
import json
import socket
import threading
import time
from collections import deque
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

try:
    from flask_cors import CORS
except ImportError:  # the header below is enough for the Discord page
    CORS = None

HERE = Path(__file__).resolve().parent


class Link:
    """One TCP connection to the SecChat local API, kept alive by a thread.

    Requests are matched to answers by id. Events are kept in a ring buffer
    with an absolute counter, so the page can ask for everything it missed.
    """

    def __init__(self, home, port):
        self.token_path = Path(home).expanduser() / "api_token"
        self.port = port
        self.connected = False
        self.info = None
        self.last_error = ""
        self._sock = None
        self._wlock = threading.Lock()
        self._lock = threading.Lock()
        self._pending = {}
        self._next_id = 1
        self._cond = threading.Condition()
        self._events = deque(maxlen=2000)
        self._seq = 0
        self._stop = threading.Event()
        threading.Thread(target=self._run, name="secchat-link", daemon=True).start()

    def stop(self):
        self._stop.set()
        sock = self._sock
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def _read_token(self):
        self.last_error = "waiting for %s" % self.token_path
        for _ in range(60):
            try:
                token = self.token_path.read_text().strip()
            except OSError:
                token = ""
            if token:
                return token
            time.sleep(0.25)
        raise RuntimeError("no token in %s" % self.token_path)

    def call(self, method, params=None, timeout=30.0):
        sock = self._sock
        if sock is None:
            raise RuntimeError("SecChat is not connected")
        if method not in ("auth", "subscribe") and not self.connected:
            raise RuntimeError("SecChat is not connected")
        rid = 0
        slot = {"done": threading.Event(), "msg": None}
        with self._wlock:
            rid = self._next_id
            self._next_id += 1
            with self._lock:
                self._pending[rid] = slot
            line = json.dumps({"id": rid, "method": method, "params": params or {}}).encode() + b"\n"
            try:
                sock.sendall(line)
            except OSError as exc:
                with self._lock:
                    self._pending.pop(rid, None)
                raise RuntimeError("send failed: %s" % exc)
        if not slot["done"].wait(timeout):
            with self._lock:
                self._pending.pop(rid, None)
            raise TimeoutError("SecChat did not answer %s" % method)
        msg = slot["msg"] or {}
        if "error" in msg:
            raise RuntimeError(msg["error"])
        return msg.get("result")

    def _push(self, event):
        with self._cond:
            self._seq += 1
            self._events.append((self._seq, event))
            self._cond.notify_all()

    def events_since(self, cursor, wait=20.0):
        deadline = time.monotonic() + max(0.0, wait)
        with self._cond:
            if cursor <= self._seq:
                while self._seq <= cursor and wait > 0:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    self._cond.wait(left)
            base = self._events[0][0] if self._events else self._seq + 1
            reset = cursor > self._seq or (bool(self._events) and cursor + 1 < base)
            out = [] if reset else [{"seq": s, "event": e} for (s, e) in self._events if s > cursor]
            return {"events": out, "cursor": self._seq, "reset": reset,
                    "connected": self.connected, "error": self.last_error}

    def _reader(self, rfile):
        try:
            while True:
                line = rfile.readline()
                if not line:
                    return
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "event" in msg:
                    self._push(msg["event"])
                elif "id" in msg:
                    with self._lock:
                        slot = self._pending.pop(msg["id"], None)
                    if slot is not None:
                        slot["msg"] = msg
                        slot["done"].set()
        except (OSError, ValueError):
            return

    def _run(self):
        while not self._stop.is_set():
            sock = None
            rfile = None
            try:
                token = self._read_token()
                sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
                sock.settimeout(None)
                rfile = sock.makefile("rb")
                self._sock = sock
                reader = threading.Thread(target=self._reader, args=(rfile,), name="secchat-reader", daemon=True)
                reader.start()
                self.call("auth", {"token": token}, timeout=15)
                self.call("subscribe", {}, timeout=15)
                self.connected = True
                self.last_error = ""
                try:
                    self.info = self.call("info", timeout=15)
                except Exception:
                    self.info = None
                reader.join()
            except Exception as exc:
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
            finally:
                self.connected = False
                self._sock = None
                with self._lock:
                    pending = list(self._pending.values())
                    self._pending.clear()
                for slot in pending:
                    slot["msg"] = {"error": "connection closed"}
                    slot["done"].set()
                with self._cond:
                    self._cond.notify_all()
                if rfile is not None:
                    try:
                        rfile.close()
                    except OSError:
                        pass
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            if not self._stop.is_set():
                time.sleep(2)


app = Flask(__name__)
if CORS is not None:
    CORS(app)


@app.after_request
def allow_discord(resp):
    resp.headers.setdefault("Access-Control-Allow-Origin", "*")
    resp.headers.setdefault("Access-Control-Allow-Headers", "Content-Type")
    resp.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    resp.headers.setdefault("Access-Control-Allow-Private-Network", "true")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/js/<path:filename>")
def serve_js(filename):
    if not filename.endswith(".js"):
        return "only .js files", 404
    return send_from_directory(HERE, filename)


@app.get("/api/health")
def health():
    return jsonify({
        "connected": LINK.connected,
        "error": LINK.last_error,
        "cursor": LINK._seq,
        "api_port": LINK.port,
        "token": str(LINK.token_path),
        "token_exists": LINK.token_path.exists(),
    })


@app.get("/api/state")
def state():
    try:
        return jsonify({
            "connected": True,
            "info": LINK.call("info", timeout=10),
            "chats": LINK.call("chat_list", timeout=10),
            "contacts": LINK.call("list_contacts", timeout=10),
            "nodes": LINK.call("nodes", timeout=10),
        })
    except Exception as exc:
        err = "%s: %s" % (type(exc).__name__, exc)
        if not LINK.connected and LINK.last_error:
            err = LINK.last_error
        return jsonify({"connected": False, "error": err})


@app.get("/api/events")
def events():
    raw = request.args.get("cursor")
    wait = request.args.get("wait", default=20.0, type=float)
    if raw is None:
        return jsonify({"events": [], "cursor": LINK._seq, "reset": False,
                        "connected": LINK.connected, "error": LINK.last_error})
    try:
        cursor = int(raw)
    except ValueError:
        return jsonify({"error": "bad cursor"}), 400
    wait = min(max(wait, 0.0), 25.0)
    return jsonify(LINK.events_since(cursor, wait))


@app.post("/api/call")
def api_call():
    body = request.get_json(silent=True) or {}
    method = body.get("method")
    params = body.get("params") or {}
    if not isinstance(method, str):
        return jsonify({"error": "method is required"}), 400
    if method in ("auth", "subscribe", "start", "stop", "resolve", "add_listener"):
        return jsonify({"error": "method not allowed"}), 400
    if not isinstance(params, dict):
        return jsonify({"error": "params must be an object"}), 400
    try:
        return jsonify({"result": LINK.call(method, params)})
    except Exception as exc:
        return jsonify({"error": "%s: %s" % (type(exc).__name__, exc)})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default="~/.secchat", help="SecChat profile, where api_token lives")
    ap.add_argument("--api-port", type=int, default=7777, help="port of run_api.py")
    ap.add_argument("--port", type=int, default=3000, help="port for this bridge and the JS files")
    args = ap.parse_args()

    global LINK
    LINK = Link(args.home, args.api_port)
    print("Bridge on http://127.0.0.1:%d" % args.port)
    print("Snippet URL: http://127.0.0.1:%d/js/script.js" % args.port)
    print("SecChat API: 127.0.0.1:%d, token %s" % (args.api_port, LINK.token_path))
    try:
        app.run(host="127.0.0.1", port=args.port, threaded=True)
    finally:
        LINK.stop()


if __name__ == "__main__":
    main()
