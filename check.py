"""Checks that the files in this folder belong together.
Run: python check.py          (versions, stale files, functions, file hashes)
     python check.py --smoke  (also runs a short test with a node and two clients)"""
import asyncio
import hashlib
import importlib
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
problems = []


def bad(text):
    problems.append(text)
    print("  PROBLEM:", text)


STALE = ["server.py", "client_core.py"]      # files of older versions. Delete them.
EXPECTED = {
    "common": ["SecureChannel", "client_handshake", "server_handshake", "user_id", "valid_id", "valid_tag",
               "pow_ok", "pow_solve", "p2p_keys", "local_ips", "TokenBucket", "mac16", "SizeModel", "RateModel",
               "COVER_LEVELS"],
    "e2e": ["Ratchet", "seal_anon", "unseal_anon", "conn_seal", "conn_open", "derive_bulk_key",
            "derive_conn_key", "seal_chunk", "open_chunk", "pad_plain", "unpad_plain"],
    "store": ["Vault", "WrongPassword"],
    "node": ["Node", "main", "parse_peer"],
    "core": ["Client", "load_cfg", "load_identity", "parse_card", "make_card", "DEFAULT_CFG", "safe_name"],
    "audio": ["AdpcmCodec", "CallAudio", "JitterBuffer", "MicChain", "make_noise_suppressor", "device_lists",
              "list_devices", "open_capture", "measure_level", "record_test"],
    "fmt": ["human_size", "human_speed", "human_eta", "human_time", "bar"],
    "calls": ["CallManager"],
    "api": ["SecChatAPI", "LocalAPIServer", "load_api"],
    "tui": ["UI", "PlainUI", "main", "build_help", "short_name", "plain_loop"],
    "gui": ["Window", "Backend", "main", "make_app"],
    "run_api": ["main"],
}
METHODS = {
    ("api", "SecChatAPI"): ["start", "stop", "info", "my_card", "nodes", "find", "rotate", "connect", "accept",
                            "reject", "close", "send_text", "send_file", "accept_file", "reject_file", "start_stream",
                            "stream_send", "stream_close", "call", "accept_call", "reject_call", "hangup",
                            "mute", "set_call_option", "call_info", "voice_settings", "set_voice_device", "mic_level",
                            "voice_test", "play_test_tone", "transfer_list", "set_history", "clear_chat", "remove_chat", "set_level",
                            "set_privacy", "set_nickname", "set_download_dir", "list_contacts", "add_contact", "chat_list", "history"],
    ("core", "Client"): ["connect", "start", "close", "request_conn", "accept_conn", "send_text", "send_file",
                         "start_stream", "set_sink", "end_call", "rotate_conn", "publish_directory", "find_card",
                         "export_state", "import_state"],
}


def main(smoke: bool):
    print("Python", sys.version.split()[0], "on", sys.platform)
    if sys.version_info < (3, 10):
        bad("Python 3.10 or newer is needed")
    try:
        import cryptography
        major = int(cryptography.__version__.split(".")[0])
        print("cryptography", cryptography.__version__)
        if major < 42:
            bad("cryptography 42 or newer is needed: pip install -U cryptography")
    except ImportError:
        bad("cryptography is missing: pip install cryptography")
    try:
        import prompt_toolkit
        print("prompt_toolkit", prompt_toolkit.__version__)
    except ImportError:
        print("  note: prompt_toolkit is missing. The TUI needs it: pip install prompt_toolkit")
    try:
        import numpy
        print("numpy", numpy.__version__, "(better noise suppression)")
    except ImportError:
        print("  note: numpy is not installed. Calls use the simple noise gate.")

    print("Stale files:")
    for name in STALE:
        if (HERE / name).exists():
            bad("%s is from an older version. Delete it." % name)
    print("  none" if not any((HERE / n).exists() for n in STALE) else "")

    print("Modules and functions:")
    for mod, names in EXPECTED.items():
        try:
            module = importlib.import_module(mod)
        except ModuleNotFoundError as exc:
            if exc.name == "prompt_toolkit":
                print("  %s.py skipped: prompt_toolkit is not installed" % mod)
            else:
                bad("%s.py needs the package %s: pip install %s" % (mod, exc.name, exc.name))
            continue
        except Exception as exc:
            bad("%s.py does not import: %r" % (mod, exc))
            continue
        missing = [n for n in names if not hasattr(module, n)]
        if missing:
            bad("%s.py is missing %s. The file is from another version." % (mod, ", ".join(missing)))
        where = Path(module.__file__).resolve().parent
        if where != HERE:
            bad("%s was imported from %s, not from this folder" % (mod, where))
    for (mod, cls), methods in METHODS.items():
        try:
            klass = getattr(importlib.import_module(mod), cls)
        except Exception:
            continue
        missing = [m for m in methods if not hasattr(klass, m)]
        if missing:
            bad("%s.%s is missing %s. The file is from another version." % (mod, cls, ", ".join(missing)))

    manifest = HERE / "MANIFEST.txt"
    if manifest.exists():
        print("File hashes:")
        for line in manifest.read_text().splitlines():
            digest, name = line.split(None, 1)
            path = HERE / name.strip()
            if not path.exists():
                bad("%s is missing" % name)
            elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                bad("%s differs from the release (old, edited or from another version)" % name)

    if smoke and not problems:
        asyncio.run(smoke_test())
    print()
    print("ALL GOOD" if not problems else "%d problem(s) found. Fix them and run again." % len(problems))
    sys.exit(1 if problems else 0)


async def smoke_test():
    """A node and two clients in one process: connection, text, ratchet, a short synthetic call."""
    os.environ.setdefault("SECCHAT_SCRYPT_N", "4096")
    import node as N
    from api import load_api
    from common import fingerprint
    from cryptography.hazmat.primitives.asymmetric import rsa
    print("Smoke test:")
    key = rsa.generate_private_key(65537, 2048)
    node = N.Node(key)
    server = await asyncio.start_server(node.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    srv = "127.0.0.1:%d@%s" % (port, fingerprint(key.public_key()))
    tmp = Path(tempfile.mkdtemp())
    events = {"a": [], "b": []}
    apis = {}
    for name in "ab":
        api = load_api(tmp / name, b"pw", servers=[srv], rsa_bits=2048)
        api.cfg["privacy"]["p2p"] = "off"
        api.cfg["call"]["noise"] = "gate"
        api.calls.synthetic = {"cap": {"tone": 440.0}, "play": {}}
        api.add_listener(events[name].append)
        await api.start(lambda fp: True)
        apis[name] = api
    a, b = apis["a"], apis["b"]

    async def until(cond, seconds=30):
        for _ in range(int(seconds * 10)):
            if cond():
                return True
            await asyncio.sleep(0.1)
        return False

    await a.connect(b.my_card())
    ok = await until(lambda: any(e["type"] == "conn_request" for e in events["b"]))
    print("  request arrives:", ok)
    await b.accept(a.id)
    ok = ok and await until(lambda: any(e["type"] == "conn_open" for e in events["a"]))
    print("  connection open on both sides:", ok)
    await a.send_text(b.id, "hello")
    ok2 = await until(lambda: any(e["type"] == "message_status" and e["status"] == "delivered" for e in events["a"]))
    print("  text delivered and acked:", ok2)
    await a.call(b.id)
    await until(lambda: any(e["type"] == "call_incoming" for e in events["b"]))
    await b.accept_call()
    ok3 = await until(lambda: a.call_info() and b.call_info() and a.call_info()["state"] == b.call_info()["state"] == "active")
    await asyncio.sleep(2)
    got = b.call_info()["received"] if b.call_info() else 0
    print("  call active, frames received by B:", got)
    await a.hangup()
    await asyncio.sleep(1)
    await a.stop()
    await b.stop()
    for name, flag in (("connection", ok), ("text", ok2), ("call", ok3 and got > 50)):
        if not flag:
            bad("smoke test failed: %s" % name)


if __name__ == "__main__":
    main("--smoke" in sys.argv)
