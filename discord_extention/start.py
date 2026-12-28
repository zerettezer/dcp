"""One command: SecChat window, local API and the HTTP bridge.

Run: python discord_extention/start.py --server HOST:19900@FP

The window and the API live in one process, so one process owns the profile.
The bridge runs as a child process and stops when the window closes.
"""
import argparse
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import gui_api  # noqa: E402


def launch_bridge(home, api_port, port):
    cmd = [
        sys.executable, str(HERE / "bridge.py"),
        "--home", home,
        "--api-port", str(api_port),
        "--port", str(port),
    ]
    return subprocess.Popen(cmd, cwd=str(HERE))


def wait_bridge(port, timeout=6.0):
    url = "http://127.0.0.1:%d/api/health" % port
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except OSError:
            time.sleep(0.2)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default="~/.secchat", help="profile folder")
    ap.add_argument("--server", action="append", default=[], metavar="HOST:PORT[@FP]",
                    help="a node. Repeat for more nodes.")
    ap.add_argument("--rsa-bits", type=int, choices=(2048, 3072, 4096))
    ap.add_argument("--api-port", type=int, default=7777, help="port for the local JSON API")
    ap.add_argument("--bridge-port", type=int, default=3000, help="port for the HTTP bridge and the JS files")
    args = ap.parse_args()

    child = launch_bridge(args.home, args.api_port, args.bridge_port)
    if wait_bridge(args.bridge_port):
        print("Bridge: http://127.0.0.1:%d" % args.bridge_port, flush=True)
        print("Snippet URL: http://127.0.0.1:%d/js/script.js" % args.bridge_port, flush=True)
    else:
        print("Bridge did not answer on port %d. Is the port busy?" % args.bridge_port, flush=True)

    sys.argv = [str(HERE / "gui_api.py"), "--home", args.home, "--api-port", str(args.api_port)]
    for server in args.server:
        sys.argv += ["--server", server]
    if args.rsa_bits:
        sys.argv += ["--rsa-bits", str(args.rsa_bits)]

    code = 0
    try:
        gui_api.main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    finally:
        child.terminate()
        try:
            child.wait(5)
        except subprocess.TimeoutExpired:
            child.kill()
    sys.exit(code)


if __name__ == "__main__":
    main()
