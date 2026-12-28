"""Run the SecChat desktop window together with the local JSON API.

The API server lives in the same process as the window, so one process owns
the profile. Two clients on one profile would overwrite the ratchet state.

Run: python discord_extention/gui_api.py [--api-port 7777] [gui options]
The GUI options are the same as for gui.py: --home, --server, --rsa-bits.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gui  # noqa: E402
from api import LocalAPIServer  # noqa: E402


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--api-port", type=int, default=7777)
    known, rest = ap.parse_known_args()
    sys.argv = [sys.argv[0]] + rest

    original = gui.Window._logged_in

    def logged_in(self, api):
        original(self, api)

        async def serve():
            old = getattr(self, "_api_server", None)
            if old is not None:
                try:
                    await old.stop()
                except Exception:
                    pass
            server = LocalAPIServer(api, "127.0.0.1", known.api_port)
            try:
                port = await server.start()
            except OSError as exc:
                print("Local API failed on port %d: %s" % (known.api_port, exc), flush=True)
                return
            self._api_server = server
            print("Local API: 127.0.0.1:%d" % port, flush=True)
            print("Token file: %s" % server.token_path, flush=True)

        self.backend.submit(serve())

    gui.Window._logged_in = logged_in
    gui.main()


if __name__ == "__main__":
    main()
