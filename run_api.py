"""Headless client. It runs the local JSON API and no UI.
Run: python run_api.py --server host:19900 --port 7777
Set SECCHAT_PASSWORD to skip the password prompt."""
import argparse
import asyncio
import getpass
import os
import sys

from api import LocalAPIServer, load_api
from store import WrongPassword


def trust_prompt(fp):
    print("Node key fingerprint:", fp)
    return input("Trust this node? [y/N] ").strip().lower() == "y"


async def amain(args):
    password = (os.environ.get("SECCHAT_PASSWORD") or getpass.getpass("Password for your private key: ")).encode()
    if not password:
        sys.exit("The password cannot be empty.")
    try:
        api = load_api(args.home, password, args.server, args.rsa_bits)
    except WrongPassword:
        sys.exit("Wrong password.")
    await api.start(trust_prompt)
    local = LocalAPIServer(api, "127.0.0.1", args.port)
    port = await local.start()
    print("Your ID:", api.id)
    print("Local API: 127.0.0.1:%d" % port)
    print("Token file:", local.token_path)
    try:
        await asyncio.Event().wait()
    finally:
        await local.stop()
        await api.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default="~/.secchat")
    ap.add_argument("--server", action="append", metavar="HOST:PORT[@FP]",
                    help="a node. Repeat for more nodes.")
    ap.add_argument("--rsa-bits", type=int, choices=(2048, 3072, 4096))
    ap.add_argument("--port", type=int, default=7777, help="local API port (0 = any)")
    try:
        asyncio.run(amain(ap.parse_args()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
