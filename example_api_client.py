"""Example program that talks to run_api.py over the local JSON API.
Run: python example_api_client.py 7777 ~/.secchat/api_token <name, id or card> "hello" """
import asyncio
import json
import sys


class LocalClient:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.next_id = 1
        self.events = asyncio.Queue()
        self.waiting = {}
        asyncio.create_task(self._read())

    async def _read(self):
        while line := await self.reader.readline():
            msg = json.loads(line)
            if "event" in msg:
                self.events.put_nowait(msg["event"])
            elif msg.get("id") in self.waiting:
                self.waiting.pop(msg["id"]).set_result(msg)

    async def call(self, method, **params):
        rid, self.next_id = self.next_id, self.next_id + 1
        fut = self.waiting[rid] = asyncio.get_running_loop().create_future()
        self.writer.write(json.dumps({"id": rid, "method": method, "params": params}).encode() + b"\n")
        await self.writer.drain()
        msg = await fut
        if "error" in msg:
            raise RuntimeError(msg["error"])
        return msg["result"]


async def main(port, token_path, peer, text):
    reader, writer = await asyncio.open_connection("127.0.0.1", int(port), limit=1 << 23)
    api = LocalClient(reader, writer)
    await api.call("auth", token=open(token_path).read().strip())
    await api.call("subscribe")
    print("me:", (await api.call("info"))["id"])
    await api.call("connect", ref=peer)           # the peer must accept
    while (await api.events.get()).get("type") != "conn_open":
        pass
    await api.call("send_text", ref=peer, text=text)
    while True:
        event = await api.events.get()
        print(event)
        if event.get("type") == "message_status" and event["status"] in ("delivered", "failed"):
            break


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:5]))
