# SecChat overlay for Discord

A separate window on top of Discord. It renders the SecChat chats and sends
text through the SecChat local API. SecChat itself is not modified.

```
Discord page  ->  HTTP 127.0.0.1:3000  ->  TCP 127.0.0.1:7777  ->  SecChat
              (bridge.py)                (run_api.py)
```

| File | What it does |
|---|---|
| `start.py` | One command: the window, the local API and the bridge. |
| `gui_api.py` | The window plus the local API in one process. |
| `bridge.py` | Keeps the TCP connection to SecChat, queues events, serves them over HTTP. |
| `script.js` | The window. Shadow DOM over the Discord page. |
| `snippet.js` | The loader you paste into the Discord console. |

## Start

The local API must run in the same process as the client. One profile must
have one owner, because two clients would overwrite the ratchet state.
`gui.py` alone starts no local API, so the overlay stays offline.

1. Install the dependencies: `pip install -r discord_extention/requirements.txt`
2. Start everything with one command: `python discord_extention/start.py --server HOST:19900@FP`
3. Open Discord and the developer console (Ctrl+Shift+I).
4. Paste the contents of `snippet.js` into the console and press Enter.

`start.py` starts the SecChat window, the local API on port 7777 and the bridge
on port 3000. Closing the window stops the bridge.

Without the window: run `python run_api.py --server HOST:19900@FP --port 7777`
and `python discord_extention/bridge.py` in two terminals.

The bridge reads `~/.secchat/api_token` and reconnects by itself after a SecChat
restart. Press Esc to hide or show the window. The status line shows the reason
when the bridge cannot reach SecChat. `curl 127.0.0.1:3000/api/health` shows the
port, the token path and the last error.

## What it does

- Chat list with unread badges and connection state.
- Message history, text sending, status of your messages.
- Connection requests: accept or reject, the peer is saved by nickname.
- Contact card: view and copy.
- Files: accept or reject an offer, send by a local path.
- Calls: start, answer, decline, hang up, mute.

## Limits

1. A browser cannot open a raw TCP socket. The bridge is required.
2. The bridge listens on `127.0.0.1` only.
3. A file to send needs a path on this machine. There is no file dialog.
4. The window shows the last 300 history lines per chat.
