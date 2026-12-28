# SecChat API and design

## How it works

```
 client A ──┐                               ┌── client B
            ├── node 1 ── node 2 ── node 3 ─┤
 client A' ─┘     (mesh, relay by token)     └── ...
 client A <════ direct P2P link (TCP) ═════> client B     used first when it works
```

| Part | What it does |
|---|---|
| Node | Relays opaque blobs between mailboxes. Nodes form a mesh and route between each other. |
| Mailbox | A random 128-bit token on one node. One mailbox per contact. It holds encrypted blobs until the owner reads them (store and forward). |
| Sealed sender | The sender key and the signature are inside the ciphertext. A node sees only a random blob. |
| Contact card | A signed string with your public key and your intro mailbox. Share it out of band. |
| Directory | Optional. Lets a peer find your card by your 32 hex ID. Nodes see only a slow hash and an encrypted record. |
| Direct link | After a connection opens, peers try a direct TCP link. It is checked with the secret of the connection. If it fails, the mailboxes carry the traffic. |

### What a node knows

| Item | Known to a node? |
|---|---|
| Your ID or public key | No |
| Contact names, nicknames | No |
| Message text, file names, file data | No |
| Who talks to whom | No. It sees random mailbox tokens. A sender can post through a node that does not host the mailbox, so no single node sees both sides. |
| Your IP address and the time of traffic | Yes |
| Rough size of traffic | Only a size bucket, with random padding |

Limits you must know:
1. Nodes that work together can match traffic by time and IP. There is no onion routing.
2. An ID has 128 bits (32 hex digits), so a forged key with the same ID is not feasible. For very high risk, still compare the full fingerprint (`/find`, `/me`) in a second channel.
3. Mailbox queues live in memory. A node restart drops them. Texts wait unacked and are sent again.
4. A direct link shows your IP address to that peer. Set `/p2p off` to avoid it. Only TCP is used and there is no STUN, so strict NAT blocks it and the mailboxes carry the traffic.
5. A first contact needs a card, or the peer must publish to the directory (`directory: true` in `config.json`).

## Python API

```python
import asyncio
from api import load_api

async def main():
    api = load_api("~/.secchat", b"password", servers=["HOST:19900@FINGERPRINT"])
    api.add_listener(print)                      # every event as a dict
    await api.start(lambda fp: input(fp + " trust? ") == "y")
    print(api.my_card())                         # give this to a peer
    await api.connect("secchat:...")             # card, ID or contact name. The peer must accept.
    await asyncio.sleep(10)
    await api.send_text("bob", "hello")
    await asyncio.sleep(5)
    await api.stop()

asyncio.run(main())
```

### Methods

| Method | What it does |
|---|---|
| `await start(trust_cb)` | Connect to the nodes, pin their keys, start background work. |
| `await stop()` | Stop everything. |
| `info()` | Own ID, fingerprint, nodes, status, levels, privacy. |
| `my_card()` | Your contact card string. |
| `nodes()` | State of the node links. |
| `await find(ref)` | Look up an ID in the blinded directory. Returns nick and key fingerprint. |
| `list_contacts()`, `add_contact(name, peer, auto_accept=False)`, `remove_contact(ref)`, `rename_contact(ref, new)` | Address book. `peer` is an ID or a card. |
| `resolve(ref)` | Name, ID or card to ID. |
| `await connect(ref)` | Ask for a connection. `ref` is a name, an ID or a card. |
| `await accept(ref, save_as=None)`, `await reject(ref)`, `await close(ref)` | Answer or end a connection. |
| `await rotate(ref)` | Move your mailbox for this peer to a new one. |
| `chat_list()`, `history(ref, limit=100)`, `mark_read(peer)` | Chats. |
| `await send_text(ref, text)` | Send text. Returns a message ID. |
| `await send_file(ref, path)`, `await accept_file(id, path=None)`, `await reject_file(id)`, `transfers()` | Files. `path` is the output file. `accept_file` also accepts a stream id. `reject_file` declines an offer, so the sender stops waiting. |
| `await start_stream(ref)`, `await stream_send(sid, data)`, `await stream_close(sid)` | Live frames. `stream_send` returns False if a frame was dropped. |
| `await call(ref)` | Ring a peer. Returns a call ID. |
| `await accept_call(cid=None)`, `await reject_call(cid=None)` | Answer or decline the ringing call. |
| `await hangup(ref=None)` | End a call. |
| `mute(on=True)` | Mute the microphone. The sound stops, the stream keeps its rate. |
| `set_call_option(name, value)` | One voice setting. See *Voice settings*. |
| `voice_settings()` | Numbered input and output devices (the current one is marked) and all call options. |
| `set_voice_device(kind, choice)` | `kind` is `input` or `output`. `choice` is a number from `voice_settings`, a device id, or `default`. |
| `await mic_level(seconds=3, on_level=None)` | Microphone level in dBFS every 0.25 s. Not available during a call. |
| `await voice_test(seconds=3)` | Record with all voice settings and play it back. Not available during a call. |
| `await play_test_tone()` | A test tone on the speaker. |
| `transfer_list()` | Active file transfers and the ones that ended in the last 8 s. Each has `name`, `dir`, `state`, `bytes`, `size`, `percent`, `speed` (bytes per second), `eta` (seconds or None), `elapsed`. |
| `call_info()` | The current call as a dict, or None. |
| `set_level(name, aes_bits)` | `transport`, `text`, `file`, `stream`. Bits: 128, 192, 256. |
| `set_privacy(name, level)` | `padding`: off, low, high. `cover`: off, low, medium, high. `p2p`: on, off. |
| `set_nickname(text)` | Name sent in your requests. |
| `set_download_dir(path)` | Folder for received files and streams. An empty path uses `<profile>/downloads`. |
| `set_history(save=None, limit=None)` | Save the chats in the encrypted profile (default on, 1000 lines per chat). Off removes the saved chats. |
| `clear_chat(ref=None)` | Empty one chat, also in the saved history. Without `ref` the system messages. |
| `await remove_chat(ref)` | Close the connection and remove the chat with its saved history. |

`ref` is a contact name, a 32 hex digit ID or a card.

### Events

Every event is a dict with a `type` key.

| type | Extra keys |
|---|---|
| `message` | `peer`, `name`, `text`, `mid` |
| `message_status` | `peer`, `mid`, `status`: `queued`, `sent`, `delivered`, `failed` |
| `conn_request` | `peer`, `name`, `nick` |
| `conn_requested`, `conn_open`, `conn_closed`, `conn_rejected`, `conn_expired` | `peer`, `name` |
| `p2p_up`, `p2p_down` | `peer`, `name` |
| `node_up`, `node_down` | `node` |
| `status` | `status`: `online`, `offline`, `fatal` |
| `file_offer` | `peer`, `fid`, `file`, `size` |
| `file_prepare` | `peer`, `name`, `file`, `bytes`, `size`. The sender hashes the file before the offer. |
| `file_progress` | `fid`, `peer`, `name`, `dir`, `done`, `total` (chunks), `bytes`, `size`, `percent`, `speed` (bytes per second, a moving average), `eta` (seconds or None). About four times a second. |
| `file_done`, `file_sent`, `file_delivered`, `file_paused`, `file_failed` | `fid`, `peer` |
| `file_declined` | `peer`, `fid`, `name`, `dir`: `in` or `out` |
| `stream_offer`, `stream_end` | `peer`, `sid` |
| `call_ringing`, `call_incoming`, `call_active`, `call_mute` | `peer`, `name`, `cid` (`muted` for `call_mute`) |
| `call_ended` | `peer`, `cid`, `reason`, `seconds`, `sent`, `received`, `lost`, `late`, `underruns` |
| `call_stats` | `peer`, `cid`, every 5 s: `sent`, `received`, `lost`, `late`, `underruns`, `bad` |
| `stream_frame` | `peer`, `sid`, `seq`, `data` (bytes) |
| `system`, `contacts` | `text` for `system` |
| `note` | `peer`, `name`, `text`. A line that was added to a chat, such as a connection, a file or a call event. |

## Local JSON API

1. Start it: `python run_api.py --server HOST:19900@FP --port 7777`.
2. Read the token from `~/.secchat/api_token`.
3. Open a TCP connection to `127.0.0.1:7777`.
4. Send `{"id":1,"method":"auth","params":{"token":"..."}}` first.
5. Send one JSON object per line. Each answer has the same `id`.
6. Send `subscribe` to get events as `{"event": {...}}` lines.

Methods are the Python methods above, without `start`, `stop`, `resolve`, `add_listener` and `subscribe`.
Binary data (`stream_send` input and `stream_frame` output) uses base64.
The server listens on `127.0.0.1` only. See `example_api_client.py`.

## Voice calls

| Part | Details |
|---|---|
| Signaling | A call is two live streams, one in each direction, and a few control messages. The streams use the stream encryption level (`/level stream 128, 192 or 256`). The ratcheted messages carry their keys. |
| Path | The direct link when it is up. Otherwise the nodes, with live frames that are never stored. The path changes by itself. |
| Audio | 16 kHz or 8 kHz, mono, 20 ms frames. IMA ADPCM, 4 bits per sample: 65 kbit/s at 16 kHz and 34 kbit/s at 8 kHz. Every frame decodes alone, so a lost frame hurts only 20 ms. |
| Constant rate | Frames have a constant size and a constant rate. Muting and silence send the same traffic, so the traffic does not show who is speaking. |
| Jitter buffer | 80 ms by default. It puts frames in order and hides a lost frame with a fading copy of the last one. |
| Noise suppression | `gate` is pure Python. `spectral` needs numpy and falls back to `gate` if numpy is missing. In my test with white noise and speech-like bursts, the gate cut the noise in pauses by 17 dB and the spectral method by 22 dB. Under speech only the spectral method helps: the error against clean speech fell from 693 to 310. A steady tone counts as noise for it. |
| Ringing | 45 s (`call.ring_s`). A second call while you talk is refused with a busy answer. |
| Failsafe | A node outage of a few seconds only drops frames, and the call goes on. After 5 s without any path, the call ends. |

## Voice settings

| Option | Values | Applies |
|---|---|---|
| `input`, `output` | A device from `voice_settings()`: a number, an id, or `default`. | next call |
| `input_gain` | 0.1 to 8. Check it with the level meter: speech should be near -20 dB. | at once |
| `output_volume` | 0 to 3 | at once |
| `agc` | true or false. Automatic gain control. It moves only with speech, never with silence. A steady tone is not speech. | at once |
| `noise` | `off`, `gate`, `spectral` | at once |
| `noise_strength` | `low`, `medium`, `high` | at once |
| `rate` | 8000 or 16000 | next call |
| `frame_ms` | 10, 20 or 40 | next call |
| `jitter_ms` | 20 to 500 | next call |
| `ring_s` | seconds of ringing | next call |
| `backend` | `auto`, `alsa`, `winmm`. The tests use `synthetic`. | next call |

The chain of the microphone is: gain, noise suppression, automatic gain control, limiter.
In the TUI: `/voice`, `/voice input 1`, `/voice gain 1.5`, `/voice level`, `/voice test`. See `/help voice`.

Each sound device is opened, used and closed by one thread only. A device that is closed by another thread crashes ALSA and its PulseAudio and PipeWire plugins, so ending a call only asks the threads to stop and waits for them.

Devices:
- Linux: ALSA through `libasound` (the package `libasound2`, present on almost every desktop). Use `default`, `pulse` (PulseAudio and PipeWire), or `plughw:CARD,DEVICE`.
- Windows: `winmm.dll`, part of Windows. Leave the device empty for the default, or give the number from `python audio.py --list`.

Check your hardware: `python audio.py --list`, `python audio.py --tone`, `python audio.py --loopback 5` (use a headset).

Limits of calls:
1. There is no echo cancellation. Use a headset, or the speaker will feed back into the microphone.
2. The first 100 ms of a call can sound cut while the noise estimate starts. The estimate assumes that the call starts with noise and not with speech.
3. The delay is the jitter buffer plus the network, usually 150 to 300 ms through nodes and less on a direct link.
4. ADPCM is plain telephone quality. It is not Opus.

## Dummy traffic

A dummy frame must not be a signature. A fixed rate, a rare tiny frame or sizes that differ from real frames would
tell an observer that the program is running and when you really talk. So:

| Property | How |
|---|---|
| Sizes | Drawn from the sizes of the real frames of the same link. Until real frames are known, from a default mix. |
| Timing | A random process whose rate drifts and has short bursts. There is no fixed period. |
| Look | To a node a dummy frame is a live post, to a client it is a pushed message. Some pushes are acknowledged and some are not, as with real traffic. Dummy frames also go to peers and over direct links. |
| Load | While real data flows fast, dummy frames slow down to a quarter. |

| Level | Frames per second per link and direction | Cost per link and direction |
|---|---|---|
| `off` | 0 | 0 |
| `low` | 0.3 | about 0.6 KB/s, 50 MB per day |
| `medium` (default) | 1.5 | about 2.2 KB/s, 190 MB per day |
| `high` | 4 | about 7 KB/s, 600 MB per day |

Measured on the link from a client to a node, with idle against active periods (the KS distance of the size distributions; 0 means equal; about 0.14 is the noise level of the test):
old dummy traffic 0.38, `medium` 0.23, `high` 0.12. The old traffic had 0.4 frames per second.
A node sets its own level with `--cover`.

Limits: a node knows which posts go to a mailbox that does not exist. The shape of the traffic is still not the shape of normal web traffic. A big file transfer is visible as a burst. This hides when you talk, not that you use the program.

## Saved state and history

| What | Where | Why |
|---|---|---|
| Open connections, keys, the ratchets, the mailbox keys | `conns.enc` | Nobody has to accept again after a restart. |
| Texts that are not acknowledged yet | `conns.enc` | They are sent again. |
| Ids of messages already seen | `conns.enc` | A repeated message does not show twice. |
| Chats | `chats.enc` | The history is back after a restart. `history.limit` lines per chat. |

Everything is in the encrypted profile. It is written once a second when something changed, and at a normal exit.
After a restart the sending chain skips 200 keys, so a key that was used just before a crash is never used again.
Consequence: with the profile and the password, someone can read your saved chats and the current ratchet state. Old message keys are still gone.
Turn the history off with `/history off`. The saved chats are deleted. Connections still survive a restart.

## Protection of messages and data

| Measure | Details |
|---|---|
| Ratchet | Texts, acks, offers and control messages use a Double Ratchet. Every message has its own key and the key is deleted after use. A stolen device state cannot open old messages. A new DH step on every change of direction heals the channel after a leak. Replayed, forged or reordered messages are handled. Chunk and stream frames use a separate bulk key, and the secrets for them travel inside ratcheted messages. |
| Inner layer | The text keeps its own RSA-OAEP, AES-GCM and RSA-PSS layer under the ratchet. |
| 128-bit IDs | A user ID is 32 hex digits. A node ID, a file ID and a stream ID stay at 16 hex digits. Nodes are pinned by the full fingerprint. |
| File integrity | The sender hashes every chunk before the offer and sends a root hash. Before each chunk is encrypted, its hash is compared again. If the file changed, the transfer stops on both sides. A key and a nonce never meet two different plaintexts. The receiver checks the root hash at the end. |
| Peer addresses for P2P | Loopback, link-local, reserved and multicast addresses and ports below 1024 are refused. A private address is accepted only in the same /24 as one of your own addresses. One attempt per 20 s per peer and a global dial limit apply. |
| Proof of work | A connection request needs 18 bits of work. Nothing is decrypted before the check. A directory record needs 20 bits of work. |
| Node limits | Per IP: new connections, open connections, mailboxes. Per connection: posts, other requests, directory records. |
| Encrypted profile | Identity key, settings, node pins, contacts, cards and the intro mailbox key are stored in encrypted files (`*.enc`). The key comes from your password with scrypt (128 MiB, `SECCHAT_SCRYPT_N` changes the cost). Every file is AES-256-GCM. Old plain files are moved into the vault and deleted. |
| Local API token | New for every run. The file is removed when the program stops. |
| Display | Control characters and direction overrides from peers are removed from nicknames and text. |

Not encrypted on disk: received files in the downloads folder and TUI exports. Chat history is saved in `chats.enc` while `history.save` is true. The default is true.

## Failsafe behavior

| Problem | What happens |
|---|---|
| A node link drops | That link reconnects with growing random delays (1 s up to 60 s). The other links keep working. |
| A node key changes | The client stops with a `fatal` status. It never reconnects to a changed key. |
| Silent link | No frame for 45 s ends the link and starts a reconnect. |
| Your mailbox node is down for 60 s | The client moves the mailbox to another node and tells the peer. |
| Mailbox age | The mailbox rotates every 24 h (`privacy.rotate_h`). The old one stays 2 minutes. |
| The recipient is offline | The node queue holds the blob (7 days, 1000 messages per mailbox). |
| Text without ack | Sent again every 8 s. Marked `failed` after 10 minutes. |
| File transfer cut | The receiver asks for the missing chunks after a reconnect or 15 s of silence. |
| Direct link breaks | Traffic switches to the mailboxes at once. The client tries the direct link again every 60 s. |
| Stream cut | Frames drop. Streams are live, so they never retry and never wait in a queue. |

## Traffic hiding

| Measure | Setting |
|---|---|
| Every frame has random padding. Sizes fall into buckets with random extra bytes. | `privacy.padding` |
| Dummy frames to the nodes, to connected peers and on direct links. See *Dummy traffic*. | `privacy.cover` |
| The handshake has random length, masked headers and no fixed bytes. The node key travels encrypted. | always on |
| The length header of every frame is masked with a keyed stream. | always on |
| Stored blobs have no labels, no sender and no fixed layout. | always on |

A wrong password cannot be tested without the vault, so an attacker who copies the profile can try passwords offline. The scrypt cost slows this down. Use a long password.

## The TUI screen

| Part | What it shows |
|---|---|
| Left | The chat list: `*` open, `=` direct link, `~` you asked, `?` the peer asks, `-` closed. It is narrower on a small terminal and hidden below 80 columns. Unread chats then show in the status line. |
| Middle | The active chat, wrapped to its width. A scroll bar is on its right edge. |
| Above the status line | The transfers panel. Each file shows a progress bar, percent, size done and total, speed, ETA. Hashing of a big file before the offer is shown the same way. |
| Status line | State, active chat, call with timer and microphone level, a running command, retry countdown, scroll position. |

Sizes are shown as `1.63 GiB`. `/transfers` also shows the exact bytes. The API keeps raw numbers.

| Keys | Action |
|---|---|
| PageUp, PageDown | Scroll one page. |
| Ctrl+Up, Ctrl+Down | Scroll three rows. |
| Ctrl+Home, Ctrl+End | Oldest rows, newest rows. |
| Up, Down | Scroll three rows. Most terminals send them for the mouse wheel. |
| Mouse wheel | The mouse is not captured by default. `/mouse on` or `--mouse` captures it. |
| Ctrl+N, Ctrl+P | Next chat, previous chat. |
| `/help [section]` | Full screen help. It fits the width of the terminal. `q` or Esc close it. |

While you scroll up, new rows do not move the view. The status line counts them.

## Copying and saving

| Command | Result |
|---|---|
| `/copy [last, card, id, fp, view, all]` | Puts the text in the clipboard of the terminal with OSC 52. A card is copied in one piece. |
| `/save [file] [what]` | Writes the text to a file. Without a name: `exports/` in the profile. The file is not encrypted. |
| `python tui.py --plain` | Line mode. No full screen: output scrolls in the normal terminal, so selecting and the scroll back of the terminal work. |

## Node

`python node.py` listens on port 19900. It logs everything by default: connections with the IP, the end of every session with duration and traffic,
a statistics line every 30 s, node links and routes. `-q` shows only the important lines. `--cover off|low|medium|high` sets the dummy traffic of the node.
