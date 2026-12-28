# DCP — Decentralized Chatting Protocol

Start one or more relay nodes, then connect a client to them. DCP carries text, files, and live streams between clients through the nodes or a direct TCP link. This repository contains the protocol implementation and three clients: a terminal UI, a desktop GUI, and a local JSON API.

The code keeps the earlier internal name SecChat. Visible names include `SecChatAPI`, the default profile folder `~/.secchat`, the contact card prefix `secchat:`, and the `SECCHAT_*` environment variables.

## Install

DCP needs Python 3.10 or newer. The script `check.py` rejects older versions.

```bash
pip install -r requirements.txt
```

`requirements.txt` lists `cryptography>=42`, `prompt_toolkit>=3.0`, and `PyQt6>=6.6`. The protocol, the node, and the JSON API need `cryptography` only. The TUI needs `prompt_toolkit`. The GUI needs `PyQt6`.

On Linux, `audio.py` loads the ALSA library from `libasound2` with `ctypes`. On Windows, `audio.py` loads `winmm.dll`.

The optional package `numpy` enables the `spectral` noise suppressor. Without `numpy`, the `spectral` setting falls back to `gate` and emits a system note.

`gui.py` needs `libxcb-cursor0` on X11 with Qt 6.5 or newer. `QT_QPA_PLATFORM=wayland` selects Wayland. The optional package `ffmpeg` provides video previews and the MP3 ringtone in `gui.py`.

## Run

1. Start the first node with the default port 19900.

```bash
python node.py
```

The node listens on `0.0.0.0:19900` and prints the fingerprint and a peer string. When `node_key.pem` is missing, the node creates it with a 3072-bit RSA key.

2. Start a second node and link both nodes. Both nodes must list each other.

```bash
python node.py --port 19901 --peer HOST1:19900@FP1
python node.py --port 19900 --peer HOST2:19901@FP2
```

If the first node is running, restart it with its `--peer` option.

3. Start one client.

```bash
python gui.py --server HOST1:19900@FP1
python tui.py --server HOST1:19900@FP1 --server HOST2:19901@FP2
python run_api.py --server HOST1:19900@FP1 --port 7777
```

The first start creates the profile in `~/.secchat` and asks for a password. The GUI login card takes the profile folder, the password, and the node list. The TUI shows the command reference with `/help`.

4. Give your contact card to a peer by another channel. The peer connects with the card, the user ID, or a contact name. The TUI command `/card` shows the card. The GUI shows the card in Settings → My card.

## Components

- `common.py`: frame packing, masked handshake, `SecureChannel`, IDs, proof of work, padding, `TokenBucket`, `SizeModel`, and `RateModel`.
- `e2e.py`: `seal_anon`, `unseal_anon`, `Ratchet`, `conn_seal`, `conn_open`, `derive_conn_key`, `derive_bulk_key`, `seal_chunk`, `open_chunk`, `pad_plain`, and `unpad_plain`.
- `store.py`: `Vault` and `WrongPassword`. It reads and writes the encrypted `*.enc` files.
- `core.py`: the `Client` engine, `DEFAULT_CFG`, `check_cfg`, `load_cfg`, `load_identity`, cards, connections, mailboxes, directory, files, and streams.
- `calls.py`: `CallManager` and the `Call` state.
- `audio.py`: ALSA and winmm capture and playback, `AdpcmCodec`, `JitterBuffer`, `MicChain`, noise suppressors, and the self-test CLI.
- `api.py`: `SecChatAPI`, `load_api`, and `LocalAPIServer`.
- `tui.py`: the terminal client.
- `gui.py`: the PyQt6 desktop client.
- `run_api.py`: the local JSON API process.
- `example_api_client.py`: an example client for the local JSON API.
- `fmt.py`: `human_size`, `human_speed`, `human_eta`, `human_time`, and `bar`.
- `check.py`: version checks, function checks, `MANIFEST.txt` hash checks, and the `--smoke` test.
- `discord_extention/`: the separate Discord overlay. See `discord_extention/README.md`.
- `MANIFEST.txt`: SHA-256 hashes of the main Python modules. `API.md` describes the Python API and events.

## Protocol

```text
client A --- node 1 --- node 2 --- node 3 --- client B
client A <=========== direct TCP ===========> client B
```

### Roles and transport

Two roles exist: client and relay node. Both use TCP.

A client keeps connections to `home_nodes` nodes. The default is 2. The option `--server` gives each node as `HOST:PORT` or `HOST:PORT@FINGERPRINT`. The fingerprint pins the node RSA key.

A node links to other nodes with `--peer HOST:PORT@FINGERPRINT`. A node accepts a node link only from a fingerprint in its `--peer` list.

### Link handshake

Every TCP link starts with `client_handshake` on the dialing side and `server_handshake` on the accepting side.

The dialing side sends an X25519 ephemeral public key, 32 random bytes, and an encoded AES key length. The accepting side replies with its own X25519 ephemeral key, a nonce, and an AES-GCM ciphertext. The ciphertext holds the node RSA public key in PEM form and an RSA-PSS signature over `PROTO + hello + server_ephemeral`. The dialing side verifies the signature, computes `fingerprint(pub)`, and calls `trust(fp)`.

`_derive` turns the X25519 shared secret into two AES-GCM keys and two length-mask keys. `SecureChannel` uses one key and one counter per direction. It masks each length field and pads each frame to a bucket from `BUCKETS`. The `high` padding level adds random bytes to the bucket size.

After the handshake, a client sends `{"t": "hi"}`. A node link sends `{"t": "node", "pub": PEM, "sig": signature}` and receives `{"t": "nok", "node": node_id}`.

### Node protocol

Client to node messages:

- `hi`: start the client loop after the handshake.
- `mk`: create a mailbox. Fields: `addr` (16 random bytes in hex), `pub` (Ed25519 owner key). Replies: `ok`, `error` with `exists`, `bad`, or `full`.
- `sub`: subscribe to a mailbox. Fields: `addr`, `sig`. The signature uses the mailbox Ed25519 key over `PROTO + b"sub" + challenge + addr`. Reply: `ok` or `error: denied`. The node then pushes queued messages.
- `rm`: remove a mailbox. Fields: `addr`, `sig` over `PROTO + b"rm" + challenge + addr`. Reply: `ok` or `error: denied`.
- `post`: post a blob to a mailbox. Fields: `node` (destination node ID, 8 bytes in hex), `addr`, optional `live`, optional `rid`. The body is the opaque blob. The destination node delivers locally. A transit node forwards with `fwd`. Replies: `posted`, `error: noroute`, or `error: rate`.
- `ack`: acknowledge stored message IDs. Fields: `addr`, `ids` (up to 100 IDs). The node removes them from the queue.
- `dput`: store a directory record. Fields: `key` (32 bytes in hex), `mid`, `hops`, `pow`, and the record as the body. The node checks `pow_ok(key + body, pow, DIR_POW_BITS)` and floods the record to node links.
- `dget`: read directory records for `key`. The node merges local records with `nget` answers from its node links. Reply: `dres` with packed records.
- `ping`: the node replies `pong`.

Node to client messages:

- `hello`: first frame. Fields: `challenge` (32 random bytes), `node` (node ID), `you` (the observed client address).
- `msg`: a pushed blob. Fields: `addr`, `id`, and `live` for a live push. The body is the blob.
- `ok`, `error`, `posted`, `dres`, `pong`: replies to client requests.
- `cover` posts and pushes are ignored by the client.

Node to node messages:

- `node`: identify the peer node and prove the RSA key with `sig` over `PROTO + b"node" + challenge`.
- `nok`: accept a node link. Field: `node`.
- `ann`: route announcement. Fields: `origin`, `seq`, `hops`. A node keeps the route with the largest `seq`, then the smallest `hops`. It forwards the announcement when `hops + 1 < MAX_HOPS`. `ANN_EVERY` is 30 s.
- `fwd`: forward a post. Fields: `node`, `addr`, `live`, `hops`, and the blob as the body. Each hop subtracts one from `hops`. `MAX_HOPS` is 6.
- `dput`, `nget`, `nres`: directory flooding and lookup between nodes.
- `ping`, `pong`: link keepalive.

Node limits: `IDLE_TIMEOUT` 60 s, `BOX_MAX_MSGS` 1000, `BOX_MAX_BYTES` 16 MiB, `MAX_BOXES` 200000, `MAX_BOXES_PER_IP` 500, `MAX_CONNS_PER_IP` 100, `DIR_MAX_REC` 8192, `DIR_MAX_KEYS` 20000, and `DIR_MAX_PER_KEY` 8. `MSG_TTL` is 7 days. `BOX_IDLE_TTL` is 30 days. `DIR_TTL` is 24 hours. `ROUTE_TTL` is 120 s.

`client_loop` rate limits requests with token buckets. `posts` has rate 200 and burst 400. Other requests share rate 20 and burst 60. `dput` has rate 0.05 and burst 3. Handshakes per IP use rate 1 and burst 30.

### Mailboxes

A mailbox address is 16 random bytes in hex. Each mailbox has its own Ed25519 key pair. The owner proves control with `sub`, `rm`, and `ack` signatures against the node challenge.

The contact card holds the user ID, RSA public key, nickname, timestamp, and the intro mailbox reference. `make_card` signs the JSON body with RSA-PSS and encodes it as `secchat:` plus base64url. `parse_card` verifies the signature, the ID, and the mailbox reference.

Each open connection has an input mailbox and an output mailbox reference. The intro mailbox receives connection requests. After a connection opens, the peers try a direct TCP link and use the mailboxes as the fallback.

`_post` prefers a node that does not host the destination mailbox. If the preferred node fails, it tries the other online nodes. Without a route, it dials the mailbox host from the reference.

A `live` post goes to current subscribers and is not stored. A stored post goes into `box.queue` and is pushed to subscribers. Subscribers remove stored posts with `ack`. The node drops the oldest posts when the queue exceeds `BOX_MAX_MSGS` or `BOX_MAX_BYTES`.

Mailbox rotation uses the `rot` control message. Fields: `box` (the new mailbox reference) and `n` (a counter). The peer accepts the new mailbox when `n > rot_seen`. The old mailbox stays for `BOX_GRACE_S` (120 s). `rotate_conn` and the automatic mailbox rotation use this message.

### Client frames

After a connection opens, each client frame is `pack(type, payload)`. `pack` prefixes each part with a 4-byte big-endian length.

Frame types:

- `ctl`: a JSON control message. It goes through `Ratchet.encrypt`.
- `sealed`: an `seal_anon` blob. It goes through `Ratchet.encrypt`. The inner `kind` selects the payload.
- `chunk`: a file chunk. `conn_seal(conn.bulk, ...)` wraps it. The payload is `pack(fid, index, ciphertext)`.
- `sframe`: a stream frame. `conn_seal(conn.bulk, ...)` wraps it. The payload is `pack(sid, seq, ciphertext)`.
- `cover`: dummy traffic. `conn_seal(conn.bulk, ...)` wraps it. The inner `kind` is `cover`.

`_send_frame` sends `ctl` and `sealed` through the ratchet. It sends `chunk`, `sframe`, and `cover` through `conn.bulk`. On a direct link, the SecureChannel header is `{"t": "p"}` and the body is the frame blob. On a mailbox path, the blob is posted with `post`.

Control messages (`ctl`):

- `ack`: acknowledge a text. Field: `mid`.
- `bye`: close the connection.
- `rot`: rotate the peer mailbox. Fields: `box`, `n`.
- `p2p`: offer direct link candidates. Field: `c` (at most 6 `HOST:PORT` strings).
- `facc`: accept a file or request missing chunks. Fields: `fid`, `missing` (`null` for a full accept, or a list of ranges).
- `fabort`: stop a file transfer. Field: `fid`.
- `fdone`: confirm a received file. Field: `fid`.
- `callend`: end a call. Fields: `cid`, `code`.

Sealed kinds (`sealed`):

- `text`: a chat message. Fields: `mid`, `text`.
- `foffer`: a file offer. Fields: `fid`, `name`, `size`, `chunk`, `n`, `key`, `root`.
- `fdecl`: decline a file offer. Field: `fid`.
- `sstart`: start a stream. Fields: `sid`, `key`, `meta`.
- `send`: close a stream. Field: `sid`.
- `creq`, `cacc`, `crej`: connection setup. See the next section.

`_seal_to` adds `mid` and `ts` to every sealed payload. `_fresh` rejects a message with a duplicate `mid` or with `ts` more than 600 s from the local clock. It keeps up to 20000 seen pairs in memory.

### Connection setup

1. The initiator sends a `creq` to the peer's intro mailbox. The sealed payload carries `nick`, `eph` (a new X25519 public key), `box` (the initiator's reply mailbox), and `card`.
2. The sender solves `REQ_POW_BITS` (18) proof-of-work bits over the sealed blob and prepends the 8-byte nonce to the blob.
3. The receiver checks `pow_ok` before any RSA operation. It calls `unseal_anon`, checks `kind == b"creq"` and `_fresh`, then emits `conn_request`.
4. The acceptor sends `cacc` to the mailbox in `box`. The payload carries `nick`, `eph` (a new X25519 key), `box` (the acceptor's mailbox), and `card`.
5. A rejection sends `crej` with no extra fields. The initiator drops the connection and emits `conn_rejected`.

`derive_conn_key` uses the X25519 shared secret with HKDF-SHA256. The info string is `secchat-conn-v3`. The salt is the SHA-256 of the two `id + ephemeral` pairs in sorted order. The initiator and acceptor start `Ratchet` from this key. `Ratchet` uses the initiator flag to set the first chain. `derive_bulk_key` derives the bulk key for `chunk`, `sframe`, and `cover`.

If both peers send `creq` at the same time, the lower user ID becomes the initiator. The other side adopts the request. A client keeps at most `MAX_PENDING_IN` (32) incoming requests.

The contact card can be fetched by ID through the directory. Without a card or directory record, a client cannot send `creq`.

Connection states are `out`, `in`, and `open`. `accept_conn` creates the input mailbox and sends `cacc`. `_on_cacc` derives the shared secret and opens the connection. `bye` drops it. On a dropped connection, `conn_closed` is emitted with a reason.

### Text messages

`send_text` requires an open connection. It creates a 16-hex `mid` and stores the text in `unacked`. `_transmit` sends a sealed `text` frame through the ratchet. The frame body is `{"text": ..., "mid": ...}`.

The receiver checks `_fresh`. For a new text, it sends `ack` and emits `text`. For a duplicate text, it sends `ack` again and does not emit the text. A stale text is ignored.

The sender removes the text from `unacked` on `ack` and emits `message_status` with `delivered`. `_maintain` re-sends a text after `RETRY_S` (8 s) without an ack. It gives up after `GIVE_UP_S` (600 s) and sets status `failed`. `MAX_UNACKED` is 500.

Status values are `queued`, `sent`, `delivered`, and `failed`.

### File transfer

1. The sender reads the file in chunks of `levels.file.chunk_kb` KiB (default 64). It hashes each chunk with SHA-256.
2. The root hash is SHA-256 over the concatenated chunk hashes. The sender picks a 16-hex `fid` and a random file key.
3. The sender sends `foffer` with `fid`, `name`, `size`, `chunk`, `n`, `key`, and `root`.
4. The receiver validates the fields, stores the offer, and emits `file_offer`.
5. `accept` chooses the output path, creates a `.part` file, and sends `facc` with `missing: null`.
6. The sender reads each chunk, checks its SHA-256 against the stored hash, encrypts it with `seal_chunk`, and sends a `chunk` frame with `live=True`.
7. The receiver decrypts, checks the chunk length, writes at the chunk offset, records the chunk hash, and emits `file_progress`.
8. After the last chunk, the receiver checks the root hash, replaces the `.part` file with the final name, emits `file_done`, and sends `fdone`.

`seal_chunk` uses AES-GCM with a per-file key. The nonce is a 4-byte zero prefix plus the 8-byte chunk index. The AAD is `fid + index + n`.

The receiver sends `facc` with missing ranges when `15 s` pass without a chunk or after a reconnect. The sender resumes from those ranges.

A changed source file raises `FileChanged`, emits `file_failed`, and sends `fabort`. On `fabort` the receiver deletes the `.part` file and emits `file_failed`. A root hash mismatch on the receiver also deletes the `.part` file and emits `file_failed`.

`reject_file` sends a sealed `fdecl` and removes the offer. When no path exists, `out_declines` keeps the `fid` and `_maintain` retries the `fdecl` after a reconnect. The sender removes its `out_files` entry on `fdecl` and emits `file_declined`.

`file_progress` events include `fid`, `peer`, `name`, `dir`, `done`, `total`, `bytes`, `size`, `percent`, `speed`, and `eta`. `transfer_list` keeps a finished transfer for 8 s.

Duplicate names get `(1)`, `(2)`, and later numbers. A `.part` file also counts as taken. `unique_download` in `core.py` and `unique_path` in `gui.py` select the name.

### Streams and calls

`start_stream(peer, meta)` sends a sealed `sstart` with a 16-hex `sid`, a random stream key, and `meta`. The receiver validates `sid` and the key, stores an `in_streams` entry, and emits `stream_offer`.

`auto_accept_streams` accepts non-call streams without a prompt. A call offer always rings. A stream frame is `sframe` with `pack(sid, seq, seal_chunk(key, sid_bytes, seq, data))`. It is sent with `live=True` and has no retry. `stream_send` returns `False` when a frame is dropped.

`stream_close` sends a sealed `send` with `sid`. The receiver removes the stream and emits `stream_end`.

A call uses two streams, one in each direction. The caller sends `sstart` with `meta = {"call": true, "rate": rate}`. The callee answers with a second `sstart` with `meta = {"call": true, "answer": cid, "rate": rate}`. `CallManager` accepts the incoming stream with `client.accept(sid)` and starts audio on both streams.

`callend` is a `ctl` message with `cid` and `code`. Codes include `hangup`, `declined`, `busy`, and `timeout`. A second call while one is active or ringing receives `busy`. `_timeout` ends a ringing call after `call.ring_s`.

A call ends after `call.failures > 250` unsent frames. At 20 ms per frame, that is about five seconds without a path. The call state is `ringing_out`, `ringing_in`, or `active`.

### Directory

`dir_keys(user_id)` derives a 64-byte key with scrypt. The parameters are salt `secchat-dir-v3`, `n=2**15`, `r=8`, `p=1`. The first 32 bytes are the lookup key `key`. The last 32 bytes are the encryption key `enc`.

A directory record is `nonce + AESGCM.encrypt(nonce, pad_plain(pack(card, sig)), key)`. The record needs `DIR_POW_BITS` (20) proof-of-work bits over `key + record`. Nodes see the slow-hash key and the encrypted record only.

`publish_directory` sends `dput` to every online node link with `hops = MAX_HOPS`. It runs at startup and every `DIR_EVERY_S` (6 hours). The `directory` option turns publication off.

`find` calls `dget` with `key` on up to two nodes. The node returns local records and `nget` answers from its node links. The client decrypts each record with `enc`, verifies the card signature and ID, and keeps the newest `ts`.

### Direct link

After a connection opens, a client sends a `p2p` control message with up to 6 local `HOST:PORT` candidates. The candidates are local interface addresses and the address observed by the node. Loopback appears only when `p2p.loopback` is true.

Both peers dial the candidates. The dialer sends 32 random bytes and `mac16(conn.key, b"p2p-id", random)`. The responder returns 32 random bytes and `mac16(conn.key, b"p2p-ack", dialer_random, responder_random)`. Both sides derive channel keys with `p2p_keys(conn.key, dialer_random, responder_random)`.

Both sides prefer the link dialed by the lower user ID. The other direct link closes. A direct link frame has the header `{"t": "p"}`. The body is the same frame blob that `_send_frame` builds for the mailbox path.

Candidate checks reject loopback, link-local, reserved, and multicast addresses, and ports below 1024. A private address is accepted only in the same /24 as a local address. Each peer tries a direct link every `P2P_RETRY_S` (60 s). A failed direct link moves traffic to the mailboxes.

### Cover traffic

`privacy.cover` selects `off`, `low`, `medium`, or `high`. The client sends dummy traffic on node links and direct links. Sizes come from `SizeModel` over real frames. Timing comes from `RateModel`. Dummy traffic slows down while real data flows (`SecureChannel.busy`).

A node also sends dummy traffic on client and node links. The node option `--cover` selects its level. The default is `medium`. The node option `--padding` selects its frame padding. The default is `high`.

On a node link, a cover frame is a `post` to a random mailbox with `live=True`. On a direct link, it is a `cover` frame inside `conn_seal`. To a node, a cover post looks like a live post to a mailbox. To a peer, a cover frame looks like a pushed message.

## Cryptography

Handshake: `client_handshake` and `server_handshake` use X25519 ephemeral keys. The node signs the handshake with RSA-PSS and SHA-256.

Fingerprint: `fingerprint(pub)` is the SHA-256 of the DER public key in hex. `node_id` returns the first 16 hex digits. `user_id` returns the first 32 hex digits.

Pinning: `--server HOST:PORT@FP` pins the node fingerprint. A changed node key raises `ServerKeyError`. The client then stops with status `fatal`.

Sealed sender: `seal_anon` wraps a random AES key with RSA-OAEP and SHA-256. The sender RSA key and an RSA-PSS signature travel inside the ciphertext. `unseal_anon` verifies the sender key. The AAD is the recipient fingerprint.

Ratchet: `Ratchet` is a Double Ratchet with X25519, HKDF-SHA256, and AES-GCM. Each message key is deleted after use. `MAX_SKIP` (2000) limits skipped keys. `RESTORE_SKIP` (200) sending keys are skipped after a restart.

Bulk frames: `derive_bulk_key` derives the bulk key from the ratchet. `seal_chunk` uses AES-GCM with a per-file key and the chunk index as nonce. For file chunks, the AAD binds the file ID, the index, and the chunk count.

File integrity: the sender hashes each chunk with SHA-256. The offer carries a root hash over all chunk hashes. The receiver checks the root hash. A changed file raises `FileChanged` and sends `fabort`.

Proof of work: `pow_ok` checks a SHA-256 prefix. Connection requests need `REQ_POW_BITS` (18) zero bits. Directory records need `DIR_POW_BITS` (20) zero bits.

Vault: `Vault` derives a 32-byte key with scrypt. Defaults: `n=2**17`, `r=8`, `p=1`, and a 16-byte salt in `vault.salt`. `SECCHAT_SCRYPT_N` overrides `n`. Every file uses AES-256-GCM with its file name as AAD.

Display: `SAFE` in `gui.py` and `tui.py` removes control characters and direction overrides. `_CTRL` in `core.py` does the same for stored names and text.

## Configuration

The client stores settings in `config.enc`. Defaults come from `DEFAULT_CFG` in `core.py`. `load_cfg` merges saved values over the defaults. `check_cfg` rejects invalid values.

| Option | Default | Description |
|---|---|---|
| `servers` | `[]` | Node entries with `host` and `fp`. The `--server` option replaces this list. |
| `home_nodes` | `2` | Node links used at the same time. |
| `nickname` | `""` | Name sent in connection requests. `set_nickname` keeps 32 characters. |
| `rsa_bits` | `3072` | Identity RSA key size when the client creates a profile. |
| `auto_accept_streams` | `false` | Automatic accept of non-call stream offers. |
| `directory` | `true` | Publish a directory record for the user ID. |
| `levels.transport.aes_bits` | `256` | AES key size for node links. |
| `levels.text.aes_bits` | `256` | AES key size for texts. |
| `levels.file.aes_bits` | `192` | AES key size for file chunks. |
| `levels.file.chunk_kb` | `64` | File chunk size in KiB. |
| `levels.stream.aes_bits` | `128` | AES key size for stream frames. |
| `privacy.padding` | `"high"` | Frame padding: `off`, `low`, or `high`. |
| `privacy.cover` | `"medium"` | Dummy traffic: `off`, `low`, `medium`, or `high`. |
| `privacy.p2p` | `"on"` | Direct TCP links: `on` or `off`. |
| `privacy.rotate_h` | `24` | Mailbox rotation interval in hours. |
| `call.rate` | `16000` | Audio sample rate: 8000 or 16000. |
| `call.frame_ms` | `20` | Audio frame length: 10, 20, or 40 ms. |
| `call.noise` | `"spectral"` | Noise suppression: `off`, `gate`, or `spectral`. |
| `call.noise_strength` | `"medium"` | Noise suppression strength: `low`, `medium`, or `high`. |
| `call.input_gain` | `1.0` | Microphone gain, 0.1 to 8. |
| `call.output_volume` | `1.0` | Speaker volume, 0 to 3. |
| `call.agc` | `true` | Automatic gain control. |
| `call.backend` | `"auto"` | Audio backend: `auto`, `alsa`, `winmm`, or `synthetic`. |
| `call.input` | `null` | Input device ID, or `null` for the default. |
| `call.output` | `null` | Output device ID, or `null` for the default. |
| `call.jitter_ms` | `80` | Jitter buffer, 20 to 500 ms. |
| `call.ring_s` | `45` | Ringing time in seconds before timeout. |
| `p2p.port` | `0` | Direct link listen port. 0 selects a port. |
| `p2p.loopback` | `false` | Allow loopback addresses in direct links. |
| `reconnect.min_s` | `1` | Initial reconnect delay in seconds. |
| `reconnect.max_s` | `60` | Maximum reconnect delay in seconds. |
| `history.save` | `true` | Save chats in the encrypted profile. |
| `history.limit` | `1000` | Maximum stored lines per chat. |
| `notify.ring` | `true` | Ring for an incoming call in the GUI. |
| `notify.message` | `true` | Beep for a message in another chat or an inactive window. |
| `notify.files` | `true` | Beep for a file offer in the GUI. |
| `notify.ring_repeat_s` | `3` | Interval between system ring beeps, 1 to 30 s. |
| `notify.ring_file` | `""` | Ringtone file path. An empty path uses the system sound. |
| `previews.links` | `true` | Show the Show preview button under links in the GUI. |
| `files.auto_types` | `[]` | Extensions accepted without a prompt in the GUI. |
| `files.auto_peers` | `[]` | Peer IDs whose offers the GUI accepts without a prompt. |
| `files.auto_max_mb` | `200` | Largest automatic file in MiB. 0 means no limit. |
| `files.anon_name` | `false` | Use a neutral default name for outgoing GUI files. |
| `files.anon_meta` | `false` | Remove metadata from outgoing GUI files where possible. |
| `files.anon_hash` | `false` | Change the checksum of outgoing GUI files where possible. |
| `files.download_dir` | `""` | Folder for received files. An empty value uses `<profile>/downloads`. |

Bounds in `check_cfg`:

- `rsa_bits` accepts 2048, 3072, or 4096. AES bits accept 128, 192, or 256. `chunk_kb` accepts 1 to 1024.
- `history.limit` accepts 50 to 20000. `call.jitter_ms` accepts 20 to 500. `notify.ring_repeat_s` accepts 1 to 30.
- `call.input_gain` accepts 0.1 to 8. `call.output_volume` accepts 0 to 3. `files.auto_max_mb` accepts 0 to 1000000.
- `files.auto_types` accepts lowercase tokens that match `[a-z0-9]{1,10}`. `files.auto_peers` accepts 32-hex user IDs.
- `directory`, `notify.ring`, `notify.message`, `notify.files`, `previews.links`, `files.anon_name`, `files.anon_meta`, and `files.anon_hash` accept `true` or `false`.

## Profile and data

The profile folder defaults to `~/.secchat`. The option `--home` selects another folder.

Encrypted files in the profile:

- `config.enc`: the settings from the table above.
- `identity.enc`: the user RSA private key in PEM form.
- `contacts.enc`: contact names, peer IDs, and the `auto_accept` flag.
- `cards.enc`: imported contact cards.
- `intro.enc`: the intro mailbox address and private key.
- `conns.enc`: open connections, ratchets, mailbox keys, unacknowledged texts, and seen message IDs.
- `chats.enc`: chat lines and unread counts. It exists while `history.save` is true.

Other files in the profile:

- `vault.salt`: 16 random bytes for scrypt.
- `vault.check`: a nonce and AES-GCM data for the password check.
- `api_token`: the local API token, mode 0600. `LocalAPIServer` creates it at startup and removes it at stop.
- `downloads/`: received files and stream files by default. `files.download_dir` selects another folder.
- `exports/`: files written by the TUI `/save` command.

Files outside the profile:

- `node_key.pem`: the node RSA private key. `node.py` writes it in its working directory.
- `tempfile.gettempdir()/secchat-out/<hex>/<name>`: outgoing GUI copies for renamed or anonymized files.
- `tempfile.gettempdir()/pasted-<timestamp>.png`: clipboard images from the GUI.

`identity.enc`, `contacts.enc`, `cards.enc`, `intro.enc`, `conns.enc`, and `chats.enc` use AES-256-GCM. `vault.salt` and `vault.check` are not encrypted.

Received files, TUI exports, GUI temporary copies, and `node_key.pem` are not encrypted.

The GUI deletes a pasted source image after it sends a copy. Renamed or anonymized copies stay in `secchat-out`.

`set_history(save, limit)` controls `history.save` and `history.limit`. With `history.save` false, `_save_all` deletes `chats.enc`.

The vault has no password recovery. A wrong password raises `WrongPassword`. A copied profile allows offline password guesses, and scrypt slows each guess.

## Clients and interfaces

### Python API

`load_api(home, passphrase, servers=None, rsa_bits=None)` opens or creates a profile and returns `SecChatAPI`.

`await api.start(trust_cb)` connects the nodes and starts background tasks. `await api.stop()` saves state and closes the client.

`trust_cb(fp)` returns a `bool` for an unknown node fingerprint. The client calls it during the node handshake.

`api.add_listener(callback)` calls `callback(event)` for every event. `api.subscribe()` returns an `asyncio.Queue` of events.

The methods and event fields are listed in `API.md`.

```python
import asyncio
from api import load_api

async def main():
    api = load_api("~/.secchat", b"password", ["HOST:19900@FP"])
    api.add_listener(print)
    await api.start(lambda fp: True)
    print(api.my_card())
    await api.stop()

asyncio.run(main())
```

Replace `HOST:19900@FP` with a node peer string. The example opens the profile, starts the client, prints the contact card, and stops the client.

### Local JSON API

1. Start `python run_api.py --server HOST:19900@FP --port 7777`.
2. Read the token from `~/.secchat/api_token`.
3. Open a TCP connection to `127.0.0.1:7777`.
4. Send `{"id":1,"method":"auth","params":{"token":"..."}}` as the first line.
5. Send `{"id":2,"method":"subscribe"}` to get events as `{"event": {...}}` lines.
6. Send one JSON request per line. Each response carries the same `id`.

The variable `SECCHAT_PASSWORD` skips the password prompt in `run_api.py`. The server binds `127.0.0.1` only.

`LocalAPIServer.METHODS` lists the allowed methods. Binary values use base64. `example_api_client.py` shows `auth`, `subscribe`, `connect`, and `send_text`.

### Terminal client

`tui.py` is the full-screen terminal client. The option `--plain` selects `PlainUI` line mode. The option `--mouse` enables mouse capture. `/help` lists the commands. `/copy` writes text to the terminal clipboard with OSC 52. `/save` writes an unencrypted file.

### Desktop client

`gui.py` is the PyQt6 client. It uses `SecChatAPI` and the same protocol. The window holds the chat list, the chat view, the Log tab, and the transfer panel. It also holds the request bar, the staged file bar, and the Settings dialog.

The Settings dialog edits the options in the Configuration table. Settings (Ctrl+,) has tabs for General, Voice, Files, Notifications, and Network.

Ctrl+V stages an image or file from the clipboard. A chosen or dropped file enters the same staged bar. The user edits the name and sends the file with Enter.

The GUI stages outgoing sends through `_prepare_outgoing`. Image files re-encode through `QImage`. Video and audio files rewrite through `ffmpeg -map_metadata -1 -c copy`. PDF files use `exiftool` when it is installed. Other files get 16 random bytes when `files.anon_hash` is true. Text suffixes skip the append.

`files.auto_types` and `files.auto_peers` select automatic acceptance. `files.auto_max_mb` limits the size of automatic files.

`previews.links` adds a Show preview link under a message with an HTTP or HTTPS URL. The GUI sends no request to the site before a click. The click fetches the title, description, and `og:image`, and the site sees the client IP address. Private and loopback addresses are rejected. Redirects use the same check.

File blocks show image previews with `QImageReader` and video frames from `ffmpeg`. A click opens the file with `QDesktopServices`.

`notify.ring_file` plays in a loop with `ffplay` while an incoming call rings. Without a file or `ffplay`, `QApplication.beep()` repeats every `notify.ring_repeat_s` seconds.

The input line accepts slash commands. `_command` in `gui.py` handles names for chats, calls, files, and contacts. `/help` shows the list.

### Relay node CLI

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | Listen address. |
| `--port` | `19900` | Listen port. |
| `--key` | `node_key.pem` | RSA key file. The node creates the file when it is missing. |
| `--bits` | `3072` | RSA key size: 2048, 3072, or 4096. |
| `--peer` | `[]` | Peer node as `HOST:PORT@FINGERPRINT`. Repeat for more nodes. |
| `--padding` | `high` | Frame padding: `off`, `low`, or `high`. |
| `--cover` | `medium` | Dummy traffic: `off`, `low`, `medium`, or `high`. |
| `--no-cover` | `false` | Same as `--cover off`. |
| `--no-public-ip` | `false` | Skip the public IP lookup at startup. |
| `-q`, `--quiet` | `false` | Log only important lines. |
| `-v`, `--verbose` | `false` | Accepted for compatibility. Verbose is the default. |

The node prints `Node fingerprint:` and `Peer string for other nodes: HOST:PORT@FP`. Give the peer string to the other node.

### Audio self-test CLI

| Option | Default | Description |
|---|---|---|
| `--list` | off | List input and output devices. |
| `--tone` | off | Play a 440 Hz tone for 2 seconds. |
| `--loopback SECONDS` | off | Capture, filter, encode, decode, and play for the given time. |
| `--level` | off | Show microphone levels for 3 seconds. |
| `--test` | off | Record 3 seconds and play the recording back. |
| `--gain` | `1.0` | Microphone gain. |
| `--volume` | `1.0` | Speaker volume. |
| `--rate` | `16000` | Sample rate: 8000 or 16000. |
| `--noise` | `gate` | Noise suppression: `off`, `gate`, or `spectral`. |
| `--backend` | `auto` | Audio backend: `auto`, `alsa`, or `winmm`. |
| `--input` | default | Input device. |
| `--output` | default | Output device. |

## Voice calls

Audio frames are mono at 8000 or 16000 Hz. Each frame carries 10, 20, or 40 ms of audio. The codec is IMA ADPCM with 4 bits per sample.

`call.jitter_ms` sets the jitter buffer. The default is 80 ms. The buffer reorders frames and hides a lost frame with a fading copy of the last frame.

Noise suppression modes: `off`, `gate`, and `spectral`. `gate` uses pure Python. `spectral` needs `numpy` and falls back to `gate` without it. A steady tone counts as noise.

The microphone chain is gain, noise suppression, automatic gain control, and a limiter. `call.input_gain`, `call.output_volume`, `call.agc`, `call.noise`, and `call.noise_strength` apply at once.

`call.rate`, `call.frame_ms`, `call.jitter_ms`, `call.ring_s`, `call.backend`, `call.input`, and `call.output` apply to the next call.

Linux uses ALSA through `libasound2`. Windows uses `winmm.dll`. Each device is opened, used, and closed by one thread.

Limits: there is no echo cancellation. Use a headset. The protocol uses TCP only and has no STUN. Strict NAT blocks the direct link, so the mailboxes carry the call. ADPCM is telephone quality, not Opus.

## Limits

- The protocol has no onion routing. Nodes that cooperate can correlate traffic by time and IP.
- A direct link shows the client IP address to the peer. A failed direct link leaves the mailboxes as the path.
- Mailbox queues live in memory. A node restart drops queued messages.
- There is no echo cancellation in calls. Use a headset.
- Received files, TUI exports, GUI temporary copies, and `node_key.pem` are not encrypted.
- A copied profile allows offline password guesses. scrypt slows each guess.
- The local JSON API binds `127.0.0.1` and requires the token from `api_token`.
- `files.auto_peers` and `files.auto_types` accept files without a prompt. A wrong setting can accept an unwanted file.
- A link preview exposes the client IP address to the site after the click on Show preview.

## Tests

`python check.py` checks the Python version, the cryptography version, stale files, module functions, and the hashes in `MANIFEST.txt`.

`python check.py --smoke` runs the checks and then starts a node and two clients in one process. It tests a connection request, an accepted connection, a delivered text, and a synthetic call. It sets `SECCHAT_SCRYPT_N=4096` when the variable is unset.

`python audio.py --list` lists the sound devices. `python audio.py --loopback 5` tests capture, noise suppression, codec, and playback for 5 seconds.

`python gui.py` and `python tui.py` start the interactive clients.
