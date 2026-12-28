"""Terminal UI. Run: python tui.py --server HOST:19900@FINGERPRINT

Screen: chat list (left), the chat (right), a panel of file transfers, a status line, the input line.
Scrolling: PageUp / PageDown, Ctrl+Up / Ctrl+Down, Ctrl+Home / Ctrl+End, the mouse wheel.
Switch chats: Ctrl+N / Ctrl+P. Help: /help. Quit: Ctrl+C."""
import argparse
import asyncio
import base64
import getpass
import re
import sys
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace

from prompt_toolkit.application import Application
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import ConditionalContainer, DynamicContainer, HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.layout.dimension import Dimension
from prompt_toolkit.mouse_events import MouseEventType
from prompt_toolkit.widgets import TextArea

from api import SecChatAPI, load_api
from fmt import bar, human_eta, human_size, human_speed, human_time
from store import WrongPassword

# control characters and direction overrides from a peer must not reach the terminal
SAFE = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f\\u202a-\\u202e\\u2066-\\u2069]")
STATE_MARK = {"open": "*", "out": "~", "in": "?", "closed": "-"}
P2P_MARK = "="

HELP = [
    ("Chats", [
        ("/connect <name|id|card>", "Ask a peer for a connection. The peer must accept. An ID works if the peer published a card."),
        ("/card", "Show your contact card. Give it to a peer by any other channel."),
        ("/accept <name|id> [name]", "Accept a request. The optional name saves the peer as a contact."),
        ("/reject <name|id>", "Reject a request."),
        ("/close [name|id]", "Close a connection. Without a name it closes the active chat."),
        ("/chat <name|id>", "Switch to a chat. Ctrl+N and Ctrl+P switch to the next and the previous chat."),
        ("/msg <name|id> <text>", "Send one message to another chat."),
        ("/clear [name|id]", "Empty the active chat, also in the saved history."),
    ]),
    ("Contacts", [
        ("/contacts", "List the contacts."),
        ("/add <name> <id> [auto]", "Save a contact. With auto, requests from it are accepted by themselves."),
        ("/del <name>", "Delete a contact."),
        ("/rename <name> <new>", "Rename a contact."),
        ("/nick <text>", "Your own nickname. It is sent in your requests."),
    ]),
    ("Calls", [
        ("/call [name|id]", "Ring a peer. The peer needs an open connection with you."),
        ("/answer", "Answer the ringing call."),
        ("/decline", "Decline the ringing call."),
        ("/hangup", "End the call."),
        ("/mute", "Mute or unmute the microphone."),
    ]),
    ("Voice", [
        ("/voice", "Numbered devices and all voice settings."),
        ("/voice input <n>", "Pick the microphone by number, or default."),
        ("/voice output <n>", "Pick the speaker by number, or default."),
        ("/voice gain <0.1-8>", "Microphone gain. Check it with /voice level."),
        ("/voice volume <0-3>", "Speaker volume."),
        ("/voice agc <on|off>", "Automatic gain control."),
        ("/voice noise <off|gate|spectral> [low|medium|high]", "Noise suppression and its strength. Spectral needs numpy."),
        ("/voice rate <8000|16000>", "Sample rate. It applies to the next call."),
        ("/voice jitter <ms>", "Jitter buffer. It applies to the next call."),
        ("/voice level", "Microphone level meter for 3 seconds. Good speech is near -20 dB."),
        ("/voice test", "Record 3 seconds with all settings and play them back."),
        ("/voice tone", "Play a test tone on the speaker."),
    ]),
    ("Files", [
        ("/send <path>", "Offer a file to the active chat. The panel above the status line shows hashing, then speed, progress and ETA."),
        ("/get <id>", "Accept a file (fid) or a stream (sid)."),
        ("/drop <id>", "Decline a file offer (fid). The sender stops waiting."),
        ("/stream <path>", "Send a file as live frames."),
        ("/transfers", "All transfers with exact sizes, speed and time."),
    ]),
    ("Settings", [
        ("/level <text|file|stream|transport> <128|192|256>", "AES key size of one layer."),
        ("/privacy <padding|cover> <off|low|high>", "Padding and cover traffic."),
        ("/p2p <on|off>", "Direct peer-to-peer links. It applies after a restart."),
        ("/copy [what]", "Copy text to the clipboard of your terminal (OSC 52). What: last, card, id, fp, view, all."),
        ("/save [file] [what]", "Write text to a file. What: all (default), last, card, id, fp, view. The file is not encrypted."),
        ("/history <on|off> [limit]", "Chats are saved in the encrypted profile. Off removes the saved chats."),
        ("/mouse <on|off>", "Mouse wheel capture. It is off by default, so the terminal can select and copy text."),
        ("/me", "Your ID and fingerprint."),
        ("/find <name|id>", "Look up a peer in the blinded directory."),
        ("/nodes", "State of the node links."),
        ("/rotate [name|id]", "Move your mailbox for a peer to a new one."),
        ("/quit", "Leave."),
    ]),
    ("Keys", [
        ("PageUp, PageDown", "Scroll the chat by one page."),
        ("Up, Down, Ctrl+Up, Ctrl+Down", "Scroll by three lines. The mouse wheel sends Up and Down in most terminals."),
        ("Ctrl+Home, Ctrl+End", "Go to the oldest line, go to the newest line."),
        ("Mouse wheel", "Scrolls in most terminals. Select text with the mouse, it is not captured."),
        ("Ctrl+N, Ctrl+P", "Next chat, previous chat."),
        ("q or Esc", "Close this help."),
        ("Ctrl+C", "Quit."),
    ]),
]


def build_help(width: int) -> str:
    """The help adapts to the width of the terminal. A narrow terminal gets two lines per command.
    No line is longer than the width."""
    width = max(30, width)
    narrow = width < 88

    def wrap(text, indent=""):
        return textwrap.wrap(text, width, initial_indent=indent, subsequent_indent=indent) or [""]

    out = ["SecChat help", "-" * min(width, 60)]
    out += wrap("Sections: chats, contacts, calls, voice, files, settings, keys. Open one with /help <section>.")
    out.append("")
    for title, items in HELP:
        out += [title.upper(), ""]
        for cmd, desc in items:
            if narrow or len(cmd) > 32:
                out += wrap(cmd, "  ")
                out += wrap(desc, "      ")
            else:
                lines = textwrap.wrap(desc, max(20, width - 36)) or [""]
                out.append("  %-34s%s" % (cmd, lines[0]))
                out += [" " * 36 + ln for ln in lines[1:]]
        out.append("")
    return "\n".join(out)


def short_name(name: str) -> str:
    """A peer without a contact name is known by its 32 digit ID. Show the first 8 digits."""
    return name[:8] + ".." if re.fullmatch(r"[0-9a-f]{32}", name) else name


class LogControl(FormattedTextControl):
    """The chat view. It draws only the rows that fit, so paging is exact."""

    def __init__(self, text, on_scroll):
        super().__init__(text, focusable=False, show_cursor=False)
        self.on_scroll = on_scroll

    def mouse_handler(self, mouse_event):
        if mouse_event.event_type == MouseEventType.SCROLL_UP:
            self.on_scroll(3)
            return None
        if mouse_event.event_type == MouseEventType.SCROLL_DOWN:
            self.on_scroll(-3)
            return None
        return NotImplemented


def shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[:max(1, width - 1)] + "~"


class UI:
    def __init__(self, api: SecChatAPI, input=None, output=None, mouse: bool = False):
        self.api = api
        self.active = "system"
        self.stream_bytes = {}
        self.mouse = mouse
        self.offset = 0               # rows hidden below the view. 0 means the newest rows are shown
        self.unseen = 0               # rows that arrived while scrolled up
        self.rows = []                # wrapped rows of the active chat: (style, text)
        self.help_open = False
        self.busy = None              # (command, start time)
        self._size = (0, 0)
        self._retry_at = None

        self.log_window = Window(LogControl(self._log_text, self._scroll), wrap_lines=False, always_hide_cursor=True)
        self.input = TextArea(height=1, prompt="> ", multiline=False, accept_handler=self._accept)
        self.help_area = TextArea(read_only=True, scrollbar=True, wrap_lines=True, text="")
        help_bar = Window(FormattedTextControl(
            " HELP    q or Esc: close    PageUp, PageDown, arrows, Home, End: scroll    /help calls: jump to a section"),
            height=1, style="reverse")
        self.help_layout = HSplit([help_bar, self.help_area])

        side = ConditionalContainer(
            VSplit([Window(FormattedTextControl(self._sidebar), width=lambda: Dimension.exact(self._side_width())),
                    Window(width=1, char="|")]),
            filter=Condition(lambda: self._side_width() > 0))
        scrollbar = Window(FormattedTextControl(self._scrollbar_text), width=1)
        panel = ConditionalContainer(
            Window(FormattedTextControl(self._panel_text), height=lambda: Dimension.exact(len(self._panel_rows()))),
            filter=Condition(lambda: bool(self._panel_rows())))
        status = Window(FormattedTextControl(self._status), height=1, style="reverse")
        self.main = HSplit([VSplit([side, self.log_window, scrollbar]), panel, status, self.input])
        self.root = DynamicContainer(lambda: self.help_layout if self.help_open else self.main)

        keys = KeyBindings()
        in_help = Condition(lambda: self.help_open)
        normal = ~in_help

        @keys.add("c-c")
        @keys.add("c-q")
        def _(event):
            event.app.exit()

        @keys.add("c-n", filter=normal)
        def _(event):
            self._cycle(1)

        @keys.add("c-p", filter=normal)
        def _(event):
            self._cycle(-1)

        @keys.add("pageup", filter=normal)
        def _(event):
            self._scroll(self._page())

        @keys.add("pagedown", filter=normal)
        def _(event):
            self._scroll(-self._page())

        @keys.add("c-up", filter=normal)
        @keys.add("up", filter=normal)
        def _(event):
            self._scroll(3)

        @keys.add("c-down", filter=normal)
        @keys.add("down", filter=normal)
        def _(event):
            self._scroll(-3)

        @keys.add("c-home", filter=normal)
        def _(event):
            self._scroll(10 ** 9)

        @keys.add("c-end", filter=normal)
        def _(event):
            self._scroll(-10 ** 9)

        @keys.add("q", filter=in_help)
        @keys.add("escape", filter=in_help, eager=True)
        def _(event):
            self.close_help()

        self.app = Application(layout=Layout(self.root, focused_element=self.input), key_bindings=keys,
                               full_screen=True, input=input, output=output,
                               mouse_support=Condition(lambda: self.mouse))
        self.app.ttimeoutlen = 0.1        # Esc reacts at once
        self.app.after_render += self._after_render
        api.add_listener(self._on_event)

    # ---- size ----

    def _term(self):
        try:
            size = self.app.output.get_size()
            return size.columns, size.rows
        except Exception:
            return 100, 30

    def _side_width(self) -> int:
        cols = self._term()[0]
        return 28 if cols >= 100 else 20 if cols >= 80 else 0

    def _log_width(self) -> int:
        info = self.log_window.render_info
        return max(20, info.window_width) if info else max(20, self._term()[0] - self._side_width() - 3)

    def _log_height(self) -> int:
        info = self.log_window.render_info
        return max(3, info.window_height) if info else max(3, self._term()[1] - 4)

    def _page(self) -> int:
        return max(2, self._log_height() - 1)

    def _after_render(self, app):
        size = (self._log_width(), self._log_height())
        if size != self._size:
            self._size = size
            asyncio.get_event_loop().call_soon(self.refresh)     # wrap again for the real width

    # ---- the chat view ----

    def _chat_ids(self):
        return ["system"] + [c["peer"] for c in self.api.chat_list()]

    def _cycle(self, step):
        ids = self._chat_ids()
        idx = ids.index(self.active) if self.active in ids else 0
        self.switch(ids[(idx + step) % len(ids)])

    def switch(self, peer):
        self.active = peer
        self.api.mark_read(peer)
        self.offset = self.unseen = 0
        self.rows = []
        self.refresh()

    @staticmethod
    def _fmt(line):
        stamp = time.strftime("%H:%M", time.localtime(line["time"]))
        if line["kind"] == "note":
            return "fg:ansibrightblack", "%s * %s" % (stamp, SAFE.sub("?", line["text"]))
        tail = " [%s]" % line["status"] if line["me"] and line["status"] else ""
        return ("fg:ansicyan" if line["me"] else ""), "%s %s %s%s" % (
            stamp, "me" if line["me"] else ">", SAFE.sub("?", line["text"]), tail)

    def _lines(self):
        if self.active == "system":
            lines = list(self.api.system)
        else:
            lines = list(self.api._chat(self.active).lines)
            self.api.mark_read(self.active)
        return [self._fmt(line) for line in lines[-400:]]

    def _all_lines(self):
        if self.active == "system":
            return [self._fmt(line) for line in self.api.system]
        return [self._fmt(line) for line in self.api._chat(self.active).lines]

    def text_of(self, what: str) -> str:
        """Text for /copy and /save. It has no wrapping, so a long token such as a card stays in one piece."""
        api = self.api
        if what == "card":
            return api.my_card()
        if what == "id":
            return api.id
        if what in ("fp", "fingerprint"):
            return api.fingerprint
        lines = [text for _, text in self._all_lines()]
        if what == "last":
            return re.sub(r"^\d\d:\d\d (\* |> |me )?", "", lines[-1]) if lines else ""
        if what == "view":
            end = len(self.rows) - self.offset
            return "\n".join(text for _, text in self.rows[max(0, end - self._log_height()):end])
        if what == "all":
            return "\n".join(lines)
        raise ValueError("what: last, card, id, fp, view or all")

    def copy_text(self, text: str) -> None:
        """OSC 52: the terminal puts the text into the clipboard. Most modern terminals support it.
        GNOME Terminal does not. Use /save there."""
        data = base64.b64encode(text.encode()).decode()
        out = self.app.output
        out.write_raw("\x1b]52;c;%s\x07" % data)
        out.flush()

    def _save_text(self, words):
        kinds = ("last", "card", "id", "fp", "view", "all")
        what, path = "all", None
        for word in words:
            if word in kinds:
                what = word
            else:
                path = word
        text = self.text_of(what)
        if path is None:
            name = "%s-%s.txt" % (what if what != "all" else "chat", time.strftime("%Y%m%d-%H%M%S"))
            path = self.api.home / "exports" / name
        path = Path(path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
        self.say("Saved %d line(s) to %s. The file is not encrypted." % (text.count("\n") + 1, path))

    def _wrap(self, lines, width):
        rows = []
        for style, text in lines:
            for part in text.split("\n"):
                wrapped = textwrap.wrap(part, width, replace_whitespace=False, drop_whitespace=False,
                                        subsequent_indent="    ", break_long_words=True) or [""]
                rows += [(style, row) for row in wrapped]
        return rows

    def refresh(self):
        rows = self._wrap(self._lines(), self._log_width())
        added = len(rows) - len(self.rows)
        if self.offset > 0 and added > 0:           # keep the view still while new rows arrive
            self.offset += added
            self.unseen += added
        self.rows = rows
        self.offset = min(self.offset, max(0, len(rows) - self._log_height()))
        if self.offset == 0:
            self.unseen = 0
        self.app.invalidate()

    def _log_text(self):
        height = self._log_height()
        end = len(self.rows) - self.offset
        shown = self.rows[max(0, end - height):end]
        out = [("", "\n")] * max(0, height - len(shown))        # the newest row sits at the bottom
        for style, text in shown:
            out += [(style, text), ("", "\n")]
        return out[:-1] if out else out

    def _scroll(self, rows):
        """rows > 0 goes back in time, rows < 0 goes to newer rows."""
        top = max(0, len(self.rows) - self._log_height())
        self.offset = min(top, max(0, self.offset + rows))
        if self.offset == 0:
            self.unseen = 0
        self.app.invalidate()

    def _scrollbar_text(self):
        height, total = self._log_height(), len(self.rows)
        if total <= height:
            return "\n".join(" " * 1 for _ in range(height))
        thumb = max(1, height * height // total)
        pos = int((total - height - self.offset) / (total - height) * (height - thumb))
        return "\n".join("#" if pos <= i < pos + thumb else "|" for i in range(height))

    def _sidebar(self):
        width = self._side_width()
        out = [("bold", " Chats\n")]
        out.append(("reverse" if self.active == "system" else "", shorten(" # system", width - 1).ljust(width - 1) + "\n"))
        for chat in self.api.chat_list():
            mark = P2P_MARK if chat.get("p2p") else STATE_MARK.get(chat["state"], "-")
            unread = " (%d)" % chat["unread"] if chat["unread"] else ""
            label = shorten(" %s %s%s" % (mark, short_name(chat["name"]), unread), width - 1)
            out.append(("reverse" if chat["peer"] == self.active else "", label.ljust(width - 1) + "\n"))
        out.append(("", "\n * open  = direct\n ~ asked  ? asks you\n - closed"))
        return out

    # ---- status line and the transfer panel ----

    def _status(self):
        width = self._term()[0]
        shown = "system" if self.active == "system" else short_name(self.api.display_name(self.active))
        parts = [self.api.status_text.upper(), "chat: " + shown]
        if self.api.status_text != "online" and self._retry_at:
            parts[0] += " (retry in %ds)" % max(0, int(self._retry_at - time.monotonic()))
        call = self.api.call_info()
        if call:
            state = human_time(call["seconds"]) if call["state"] == "active" else call["state"]
            mic = (" mic %d dB" % call["in_db"]) if call.get("in_db") is not None and call["state"] == "active" else ""
            parts.append("CALL %s %s%s%s" % (call["name"], state, mic, " MUTED" if call["muted"] else ""))
        if self.busy and time.monotonic() - self.busy[1] > 0.7:
            parts.append("working: %s %ds" % (self.busy[0], time.monotonic() - self.busy[1]))
        if self.offset:
            parts.append("scrolled up %d rows%s. Ctrl+End: newest" % (self.offset, ", %d new" % self.unseen if self.unseen else ""))
        if self._side_width() == 0:
            unread = ["%s(%d)" % (short_name(c["name"]), c["unread"]) for c in self.api.chat_list() if c["unread"]]
            if unread:
                parts.append("unread: " + " ".join(unread))
        parts.append("/help")
        if width >= 90:
            parts.insert(0, "ID " + self.api.id[:12] + "..")
        return shorten(" " + " | ".join(parts), width)

    def _panel_rows(self):
        order = {"sending": 0, "receiving": 0, "hashing": 1, "paused": 2, "offered": 3, "sent": 3, "failed": 4, "done": 5}
        rows = sorted(self.api.transfer_list(), key=lambda v: (order.get(v["state"], 9), v["name"]))
        if len(rows) > 4:
            rows = rows[:3] + [{"more": len(rows) - 3}]
        return rows

    def _panel_text(self):
        width = self._term()[0]
        return "\n".join(self._xfer_line(v, width) for v in self._panel_rows())

    def _xfer_line(self, v: dict, width: int) -> str:
        if "more" in v:
            return " + %d more transfers. /transfers shows all." % v["more"]
        arrow = "v" if v["dir"] == "in" else "^"
        name = SAFE.sub("?", v["name"])
        size, done, state = human_size(v["size"]), human_size(v["bytes"]), v["state"]
        pct = "%3d%%" % v["percent"]
        who = short_name(self.api.display_name(v["peer"])) if width >= 100 else ""
        if state in ("sending", "receiving", "hashing"):
            speed = "stalled" if v["stalled"] else human_speed(v["speed"]) if v["speed"] else "--"
            eta = "ETA " + human_eta(v["eta"])
            label = "hashing" if state == "hashing" else ""
            for bar_w, with_sizes in ((20, True), (14, True), (14, False), (8, False)):
                parts = [arrow, "{name}", bar(v["percent"] / 100, bar_w), pct]
                if with_sizes:
                    parts.append("%s / %s" % (done, size))
                parts += [label, speed, eta]
                tail = "  ".join(p for p in parts[2:] if p)
                room = width - len(arrow) - len(tail) - 4
                if room >= 10 or bar_w == 8:
                    shown = shorten(name + ("  <> " + who if who else ""), max(6, room))
                    return shorten(" %s %-*s  %s" % (arrow, max(6, room), shown, tail), width)
        took = human_time(v["elapsed"])
        text = {"offered": "%s  waiting for the peer to accept" % size if v["dir"] == "out" else "%s  use /get to accept" % size,
                "sent": "%s  all sent, waiting for confirmation" % size,
                "paused": "paused at %d%%, resumes by itself" % v["percent"],
                "failed": "failed",
                "done": "%s  done in %s, %s" % (size, took, human_speed(v["size"] / max(0.001, v["elapsed"])))}.get(state, state)
        return shorten(" %s %s  %s" % (arrow, name, text), width)

    # ---- help ----

    def open_help(self, section: str = None):
        text = build_help(self._term()[0] - 2)
        self.help_area.text = text
        row = 0
        if section:
            titles = [t.lower() for t, _ in HELP]
            hits = [t for t in titles if t.startswith(section.lower())]
            if hits:
                header = hits[0].upper()
                row = next((i for i, ln in enumerate(text.split("\n")) if ln == header), 0)
        doc = self.help_area.buffer.document
        self.help_area.buffer.cursor_position = doc.translate_row_col_to_index(row, 0)
        self.help_area.window.vertical_scroll = row
        self.help_open = True
        self.app.layout.focus(self.help_area)
        self.app.invalidate()

    def close_help(self):
        self.help_open = False
        self.app.layout.focus(self.input)
        self.app.invalidate()

    # ---- input ----

    def say(self, text):
        self.api._system(text)

    def _accept(self, buff):
        asyncio.ensure_future(self.run_line(buff.text))
        return False

    async def run_line(self, line):
        line = line.strip()
        if not line:
            return
        self.offset = self.unseen = 0                    # sending something shows the newest rows
        self.busy = (line.split()[0], time.monotonic())
        try:
            if line.startswith("/"):
                await self.command(line)
            elif self.active == "system":
                self.say("Pick a chat first: /chat <name|id> or /connect <name|id>. Type /help.")
            else:
                await self.api.send_text(self.active, line)
        except Exception as exc:
            self.say("Error: %s" % exc)
        finally:
            self.busy = None
        self.refresh()

    def _peer_arg(self, args):
        if args:
            return self.api.resolve(args[0])
        return self.active_peer()

    def active_peer(self):
        if self.active == "system":
            raise ValueError("open a chat first")
        return self.active

    async def command(self, line):
        parts = line.split(None, 2)
        cmd, args = parts[0].lower(), parts[1:]
        api = self.api
        if cmd == "/help":
            self.open_help(args[0] if args else None)
        elif cmd == "/clear":
            api.clear_chat(args[0] if args else (None if self.active == "system" else self.active))
        elif cmd == "/copy":
            what = args[0] if args else "last"
            text = self.text_of(what)
            self.copy_text(text)
            self.say("Sent %d characters to the clipboard of your terminal. If nothing was copied, "
                     "your terminal does not support OSC 52. Use /save." % len(text))
        elif cmd == "/save":
            self._save_text(line.split()[1:])
        elif cmd == "/history":
            if not args:
                self.say("History: %s, limit %s lines per chat" % ("on" if api.cfg["history"]["save"] else "off", api.cfg["history"]["limit"]))
            else:
                api.set_history(args[0].lower() in ("on", "true", "1", "yes"), int(parts[2]) if len(parts) > 2 else None)
                self.say("History: %s" % args[0])
        elif cmd == "/mouse" and args:
            self.mouse = args[0].lower() in ("on", "true", "1", "yes")
            self.say("Mouse capture: %s. %s" % (args[0], "The wheel scrolls, but the terminal cannot select text (hold Shift)."
                                                 if self.mouse else "The terminal can select text again."))
        elif cmd == "/me":
            self.say("ID: %s\nFingerprint: %s\nNickname: %s" %
                     (api.id, api.fingerprint, api.cfg["nickname"] or "-"))
        elif cmd == "/card":
            self.say("Your contact card (copy it with /copy card, or write it to a file with /save card):\n%s" % api.my_card())
        elif cmd == "/connect" and args:
            peer = api.resolve(" ".join(parts[1:]))
            await api.connect(peer)
            self.switch(peer)
        elif cmd == "/nodes":
            self.say("Nodes:\n" + "\n".join("%s %s %s" % ("up  " if n["online"] else "down", n["host"], n["node"])
                                             for n in api.nodes()))
        elif cmd == "/rotate":
            await api.rotate(self._peer_arg(args))
        elif cmd == "/p2p" and args:
            api.set_privacy("p2p", args[0])
            self.say("Direct links: %s (applies after restart)" % args[0])
        elif cmd == "/accept" and args:
            peer = api.resolve(args[0])
            await api.accept(peer, args[1] if len(args) > 1 else None)
            self.switch(peer)
        elif cmd == "/reject" and args:
            await api.reject(args[0])
        elif cmd == "/close":
            await api.close(self._peer_arg(args))
        elif cmd == "/chat" and args:
            peer = api.resolve(args[0])
            api._chat(peer)
            self.switch(peer)
        elif cmd == "/msg" and len(args) == 2:
            await api.send_text(args[0], args[1])
        elif cmd == "/contacts":
            rows = ["%-16s %s%s" % (c["name"], c["id"], "  auto" if c["auto_accept"] else "")
                    for c in api.list_contacts()]
            self.say("Contacts:\n" + ("\n".join(rows) if rows else "(none)"))
        elif cmd == "/add" and len(args) == 2:
            words = args[1].split()
            api.add_contact(args[0], words[0], "auto" in words[1:])
            self.say("Saved contact %s" % args[0])
        elif cmd == "/del" and args:
            api.remove_contact(args[0])
        elif cmd == "/rename" and len(args) == 2:
            api.rename_contact(args[0], args[1])
        elif cmd == "/nick":
            api.set_nickname(" ".join(parts[1:]))
            self.say("Nickname set")
        elif cmd == "/find" and args:
            found = await api.find(args[0])
            self.say("Found %s (nick: %s). Key fingerprint: %s" % (found["id"], found["nick"] or "-", found["fingerprint"]))
        elif cmd == "/send" and args:
            await api.send_file(self.active_peer(), line.split(None, 1)[1])
        elif cmd == "/stream" and args:
            asyncio.ensure_future(self._stream(self.active_peer(), line.split(None, 1)[1]))
        elif cmd == "/call":
            peer = self._peer_arg(args)
            await api.call(peer)
            self.switch(peer)
        elif cmd == "/answer":
            await api.accept_call(args[0] if args else None)
        elif cmd == "/decline":
            await api.reject_call(args[0] if args else None)
        elif cmd == "/hangup":
            await api.hangup(args[0] if args else None)
        elif cmd == "/mute":
            info = api.call_info()
            api.mute(not (info and info["muted"]))
        elif cmd in ("/voice", "/audio"):
            await self._voice(line.split()[1:])
        elif cmd == "/noise" and args:
            await self._voice(["noise"] + line.split()[1:])
        elif cmd == "/get" and args:
            await api.accept_file(args[0])
        elif cmd == "/drop" and args:
            await api.reject_file(args[0])
        elif cmd == "/transfers":
            self._show_transfers()
        elif cmd == "/level" and len(args) == 2:
            api.set_level(args[0], int(args[1]))
            note = " (applies after restart)" if args[0] == "transport" else ""
            self.say("Level %s: AES-%s%s" % (args[0], args[1], note))
        elif cmd == "/privacy" and len(args) == 2:
            api.set_privacy(args[0], args[1])
            note = " (padding applies to new connections)" if args[0] == "padding" else ""
            self.say("Privacy %s: %s%s" % (args[0], args[1], note))
        elif cmd == "/quit":
            self.app.exit()
        else:
            self.say("Unknown command or missing arguments. Type /help.")

    def _show_transfers(self):
        rows = self.api.transfer_list()
        if not rows:
            return self.say("No transfers.")
        lines = ["Transfers:"]
        for v in rows:
            lines.append("  %s %s  %s" % ("v" if v["dir"] == "in" else "^", v["name"], short_name(self.api.display_name(v["peer"]))))
            lines.append("      %s of %s (%d%%, %s of %s bytes)" % (
                human_size(v["bytes"]), human_size(v["size"]), v["percent"], format(v["bytes"], ","), format(v["size"], ",")))
            lines.append("      state: %s   speed: %s   ETA: %s   elapsed: %s" % (
                v["state"], human_speed(v["speed"]) if v["speed"] else "--", human_eta(v["eta"]), human_time(v["elapsed"])))
        self.say("\n".join(lines))

    async def _voice(self, words):
        api = self.api
        if not words:
            info = api.voice_settings()
            lines = []
            for kind in ("input", "output"):
                lines.append("%s devices:" % kind.capitalize())
                lines += ["  %s %d  %s  (%s)" % ("*" if d["current"] else " ", d["index"], d["name"], d["id"])
                          for d in info["devices"][kind]]
            o = info["options"]
            lines.append("Settings: gain %s, volume %s, agc %s, noise %s/%s, rate %s Hz, jitter %s ms" % (
                o["input_gain"], o["output_volume"], "on" if o["agc"] else "off", o["noise"],
                o["noise_strength"], o["rate"], o["jitter_ms"]))
            lines.append("Change: /voice input 1, /voice gain 1.5, /voice noise spectral high, /voice test. More: /help voice")
            return self.say("\n".join(lines))
        sub, rest = words[0].lower(), words[1:]
        if sub in ("input", "output") and rest:
            api.set_voice_device(sub, rest[0])
            self.say("%s device set. It applies to the next call." % sub.capitalize())
        elif sub == "gain" and rest:
            api.set_call_option("input_gain", float(rest[0]))
            self.say("Microphone gain: %s" % rest[0])
        elif sub == "volume" and rest:
            api.set_call_option("output_volume", float(rest[0]))
            self.say("Speaker volume: %s" % rest[0])
        elif sub == "agc" and rest:
            api.set_call_option("agc", rest[0].lower() in ("on", "true", "1", "yes"))
            self.say("Automatic gain control: %s" % rest[0])
        elif sub == "noise" and rest:
            api.set_call_option("noise", rest[0])
            if len(rest) > 1:
                api.set_call_option("noise_strength", rest[1])
            self.say("Noise suppression: %s" % " ".join(rest))
        elif sub == "strength" and rest:
            api.set_call_option("noise_strength", rest[0])
            self.say("Noise suppression strength: %s" % rest[0])
        elif sub == "rate" and rest:
            api.set_call_option("rate", int(rest[0]))
            self.say("Sample rate: %s Hz (next call)" % rest[0])
        elif sub == "jitter" and rest:
            api.set_call_option("jitter_ms", int(rest[0]))
            self.say("Jitter buffer: %s ms (next call)" % rest[0])
        elif sub == "level":
            self.say("Speak now. Good speech is near -20 dB. Above -6 dB it distorts.")
            await api.mic_level(3.0, lambda db: self.say("  %6.1f dB  %s" % (db, "#" * max(0, int((db + 70) / 2)))))
        elif sub == "test":
            self.say("Recording 3 seconds. Speak. Then you will hear it.")
            res = await api.voice_test(3.0)
            self.say("Test done. Level: average %.1f dB, peak %.1f dB." % (res["rms_db"], res["peak_db"]))
        elif sub == "tone":
            await api.play_test_tone()
            self.say("Tone played.")
        else:
            self.say("Unknown voice command. Type /help voice.")

    async def _stream(self, peer, path):
        try:
            sid = await self.api.start_stream(peer)
            self.say("Stream %s started" % sid)
            dropped = 0
            with open(Path(path).expanduser(), "rb") as fh:
                while True:
                    block = fh.read(1024)
                    if not block:
                        break
                    if not await self.api.stream_send(sid, block):
                        dropped += 1
                    await asyncio.sleep(0.01)
            await self.api.stream_close(sid)
            self.say("Stream %s finished, dropped frames: %d" % (sid, dropped))
        except Exception as exc:
            self.say("Stream error: %s" % exc)

    # ---- events ----

    async def tick(self):
        """Keeps timers, speeds and ETA on the screen moving."""
        while True:
            await asyncio.sleep(0.5)
            if self.api.call_info() or self.busy or self.api.transfer_list() or self.api.status_text != "online":
                self.app.invalidate()

    def _on_event(self, event):
        kind = event["type"]
        if kind == "call_incoming":
            try:
                self.app.output.bell()
            except Exception:
                pass
        if kind == "node_down":
            self._retry_at = time.monotonic() + 2
        if kind == "stream_frame":
            out = self.api.client.downloads / ("stream_%s.bin" % event["sid"])
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, "ab") as fh:
                fh.write(event["data"])
            self.stream_bytes[event["sid"]] = self.stream_bytes.get(event["sid"], 0) + len(event["data"])
            return
        if kind == "stream_end":
            total = self.stream_bytes.pop(event["sid"], 0)
            self.api._note(event["peer"], "stream %s saved, %s" % (event["sid"], human_size(total)))
        if kind in ("file_progress", "file_prepare", "call_stats"):
            self.app.invalidate()
            return
        self.refresh()


class PlainUI(UI):
    """Line mode, started with --plain. There is no full screen. Output scrolls in the normal buffer of
    the terminal, so you select, copy and scroll with the terminal itself. All commands work."""

    def __init__(self, api: SecChatAPI):
        self.api = api
        self.active = "system"
        self.stream_bytes = {}
        self.mouse = False
        self.offset = self.unseen = 0
        self.rows = []
        self.help_open = False
        self.busy = None
        self.quit = False
        self._size = (0, 0)
        self._retry_at = None
        self.app = SimpleNamespace(exit=self._exit, output=None, invalidate=lambda: None)
        api.add_listener(self._on_event)

    def _exit(self):
        self.quit = True

    def _term(self):
        import shutil
        size = shutil.get_terminal_size((100, 30))
        return size.columns, size.lines

    @staticmethod
    def _stamp() -> str:
        return time.strftime("%H:%M")

    def refresh(self):
        pass

    def switch(self, peer):
        self.active = peer
        self.api.mark_read(peer)
        name = "system" if peer == "system" else short_name(self.api.display_name(peer))
        print("-- chat: %s --" % name)
        lines = self._all_lines()[-8:]
        for style, text in lines:
            print(text)

    def open_help(self, section: str = None):
        text = build_help(self._term()[0] - 1)
        if section:
            all_lines = text.split("\n")
            titles = [title.upper() for title, _ in HELP]
            hits = [x for x in titles if x.lower().startswith(section.lower())]
            if hits:
                start = all_lines.index(hits[0])
                end = next((i for i in range(start + 1, len(all_lines)) if all_lines[i] in titles), len(all_lines))
                text = "\n".join(all_lines[start:end])
        print(text)

    def text_of(self, what: str) -> str:
        if what == "view":
            what = "all"
            return "\n".join(text for _, text in self._all_lines()[-40:])
        return super().text_of(what)

    def copy_text(self, text: str) -> None:
        sys.stdout.write("\x1b]52;c;%s\x07" % base64.b64encode(text.encode()).decode())
        sys.stdout.flush()

    def _on_event(self, event):
        UI._on_event(self, event)                      # saves stream frames, rings on a call
        kind = event["type"]
        if kind == "system":
            print("%s %s" % (self._stamp(), SAFE.sub("?", event["text"])))
        elif kind == "note":
            print("%s [%s] * %s" % (self._stamp(), short_name(event["name"]), SAFE.sub("?", event["text"])))
        elif kind == "message":
            print("%s [%s] %s" % (self._stamp(), short_name(event["name"]), SAFE.sub("?", event["text"])))
            if event["peer"] == self.active:
                self.api.mark_read(self.active)
        elif kind == "message_status" and event["status"] == "failed":
            print("%s [%s] * a message failed to send" % (self._stamp(), short_name(self.api.display_name(event["peer"]))))
        if kind == "call_incoming":
            sys.stdout.write("\a")

    async def tick(self):
        """A progress line for every active transfer, every two seconds."""
        while True:
            await asyncio.sleep(2)
            for v in self.api.transfer_list():
                if v["state"] in ("sending", "receiving", "hashing"):
                    print(self._xfer_line(v, self._term()[0]).strip())

    def prompt_text(self) -> str:
        name = "system" if self.active == "system" else short_name(self.api.display_name(self.active))
        return "[%s] > " % name


async def plain_loop(ui: PlainUI):
    from prompt_toolkit import PromptSession
    from prompt_toolkit.patch_stdout import patch_stdout
    session = PromptSession()
    with patch_stdout(raw=True):
        while not ui.quit:
            try:
                text = await session.prompt_async(ui.prompt_text)
            except (EOFError, KeyboardInterrupt):
                break
            await ui.run_line(text)


def trust_prompt(fp):
    print("Node key fingerprint:", fp)
    return input("Trust this node? [y/N] ").strip().lower() == "y"


async def amain(args):
    password = getpass.getpass("Password for your private key: ").encode()
    if not password:
        sys.exit("The password cannot be empty.")
    home = Path(args.home).expanduser()
    if not (home / "vault.check").exists():
        print("Creating a new profile: the password key and the RSA key. This can take a few seconds.")
    try:
        api = load_api(home, password, args.server, args.rsa_bits)
    except WrongPassword:
        sys.exit("Wrong password.")
    ui = PlainUI(api) if args.plain else UI(api, mouse=args.mouse)
    try:
        await api.start(trust_prompt)
    except Exception as exc:
        sys.exit("Cannot connect: %r" % (exc,))
    api._system("Connected. Your ID: %s" % api.id)
    api._system("Type /help for commands." + ("" if args.plain else " PageUp and PageDown scroll the chat."))
    ui.refresh()
    ticker = asyncio.ensure_future(ui.tick())
    try:
        if args.plain:
            await plain_loop(ui)
        else:
            await ui.app.run_async()
    finally:
        ticker.cancel()
        await api.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default="~/.secchat", help="profile folder")
    ap.add_argument("--server", action="append", metavar="HOST:PORT[@FP]",
                    help="a node. Repeat for more nodes. The fingerprint pins the node key.")
    ap.add_argument("--rsa-bits", type=int, choices=(2048, 3072, 4096))
    ap.add_argument("--mouse", action="store_true", help="capture the mouse wheel. The terminal then cannot select text")
    ap.add_argument("--plain", action="store_true", help="line mode: no full screen, everything scrolls in the terminal, "
                                                          "so you can select and copy as usual")
    asyncio.run(amain(ap.parse_args()))


if __name__ == "__main__":
    main()
