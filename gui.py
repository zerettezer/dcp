"""Desktop window on PyQt6 with a dark theme. Run: python gui.py --server HOST:19900@FINGERPRINT

The login card asks for the profile folder, the password and the node servers. The main
window shows the chat list on the left and the chat on the right. A request bar above the
input line holds connection requests, file offers and incoming calls until you click.

Qt runs in the main thread and asyncio runs in a worker thread. Buttons submit coroutines
to that loop with run_coroutine_threadsafe. The API events come back through a queue that a
QTimer drains every 120 ms. Qt never touches the API from the worker thread."""
import argparse
import asyncio
import base64
import ctypes
import ctypes.util
import html
import ipaddress
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from PyQt6.QtCore import QT_VERSION, QEvent, QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import (QColor, QDesktopServices, QFontDatabase, QImage, QImageReader, QKeySequence,
                         QPalette, QPixmap, QShortcut, QTextCursor, QTextDocument)
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFileDialog,
                             QFormLayout, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
                             QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
                             QPlainTextEdit, QPushButton, QSpinBox, QSplitter, QTabWidget, QTextBrowser,
                             QVBoxLayout, QWidget)

from api import load_api
from common import fingerprint
from fmt import human_eta, human_size, human_speed, human_time
from store import WrongPassword

# control characters and direction overrides from a peer must not reach the screen
SAFE = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f\\u202a-\\u202e\\u2066-\\u2069]")
STATE_MARK = {"open": "*", "out": "~", "in": "?", "closed": "-"}
P2P_MARK = "="
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".tif", ".tiff")
VIDEO_SUFFIXES = (".mp4", ".m4v", ".mkv", ".webm", ".mov", ".avi", ".ogv", ".wmv", ".flv",
                  ".mpg", ".mpeg", ".3gp", ".ts")
AUDIO_SUFFIXES = (".mp3", ".wav", ".ogg", ".flac", ".m4a", ".aac", ".opus", ".wma")
TEXT_SUFFIXES = (".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm", ".log", ".py", ".c",
                 ".h", ".cpp", ".js", ".css", ".ini", ".conf", ".yaml", ".yml")
LINK_RE = re.compile(r'https?://[^\s<>"\']+')


def _safe_url(url):
    """Only http and https, and never a loopback, private or reserved address."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parts.hostname, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if (address.is_private or address.is_loopback or address.is_link_local or address.is_multicast
                or address.is_reserved or address.is_unspecified):
            return False
    return True


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _safe_url(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self.description = ""
        self.image = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (values.get("property") or values.get("name") or "").lower()
            content = values.get("content") or ""
            if key in ("og:title", "twitter:title") and not self.title:
                self.title = content
            elif key in ("og:description", "description", "twitter:description") and not self.description:
                self.description = content
            elif key in ("og:image", "twitter:image") and not self.image:
                self.image = content

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and not self.title:
            self.title = data.strip()

HELP = """Chats
  New chat asks a peer by name, ID or contact card. The peer must accept.
  Links in messages are clickable. Show preview fetches the card only after a click.
  Right-click a chat for info, connect, close, delete, call and copy the ID.
  Close chat ends the connection and keeps the history. Ctrl+W does the same.
  Delete chat closes the connection and removes the saved history.
  The input line also takes commands: /connect, /chat, /close, /delete, /clear,
  /msg, /call, /hangup, /mute, /get, /drop, /send, /me, /card, /files, /help.
  A connection request, a file offer and an incoming call wait in the bar above the
  input line. Accept or reject them there.
  Ctrl+N and Ctrl+P switch to the next and the previous chat.

Calls
  Call rings the peer of the active chat. The peer must have an open connection.
  Hang up ends the call. Mute stops the microphone and keeps the stream running.

Files
  Send file offers a file to the active chat. Drop files on the window for the same.
  A chosen, dropped or pasted file waits above the input. Edit its name and send it.
  Enter in the message box sends the waiting file and then the typed text.
  Ctrl+V in the input stages an image or files from the clipboard.
  The Files button lists offers and transfers. Accept or decline an incoming offer there.
  In the chat, "Accept file" takes the offer and "Decline" refuses it.
  Images and videos show a preview. A click on a file block opens the file.
  Connection events and the rest of the log are in the Log tab above the chat.
  Settings, Files tab: accept listed types or selected contacts automatically.
  The same tab anonymizes the name, the metadata and the checksum of outgoing files.

Notifications
  Settings, Notifications tab: the ring, the message beep, the file offer beep,
  the ring interval and an optional MP3 ringtone file. Without a file the system
  sound is used. The desktop sets the volume.

Settings
  Ctrl+, or the Settings menu. General has the nickname, history, AES levels, padding,
  cover traffic and p2p. Voice has the devices and every call option.
  Network shows your ID, the nodes, the directory search and mailbox rotation.
"""

STYLE = """
QLineEdit, QPlainTextEdit, QTextBrowser, QListWidget {
    background: #24262a;
    border: 1px solid #33363b;
    border-radius: 8px;
    padding: 6px;
    selection-background-color: #2f4f8f;
}
QLineEdit:focus, QPlainTextEdit:focus { border-color: #3d6fd8; }
QListWidget { padding: 4px; }
QListWidget::item { padding: 8px 10px; border-radius: 6px; }
QListWidget::item:selected { background: #2f4f8f; color: #ffffff; }
QListWidget::item:hover { background: #2c2f34; }
QPushButton {
    background: #2f3237;
    border: 1px solid #3a3d42;
    border-radius: 8px;
    padding: 7px 14px;
}
QPushButton:hover { background: #383b41; }
QPushButton:pressed { background: #45484e; }
QPushButton:disabled { color: #6a6d72; background: #26282c; }
QPushButton#primary {
    background: #3d6fd8;
    border: 1px solid #3d6fd8;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#primary:hover { background: #4a7ce4; }
QPushButton#primary:disabled { background: #2b3f66; border-color: #2b3f66; color: #8f9bb3; }
QFrame#card { background: #24262a; border: 1px solid #33363b; border-radius: 12px; }
QFrame#pending { background: #262b33; border: 1px solid #3d6fd8; border-radius: 8px; }
QFrame#staged { background: #24262a; border: 1px solid #33363b; border-radius: 8px; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #3a3d42; border-radius: 4px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: #4a4d53; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; }
QSplitter::handle { background: transparent; }
QMenu { background: #24262a; border: 1px solid #33363b; padding: 4px; }
QMenu::item { padding: 6px 24px 6px 12px; border-radius: 4px; }
QMenu::item:selected { background: #2f4f8f; }
"""


def short_name(name: str) -> str:
    """A peer without a contact name is known by its 32 digit ID. Show the first 8 digits."""
    return name[:8] + ".." if re.fullmatch(r"[0-9a-f]{32}", name) else name


def unique_path(path: Path, reserved=None) -> Path:
    """photo.jpg -> photo (1).jpg, photo (2).jpg. A pending .part name counts as taken."""
    reserved = reserved if reserved is not None else set()
    for number in range(1, 10000):
        candidate = path.with_name("%s (%d)%s" % (path.stem, number, path.suffix))
        part = candidate.with_name(candidate.name + ".part")
        if not candidate.exists() and not part.exists() and str(candidate) not in reserved:
            return candidate
    return path


def dark_palette() -> QPalette:
    palette = QPalette()
    for role, color in ((QPalette.ColorRole.Window, "#1c1d20"),
                        (QPalette.ColorRole.WindowText, "#e6e6e6"),
                        (QPalette.ColorRole.Base, "#24262a"),
                        (QPalette.ColorRole.AlternateBase, "#26282c"),
                        (QPalette.ColorRole.Text, "#e6e6e6"),
                        (QPalette.ColorRole.Button, "#2f3237"),
                        (QPalette.ColorRole.ButtonText, "#e6e6e6"),
                        (QPalette.ColorRole.Highlight, "#2f4f8f"),
                        (QPalette.ColorRole.HighlightedText, "#ffffff"),
                        (QPalette.ColorRole.ToolTipBase, "#24262a"),
                        (QPalette.ColorRole.ToolTipText, "#e6e6e6"),
                        (QPalette.ColorRole.Link, "#8ab4f8"),
                        (QPalette.ColorRole.LinkVisited, "#8ab4f8"),
                        (QPalette.ColorRole.PlaceholderText, "#7a7e83")):
        palette.setColor(role, QColor(color))
    return palette


def make_app(argv) -> QApplication:
    app = QApplication(argv)
    app.setApplicationName("SecChat")
    app.setStyle("Fusion")
    app.setPalette(dark_palette())
    app.setStyleSheet(STYLE)
    font = app.font()
    font.setPointSize(10)
    app.setFont(font)
    return app


def has_xcb_cursor() -> bool:
    """True if the loader can open libxcb-cursor. find_library alone misses a conda environment."""
    names = [ctypes.util.find_library("xcb-cursor"), "libxcb-cursor.so.0", "libxcb-cursor.so"]
    for name in names:
        if not name:
            continue
        try:
            ctypes.CDLL(name)
            return True
        except OSError:
            continue
    return False


def check_platform():
    """Qt 6.5 and newer need libxcb-cursor0 for the X11 plugin. Without it Qt calls abort()."""
    if os.environ.get("QT_QPA_PLATFORM") or QT_VERSION < 0x060500 or not os.environ.get("DISPLAY"):
        return
    if has_xcb_cursor():
        return
    if os.environ.get("WAYLAND_DISPLAY"):
        os.environ["QT_QPA_PLATFORM"] = "wayland"
        return
    sys.exit("Qt needs the system library libxcb-cursor0 for the X11 plugin.\n"
             "Install it with one of these commands:\n"
             "  sudo apt install libxcb-cursor0\n"
             "  sudo dnf install xcb-util-cursor\n"
             "  conda install -c conda-forge xcb-util-cursor\n"
             "Or start the window on Wayland: QT_QPA_PLATFORM=wayland python gui.py ...")


class ChatView(QTextBrowser):
    """The chat view. Ctrl and the mouse wheel change the text size, also for the sizes in the HTML."""

    def __init__(self, on_zoom, parent=None):
        super().__init__(parent)
        self.on_zoom = on_zoom

    def wheelEvent(self, event):
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.on_zoom(1 if event.angleDelta().y() > 0 else -1)
            event.accept()
            return
        super().wheelEvent(event)


class Backend:
    """One asyncio loop in a worker thread. Qt must never touch this loop directly."""

    def __init__(self, events: "queue.Queue"):
        self.events = events
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, name="secchat-loop", daemon=True)
        self.api = None
        self.ticker = None

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def start(self):
        self.thread.start()

    def submit(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    async def open(self, home: Path, password: bytes, servers, rsa_bits, trust_cb):
        self.api = await asyncio.to_thread(load_api, home, password, servers, rsa_bits)
        await self.api.start(trust_cb)
        self.api.add_listener(self.events.put)
        self.ticker = asyncio.create_task(self._tick())
        return self.api

    async def _tick(self):
        """Keeps the call timer, the status and the transfer speeds moving."""
        while True:
            await asyncio.sleep(0.5)
            self.events.put({"type": "_tick"})

    def stop(self):
        async def shutdown():
            tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.loop.stop()

        try:
            asyncio.run_coroutine_threadsafe(shutdown(), self.loop)
        except RuntimeError:
            pass
        self.thread.join(2)


class Window(QMainWindow):
    def __init__(self, args):
        super().__init__()
        self.args = args
        self.setWindowTitle("SecChat")
        self.resize(1060, 740)
        self.setMinimumSize(820, 520)

        self.events = queue.Queue()
        self.ui_calls = queue.SimpleQueue()   # the asyncio thread runs a function in the Qt thread
        self.futures = []
        self.asks = []
        self.backend = None
        self.api = None
        self._login_future = None
        self.active = "system"
        self.pending = []
        self.closing = False
        self._draining = False
        self._chat_peers, self._chat_texts = [], []
        self._dirty_chat = False
        self._force_rebuild = False
        self._xfer_text = None
        self._handled = set()
        self._follow = False
        self._zoom = 1.0
        self._thumbs = {}
        self._images = {}
        self._image_bytes = 0
        self._staged = None
        self._stage_queue = []
        self._link_cache = {}
        self._link_pending = set()
        self._reserved = set()
        self._view_peer = None
        self._view_count = 0
        self._view_first = None
        self._view_last = None
        self._view_empty = True
        self._view_status = ()
        self._scroll_goal = None
        self._scroll_goal_until = 0.0
        self._files_dialog = None
        self.setAcceptDrops(True)

        self.chat_list = self.transcript = self.xfer = None
        self.chat_tabs = self.log_view = None
        self.staged_frame = self.staged_thumb = self.staged_name = self.staged_size = None
        self.status = self.input = self.pending_frame = None
        self.mute_button = self.hangup_button = self.connect_button = self.login_status = None

        self.login()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._drain)
        self.timer.start(120)
        self._last_beep = 0.0
        self._ring_process = None
        self._ring_timer = QTimer(self)
        self._ring_timer.timeout.connect(self._ring_once)

        next_chat = QShortcut(QKeySequence("Ctrl+N"), self)
        next_chat.activated.connect(lambda: self._cycle(1))
        previous_chat = QShortcut(QKeySequence("Ctrl+P"), self)
        previous_chat.activated.connect(lambda: self._cycle(-1))
        close_chat = QShortcut(QKeySequence("Ctrl+W"), self)
        close_chat.activated.connect(lambda: self.action_close_chat())
        settings_key = QShortcut(QKeySequence("Ctrl+,"), self)
        settings_key.activated.connect(self.action_settings)

    # ---- login ----

    def login(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)

        card = QFrame()
        card.setObjectName("card")
        card.setFixedWidth(560)
        box = QVBoxLayout(card)
        box.setContentsMargins(28, 28, 28, 28)
        box.setSpacing(8)

        title = QLabel("SecChat")
        font = title.font()
        font.setPointSize(22)
        font.setBold(True)
        title.setFont(font)
        box.addWidget(title)
        subtitle = QLabel("Your password unlocks the encrypted profile.")
        subtitle.setStyleSheet("color: #9aa0a6;")
        box.addWidget(subtitle)
        box.addSpacing(10)

        box.addWidget(QLabel("Profile folder"))
        self.home_edit = QLineEdit(self.args.home)
        box.addWidget(self.home_edit)

        box.addWidget(QLabel("Password"))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.returnPressed.connect(self.connect)
        box.addWidget(self.password_edit)

        box.addWidget(QLabel("Nodes, one per line  (HOST:PORT@FINGERPRINT)"))
        self.servers_edit = QPlainTextEdit()
        self.servers_edit.setPlainText("\n".join(self.args.server or []))
        self.servers_edit.setFixedHeight(84)
        box.addWidget(self.servers_edit)

        box.addSpacing(8)
        self.connect_button = QPushButton("Connect")
        self.connect_button.setObjectName("primary")
        self.connect_button.setMinimumHeight(38)
        self.connect_button.clicked.connect(self.connect)
        box.addWidget(self.connect_button)

        self.login_status = QLabel("Leave the nodes empty to use the servers saved in the profile.")
        self.login_status.setWordWrap(True)
        self.login_status.setStyleSheet("color: #9aa0a6;")
        box.addWidget(self.login_status)

        outer.addWidget(card, alignment=Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch(2)
        self.setCentralWidget(page)
        self.password_edit.setFocus()

    def connect(self):
        password = self.password_edit.text()
        if not password:
            self.login_status.setText("The password cannot be empty.")
            return
        home = Path(self.home_edit.text().strip() or "~/.secchat").expanduser()
        servers = [part for part in re.split(r"[\s,]+", self.servers_edit.toPlainText()) if part]
        self.connect_button.setEnabled(False)
        self.login_status.setText("Opening the profile. This can take a few seconds.")

        self.backend = Backend(self.events)
        self.backend.start()
        trust_cb = lambda fp: bool(self.ask(lambda: QMessageBox.question(
            self, "Node key", "Node fingerprint:\n%s\n\nTrust this node?" % fp,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes))
        fut = self.backend.submit(self.backend.open(home, password.encode(), servers, self.args.rsa_bits, trust_cb))
        self.futures.append((fut, self._logged_in, None))
        self._login_future = fut

    def _logged_in(self, api):
        self._login_future = None
        self.api = api
        self.main()
        api._system("Connected. Your ID: %s" % api.id)
        api._system("Type in the box below. Requests appear above it.")

    def _login_failed(self, text):
        self._login_future = None
        if self.backend:
            api, self.backend.api = self.backend.api, None
            if api is not None:
                try:
                    self.backend.submit(api.stop()).result(4)
                except Exception:
                    pass
            self.backend.stop()
            self.backend = None
        self.connect_button.setEnabled(True)
        self.login_status.setText(text)

    # ---- main window ----

    def main(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        split = QSplitter(Qt.Orientation.Horizontal)
        layout.addWidget(split, 1)

        left = QWidget()
        side = QVBoxLayout(left)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(6)
        label = QLabel("Chats")
        font = label.font()
        font.setBold(True)
        label.setFont(font)
        side.addWidget(label)
        self.chat_list = QListWidget()
        self.chat_list.setMinimumWidth(200)
        self.chat_list.setMaximumWidth(320)
        self.chat_list.currentRowChanged.connect(self._on_pick)
        self.chat_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.chat_list.customContextMenuRequested.connect(self._chat_menu)
        side.addWidget(self.chat_list, 1)
        marks = QLabel("* open   = direct\n~ asked   ? asks you\n- closed")
        marks.setStyleSheet("color: #7a7e83;")
        side.addWidget(marks)
        split.addWidget(left)

        right = QWidget()
        body = QVBoxLayout(right)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(8)

        self.transcript = ChatView(self._zoom_step)
        self.transcript.setOpenLinks(False)
        self.transcript.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.transcript.document().setDocumentMargin(12)
        self.transcript.document().documentLayout().documentSizeChanged.connect(self._layout_changed)
        self.transcript.setAcceptDrops(False)
        self.transcript.anchorClicked.connect(self._on_link)
        self.chat_tabs = QTabWidget()
        self.chat_tabs.setDocumentMode(True)
        self.chat_tabs.addTab(self.transcript, "Chat")
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(2000)
        self.log_view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.chat_tabs.addTab(self.log_view, "Log")
        body.addWidget(self.chat_tabs, 1)

        self.xfer = QPlainTextEdit()
        self.xfer.setReadOnly(True)
        self.xfer.setFixedHeight(92)
        self.xfer.setAcceptDrops(False)
        self.xfer.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        body.addWidget(self.xfer)

        self.pending_frame = QFrame()
        self.pending_frame.setObjectName("pending")
        pending = QHBoxLayout(self.pending_frame)
        pending.setContentsMargins(10, 8, 10, 8)
        pending.setSpacing(8)
        self.pending_frame.hide()
        body.addWidget(self.pending_frame)

        self.staged_frame = QFrame()
        self.staged_frame.setObjectName("staged")
        staged = QHBoxLayout(self.staged_frame)
        staged.setContentsMargins(10, 8, 10, 8)
        staged.setSpacing(10)
        self.staged_thumb = QLabel()
        self.staged_thumb.setFixedSize(104, 78)
        self.staged_thumb.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.staged_thumb.setStyleSheet("color: #7a7e83; background: #1c1d20; border-radius: 6px;")
        staged.addWidget(self.staged_thumb)
        staged_info = QVBoxLayout()
        staged_info.setSpacing(4)
        self.staged_name = QLineEdit()
        self.staged_name.setPlaceholderText("File name")
        self.staged_name.returnPressed.connect(self._send_staged)
        self.staged_size = QLabel("")
        self.staged_size.setStyleSheet("color: #9aa0a6;")
        staged_info.addWidget(self.staged_name)
        staged_info.addWidget(self.staged_size)
        staged.addLayout(staged_info, 1)
        send_staged = QPushButton("Send")
        send_staged.setObjectName("primary")
        send_staged.clicked.connect(self._send_staged)
        cancel_staged = QPushButton("Cancel")
        cancel_staged.clicked.connect(self._cancel_staged)
        staged.addWidget(send_staged)
        staged.addWidget(cancel_staged)
        self.staged_frame.hide()
        body.addWidget(self.staged_frame)

        self.status = QLabel("")
        self.status.setStyleSheet("color: #9aa0a6;")
        body.addWidget(self.status)

        line = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("Write a message")
        self.input.setAcceptDrops(False)
        self.input.installEventFilter(self)
        self.input.returnPressed.connect(self.send)
        send = QPushButton("Send")
        send.setObjectName("primary")
        send.clicked.connect(self.send)
        line.addWidget(self.input, 1)
        line.addWidget(send)
        body.addLayout(line)

        tools = QHBoxLayout()
        tools.setSpacing(6)
        self.hangup_button = QPushButton("Hang up")
        self.hangup_button.setEnabled(False)
        self.hangup_button.clicked.connect(self.action_hangup)
        self.mute_button = QPushButton("Mute")
        self.mute_button.setEnabled(False)
        self.mute_button.clicked.connect(self.action_mute)
        for button in (self._tool("New chat", self.action_connect), self._tool("Send file", self.action_send_file),
                       self._tool("Files", self.action_files), self._tool("Call", self.action_call),
                       self.hangup_button, self.mute_button):
            tools.addWidget(button)
        tools.addStretch(1)
        for button in (self._tool("My card", self.action_card), self._tool("Contacts", self.action_contacts),
                       self._tool("Clear", self.action_clear), self._tool("Help", self.action_help)):
            tools.addWidget(button)
        body.addLayout(tools)

        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([250, 810])

        self.setCentralWidget(page)
        self._build_menu()
        self._refresh_chats()
        self._render_chat(force=True)
        self._update_status()
        self._update_transfers()
        self.input.setFocus()

    def _tool(self, text, slot) -> QPushButton:
        button = QPushButton(text)
        button.clicked.connect(slot)
        return button

    def _build_menu(self):
        bar = self.menuBar()
        chats = bar.addMenu("Chats")
        chats.addAction("New chat...", self.action_connect)
        chats.addAction("Files...", self.action_files)
        chats.addSeparator()
        chats.addAction("Chat info...", lambda: self.action_chat_info())
        chats.addAction("Close chat", lambda: self.action_close_chat())
        chats.addAction("Delete chat...", lambda: self.action_delete_chat())
        chats.addSeparator()
        chats.addAction("Clear chat", self.action_clear)
        chats.addSeparator()
        chats.addAction("Quit", self.close)
        calls = bar.addMenu("Calls")
        calls.addAction("Call", self.action_call)
        calls.addAction("Hang up", self.action_hangup)
        calls.addAction("Mute or unmute", self.action_mute)
        settings_menu = bar.addMenu("Settings")
        settings_menu.addAction("Settings...", self.action_settings)
        settings_menu.addAction("My card...", self.action_card)
        help_menu = bar.addMenu("Help")
        help_menu.addAction("Help", self.action_help)

    # ---- chat list and transcript ----

    def _refresh_chats(self):
        if not self.api or self.chat_list is None:
            return
        if self.active != "system":
            self.api.mark_read(self.active)
        rows = [("system", "# system")]
        for chat in self.api.chat_list():
            mark = P2P_MARK if chat["p2p"] else STATE_MARK.get(chat["state"], "-")
            unread = " (%d)" % chat["unread"] if chat["unread"] else ""
            rows.append((chat["peer"], "%s %s%s" % (mark, short_name(chat["name"]), unread)))
        texts = [text for _, text in rows]
        peers = [peer for peer, _ in rows]
        if texts != self._chat_texts or peers != self._chat_peers:
            self._chat_texts = texts
            self._chat_peers = peers
            self.chat_list.blockSignals(True)
            self.chat_list.clear()
            for text in texts:
                self.chat_list.addItem(QListWidgetItem(text))
            self.chat_list.blockSignals(False)
        index = peers.index(self.active) if self.active in peers else -1
        if self.chat_list.currentRow() != index:
            self.chat_list.blockSignals(True)
            self.chat_list.setCurrentRow(index)
            self.chat_list.blockSignals(False)

    def _on_pick(self, row):
        if 0 <= row < len(self._chat_peers):
            peer = self._chat_peers[row]
            if peer != self.active:
                self.switch(peer)

    def _cycle(self, step):
        if not self._chat_peers:
            return
        index = self._chat_peers.index(self.active) if self.active in self._chat_peers else 0
        self.switch(self._chat_peers[(index + step) % len(self._chat_peers)])

    def _peer_state(self, peer):
        conn = self.api.client.conns.get(peer)
        return conn.state if conn else "closed"

    def _active_peer(self):
        return None if self.active == "system" else self.active

    def _chat_menu(self, point):
        item = self.chat_list.itemAt(point)
        peer = "system"
        if item is not None:
            row = self.chat_list.row(item)
            if 0 <= row < len(self._chat_peers):
                peer = self._chat_peers[row]
        menu = QMenu(self)
        menu.addAction("Open", lambda: self.switch(peer))
        menu.addAction("Chat info...", lambda: self._chat_info(peer))
        menu.addSeparator()
        if peer == "system":
            menu.addAction("New chat...", self.action_connect)
            menu.addAction("Files...", self.action_files)
            menu.addAction("Contacts...", self.action_contacts)
            menu.addAction("My card...", self.action_card)
            menu.addAction("Clear system messages", self._clear_system)
        else:
            if self._peer_state(peer) != "open":
                menu.addAction("Connect", lambda: self._connect_peer(peer))
            if self._peer_state(peer) != "closed":
                menu.addAction("Close chat", lambda: self.action_close_chat(peer))
            menu.addAction("Delete chat...", lambda: self.action_delete_chat(peer))
            if self._peer_state(peer) == "open":
                menu.addAction("Rotate mailbox", lambda: self.run(self.api.rotate(peer)))
            menu.addAction("Call", lambda: self._call_peer(peer))
            menu.addAction("Send file...", lambda: self._send_to(peer))
            menu.addAction("Copy ID", lambda: self._copy(peer))
            contact = self.api.contacts.items.get(peer)
            menu.addAction("Rename contact..." if contact else "Add contact...",
                           lambda: self._edit_contact(peer))
        menu.addSeparator()
        menu.addAction("Help", self.action_help)
        menu.exec(self.chat_list.mapToGlobal(point))

    def _connect_peer(self, peer):
        self.run(self.api.connect(peer), lambda _: self.switch(peer))

    def _call_peer(self, peer):
        self.run(self.api.call(peer))

    def _send_to(self, peer):
        self.switch(peer)
        self.action_send_file()

    def _copy(self, text):
        QApplication.clipboard().setText(text)

    def _clear_system(self):
        self._sync(lambda: self.api.clear_chat(None))
        if self.active == "system":
            self._render_chat(force=True)

    def _edit_contact(self, peer):
        contact = self.api.contacts.items.get(peer)
        name, ok = QInputDialog.getText(self, "Contact", "Name:",
                                        text=contact["name"] if contact else "")
        if not ok or not name.strip():
            return
        if contact:
            self._sync(lambda: self.api.rename_contact(peer, name.strip()))
        else:
            self._sync(lambda: self.api.add_contact(name.strip(), peer))

    def switch(self, peer):
        self.active = peer
        self.api.mark_read(peer)
        self._render_chat(force=True)
        self._refresh_chats()
        self._update_status()

    @staticmethod
    def _line_key(line):
        return (line["time"], line.get("mid"), line["kind"], line["text"], line.get("status"))

    def _pt(self, size):
        return "%gpt" % (size * self._zoom)

    def _line_html(self, line, peer_name, resources):
        stamp = time.strftime("%H:%M", time.localtime(line["time"]))
        raw = SAFE.sub("?", line["text"])
        if line["kind"] == "note":
            path = line.get("path")
            if not path and raw.startswith("file received: "):
                found = re.match(r"^file received: (.+?)( \([^()]*\))?$", raw)
                if found and Path(found.group(1)).is_file():
                    path = found.group(1)
                    line = {**line, "path": path}
            if path and Path(path).is_file():
                return self._file_html(line, resources)
            if path:
                raw = raw.replace(path, Path(path).name)
            if self.active == "system":
                text = html.escape(raw).replace("\n", "<br>")
                return ('<div style="margin:8px 0; color:#8b8f94; font-size:%s;">'
                        '%s &middot; %s</div>' % (self._pt(9), stamp, text))
            if raw.startswith("file offer:"):
                found = re.search(r"/get ([0-9a-f]{16})", raw)
                fid = line.get("fid") or (found.group(1) if found else None)
                if fid and fid in self._handled:
                    return ""
                text = html.escape(raw).replace("\n", "<br>")
                text = re.sub(r"Use /get ([0-9a-f]{16}) to accept or /drop \1 to decline\.",
                              r'<a href="get:\1">Accept file</a> &middot; '
                              r'<a href="decline:\1">Decline</a>', text)
                text = re.sub(r"Use /get ([0-9a-f]{16})",
                              r'<a href="get:\1">Accept file</a>', text)
                return ('<div style="margin:8px 0; color:#8b8f94; font-size:%s;">'
                        '%s &middot; %s</div>' % (self._pt(9), stamp, text))
            if raw.startswith(("calling", "incoming call", "call started", "call ended")):
                return self._divider_html(raw.replace("Use /answer or /decline",
                                                      "Answer or decline in the bar above"))
            if raw.startswith(("offered file", "file ", "the peer declined the file",
                               "declined the file offer")):
                text = raw
                found = re.match(r"^file .+?: (.*)$", text)
                if found:
                    text = found.group(1)
                return self._divider_html(text)
            return ""
        text = html.escape(raw).replace("\n", "<br>")
        text = self._linkify(text)
        if line["me"]:
            who, color = "me", "#8ab4f8"
        else:
            who, color = peer_name, "#c8ccd2"
        tail = (' <span style="color:#6f7378;">[%s]</span>' % line["status"]
                if line["me"] and line["status"] else "")
        card = self._link_card(raw, resources)
        return ('<div style="margin:10px 0 1px 0; font-size:%s;"><span style="color:%s; font-weight:600;">%s</span>'
                ' <span style="color:#6f7378; font-size:%s;">%s</span>%s</div>'
                '<div style="margin:0 0 4px 0; color:#e6e6e6; font-size:%s;">%s</div>%s'
                % (self._pt(10), color, who, self._pt(9), stamp, tail, self._pt(10), text, card))

    def _visible_group(self, line):
        """None: visible and not grouped. False: log only. A tuple: only the last line of the group shows."""
        if line["kind"] != "note":
            return None
        raw = line["text"]
        path = line.get("path")
        if path and Path(path).is_file():
            return None
        if raw.startswith("file offer:"):
            return None
        if raw.startswith(("calling", "incoming call", "call started", "call ended")):
            cid = line.get("cid")
            return ("call", cid) if cid else None
        if raw.startswith("file received:"):
            return False
        if raw.startswith(("offered file", "file ", "the peer declined the file",
                           "declined the file offer")):
            found = re.match(r"^file ([0-9a-f]{16}):", raw)
            key = line.get("fid") or (found.group(1) if found else raw)
            return ("file", key)
        return False

    @staticmethod
    def _note_visible_change(text):
        """True when a note changes the visible chat. Connection logs only go to the Log tab."""
        return text.startswith(("file offer:", "file received:", "offered file", "file ",
                                "the peer declined the file", "declined the file offer",
                                "calling", "incoming call", "call started", "call ended"))

    def _display_lines(self, lines):
        if self.active == "system":
            return list(lines)
        groups = []
        last = {}
        for index, line in enumerate(lines):
            group = self._visible_group(line)
            groups.append(group)
            if group:
                last[group] = index
        out = []
        for index, line in enumerate(lines):
            group = groups[index]
            if group is False:
                continue
            if group and last[group] != index:
                continue
            out.append(line)
        return out

    def _divider_html(self, text):
        return ('<table width="100%%" cellspacing="0" cellpadding="0" style="margin:12px 0;">'
                '<tr><td align="center" style="border-top:1px solid #33363b; padding-top:5px; '
                'color:#7a7e83; font-size:%s;">%s</td></tr></table>'
                % (self._pt(9), html.escape(text)))

    @staticmethod
    def _trim_url(url):
        while url and url[-1] in ".,;:!?)]":
            url = url[:-1]
        return url

    def _linkify(self, text):
        out = []
        last = 0
        for match in LINK_RE.finditer(text):
            url = self._trim_url(match.group(0))
            if not url:
                continue
            trailing = match.group(0)[len(url):]
            out.append(text[last:match.start()])
            out.append('<a href="%s">%s</a>%s' % (url, url, trailing))
            last = match.end()
        out.append(text[last:])
        return "".join(out)

    def _fetch_link(self, url):
        if url in self._link_cache or url in self._link_pending:
            return
        if not _safe_url(url):
            self._link_cache[url] = {}
            return
        self._link_pending.add(url)
        threading.Thread(target=self._fetch_link_worker, args=(url,), daemon=True).start()

    def _fetch_image(self, url):
        if not _safe_url(url):
            return None
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 SecChat"})
            opener = urllib.request.build_opener(_SafeRedirect)
            with opener.open(request, timeout=6) as response:
                raw = response.read(2 * 1024 * 1024)
            image = QImage.fromData(raw)
            return None if image.isNull() else image
        except Exception:
            return None

    def _fetch_link_worker(self, url):
        data = {}
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 SecChat"})
            opener = urllib.request.build_opener(_SafeRedirect)
            with opener.open(request, timeout=6) as response:
                final = response.geturl()
                content_type = response.headers.get_content_type()
                raw = response.read(512 * 1024)
            domain = urllib.parse.urlsplit(final).netloc or final
            if content_type in ("text/html", "application/xhtml+xml"):
                parser = _LinkParser()
                parser.feed(raw.decode("utf-8", "replace"))
                title = " ".join(parser.title.split())[:120] or domain
                description = " ".join(parser.description.split())[:220]
                image = None
                if parser.image:
                    image = self._fetch_image(urllib.parse.urljoin(final, parser.image))
                data = {"title": title, "desc": description, "image": image, "url": final}
            else:
                data = {"title": domain, "desc": "", "image": None, "url": final}
        except Exception:
            data = {}
        self._link_cache[url] = data
        self._link_pending.discard(url)
        self.events.put({"type": "_preview"})

    def _link_card(self, raw, resources):
        if not self.api or not self.api.cfg.get("previews", {}).get("links", True):
            return ""
        match = LINK_RE.search(raw)
        if not match:
            return ""
        url = self._trim_url(match.group(0))
        if not url:
            return ""
        if url not in self._link_cache:
            token = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            href = html.escape("preview:" + token, quote=True)
            return ('<div style="margin:2px 0 6px 0; font-size:%s;">'
                    '<a href="%s" style="color:#8ab4f8;">Show preview</a>'
                    '<span style="color:#9aa0a6;"> (the site sees your IP)</span></div>'
                    % (self._pt(9), href))
        data = self._link_cache.get(url)
        if not data:
            return ""
        domain = html.escape(urllib.parse.urlsplit(data.get("url") or url).netloc or url)
        title = html.escape(data.get("title") or domain)
        description = html.escape(data.get("desc") or "")
        href = html.escape(url, quote=True)
        picture = ""
        image = data.get("image")
        if image is not None and not image.isNull():
            width = 120
            thumb = image.scaledToWidth(width, Qt.TransformationMode.SmoothTransformation)
            key = "preview:%x" % (abs(hash((url, "link", width))) & 0xFFFFFFFFFFFF)
            resources.append((key, thumb))
            picture = ('<td width="%d" valign="top"><a href="%s" style="text-decoration:none;">'
                       '<img src="%s" width="%d"></a></td>' % (width + 8, href, key, width))
        extra = ('<div style="color:#c8ccd2; font-size:%s;">%s</div>' % (self._pt(9), description)
                 if description else "")
        return ('<div style="margin:2px 0 8px 0;">'
                '<table width="100%%" cellpadding="8" cellspacing="0" bgcolor="#262b33">'
                '<tr>%s<td valign="top">'
                '<a href="%s" style="color:#8ab4f8; font-weight:600; text-decoration:none;">%s</a>'
                '<div style="color:#9aa0a6; font-size:%s;">%s</div>%s</td></tr></table></div>'
                % (picture, href, title, self._pt(9), domain, extra))

    def _video_thumb(self, path):
        """The first frame of a video, through ffmpeg. None when ffmpeg is missing or fails."""
        try:
            key = (str(path), path.stat().st_mtime_ns)
        except OSError:
            return QImage()
        if key in self._thumbs:
            return self._thumbs[key]
        image = QImage()
        for seek in ("1", "0"):
            try:
                proc = subprocess.run(
                    ["ffmpeg", "-nostdin", "-loglevel", "error", "-ss", seek, "-i", str(path),
                     "-frames:v", "1", "-vf", "scale=640:-2", "-f", "image2pipe", "-vcodec", "mjpeg", "-"],
                    capture_output=True, timeout=8)
            except (OSError, subprocess.SubprocessError):
                break
            if proc.returncode == 0 and proc.stdout:
                image = QImage.fromData(proc.stdout)
                if not image.isNull():
                    break
        self._thumbs[key] = image
        if len(self._thumbs) > 32:
            self._thumbs.pop(next(iter(self._thumbs)))
        return image

    def _image_preview(self, image, key, resources):
        if image.isNull() or image.width() <= 0 or image.height() <= 0:
            return ""
        width = min(320, image.width())
        height = int(round(image.height() * width / image.width()))
        if height > 240:
            height = 240
            width = int(round(image.width() * height / image.height()))
        width = max(60, int(round(width * self._zoom)))
        height = max(40, int(round(height * self._zoom)))
        image = image.scaled(width, height, Qt.AspectRatioMode.KeepAspectRatio,
                             Qt.TransformationMode.SmoothTransformation)
        resource = "preview:%x" % (abs(hash((key, width))) & 0xFFFFFFFFFFFF)
        resources.append((resource, image))
        return '<img src="%s" width="%d"><br>' % (resource, width)

    def _file_html(self, line, resources):
        """A file block with a preview when possible. A click opens the file."""
        path = Path(line["path"])
        name = html.escape(path.name)
        size = line.get("size")
        if not size:
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
        href = html.escape(QUrl.fromLocalFile(str(path)).toString(), quote=True)
        if line["text"].startswith("file received:"):
            found = re.search(r"\(([^()]*)\)", line["text"])
            caption = html.escape(found.group(1)) if found else human_size(size)
        elif line["text"].startswith("offered file "):
            caption = "waiting for the peer to accept"
        else:
            caption = html.escape(line["text"])
        suffix = path.suffix.lower()
        is_video = suffix in VIDEO_SUFFIXES
        size_text = human_size(size)
        if caption and not caption.startswith(size_text):
            caption = size_text + " &middot; " + caption
        elif not caption:
            caption = size_text
        if is_video:
            caption = "video &middot; " + caption
        preview = ""
        if suffix in IMAGE_SUFFIXES:
            try:
                stamp = path.stat().st_mtime_ns
            except OSError:
                stamp = 0
            key = (str(path), stamp, round(self._zoom, 2))
            image = self._images.get(key)
            if image is None:
                reader = QImageReader(str(path))
                reader.setAutoTransform(True)
                source = reader.size()
                image = QImage()
                if source.isValid() and source.width() > 0 and source.height() > 0:
                    width = min(320, source.width())
                    height = int(round(source.height() * width / source.width()))
                    if height > 240:
                        height = 240
                        width = int(round(source.width() * height / source.height()))
                    width = max(60, int(round(width * self._zoom)))
                    height = max(40, int(round(height * self._zoom)))
                    reader.setScaledSize(QSize(width, height))
                    image = reader.read()
                if len(self._images) >= 512:
                    old_key = next(iter(self._images))
                    if old_key != key:
                        old_image = self._images.pop(old_key)
                        self._image_bytes -= old_image.sizeInBytes()
                self._images[key] = image
                self._image_bytes += image.sizeInBytes()
                while self._image_bytes > 64 * 1024 * 1024 and len(self._images) > 1:
                    old_key = next(iter(self._images))
                    if old_key == key:
                        break
                    old_image = self._images.pop(old_key)
                    self._image_bytes -= old_image.sizeInBytes()
            preview = self._image_preview(image, (str(path), stamp), resources)
        elif is_video:
            try:
                stamp = path.stat().st_mtime_ns
            except OSError:
                stamp = 0
            preview = self._image_preview(self._video_thumb(path), (str(path), stamp), resources)
        caption = '<div style="color:#8b8f94; font-size:%s;">%s</div>' % (self._pt(9), caption)
        if preview:
            content = ('<a href="%s" style="text-decoration:none;">%s'
                       '<span style="color:#8ab4f8; font-weight:600;">%s</span></a>%s'
                       % (href, preview, name, caption))
        else:
            content = ('<a href="%s" style="color:#8ab4f8; font-weight:600; text-decoration:none;">%s</a>%s'
                       % (href, name, caption))
        return ('<div style="margin:8px 0;">'
                '<table width="100%%" cellpadding="8" cellspacing="0" bgcolor="#262b33">'
                '<tr><td>%s</td></tr></table></div>' % content)

    def _render_chat(self, force=False):
        if not self.api or self.transcript is None:
            return
        bar = self.transcript.verticalScrollBar()
        if self.active == "system":
            lines = list(self.api.system)
            empty = "System messages appear here."
            peer_name = ""
        else:
            chat = self.api.chats.get(self.active)
            lines = self._display_lines(list(chat.lines) if chat else [])
            empty = "No messages yet. Type below to send the first one."
            peer_name = html.escape(short_name(self.api.display_name(self.active)))
        first = self._line_key(lines[0]) if lines else None
        last = self._line_key(lines[-1]) if lines else None
        statuses = tuple((line.get("mid"), line.get("status")) for line in lines if line["me"])
        rebuild = (force or self.active != self._view_peer or len(lines) < self._view_count
                   or (self._view_empty and lines))
        status_only = False
        new = []
        if not rebuild:
            if len(lines) > self._view_count:
                old = tuple((line.get("mid"), line.get("status"))
                            for line in lines[:self._view_count] if line["me"])
                if old != self._view_status:
                    rebuild = True               # a status of an older message changed
                else:
                    new = lines[self._view_count:]
            elif len(lines) == self._view_count:
                if not lines:
                    return
                if last[:4] == self._view_last[:4]:
                    if statuses != self._view_status:
                        status_only = True       # only status fields changed
                    elif last == self._view_last:
                        return
                else:
                    new = lines[-1:]             # the deque dropped one line and added one
            else:
                rebuild = True
        if status_only:
            rebuild = True
        at_bottom = self._follow or bar.value() >= bar.maximum() - 4
        if rebuild:
            previous = bar.value()
            resources = []
            body = "".join(self._line_html(line, peer_name, resources) for line in lines)
            if not body:
                body = '<div style="color:#8b8f94;">%s</div>' % empty
            for key, image in resources:
                self.transcript.document().addResource(QTextDocument.ResourceType.ImageResource,
                                                       QUrl(key), image)
            self.transcript.setHtml('<div style="font-size:%s; color:#e6e6e6;">%s</div>'
                                    % (self._pt(10), body))
            if at_bottom:
                self._follow = False
                self._transcript_bottom()
            else:
                self._set_goal("value", previous)
        elif new:
            previous = bar.value()
            resources = []
            html_new = "".join(self._line_html(line, peer_name, resources) for line in new)
            if html_new:
                for key, image in resources:
                    self.transcript.document().addResource(QTextDocument.ResourceType.ImageResource,
                                                           QUrl(key), image)
                cursor = QTextCursor(self.transcript.document())
                cursor.movePosition(QTextCursor.MoveOperation.End)
                if cursor.block().text().strip():
                    cursor.insertBlock()
                cursor.insertHtml(html_new)
                if at_bottom:
                    self._follow = False
                    self._transcript_bottom()
                else:
                    bar.setValue(previous)
                    self._set_goal("value", previous)
        self._view_peer = self.active
        self._view_count = len(lines)
        self._view_first = first
        self._view_last = last
        self._view_empty = not lines
        self._view_status = statuses

    def _zoom_step(self, step):
        zoom = round(min(2.0, max(0.6, self._zoom + 0.1 * step)), 2)
        if zoom == self._zoom:
            return
        bar = self.transcript.verticalScrollBar()
        ratio = bar.value() / bar.maximum() if bar.maximum() else 1.0
        self._zoom = zoom
        self._render_chat(force=True)
        self._set_goal("ratio", ratio)

    def _transcript_bottom(self):
        if self.closing or self.transcript is None:
            return
        self._set_goal("bottom")
        cursor = QTextCursor(self.transcript.document())
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.transcript.setTextCursor(cursor)
        self.transcript.ensureCursorVisible()
        self._scroll_to_end()
        QTimer.singleShot(0, self._scroll_to_end)
        QTimer.singleShot(60, self._scroll_to_end)

    def _set_goal(self, kind, value=0):
        self._scroll_goal = (kind, value)
        self._scroll_goal_until = time.monotonic() + 0.5

    def _layout_changed(self, size):
        """Qt lays a new document out in several passes. Apply the scroll target after each pass."""
        if self.closing or not self._scroll_goal:
            return
        if time.monotonic() > self._scroll_goal_until:
            self._scroll_goal = None
            return
        QTimer.singleShot(0, self._apply_goal)

    def _apply_goal(self):
        if self.closing or not self._scroll_goal:
            return
        if time.monotonic() > self._scroll_goal_until:
            self._scroll_goal = None
            return
        kind, value = self._scroll_goal
        bar = self.transcript.verticalScrollBar()
        if kind == "bottom":
            bar.setValue(bar.maximum())
        elif kind == "ratio":
            bar.setValue(int(round(value * bar.maximum())))
        else:
            bar.setValue(min(value, bar.maximum()))

    def _scroll_to_end(self):
        if self.closing or self.transcript is None:
            return
        bar = self.transcript.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _on_link(self, url):
        if url.scheme() == "file":
            QDesktopServices.openUrl(url)
            return
        if url.scheme() in ("http", "https"):
            QDesktopServices.openUrl(url)
            return
        target = url.toString()
        if target.startswith("preview:"):
            token = target[8:]
            token += "=" * (-len(token) % 4)
            try:
                link = base64.urlsafe_b64decode(token).decode()
            except Exception:
                return
            self._fetch_link(link)
            return
        if target.startswith("get:"):
            fid = target[4:]
            self._accept_file(fid, self._offer_name(fid))
        elif target.startswith("decline:"):
            self._decline_file(target[8:])

    def _offer_name(self, fid):
        for view in self.api.transfer_list():
            if view["key"] == "in:" + fid:
                return view["name"]
        return fid

    def _accept_file(self, fid, name):
        if fid in self._handled:
            return
        base = Path(self.api.client.downloads) / (name or fid)
        if base.exists():
            choice = self._ask_existing(name)
            if choice == "cancel":
                return
            if choice == "both":
                target = self._target_path(name or fid)
            else:
                target = base
                self._reserved.add(str(target))
        else:
            target = self._target_path(name or fid)
        self._handled.add(fid)
        self._drop_pending_fid(fid)
        self.run(self.api.accept_file(fid, str(target)))
        self._render_chat(force=True)

    def _target_path(self, name):
        base = Path(self.api.client.downloads) / name
        part = base.with_name(base.name + ".part")
        if not base.exists() and not part.exists() and str(base) not in self._reserved:
            self._reserved.add(str(base))
            return base
        target = unique_path(base, self._reserved)
        self._reserved.add(str(target))
        return target

    def _decline_file(self, fid):
        if fid in self._handled:
            return
        self._handled.add(fid)
        self._drop_pending_fid(fid)
        self.run(self.api.reject_file(fid))
        self._render_chat(force=True)

    def _ask_existing(self, name):
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle("File already exists")
        box.setText("%s is already in the downloads folder." % name)
        box.setInformativeText("Replace the old file, keep both as a numbered copy, or cancel?")
        replace = box.addButton("Replace", QMessageBox.ButtonRole.DestructiveRole)
        both = box.addButton("Keep both", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(both)
        box.exec()
        if box.clickedButton() is replace:
            return "replace"
        if box.clickedButton() is both:
            return "both"
        return "cancel"

    # ---- status and transfers ----

    def _update_status(self):
        if not self.api or self.status is None:
            return
        api = self.api
        shown = "system" if self.active == "system" else short_name(api.display_name(self.active))
        parts = [api.status_text.upper(), "chat: " + shown]
        call = api.call_info()
        if call:
            state = human_time(call["seconds"]) if call["state"] == "active" else call["state"]
            mic = " mic %d dB" % call["in_db"] if call.get("in_db") is not None and call["state"] == "active" else ""
            parts.append("CALL %s %s%s%s" % (call["name"], state, mic, " MUTED" if call["muted"] else ""))
        parts.append("ID " + api.id[:12] + "..")
        self.status.setText("   ".join(parts))
        color = {"online": "#9aa0a6", "offline": "#e0a800"}.get(api.status_text, "#e05252")
        self.status.setStyleSheet("color: %s;" % color)
        self.mute_button.setText("Unmute" if call and call["muted"] else "Mute")
        self.mute_button.setEnabled(bool(call))
        self.hangup_button.setEnabled(bool(call))

    def _xfer_line(self, view):
        arrow = "v" if view["dir"] == "in" else "^"
        name = SAFE.sub("?", view["name"])
        if view["state"] in ("sending", "receiving", "hashing"):
            speed = "stalled" if view["stalled"] else human_speed(view["speed"]) if view["speed"] else "--"
            return "%s %s  %3d%%  %s / %s  %s  ETA %s" % (
                arrow, name, view["percent"], human_size(view["bytes"]), human_size(view["size"]),
                speed, human_eta(view["eta"]))
        if view["state"] == "done":
            return "%s %s  %s  done in %s" % (arrow, name, human_size(view["size"]), human_time(view["elapsed"]))
        return "%s %s  %s  %s" % (arrow, name, human_size(view["size"]), view["state"])

    def _update_transfers(self):
        if not self.api or self.xfer is None:
            return
        rows = self.api.transfer_list()
        if not rows:
            if self._xfer_text != "":
                self._xfer_text = ""
                self.xfer.clear()
            self.xfer.setVisible(False)
            return
        text = "\n".join(self._xfer_line(view) for view in rows)
        if text != self._xfer_text:
            self._xfer_text = text
            self.xfer.setPlainText(text)
        self.xfer.setVisible(True)

    # ---- request bar ----

    def _add_pending(self, kind, text, **data):
        self.pending.append({"kind": kind, "text": text, **data})
        self._refresh_pending()

    def _drop_pending(self, kind, peer):
        before = len(self.pending)
        self.pending = [item for item in self.pending if not (item["kind"] == kind and item.get("peer") == peer)]
        if len(self.pending) != before:
            self._refresh_pending()

    def _drop_pending_fid(self, fid):
        before = len(self.pending)
        self.pending = [item for item in self.pending if item.get("fid") != fid]
        if len(self.pending) != before:
            self._refresh_pending()

    def _refresh_pending(self):
        if self.pending_frame is None:
            return
        layout = self.pending_frame.layout()
        while layout.count():
            item = layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        if not self.pending:
            self.pending_frame.hide()
            return
        item = self.pending[0]
        text = item["text"] + (" (+%d more)" % (len(self.pending) - 1) if len(self.pending) > 1 else "")
        label = QLabel(text)
        label.setWordWrap(True)
        layout.addWidget(label, 1)
        yes, no = {"conn": ("Accept", "Reject"), "file": ("Accept", "Decline"),
                   "call": ("Answer", "Decline")}[item["kind"]]
        for caption, accept in ((yes, True), (no, False)):
            button = QPushButton(caption)
            button.clicked.connect(lambda checked=False, ok=accept: self._pending_action(ok))
            layout.addWidget(button)
        self.pending_frame.show()

    def _pending_action(self, yes):
        if not self.pending:
            return
        item = self.pending.pop(0)
        if item["kind"] == "conn" and yes:
            self.run(self.api.accept(item["peer"]), lambda _: self.switch(item["peer"]))
        elif item["kind"] == "conn":
            self.run(self.api.reject(item["peer"]))
        elif item["kind"] == "file" and yes:
            self._accept_file(item["fid"], item.get("name"))
        elif item["kind"] == "file":
            self._decline_file(item["fid"])
        elif item["kind"] == "call" and yes:
            self.run(self.api.accept_call(item["cid"]))
        elif item["kind"] == "call":
            self.run(self.api.reject_call(item["cid"]))
        self._refresh_pending()

    # ---- buttons ----

    def action_connect(self, ref=None):
        if not isinstance(ref, str):
            ref, ok = QInputDialog.getText(self, "New chat", "Name, ID or contact card:")
            if not ok:
                return
        if not (ref or "").strip():
            return
        try:
            peer = self.api.resolve(ref.strip())
        except Exception as exc:
            self._error(exc)
            return
        self.run(self.api.connect(peer), lambda _: self.switch(peer))

    def action_send_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Send a file")
        if path:
            self._stage_files([path])

    def action_call(self):
        if self.active == "system":
            QMessageBox.information(self, "SecChat", "Open a chat first.")
            return
        self.run(self.api.call(self.active))

    def action_hangup(self):
        self.run(self.api.hangup())

    def action_mute(self):
        info = self.api.call_info()
        if not info:
            QMessageBox.information(self, "SecChat", "No active call.")
            return
        self._sync(lambda: self.api.mute(not info["muted"]))
        self._update_status()

    def action_clear(self):
        self._sync(lambda: self.api.clear_chat(None if self.active == "system" else self.active))
        self._render_chat(force=True)

    def action_chat_info(self):
        self._chat_info(self.active)

    def _chat_info(self, peer):
        dialog = QDialog(self)
        dialog.setWindowTitle("Chat info")
        dialog.resize(660, 420)
        layout = QVBoxLayout(dialog)
        form = QFormLayout()
        if peer == "system":
            info = self.api.info()
            nodes = "\n".join("%s %s %s" % ("up  " if n["online"] else "down", n["host"], n["node"])
                              for n in self.api.nodes()) or "-"
            rows = [("Your ID", info["id"]), ("Fingerprint", info["fingerprint"]),
                    ("Nickname", info["nickname"] or "-"), ("Status", info["status"]), ("Nodes", nodes)]
        else:
            chat = next((c for c in self.api.chat_list() if c["peer"] == peer), None)
            conn = self.api.client.conns.get(peer)
            contact = self.api.contacts.items.get(peer)
            rows = [("Name", self.api.display_name(peer)),
                    ("ID", peer),
                    ("State", conn.state if conn else "closed"),
                    ("Direct link", "yes" if conn and conn.direct else "no"),
                    ("Fingerprint", fingerprint(conn.pub) if conn else "-"),
                    ("Contact", ("%s%s" % (contact["name"], " (auto accept)" if contact["auto_accept"] else ""))
                                if contact else "not saved"),
                    ("Unread", str(chat["unread"]) if chat else "0"),
                    ("Last activity", time.strftime("%Y-%m-%d %H:%M", time.localtime(chat["updated"]))
                     if chat else "-")]
        for key, value in rows:
            field = QLabel(value)
            field.setWordWrap(True)
            field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            form.addRow(key + ":", field)
        layout.addLayout(form)
        line = QHBoxLayout()
        if peer == "system":
            line.addWidget(self._tool("New chat...", self.action_connect))
            line.addWidget(self._tool("Copy my ID", lambda: self._copy(self.api.id)))
        else:
            line.addWidget(self._tool("Copy ID", lambda: self._copy(peer)))
            line.addWidget(self._tool("Close chat", lambda: (dialog.accept(), self.action_close_chat(peer))))
            line.addWidget(self._tool("Delete chat...", lambda: (dialog.accept(), self.action_delete_chat(peer))))
        line.addStretch(1)
        line.addWidget(self._tool("Close", dialog.accept))
        layout.addLayout(line)
        dialog.exec()

    def action_close_chat(self, peer=None):
        if not isinstance(peer, str):
            peer = self._active_peer()
        if peer is None:
            QMessageBox.information(self, "SecChat", "Open a chat first.")
            return
        try:
            peer = self.api.resolve(peer)
        except Exception as exc:
            self._error(exc)
            return
        if self._peer_state(peer) == "closed":
            QMessageBox.information(self, "SecChat", "There is no connection to close.")
            return
        self.run(self.api.close(peer))

    def action_delete_chat(self, peer=None):
        if not isinstance(peer, str):
            peer = self._active_peer()
        if peer is None:
            QMessageBox.information(self, "SecChat", "Open a chat first.")
            return
        try:
            peer = self.api.resolve(peer)
        except Exception as exc:
            self._error(exc)
            return
        name = short_name(self.api.display_name(peer))
        answer = QMessageBox.question(self, "SecChat",
                                      "Delete the chat with %s and its saved history?" % name)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.run(self.api.remove_chat(peer),
                 lambda _: self.switch("system") if self.active == peer else None)

    def action_card(self):
        card = self.api.my_card()
        dialog = QDialog(self)
        dialog.setWindowTitle("My contact card")
        dialog.resize(720, 320)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(card)
        box.setReadOnly(True)
        box.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        box.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(box, 1)
        line = QHBoxLayout()
        line.addStretch(1)

        def copy():
            QApplication.clipboard().setText(card)
            QMessageBox.information(dialog, "SecChat",
                                    "The card is in the clipboard. Give it to the peer by any other channel.")

        line.addWidget(self._tool("Copy", copy))
        line.addWidget(self._tool("Close", dialog.accept))
        layout.addLayout(line)
        dialog.exec()

    def _file_row(self, view):
        tag = "[in] " if view["dir"] == "in" else "[out]"
        name = SAFE.sub("?", view["name"])
        who = short_name(self.api.display_name(view["peer"]))
        state = view["state"]
        if state in ("sending", "receiving", "hashing"):
            speed = "stalled" if view["stalled"] else human_speed(view["speed"]) if view["speed"] else "--"
            detail = "%3d%%  %s / %s  %s  ETA %s" % (view["percent"], human_size(view["bytes"]),
                                                     human_size(view["size"]), speed, human_eta(view["eta"]))
            if state == "hashing":
                detail = "hashing  " + detail
        elif state == "offered":
            detail = "waiting for you" if view["dir"] == "in" else "waiting for the peer"
        elif state == "done":
            detail = "done in %s" % human_time(view["elapsed"])
        elif state == "sent":
            detail = "all sent, waiting for confirmation"
        elif state == "paused":
            detail = "paused at %d%%" % view["percent"]
        else:
            detail = state
        return "%s %s   %s   %s   %s" % (tag, name, human_size(view["size"]), who, detail)

    def action_files(self):
        if self._files_dialog is not None and self._files_dialog.isVisible():
            self._files_dialog.raise_()
            self._files_dialog.activateWindow()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Files")
        dialog.resize(820, 460)
        layout = QVBoxLayout(dialog)
        listing = QListWidget()
        layout.addWidget(listing, 1)
        line = QHBoxLayout()
        accept = QPushButton("Accept")
        accept.setObjectName("primary")
        accept.setEnabled(False)
        decline = QPushButton("Decline")
        decline.setEnabled(False)
        line.addWidget(accept)
        line.addWidget(decline)
        line.addWidget(self._tool("Folder", self._open_downloads))
        line.addWidget(self._tool("Send file...", lambda: (self.action_send_file(), refresh())))
        line.addStretch(1)
        line.addWidget(self._tool("Close", dialog.reject))
        layout.addLayout(line)

        def selected_view():
            item = listing.currentItem()
            return item.data(Qt.ItemDataRole.UserRole) if item else None

        def update_buttons():
            view = selected_view()
            offer = bool(view) and view["state"] == "offered" and view["dir"] == "in"
            fid = view["key"].split(":", 1)[1] if offer else None
            offer = offer and fid not in self._handled
            accept.setEnabled(offer)
            decline.setEnabled(offer)

        def refresh():
            if self.api is None:
                return
            view = selected_view()
            keep = view["key"] if view else None
            listing.clear()
            for item_view in self.api.transfer_list():
                item = QListWidgetItem(self._file_row(item_view))
                item.setData(Qt.ItemDataRole.UserRole, item_view)
                listing.addItem(item)
                if item_view["key"] == keep:
                    listing.setCurrentItem(item)
            if listing.count() == 0:
                listing.addItem("No transfers.")
            update_buttons()

        def accept_selected():
            view = selected_view()
            if not view or view["state"] != "offered" or view["dir"] != "in":
                return
            self._accept_file(view["key"].split(":", 1)[1], view["name"])
            update_buttons()

        def decline_selected():
            view = selected_view()
            if not view or view["state"] != "offered" or view["dir"] != "in":
                return
            self._decline_file(view["key"].split(":", 1)[1])
            update_buttons()

        listing.itemSelectionChanged.connect(update_buttons)
        accept.clicked.connect(accept_selected)
        decline.clicked.connect(decline_selected)
        timer = QTimer(dialog)
        timer.timeout.connect(refresh)
        timer.start(500)
        dialog.finished.connect(lambda code: timer.stop())
        refresh()
        self._files_dialog = dialog
        dialog.show()

    def action_contacts(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Contacts")
        dialog.resize(640, 420)
        layout = QVBoxLayout(dialog)
        listbox = QListWidget()
        layout.addWidget(listbox, 1)
        rows = []

        def fill():
            nonlocal rows
            rows = self.api.list_contacts()
            listbox.clear()
            for contact in rows:
                listbox.addItem("%s  %s%s" % (contact["name"], contact["id"],
                                              "  auto" if contact["auto_accept"] else ""))

        def selected():
            row = listbox.currentRow()
            return rows[row] if 0 <= row < len(rows) else None

        def add():
            name, ok = QInputDialog.getText(dialog, "Add contact", "Name:")
            if not ok or not name:
                return
            ref, ok = QInputDialog.getText(dialog, "Add contact", "ID or contact card:")
            if not ok or not ref:
                return
            self._sync(lambda: self.api.add_contact(name, ref), dialog)
            fill()

        def rename():
            contact = selected()
            if not contact:
                return
            name, ok = QInputDialog.getText(dialog, "Rename contact", "New name:", text=contact["name"])
            if ok and name:
                self._sync(lambda: self.api.rename_contact(contact["id"], name), dialog)
                fill()

        def delete():
            contact = selected()
            if not contact:
                return
            if QMessageBox.question(dialog, "SecChat", "Delete the contact %s?" % contact["name"]) \
                    == QMessageBox.StandardButton.Yes:
                self._sync(lambda: self.api.remove_contact(contact["id"]), dialog)
                fill()

        def connect():
            contact = selected()
            if contact:
                self.run(self.api.connect(contact["id"]), lambda _: self.switch(contact["id"]))

        fill()
        line = QHBoxLayout()
        for text, slot in (("Connect", connect), ("Add...", add), ("Rename...", rename),
                           ("Delete", delete)):
            line.addWidget(self._tool(text, slot))
        line.addStretch(1)
        line.addWidget(self._tool("Close", dialog.accept))
        layout.addLayout(line)
        dialog.exec()

    def _beep(self):
        now = time.monotonic()
        if now - self._last_beep < 0.4:
            return
        self._last_beep = now
        QApplication.beep()

    def _sound_player(self, path, loop=False):
        if not path or not Path(path).is_file() or not shutil.which("ffplay"):
            return None
        args = ["ffplay", "-nodisp", "-autoexit", "-loglevel", "quiet"]
        if loop:
            args += ["-loop", "0"]
        args.append(str(path))
        try:
            return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        except OSError:
            return None

    def _stop_ring(self):
        self._ring_timer.stop()
        if self._ring_process is not None:
            try:
                self._ring_process.terminate()
            except OSError:
                pass
            self._ring_process = None

    def _start_ring(self):
        cfg = self.api.cfg.get("notify", {}) if self.api else {}
        if not cfg.get("ring", True):
            return
        self._stop_ring()
        self._ring_process = self._sound_player(cfg.get("ring_file") or "", loop=True)
        if self._ring_process is not None:
            return
        self._beep()
        seconds = int(cfg.get("ring_repeat_s", 3))
        self._ring_timer.start(max(1, seconds) * 1000)

    def _play_sound(self, path=None):
        cfg = self.api.cfg.get("notify", {}) if self.api else {}
        path = path if path is not None else (cfg.get("ring_file") or "")
        if path and self._sound_player(path) is not None:
            return
        self._beep()

    def _ring_once(self):
        if self.closing or self.api is None:
            self._ring_timer.stop()
            return
        info = self.api.call_info()
        if not info or info.get("state") != "ringing_in":
            self._ring_timer.stop()
            return
        self._beep()

    def _auto_accept_file(self, event):
        cfg = self.api.cfg.get("files") or {}
        types = {item.lower().lstrip(".") for item in (cfg.get("auto_types") or [])}
        peers = set(cfg.get("auto_peers") or [])
        limit = int(cfg.get("auto_max_mb") or 0)
        if limit and event["size"] > limit * 1024 * 1024:
            return False
        suffix = Path(event["file"]).suffix.lower().lstrip(".")
        if event["peer"] not in peers and suffix not in types:
            return False
        fid = event["fid"]
        if fid in self._handled:
            return True
        target = self._target_path(event["file"])
        self._handled.add(fid)
        self._drop_pending_fid(fid)
        self.run(self.api.accept_file(fid, str(target)))
        self._force_rebuild = True
        self._log("auto accepted %s, %s from %s" % (event["file"], human_size(event["size"]),
                                                    short_name(event.get("name") or "?")))
        return True

    def _open_downloads(self):
        target = Path(self.api.client.downloads)
        target.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    def _nodes_text(self):
        return "\n".join("%s %s %s" % ("up  " if node["online"] else "down", node["host"], node["node"])
                         for node in self.api.nodes()) or "No node links."

    def action_settings(self):
        if self.api is None:
            return
        cfg = self.api.cfg
        dialog = QDialog(self)
        dialog.setWindowTitle("Settings")
        dialog.resize(780, 680)
        layout = QVBoxLayout(dialog)
        tabs = QTabWidget()
        layout.addWidget(tabs, 1)

        # ---- general ----
        general = QWidget()
        form = QFormLayout(general)
        nick = QLineEdit(cfg["nickname"])
        nick.setObjectName("nick")
        form.addRow("Nickname", nick)
        history = QCheckBox("Save the chats in the encrypted profile")
        history.setObjectName("history")
        history.setChecked(bool(cfg["history"]["save"]))
        form.addRow("History", history)
        limit = QSpinBox()
        limit.setObjectName("history_limit")
        limit.setRange(50, 20000)
        limit.setValue(int(cfg["history"]["limit"]))
        form.addRow("Lines per chat", limit)
        levels = {}
        for name, caption in (("transport", "Transport"), ("text", "Text"),
                              ("file", "File"), ("stream", "Stream")):
            combo = QComboBox()
            combo.setObjectName("level_" + name)
            combo.addItems(["128", "192", "256"])
            combo.setCurrentText(str(cfg["levels"][name]["aes_bits"]))
            levels[name] = combo
            form.addRow("AES bits, " + caption, combo)
        padding = QComboBox()
        padding.setObjectName("padding")
        padding.addItems(["off", "low", "high"])
        padding.setCurrentText(cfg["privacy"]["padding"])
        form.addRow("Padding", padding)
        cover = QComboBox()
        cover.setObjectName("cover")
        cover.addItems(["off", "low", "medium", "high"])
        cover.setCurrentText(cfg["privacy"]["cover"])
        form.addRow("Cover traffic", cover)
        p2p = QComboBox()
        p2p.setObjectName("p2p")
        p2p.addItems(["on", "off"])
        p2p.setCurrentText(cfg["privacy"]["p2p"])
        form.addRow("Direct links (p2p)", p2p)
        link_previews = QCheckBox("Offer a preview button for links")
        link_previews.setObjectName("link_previews")
        link_previews.setChecked(bool(cfg["previews"]["links"]))
        form.addRow("Link previews", link_previews)
        preview_hint = QLabel("Nothing is fetched until you click Show preview. Then the site sees your IP.")
        preview_hint.setWordWrap(True)
        preview_hint.setStyleSheet("color: #9aa0a6;")
        form.addRow(preview_hint)
        hint = QLabel("Padding applies to new connections. AES transport and p2p apply after a restart.")
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #9aa0a6;")
        form.addRow(hint)
        tabs.addTab(general, "General")

        # ---- voice ----
        voice = QWidget()
        vform = QFormLayout(voice)
        sound_ok = True
        try:
            info = self.api.voice_settings()
            devices, options = info["devices"], info["options"]
        except Exception as exc:
            sound_ok = False
            devices = {"input": [], "output": []}
            options = dict(cfg["call"])
            warning = QLabel("Sound devices are not available: %s" % exc)
            warning.setWordWrap(True)
            warning.setStyleSheet("color: #e0a800;")
            vform.addRow(warning)

        def device_combo(items):
            combo = QComboBox()
            combo.addItem("default", "default")
            for device in items:
                combo.addItem("%d  %s" % (device["index"], device["name"]), str(device["index"]))
                if device["current"]:
                    combo.setCurrentIndex(combo.count() - 1)
            if not items:
                combo.setToolTip("No sound devices were found")
            return combo

        input_dev = device_combo(devices["input"])
        input_dev.setObjectName("voice_input")
        output_dev = device_combo(devices["output"])
        output_dev.setObjectName("voice_output")
        vform.addRow("Input device", input_dev)
        vform.addRow("Output device", output_dev)
        gain = QDoubleSpinBox()
        gain.setObjectName("voice_gain")
        gain.setRange(0.1, 8.0)
        gain.setDecimals(2)
        gain.setSingleStep(0.1)
        gain.setValue(float(options["input_gain"]))
        vform.addRow("Microphone gain", gain)
        volume = QDoubleSpinBox()
        volume.setObjectName("voice_volume")
        volume.setRange(0.0, 3.0)
        volume.setDecimals(2)
        volume.setSingleStep(0.1)
        volume.setValue(float(options["output_volume"]))
        vform.addRow("Speaker volume", volume)
        agc = QCheckBox("Automatic gain control")
        agc.setObjectName("voice_agc")
        agc.setChecked(bool(options["agc"]))
        vform.addRow("", agc)
        noise = QComboBox()
        noise.setObjectName("voice_noise")
        noise.addItems(["off", "gate", "spectral"])
        noise.setCurrentText(options["noise"])
        vform.addRow("Noise suppression", noise)
        strength = QComboBox()
        strength.setObjectName("voice_strength")
        strength.addItems(["low", "medium", "high"])
        strength.setCurrentText(options["noise_strength"])
        vform.addRow("Strength", strength)
        rate = QComboBox()
        rate.setObjectName("voice_rate")
        rate.addItems(["8000", "16000"])
        rate.setCurrentText(str(options["rate"]))
        vform.addRow("Sample rate (next call)", rate)
        jitter = QSpinBox()
        jitter.setObjectName("voice_jitter")
        jitter.setRange(20, 500)
        jitter.setSuffix(" ms")
        jitter.setValue(int(options["jitter_ms"]))
        vform.addRow("Jitter buffer (next call)", jitter)
        level_button = QPushButton("Microphone level")
        test_button = QPushButton("Record and play")
        tone_button = QPushButton("Test tone")
        buttons_row = QHBoxLayout()
        for button in (level_button, test_button, tone_button):
            buttons_row.addWidget(button)
        buttons_row.addStretch(1)
        vform.addRow(buttons_row)
        status = QLabel("")
        status.setWordWrap(True)
        status.setStyleSheet("color: #9aa0a6;")
        vform.addRow(status)
        usage = QLabel("The meter and the recording take 3 seconds. Use a headset.")
        usage.setStyleSheet("color: #9aa0a6;")
        vform.addRow(usage)
        tabs.addTab(voice, "Voice")

        # ---- files ----
        files_tab = QWidget()
        fform = QFormLayout(files_tab)
        download_dir = QLineEdit(cfg["files"].get("download_dir") or "")
        download_dir.setObjectName("download_dir")
        download_dir.setPlaceholderText(str(self.api.client.downloads))
        browse_dir = QPushButton("Browse...")

        def pick_dir():
            start = download_dir.text().strip() or str(self.api.client.downloads)
            chosen = QFileDialog.getExistingDirectory(dialog, "Save received files to", start)
            if chosen:
                download_dir.setText(chosen)

        browse_dir.clicked.connect(pick_dir)
        default_dir = QPushButton("Default")
        default_dir.clicked.connect(lambda: download_dir.setText(""))
        open_dir = QPushButton("Open")

        def open_downloads():
            target = Path(download_dir.text().strip() or self.api.client.downloads).expanduser()
            target.mkdir(parents=True, exist_ok=True)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

        open_dir.clicked.connect(open_downloads)
        download_row = QHBoxLayout()
        download_row.addWidget(download_dir, 1)
        for button in (browse_dir, default_dir, open_dir):
            download_row.addWidget(button)
        fform.addRow("Save received files to", download_row)
        auto_types = QLineEdit(", ".join(cfg["files"]["auto_types"]))
        auto_types.setObjectName("auto_types")
        auto_types.setPlaceholderText("png, jpg, jpeg, pdf")
        fform.addRow("Accept these types", auto_types)
        auto_max = QSpinBox()
        auto_max.setObjectName("auto_max_mb")
        auto_max.setRange(0, 1000000)
        auto_max.setSuffix(" MiB")
        auto_max.setSpecialValueText("no limit")
        auto_max.setValue(int(cfg["files"]["auto_max_mb"]))
        fform.addRow("Largest auto size", auto_max)
        anon_name = QCheckBox("Replace the original name with a neutral one")
        anon_name.setObjectName("anon_name")
        anon_name.setChecked(bool(cfg["files"].get("anon_name")))
        fform.addRow("Anonymize name", anon_name)
        anon_meta = QCheckBox("Remove metadata (images, video, audio)")
        anon_meta.setObjectName("anon_meta")
        anon_meta.setChecked(bool(cfg["files"].get("anon_meta")))
        fform.addRow("Anonymize metadata", anon_meta)
        anon_hash = QCheckBox("Change the checksum (best effort)")
        anon_hash.setObjectName("anon_hash")
        anon_hash.setChecked(bool(cfg["files"].get("anon_hash")))
        fform.addRow("Anonymize checksum", anon_hash)
        anon_hint = QLabel("Anonymization makes a copy at send time. PDF needs exiftool for metadata. "
                           "Appended bytes may upset strict readers.")
        anon_hint.setWordWrap(True)
        anon_hint.setStyleSheet("color: #9aa0a6;")
        fform.addRow(anon_hint)
        known = {}
        for contact in self.api.list_contacts():
            known[contact["id"]] = contact["name"]
        for chat in self.api.chat_list():
            if chat["peer"] != "system" and chat["peer"] not in known:
                known[chat["peer"]] = short_name(chat["name"])
        auto_peers = set(cfg["files"]["auto_peers"])
        peer_list = QListWidget()
        peer_list.setObjectName("auto_peers")
        peer_list.setMinimumHeight(170)
        for pid, name in sorted(known.items(), key=lambda pair: pair[1].lower()):
            item = QListWidgetItem("%s  %s" % (name, pid[:8]))
            item.setData(Qt.ItemDataRole.UserRole, pid)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if pid in auto_peers else Qt.CheckState.Unchecked)
            peer_list.addItem(item)
        fform.addRow("Always from these contacts", peer_list)
        if not known:
            no_contacts = QLabel("No contacts or chats yet. Add a contact first.")
            no_contacts.setStyleSheet("color: #9aa0a6;")
            fform.addRow(no_contacts)
        files_hint = QLabel("A listed type is accepted from anyone. A selected contact accepts any type. "
                            "The size limit applies to both.")
        files_hint.setWordWrap(True)
        files_hint.setStyleSheet("color: #9aa0a6;")
        fform.addRow(files_hint)
        tabs.addTab(files_tab, "Files")

        # ---- notifications ----
        notifications = QWidget()
        nform = QFormLayout(notifications)
        ring = QCheckBox("Ring for an incoming call")
        ring.setObjectName("notify_ring")
        ring.setChecked(bool(cfg["notify"]["ring"]))
        nform.addRow("", ring)
        repeat = QSpinBox()
        repeat.setObjectName("notify_repeat")
        repeat.setRange(1, 30)
        repeat.setSuffix(" s")
        repeat.setValue(int(cfg["notify"]["ring_repeat_s"]))
        nform.addRow("Ring every", repeat)
        messages = QCheckBox("Beep for a message in another chat")
        messages.setObjectName("notify_message")
        messages.setChecked(bool(cfg["notify"]["message"]))
        nform.addRow("", messages)
        offer_beep = QCheckBox("Beep for a file offer")
        offer_beep.setObjectName("notify_files")
        offer_beep.setChecked(bool(cfg["notify"]["files"]))
        nform.addRow("", offer_beep)
        ring_file = QLineEdit(cfg["notify"].get("ring_file") or "")
        ring_file.setObjectName("ring_file")
        ring_file.setPlaceholderText("empty: system sound")
        browse = QPushButton("Browse...")

        def pick_ring_file():
            chosen, _ = QFileDialog.getOpenFileName(
                dialog, "Ringtone", "",
                "Audio (*.mp3 *.wav *.ogg *.m4a *.aac *.flac);;All files (*)")
            if chosen:
                ring_file.setText(chosen)

        browse.clicked.connect(pick_ring_file)
        ring_row = QHBoxLayout()
        ring_row.addWidget(ring_file, 1)
        ring_row.addWidget(browse)
        nform.addRow("Ringtone file", ring_row)
        nform.addRow("", self._tool("Test ringtone", lambda: self._play_sound(ring_file.text().strip())))
        if not shutil.which("ffplay"):
            no_ffplay = QLabel("ffmpeg is not installed. The system sound is used instead.")
            no_ffplay.setWordWrap(True)
            no_ffplay.setStyleSheet("color: #e0a800;")
            nform.addRow(no_ffplay)
        nform.addRow("", self._tool("Test notification sound", lambda: self._beep()))
        notify_hint = QLabel("Without a ringtone file the system notification sound is used. "
                             "The desktop sets the volume.")
        notify_hint.setWordWrap(True)
        notify_hint.setStyleSheet("color: #9aa0a6;")
        nform.addRow(notify_hint)
        tabs.addTab(notifications, "Notifications")

        # ---- network ----
        network = QWidget()
        net = QVBoxLayout(network)
        ident_form = QFormLayout()
        ident = QLabel(self.api.id)
        ident.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        fingerprint_label = QLabel(self.api.fingerprint)
        fingerprint_label.setWordWrap(True)
        fingerprint_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        ident_form.addRow("Your ID", ident)
        ident_form.addRow("Fingerprint", fingerprint_label)
        ident_form.addRow("", self._tool("Copy my ID", lambda: self._copy(self.api.id)))
        net.addLayout(ident_form)
        net.addWidget(QLabel("Nodes"))
        node_list = QPlainTextEdit(self._nodes_text())
        node_list.setReadOnly(True)
        node_list.setFixedHeight(110)
        node_list.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        net.addWidget(node_list)
        net.addWidget(self._tool("Refresh nodes", lambda: node_list.setPlainText(self._nodes_text())))
        find_row = QHBoxLayout()
        find_ref = QLineEdit()
        find_ref.setPlaceholderText("ID or contact name")
        find_button = QPushButton("Find")
        find_row.addWidget(find_ref, 1)
        find_row.addWidget(find_button)
        net.addLayout(find_row)
        rotate_row = QHBoxLayout()
        peers = [chat for chat in self.api.chat_list() if chat["state"] == "open"]
        rotate = QComboBox()
        for chat in peers:
            rotate.addItem(short_name(chat["name"]), chat["peer"])
        rotate_button = QPushButton("Rotate mailbox")
        rotate_button.setEnabled(bool(peers))
        rotate_row.addWidget(rotate, 1)
        rotate_row.addWidget(rotate_button)
        net.addLayout(rotate_row)
        net.addStretch(1)
        tabs.addTab(network, "Network")

        # ---- apply and test ----
        def apply_general():
            if cfg["history"]["save"] and not history.isChecked():
                answer = QMessageBox.question(dialog, "SecChat",
                                              "Turn off history and delete the saved chats?")
                if answer != QMessageBox.StandardButton.Yes:
                    return False
            self.api.set_nickname(nick.text().strip())
            self.api.set_history(history.isChecked(), limit.value())
            for name, combo in levels.items():
                self.api.set_level(name, int(combo.currentText()))
            self.api.set_privacy("padding", padding.currentText())
            self.api.set_privacy("cover", cover.currentText())
            self.api.set_privacy("p2p", p2p.currentText())
            cfg["previews"]["links"] = link_previews.isChecked()
            self.api.save_config()
            return True

        def apply_voice():
            if sound_ok:
                self.api.set_voice_device("input", input_dev.currentData())
                self.api.set_voice_device("output", output_dev.currentData())
            self.api.set_call_option("input_gain", gain.value())
            self.api.set_call_option("output_volume", volume.value())
            self.api.set_call_option("agc", agc.isChecked())
            self.api.set_call_option("noise", noise.currentText())
            self.api.set_call_option("noise_strength", strength.currentText())
            self.api.set_call_option("rate", int(rate.currentText()))
            self.api.set_call_option("jitter_ms", jitter.value())

        def apply_files():
            types = []
            for token in re.split(r"[\s,]+", auto_types.text().strip()):
                token = token.lower().lstrip(".")
                if not token:
                    continue
                if not re.fullmatch(r"[a-z0-9]{1,10}", token):
                    raise ValueError("file type %r is not valid" % token)
                if token not in types:
                    types.append(token)
            peers = [peer_list.item(index).data(Qt.ItemDataRole.UserRole)
                     for index in range(peer_list.count())
                     if peer_list.item(index).checkState() == Qt.CheckState.Checked]
            cfg["files"].update({"auto_types": types, "auto_peers": peers, "auto_max_mb": auto_max.value(),
                                 "anon_name": anon_name.isChecked(), "anon_meta": anon_meta.isChecked(),
                                 "anon_hash": anon_hash.isChecked()})
            self.api.set_download_dir(download_dir.text().strip())
            self.api.save_config()

        def apply_notify():
            cfg["notify"] = {"ring": ring.isChecked(), "message": messages.isChecked(),
                             "files": offer_beep.isChecked(), "ring_repeat_s": repeat.value(),
                             "ring_file": ring_file.text().strip()}
            self.api.save_config()
            if not ring.isChecked():
                self._stop_ring()

        note = QLabel("Changes apply when you press Apply.")
        note.setStyleSheet("color: #9aa0a6;")

        def apply_all():
            try:
                if not apply_general():
                    return False
                apply_voice()
                apply_files()
                apply_notify()
            except Exception as exc:
                QMessageBox.critical(dialog, "SecChat", "%s" % exc)
                return False
            note.setText("Saved.")
            self._update_status()
            return True

        def level_done(values):
            level_button.setEnabled(True)
            if values:
                status.setText("Average %.1f dB, peak %.1f dB. Good speech is near -20 dB." %
                               (sum(values) / len(values), max(values)))
            else:
                status.setText("No level values came back.")

        def level_failed():
            level_button.setEnabled(True)
            status.setText("The microphone test failed.")

        def voice_done(result):
            test_button.setEnabled(True)
            status.setText("Average %.1f dB, peak %.1f dB. Your recording has just played." %
                           (result["rms_db"], result["peak_db"]))

        def voice_failed():
            test_button.setEnabled(True)
            status.setText("The recording test failed.")

        def run_level():
            if not apply_all():
                return
            level_button.setEnabled(False)
            status.setText("Speak now. The meter runs for 3 seconds.")
            self.run(self.api.mic_level(3.0), level_done, level_failed)

        def run_test():
            if not apply_all():
                return
            test_button.setEnabled(False)
            status.setText("Recording 3 seconds. Speak, then you hear it.")
            self.run(self.api.voice_test(3.0), voice_done, voice_failed)

        def run_tone():
            if not apply_all():
                return
            self.run(self.api.play_test_tone(), lambda _: status.setText("Tone played."))

        def do_find():
            ref = find_ref.text().strip()
            if not ref:
                return
            self.run(self.api.find(ref), lambda found: QMessageBox.information(
                dialog, "Directory", "ID: %s\nNickname: %s\nKey fingerprint: %s" %
                (found["id"], found["nick"] or "-", found["fingerprint"])))

        def do_rotate():
            peer = rotate.currentData()
            if peer:
                self.run(self.api.rotate(peer), lambda _: note.setText("Mailbox rotated."))

        find_button.clicked.connect(do_find)
        rotate_button.clicked.connect(do_rotate)
        level_button.clicked.connect(run_level)
        test_button.clicked.connect(run_test)
        tone_button.clicked.connect(run_tone)
        bar = QHBoxLayout()
        bar.addWidget(note, 1)
        apply_button = QPushButton("Apply")
        apply_button.setObjectName("primary")
        apply_button.clicked.connect(apply_all)
        bar.addWidget(apply_button)
        bar.addWidget(self._tool("Close", dialog.accept))
        layout.addLayout(bar)
        dialog.exec()

    def action_help(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("SecChat help")
        dialog.resize(760, 520)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(HELP)
        box.setReadOnly(True)
        box.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(box, 1)
        line = QHBoxLayout()
        line.addStretch(1)
        line.addWidget(self._tool("Close", dialog.accept))
        layout.addLayout(line)
        dialog.exec()

    def send(self):
        text = self.input.text().strip()
        if text.startswith("/"):
            self.input.clear()
            self._command(text)
            return
        if self._staged is not None and not self._send_staged():
            return
        if not text:
            return
        if self.active == "system":
            QMessageBox.information(self, "SecChat", "Open a chat first.")
            return
        self.input.clear()
        self._follow = True
        self.run(self.api.send_text(self.active, text))

    def eventFilter(self, obj, event):
        if obj is self.input and event.type() == QEvent.Type.KeyPress:
            if event.key() == Qt.Key.Key_V and event.modifiers() & Qt.KeyboardModifier.ControlModifier:
                if self._paste_files():
                    return True
        return super().eventFilter(obj, event)

    def _default_name(self, path):
        cfg = self.api.cfg.get("files") or {} if self.api else {}
        if cfg.get("anon_name"):
            return "file-%s%s" % (os.urandom(4).hex(), Path(path).suffix.lower())
        return Path(path).name

    def _stage_files(self, paths, temp=False):
        items = []
        for path in paths:
            source = Path(path)
            if source.is_file():
                items.append({"path": source, "temp": temp, "name": self._default_name(source)})
        if not items:
            return
        if self._staged is not None:
            self._stage_queue.extend(items)
            self._refresh_staged_size()
            return
        self._take_staged(items.pop(0))
        self._stage_queue = items

    def _take_staged(self, item):
        self._staged = item
        self.staged_name.setText(item["name"])
        self._refresh_staged_size()
        suffix = item["path"].suffix.lower()
        pixmap = QPixmap()
        if suffix in IMAGE_SUFFIXES:
            reader = QImageReader(str(item["path"]))
            reader.setAutoTransform(True)
            reader.setScaledSize(QSize(208, 156))
            image = reader.read()
            if not image.isNull():
                pixmap = QPixmap.fromImage(image)
        elif suffix in VIDEO_SUFFIXES:
            image = self._video_thumb(item["path"])
            if not image.isNull():
                pixmap = QPixmap.fromImage(image)
        if pixmap.isNull():
            self.staged_thumb.setText("FILE")
        else:
            self.staged_thumb.setText("")
            self.staged_thumb.setPixmap(pixmap.scaled(104, 78, Qt.AspectRatioMode.KeepAspectRatio,
                                                      Qt.TransformationMode.SmoothTransformation))
        self.staged_frame.show()
        self.input.setFocus()

    def _refresh_staged_size(self):
        if self._staged is None:
            return
        try:
            size = self._staged["path"].stat().st_size
        except OSError:
            size = 0
        more = "   (+%d more)" % len(self._stage_queue) if self._stage_queue else ""
        self.staged_size.setText("%s%s" % (human_size(size), more))

    def _next_staged(self):
        if self._stage_queue:
            self._take_staged(self._stage_queue.pop(0))
        else:
            self._staged = None
            self.staged_frame.hide()

    def _cancel_staged(self, checked=False):
        items = ([self._staged] if self._staged else []) + self._stage_queue
        for item in items:
            if item.get("temp"):
                item["path"].unlink(missing_ok=True)
        self._staged = None
        self._stage_queue = []
        self.staged_frame.hide()

    def _send_staged(self, checked=False):
        staged = self._staged
        if staged is None:
            return True
        if self.api is None or self.active == "system":
            QMessageBox.information(self, "SecChat", "Open a chat first.")
            return False
        name = self.staged_name.text().strip()
        if not name or Path(name).name != name or name in (".", ".."):
            QMessageBox.information(self, "SecChat", "The name must be a file name without a folder.")
            self.staged_name.setFocus()
            return False
        source = staged["path"]
        peer = self.active
        self._staged = None
        self.staged_frame.hide()

        async def deliver():
            outgoing = await asyncio.to_thread(self._prepare_outgoing, source, name)
            await self.api.send_file(peer, str(outgoing))
            if staged.get("temp") and Path(outgoing) != source:
                try:
                    source.unlink(missing_ok=True)
                except OSError:
                    pass

        self._follow = True
        self.run(deliver())
        self._next_staged()
        return True

    def _prepare_outgoing(self, source, name):
        cfg = self.api.cfg.get("files") or {}
        anon_meta = bool(cfg.get("anon_meta"))
        anon_hash = bool(cfg.get("anon_hash"))
        source = Path(source)
        if not anon_meta and not anon_hash and source.name == name:
            return source
        workdir = Path(tempfile.gettempdir()) / "secchat-out" / os.urandom(6).hex()
        workdir.mkdir(parents=True, exist_ok=True)
        target = workdir / name
        if anon_meta or anon_hash:
            if not self._anonymize(source, target, anon_meta, anon_hash):
                shutil.copy2(source, target)
        else:
            try:
                os.link(source, target)
            except OSError:
                shutil.copy2(source, target)
        return target

    @staticmethod
    def _append_bytes(target):
        with open(target, "ab") as handle:
            handle.write(os.urandom(16))

    def _ffmpeg_rewrite(self, source, target):
        if not shutil.which("ffmpeg"):
            return False
        try:
            proc = subprocess.run(
                ["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-i", str(source),
                 "-map_metadata", "-1", "-c", "copy", str(target)],
                capture_output=True, timeout=180)
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0 and Path(target).exists() and Path(target).stat().st_size > 0

    def _anonymize(self, source, target, meta, change_hash):
        suffix = source.suffix.lower()
        target_suffix = target.suffix.lower()
        if suffix in IMAGE_SUFFIXES and suffix != ".gif":
            reader = QImageReader(str(source))
            reader.setAutoTransform(True)
            image = reader.read()
            if image.isNull():
                return False
            fmt = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".bmp": "BMP",
                   ".webp": "WEBP", ".tif": "TIFF", ".tiff": "TIFF"}.get(target_suffix, "PNG")
            if fmt == "JPEG":
                return image.save(str(target), "JPEG", 92)
            return image.save(str(target), fmt)
        if suffix in VIDEO_SUFFIXES or suffix in AUDIO_SUFFIXES or suffix == ".gif":
            return self._ffmpeg_rewrite(source, target)
        if suffix == ".pdf" and meta and shutil.which("exiftool"):
            try:
                proc = subprocess.run(["exiftool", "-all=", "-o", str(target), str(source)],
                                      capture_output=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                proc = None
            if proc is not None and proc.returncode == 0 and Path(target).exists():
                if change_hash:
                    self._append_bytes(target)
                return True
        shutil.copy2(source, target)
        if change_hash and suffix not in TEXT_SUFFIXES:
            self._append_bytes(target)
        return True

    def _paste_files(self):
        if self.api is None:
            return False
        clipboard = QApplication.clipboard()
        mime = clipboard.mimeData()
        paths = []
        if mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile() and Path(url.toLocalFile()).is_file():
                    paths.append(url.toLocalFile())
        image = QImage() if paths else clipboard.image()
        if not paths and image.isNull():
            return False
        if paths:
            self._stage_files(paths)
            return True
        name = "pasted-%s.png" % time.strftime("%Y%m%d-%H%M%S")
        target = Path(tempfile.gettempdir()) / name
        number = 2
        while target.exists():
            target = Path(tempfile.gettempdir()) / ("%s-%d.png" % (name[:-4], number))
            number += 1
        if not image.save(str(target), "PNG"):
            return False
        self._stage_files([target], temp=True)
        return True

    def _command(self, line):
        parts = line.split(None, 1)
        cmd = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if cmd in ("/help", "/?"):
            self.action_help()
        elif cmd == "/connect":
            self.action_connect(rest or None)
        elif cmd == "/chat" and rest:
            self._sync(lambda: self.switch(self.api.resolve(rest)))
        elif cmd == "/close":
            self.action_close_chat(rest or None)
        elif cmd == "/delete":
            self.action_delete_chat(rest or None)
        elif cmd == "/clear":
            self.action_clear()
        elif cmd == "/msg" and rest:
            ref, _, text = rest.partition(" ")
            if text.strip():
                self._follow = True
                self.run(self.api.send_text(ref, text.strip()))
        elif cmd == "/call":
            if rest:
                self.run(self.api.call(rest))
            else:
                self.action_call()
        elif cmd == "/hangup":
            self.action_hangup()
        elif cmd == "/mute":
            self.action_mute()
        elif cmd == "/get" and rest:
            self._accept_file(rest, self._offer_name(rest))
        elif cmd == "/drop" and rest:
            self._decline_file(rest)
        elif cmd == "/send" and rest:
            if self.active == "system":
                QMessageBox.information(self, "SecChat", "Open a chat first.")
            else:
                self.run(self.api.send_file(self.active, rest))
        elif cmd == "/me":
            self._chat_info("system")
        elif cmd == "/card":
            self.action_card()
        elif cmd == "/files":
            self.action_files()
        elif cmd in ("/contacts", "/add", "/del", "/rename"):
            self.action_contacts()
        elif cmd == "/accept" and rest:
            ref, _, nickname = rest.partition(" ")
            try:
                peer = self.api.resolve(ref)
            except Exception as exc:
                self._error(exc)
                return
            self.run(self.api.accept(peer, nickname.strip() or None), lambda _: self.switch(peer))
        elif cmd == "/reject" and rest:
            self.run(self.api.reject(rest))
        elif cmd == "/nick":
            self._sync(lambda: self.api.set_nickname(rest))
        else:
            QMessageBox.information(self, "SecChat", "Unknown command. Type /help for the list.")

    # ---- helpers ----

    def _error(self, exc, parent=None):
        QMessageBox.critical(parent or self, "SecChat", "%s" % exc)

    def _sync(self, fn, parent=None):
        try:
            return fn()
        except Exception as exc:
            self._error(exc, parent)
            return None

    def run(self, coro, done=None, on_error=None):
        """Run a coroutine in the asyncio thread. The result is checked by the Qt timer."""
        if not self.backend:
            return
        self.futures.append((self.backend.submit(coro), done, on_error))

    def ask(self, fn):
        """Run fn in the Qt thread and wait for its result. Called from the asyncio thread."""
        if threading.current_thread() is threading.main_thread():
            return fn()
        done = threading.Event()
        result = {}

        def wrapper():
            if self.closing:
                done.set()
                return
            try:
                result["value"] = fn()
            except Exception as exc:
                result["error"] = exc
            finally:
                done.set()

        self.asks.append(done)
        self.ui_calls.put(wrapper)
        done.wait()
        try:
            self.asks.remove(done)
        except ValueError:
            pass
        if "error" in result:
            raise result["error"]
        return result.get("value")

    # ---- the loop of the window ----

    def _drain(self):
        if self.closing or self._draining:
            return
        self._draining = True
        try:
            while True:
                try:
                    wrapper = self.ui_calls.get_nowait()
                except queue.Empty:
                    break
                wrapper()
            self._drain_futures()
            dirty = False
            if self.api is not None and self.chat_list is not None:
                for _ in range(200):                     # a burst must not freeze the window
                    try:
                        event = self.events.get_nowait()
                    except queue.Empty:
                        break
                    if self._handle(event):
                        dirty = True
                if dirty:
                    self._refresh_chats()
                    if self._dirty_chat:
                        self._dirty_chat = False
                        force = self._force_rebuild
                        self._force_rebuild = False
                        self._render_chat(force=force)
                    self._update_transfers()
                    self._update_status()
        finally:
            self._draining = False

    def _drain_futures(self):
        for fut, done, on_error in list(self.futures):
            if not fut.done():
                continue
            self.futures.remove((fut, done, on_error))
            login = fut is self._login_future
            try:
                result = fut.result()
            except WrongPassword:
                if login:
                    self._login_failed("Wrong password.")
                else:
                    self._error("Wrong password.")
                if on_error:
                    on_error()
            except Exception as exc:
                if login:
                    self._login_failed("Cannot connect: %s" % (exc,))
                else:
                    self._error(exc)
                if on_error:
                    on_error()
            else:
                if done:
                    done(result)

    def _log(self, text):
        if self.log_view is None:
            return
        bar = self.log_view.verticalScrollBar()
        at_bottom = bar.value() >= bar.maximum() - 4
        self.log_view.appendPlainText("%s  %s" % (time.strftime("%H:%M:%S"), text))
        if at_bottom:
            def scroll():
                if not self.closing:
                    bar.setValue(bar.maximum())
            QTimer.singleShot(0, scroll)

    def _handle(self, event):
        kind = event["type"]
        if kind == "system":
            self._log("system  " + event["text"])
        elif kind == "note":
            self._log("%s  %s" % (short_name(event.get("name") or "?"), event["text"]))
            if self.active == "system" or self._note_visible_change(event["text"]):
                self._force_rebuild = True
        elif kind == "status":
            reason = (": " + event["reason"]) if event.get("reason") else ""
            self._log("status  " + event["status"] + reason)
        if kind == "message":
            quiet = event.get("peer") == self.active and self.isActiveWindow()
            if not quiet and self.api.cfg.get("notify", {}).get("message", True):
                self._beep()
        if kind == "_preview":
            self._force_rebuild = True
            self._dirty_chat = True
            return True
        if kind == "_tick":
            return True
        if kind in ("file_progress", "stream_frame"):
            # stream frames are audio or live data. They never go to the chat.
            return kind == "file_progress"
        if kind == "call_stats":
            return False
        if kind == "conn_request":
            self._add_pending("conn", "%s wants to connect" % event["name"], peer=event["peer"])
            self._dirty_chat = True
            return True
        if kind == "file_offer":
            if self.api.cfg.get("notify", {}).get("files", True):
                self._beep()
            if self._auto_accept_file(event):
                self._dirty_chat = True
                return True
            self._add_pending("file", "%s offers %s, %s" % (event["name"], SAFE.sub("?", event["file"]),
                                                            human_size(event["size"])),
                              peer=event["peer"], fid=event["fid"], name=event["file"])
            self._dirty_chat = True
            return True
        if kind == "call_incoming":
            self._add_pending("call", "Incoming call from %s" % event["name"], peer=event["peer"], cid=event["cid"])
            self._start_ring()
            self._dirty_chat = True
            return True
        if kind in ("conn_open", "conn_closed", "conn_rejected", "conn_expired"):
            if kind == "conn_closed":
                self._stop_ring()
            self._drop_pending("conn", event.get("peer"))
            self._dirty_chat = True
            return True
        if kind in ("call_active", "call_ended"):
            self._stop_ring()
            self._drop_pending("call", event.get("peer"))
            self._dirty_chat = True
            return True
        if kind == "status" and event["status"] == "fatal":
            QMessageBox.critical(self, "SecChat", "Stopped: %s" % event.get("reason", "fatal error"))
            return True
        if kind == "system":
            if self.active == "system":
                self._dirty_chat = True
            return True
        peer = event.get("peer")
        if peer is None or peer == self.active:
            self._dirty_chat = True
        return True

    def shutdown(self):
        if self.closing:
            return
        self.closing = True
        self.timer.stop()
        self._stop_ring()
        for done in list(self.asks):
            done.set()
        if self.backend:
            api, self.backend.api = self.backend.api, None
            if api is not None:
                try:
                    self.backend.submit(api.stop()).result(4)
                except Exception:
                    pass
            self.backend.stop()
            self.backend = None

    def dragEnterEvent(self, event):
        mime = event.mimeData()
        if self.api is not None and mime.hasUrls() and any(url.isLocalFile() for url in mime.urls()):
            event.acceptProposedAction()

    def dropEvent(self, event):
        paths = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if not paths or self.api is None:
            return
        self._stage_files(paths)
        event.acceptProposedAction()

    def closeEvent(self, event):
        self.shutdown()
        event.accept()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default="~/.secchat", help="profile folder")
    ap.add_argument("--server", action="append", metavar="HOST:PORT[@FP]",
                    help="a node. Repeat for more nodes. The fingerprint pins the node key.")
    ap.add_argument("--rsa-bits", type=int, choices=(2048, 3072, 4096))
    args = ap.parse_args()

    check_platform()
    app = make_app([sys.argv[0]])
    window = Window(args)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
