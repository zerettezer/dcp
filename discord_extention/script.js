// SecChat overlay for the Discord page.
// Loaded by snippet.js. Talks to bridge.py over HTTP, bridge.py talks to the
// SecChat local JSON API over TCP. SecChat itself is not touched.
//
// Two curtains: the chat list in the Discord sidebar, the chat itself in the
// page area. The old "Page Locked" overlay is removed on load.

// 0. Cleanup of a previous run
if (window.__devLoader?.cleanup) {
  window.__devLoader.cleanup();
}

const BRIDGE = "http://127.0.0.1:3000";
const sleep = (ms) => new Promise((r) => window.setTimeout(r, ms));

// =========================================================
// 1. Base element: shadow root, event blocking, cleanup
// =========================================================
class BaseElement {
  constructor(tagName = "div") {
    this.host = document.createElement("div");
    this.parent = null;
    this._modifiedParentPosition = false;
    this._modifiedParentOverflow = false;

    this._abortController = new AbortController();
    const { signal } = this._abortController;
    this._intervals = new Set();
    this._timeouts = new Set();

    const blockedEvents = [
      "click", "input", "change", "focus", "keydown", "beforeinput",
      "focusin", "focusout", "wheel", "mousedown", "mouseup", "contextmenu"
    ];
    blockedEvents.forEach((eventType) => {
      this.host.addEventListener(eventType, (e) => e.stopPropagation(), { signal });
    });

    this.shadow = this.host.attachShadow({ mode: "open" });
    this.element = document.createElement(tagName);
    this.shadow.appendChild(this.element);
  }

  addClass(className) {
    this.element.classList.add(className);
    return this;
  }

  setText(text) {
    this.element.textContent = text;
    return this;
  }

  setHTML(htmlString) {
    this.element.innerHTML = htmlString;
    return this;
  }

  addStyles(cssText) {
    const styleTag = document.createElement("style");
    styleTag.textContent = cssText;
    this.shadow.prepend(styleTag);
    return this;
  }

  query(selector) {
    return this.shadow.querySelector(selector);
  }

  listen(target, eventType, handler, options = {}) {
    const el = typeof target === "string" ? this.query(target) : target;
    if (el) {
      el.addEventListener(eventType, handler, {
        ...options,
        signal: this._abortController.signal
      });
    }
    return this;
  }

  attachTo(target) {
    const parent = typeof target === "string" ? document.querySelector(target) : target;
    if (!parent) throw new Error(`Target container "${target}" was not found.`);
    this.parent = parent;
    if (getComputedStyle(parent).position === "static") {
      parent.style.position = "relative";
      this._modifiedParentPosition = true;
    }
    if (getComputedStyle(parent).overflow !== "hidden") {
      parent.style.overflow = "hidden";
      this._modifiedParentOverflow = true;
    }
    parent.appendChild(this.host);
    return this;
  }

  setInterval(fn, delayMs) {
    const id = window.setInterval(fn, delayMs);
    this._intervals.add(id);
    return id;
  }

  setTimeout(fn, delayMs) {
    const id = window.setTimeout(() => {
      this._timeouts.delete(id);
      fn();
    }, delayMs);
    this._timeouts.add(id);
    return id;
  }

  destroy() {
    this._abortController.abort();
    this._intervals.forEach((id) => window.clearInterval(id));
    this._intervals.clear();
    this._timeouts.forEach((id) => window.clearTimeout(id));
    this._timeouts.clear();
    if (this.host && this.host.parentNode) this.host.remove();
    if (this.parent) {
      if (this._modifiedParentPosition) this.parent.style.position = "";
      if (this._modifiedParentOverflow) this.parent.style.overflow = "";
    }
  }
}

class OverlayElement extends BaseElement {
  constructor(tagName) {
    super(tagName);
  }

  asOverlay(background = "rgba(0, 0, 0, 0.7)", zIndex = 999) {
    Object.assign(this.host.style, {
      position: "absolute",
      top: "0",
      left: "0",
      width: "100%",
      height: "100%",
      zIndex: String(zIndex),
      display: "block",
      pointerEvents: "none"
    });
    Object.assign(this.element.style, {
      width: "100%",
      height: "100%",
      backgroundColor: background,
      boxSizing: "border-box"
    });
    return this;
  }

  show() {
    this.host.style.display = "block";
    this.host.style.pointerEvents = "auto";
    return this;
  }

  hide() {
    this.host.style.pointerEvents = "none";
    this.host.style.display = "none";
    return this;
  }
}

// =========================================================
// 2. Small helpers
// =========================================================
function fmtBytes(n) {
  if (!Number.isFinite(n)) return "?";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return (i ? n.toFixed(1) : String(n)) + " " + units[i];
}

function fmtTime(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function fmtClock(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return m + ":" + String(s).padStart(2, "0");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// Remove the curtains of an older run, including the old "Page Locked" one.
// A loader instance that was replaced cannot clean its own host, so sweep here.
function removeStaleOverlays() {
  const markers = ".page-curtain, .sidebar-curtain, .secchat-curtain, .secchat-page, .secchat-side, .sc-app, .sc-side-app, .sc-pill, .curtain-box";
  for (const selector of ['[class*="page_"]', '[class*="sidebarList_"]']) {
    for (const container of document.querySelectorAll(selector)) {
      let removed = false;
      for (const child of Array.from(container.children)) {
        if (child.shadowRoot && child.shadowRoot.querySelector(markers)) {
          child.remove();
          removed = true;
        }
      }
      if (removed) {
        container.style.position = "";
        container.style.overflow = "";
      }
    }
  }
  delete window.pageCurtain;
  delete window.sidebarCurtain;
  delete window.curtains;
}

// =========================================================
// 3. The app
// =========================================================
class SecChatApp {
  constructor() {
    this.abort = new AbortController();
    this.running = true;
    this.cursor = null;
    this.info = null;
    this.chats = [];
    this.contacts = [];
    this.nodes = [];
    this.selected = null;
    this.lines = [];
    this.requests = [];
    this.incomingCall = null;
    this.call = null;
    this.muted = false;
    this.offers = [];
    this.transfers = new Map();
    this.autoSelect = null;
    this._stateTimer = null;
    this._historyTimer = null;
    this._xferTimer = null;
    this._wasOffline = false;

    this.page = new OverlayElement("div")
      .addClass("secchat-page")
      .asOverlay("#1a1b1e", 1000)
      .addStyles(this.pageStyles())
      .setHTML(this.pageShell());

    this.side = new OverlayElement("div")
      .addClass("secchat-side")
      .asOverlay("#232428", 1000)
      .addStyles(this.sideStyles())
      .setHTML(this.sideShell());

    this.pill = new BaseElement("button")
      .addClass("sc-pill")
      .setText("SecChat")
      .addStyles(`
        .sc-pill {
          background: #5865f2;
          color: #fff;
          border: 0;
          border-radius: 16px;
          padding: 9px 16px;
          font: 600 13px/1 "gg sans", "Segoe UI", system-ui, sans-serif;
          cursor: pointer;
          box-shadow: 0 4px 14px rgba(0, 0, 0, .45);
        }
        .sc-pill:hover { background: #4752c4; }
      `);
    Object.assign(this.pill.host.style, {
      position: "absolute",
      top: "10px",
      right: "10px",
      zIndex: "1001",
      display: "none"
    });
  }

  pageShell() {
    return `
      <div class="sc-app">
        <div class="sc-head">
          <div class="sc-title">No chat selected</div>
          <div class="sc-head-actions">
            <span class="sc-calltime"></span>
            <button class="sc-btn" data-act="call">Call</button>
            <button class="sc-btn danger" data-act="hangup" hidden>Hang up</button>
            <button class="sc-btn" data-act="mute" hidden>Mute</button>
            <button class="sc-btn ghost" data-act="new">New chat</button>
            <button class="sc-btn ghost" data-act="card">My card</button>
            <button class="sc-btn ghost" data-act="hide">Hide</button>
          </div>
        </div>

        <div class="sc-new" hidden>
          <input class="sc-input sc-new-ref" placeholder="Contact name, 32 hex ID or contact card">
          <button class="sc-btn" data-act="connect">Connect</button>
          <span class="sc-new-msg"></span>
        </div>

        <div class="sc-banner" hidden></div>
        <div class="sc-log"></div>

        <div class="sc-xfer">
          <div class="sc-xfer-list"></div>
          <div class="sc-xfer-send">
            <input class="sc-input sc-file-path" placeholder="Path to a file on this computer">
            <button class="sc-btn" data-act="sendfile">Send file</button>
          </div>
        </div>

        <div class="sc-compose">
          <textarea class="sc-text" rows="1" placeholder="Message"></textarea>
          <button class="sc-btn send" data-act="send">Send</button>
        </div>

        <div class="sc-toast" hidden></div>

        <div class="sc-modal" hidden>
          <div class="sc-modal-box">
            <div class="sc-modal-title">Your contact card</div>
            <textarea class="sc-card" readonly></textarea>
            <div class="sc-modal-actions">
              <button class="sc-btn" data-act="copycard">Copy</button>
              <button class="sc-btn ghost" data-act="closemodal">Close</button>
            </div>
          </div>
        </div>
      </div>`;
  }

  sideShell() {
    return `
      <div class="sc-side-app">
        <div class="sc-side-top">
          <span class="sc-dot off"></span>
          <span class="sc-brand">SecChat</span>
          <span class="sc-id">connecting</span>
        </div>
        <div class="sc-side-head">Chats</div>
        <div class="sc-chats"></div>
        <div class="sc-side-foot"><span class="sc-nodes"></span></div>
      </div>`;
  }

  pageStyles() {
    return `
      * { box-sizing: border-box; }
      [hidden] { display: none !important; }
      .sc-app {
        height: 100%;
        display: flex;
        flex-direction: column;
        background: #1a1b1e;
        color: #e3e5e8;
        font: 14px/1.45 "gg sans", "Segoe UI", system-ui, sans-serif;
      }
      .sc-btn {
        background: #5865f2;
        color: #fff;
        border: 0;
        border-radius: 6px;
        padding: 6px 12px;
        font: inherit;
        font-size: 13px;
        cursor: pointer;
        white-space: nowrap;
      }
      .sc-btn:hover { background: #4752c4; }
      .sc-btn.ghost { background: #3a3c42; }
      .sc-btn.ghost:hover { background: #47494f; }
      .sc-btn.danger { background: #f23f43; }
      .sc-btn.danger:hover { background: #c92f33; }
      .sc-btn:disabled { opacity: .5; cursor: default; }

      .sc-head {
        flex: 0 0 auto;
        height: 48px;
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 0 16px;
        border-bottom: 1px solid #3a3c42;
        background: #1e1f22;
      }
      .sc-title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .sc-head-actions { margin-left: auto; display: flex; align-items: center; gap: 8px; }
      .sc-calltime { color: #3ba55d; font-family: ui-monospace, monospace; font-size: 12px; }

      .sc-new {
        flex: 0 0 auto;
        display: flex;
        gap: 8px;
        align-items: center;
        padding: 10px 16px;
        background: #232428;
        border-bottom: 1px solid #3a3c42;
      }
      .sc-new-ref { flex: 1 1 auto; }
      .sc-new-msg { color: #9aa0a6; font-size: 12px; }

      .sc-input {
        background: #1a1b1e;
        border: 1px solid #3a3c42;
        border-radius: 6px;
        color: #e3e5e8;
        padding: 8px 10px;
        font: inherit;
        font-size: 13px;
        outline: none;
      }
      .sc-input:focus { border-color: #5865f2; }

      .sc-banner {
        flex: 0 0 auto;
        display: flex;
        flex-direction: column;
        gap: 6px;
        padding: 8px 16px;
        background: #2b2d31;
        border-bottom: 1px solid #3a3c42;
      }
      .sc-banner-row { display: flex; align-items: center; gap: 10px; font-size: 13px; }
      .sc-banner-row .grow { flex: 1 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

      .sc-log { flex: 1 1 auto; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 8px; }
      .sc-placeholder { margin: auto; color: #7c828a; }
      .sc-line { display: flex; flex-direction: column; max-width: 72%; }
      .sc-line.them { align-self: flex-start; }
      .sc-line.me { align-self: flex-end; align-items: flex-end; }
      .sc-bubble {
        padding: 7px 11px;
        border-radius: 10px;
        background: #2b2d31;
        white-space: pre-wrap;
        overflow-wrap: anywhere;
      }
      .sc-line.me .sc-bubble { background: #5865f2; color: #fff; }
      .sc-meta { color: #7c828a; font-size: 11px; margin-top: 3px; }
      .sc-line.note { align-self: center; max-width: 80%; }
      .sc-line.note .sc-bubble {
        background: transparent;
        color: #9aa0a6;
        font-size: 12px;
        padding: 2px 8px;
        text-align: center;
      }

      .sc-xfer {
        flex: 0 0 auto;
        border-top: 1px solid #3a3c42;
        background: #1e1f22;
        padding: 8px 16px;
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .sc-xfer-list { display: flex; flex-direction: column; gap: 4px; }
      .sc-xfer-row { display: flex; align-items: center; gap: 10px; font-size: 12px; color: #b7bcc2; }
      .sc-xfer-row .grow { flex: 1 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .sc-xfer-row .pct { font-family: ui-monospace, monospace; color: #9aa0a6; }
      .sc-xfer-send { display: flex; gap: 8px; }
      .sc-file-path { flex: 1 1 auto; }

      .sc-compose { flex: 0 0 auto; display: flex; gap: 8px; padding: 12px 16px; border-top: 1px solid #3a3c42; background: #232428; }
      .sc-text {
        flex: 1 1 auto;
        resize: none;
        max-height: 160px;
        background: #1a1b1e;
        border: 1px solid #3a3c42;
        border-radius: 8px;
        color: #e3e5e8;
        padding: 9px 11px;
        font: inherit;
        outline: none;
      }
      .sc-text:focus { border-color: #5865f2; }
      .sc-btn.send { align-self: flex-end; }

      .sc-toast {
        position: absolute;
        right: 18px;
        bottom: 18px;
        max-width: 420px;
        background: #2b2d31;
        border: 1px solid #4a4d55;
        border-radius: 8px;
        padding: 10px 14px;
        font-size: 13px;
        color: #e3e5e8;
      }

      .sc-modal {
        position: absolute;
        inset: 0;
        background: rgba(0, 0, 0, .6);
        display: flex;
        align-items: center;
        justify-content: center;
      }
      .sc-modal-box {
        width: min(640px, 90%);
        background: #232428;
        border: 1px solid #3a3c42;
        border-radius: 10px;
        padding: 18px;
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .sc-modal-title { font-weight: 600; }
      .sc-card {
        width: 100%;
        height: 120px;
        resize: none;
        background: #1a1b1e;
        border: 1px solid #3a3c42;
        border-radius: 6px;
        color: #d5d8dc;
        padding: 10px;
        font-family: ui-monospace, monospace;
        font-size: 12px;
      }
      .sc-modal-actions { display: flex; gap: 8px; justify-content: flex-end; }
    `;
  }

  sideStyles() {
    return `
      * { box-sizing: border-box; }
      .sc-side-app {
        height: 100%;
        display: flex;
        flex-direction: column;
        background: #232428;
        color: #e3e5e8;
        font: 14px/1.45 "gg sans", "Segoe UI", system-ui, sans-serif;
      }
      .sc-side-top {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 12px 12px 8px;
        border-bottom: 1px solid #3a3c42;
      }
      .sc-brand { font-weight: 700; font-size: 15px; }
      .sc-dot { width: 8px; height: 8px; border-radius: 50%; background: #f23f43; flex: 0 0 auto; }
      .sc-dot.on { background: #3ba55d; }
      .sc-id { margin-left: auto; color: #9aa0a6; font-size: 11px; font-family: ui-monospace, monospace; }
      .sc-side-head {
        padding: 10px 12px 6px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: .6px;
        text-transform: uppercase;
        color: #9aa0a6;
      }
      .sc-chats { flex: 1 1 auto; overflow-y: auto; padding: 0 6px 8px; }
      .sc-chat {
        width: 100%;
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 8px 10px;
        margin: 1px 0;
        border: 0;
        border-radius: 6px;
        background: transparent;
        color: #d5d8dc;
        font: inherit;
        text-align: left;
        cursor: pointer;
      }
      .sc-chat:hover { background: #2b2d31; }
      .sc-chat.sel { background: #34363c; }
      .sc-chat .name { flex: 1 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .sc-chat .mark { color: #9aa0a6; font-family: ui-monospace, monospace; font-size: 12px; width: 12px; text-align: center; }
      .sc-chat .mark.on { color: #3ba55d; }
      .sc-badge {
        background: #5865f2;
        color: #fff;
        border-radius: 9px;
        font-size: 11px;
        padding: 1px 6px;
        min-width: 18px;
        text-align: center;
      }
      .sc-empty { color: #7c828a; font-size: 13px; padding: 10px; }
      .sc-side-foot {
        padding: 8px 12px;
        color: #7c828a;
        font-size: 11px;
        border-top: 1px solid #3a3c42;
        min-height: 28px;
      }
    `;
  }

  // ---------- bridge ----------
  $(selector) {
    return this.page.query(selector) || this.side.query(selector);
  }

  async api(method, params = {}) {
    const ctl = new AbortController();
    const timer = window.setTimeout(() => ctl.abort(), 40000);
    try {
      const res = await fetch(BRIDGE + "/api/call", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method, params }),
        signal: ctl.signal
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      return data.result;
    } catch (e) {
      if (e.name === "AbortError") throw new Error("bridge timeout");
      if (e instanceof TypeError) throw new Error("bridge.py is not running on 127.0.0.1:3000");
      throw e;
    } finally {
      window.clearTimeout(timer);
    }
  }

  toast(text, ms = 4000) {
    const box = this.$(".sc-toast");
    box.textContent = text;
    box.hidden = false;
    if (this._toastTimer) window.clearTimeout(this._toastTimer);
    this._toastTimer = window.setTimeout(() => { box.hidden = true; }, ms);
  }

  async run(fn) {
    try {
      return await fn();
    } catch (e) {
      this.toast(e.message || String(e));
      return undefined;
    }
  }

  // ---------- lifecycle ----------
  attach() {
    const pageParent = document.querySelector('[class*="page_"]');
    const sideParent = document.querySelector('[class*="sidebarList_"]') ||
      document.querySelector('[class*="sidebar_"]') ||
      pageParent;
    if (!pageParent) throw new Error("Discord page container was not found");

    this.page.attachTo(pageParent);
    this.side.attachTo(sideParent);
    this.pill.attachTo(pageParent);
    this.page.show();
    this.side.show();
    this.bind();
    this.renderXfers();
    this.start();
    return this;
  }

  bind() {
    this.page.listen(this.page.query(".sc-app"), "click", (e) => this.onClick(e));
    this.page.listen(this.$(".sc-text"), "keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        this.sendText();
      }
    });
    this.page.listen(this.$(".sc-new-ref"), "keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        this.connectRef();
      }
    });
    this.page.listen(this.$(".sc-file-path"), "keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        this.sendFile();
      }
    });
    this.page.listen(this.pill.element, "click", () => this.showAll());
    this.page.listen(window, "keydown", (e) => {
      if (e.key === "Escape") this.toggleAll();
    });
  }

  showAll() {
    this.page.show();
    this.side.show();
    this.pill.host.style.display = "none";
  }

  hideAll() {
    this.page.hide();
    this.side.hide();
    this.pill.host.style.display = "block";
  }

  toggleAll() {
    const visible = this.page.host.style.display !== "none";
    if (visible) this.hideAll();
    else this.showAll();
  }

  async start() {
    await this.run(() => this.refreshState());
    this.poll();
    this.page.setInterval(() => this.renderCallTime(), 1000);
    this.page.setInterval(() => { this.refreshState().catch(() => {}); }, 15000);
  }

  destroy() {
    this.running = false;
    this.abort.abort();
    this.page.destroy();
    this.side.destroy();
    this.pill.destroy();
  }

  // ---------- state ----------
  async refreshState() {
    let res;
    try {
      res = await fetch(BRIDGE + "/api/state", { signal: this.abort.signal });
    } catch (e) {
      if (e.name === "AbortError") throw e;
      throw new Error("bridge.py is not running on 127.0.0.1:3000");
    }
    const data = await res.json();
    if (!data.connected) {
      this.setOnline(false, data.error);
      return;
    }
    this.info = data.info;
    this.chats = data.chats || [];
    this.contacts = data.contacts || [];
    this.nodes = data.nodes || [];
    this.setOnline(true);
    if (this.autoSelect) {
      const peer = this.autoSelect;
      if (this.chats.some((c) => c.peer === peer)) {
        this.autoSelect = null;
        this.select(peer);
      }
    }
    if (!this.selected && this.chats.length) {
      const first = this.chats.find((c) => c.unread > 0) || this.chats[0];
      this.select(first.peer);
    }
    this.renderHeader();
    this.renderChats();
    this.renderHead();
  }

  queueState(delay = 350) {
    if (this._stateTimer) return;
    this._stateTimer = this.page.setTimeout(() => {
      this._stateTimer = null;
      this.run(() => this.refreshState());
    }, delay);
  }

  queueHistory(delay = 250) {
    if (this._historyTimer) return;
    this._historyTimer = this.page.setTimeout(() => {
      this._historyTimer = null;
      this.run(() => this.loadHistory());
    }, delay);
  }

  async loadHistory() {
    if (!this.selected) {
      this.lines = [];
      this.renderLog();
      return;
    }
    const peer = this.selected;
    const lines = await this.api("history", { ref: peer, limit: 300 });
    if (peer !== this.selected) return;
    this.lines = lines || [];
    this.renderLog();
  }

  select(peer) {
    if (this.selected === peer) {
      this.showAll();
      return;
    }
    this.selected = peer;
    this.lines = [];
    this.renderChats();
    this.renderHead();
    this.renderLog();
    this.showAll();
    this.run(() => this.loadHistory());
    this.run(() => this.api("mark_read", { peer }));
    this.run(() => this.refreshState());
  }

  // ---------- events ----------
  async poll() {
    while (this.running) {
      try {
        const url = this.cursor === null
          ? `${BRIDGE}/api/events`
          : `${BRIDGE}/api/events?cursor=${this.cursor}&wait=20`;
        const res = await fetch(url, { signal: this.abort.signal });
        const data = await res.json();
        if (data.error && !data.events) throw new Error(data.error);
        this.cursor = data.cursor;
        if (data.reset) {
          await this.refreshState();
          if (this.selected) await this.loadHistory();
        } else {
          for (const item of data.events) this.onEvent(item.event);
        }
        this.setOnline(data.connected, data.error);
      } catch (e) {
        if (!this.running) return;
        const reason = e instanceof TypeError ? "bridge.py is not running on 127.0.0.1:3000" : (e.message || String(e));
        this.setOnline(false, reason);
        await sleep(3000);
      }
    }
  }

  onEvent(ev) {
    switch (ev.type) {
      case "message":
      case "note":
        if (ev.peer === this.selected) this.queueHistory();
        this.queueState();
        break;
      case "message_status":
        if (ev.peer === this.selected) this.queueHistory();
        break;
      case "conn_request":
        if (!this.requests.some((r) => r.peer === ev.peer)) this.requests.push(ev);
        this.renderBanner();
        this.queueState();
        break;
      case "conn_open":
        this.autoSelect = ev.peer;
        this.queueState(100);
        break;
      case "conn_closed":
      case "conn_rejected":
      case "conn_expired":
      case "contacts":
      case "p2p_up":
      case "p2p_down":
      case "node_up":
      case "node_down":
        this.queueState();
        break;
      case "file_offer":
        this.offers.push(ev);
        this.renderXfers();
        this.queueHistory();
        break;
      case "file_progress":
        this.transfers.set(ev.fid, {
          name: ev.name, dir: ev.dir, percent: ev.percent,
          speed: ev.speed, eta: ev.eta, size: ev.size, bytes: ev.bytes
        });
        this.queueXfers();
        break;
      case "file_done":
      case "file_sent":
      case "file_delivered":
      case "file_failed":
      case "file_paused":
        this.transfers.delete(ev.fid);
        this.renderXfers();
        this.queueHistory();
        break;
      case "file_declined":
        this.offers = this.offers.filter((o) => o.fid !== ev.fid);
        this.transfers.delete(ev.fid);
        this.renderXfers();
        break;
      case "call_incoming":
        this.incomingCall = ev;
        this.renderBanner();
        break;
      case "call_ringing":
        this.call = { peer: ev.peer, cid: ev.cid, state: "ringing", since: Date.now() };
        this.renderHead();
        this.renderBanner();
        break;
      case "call_active":
        this.call = { peer: ev.peer, cid: ev.cid, state: "active", since: Date.now() };
        this.incomingCall = null;
        this.renderHead();
        this.renderBanner();
        break;
      case "call_mute":
        this.muted = Boolean(ev.muted);
        this.renderHead();
        break;
      case "call_ended":
        this.call = null;
        this.muted = false;
        this.renderHead();
        this.toast("Call ended" + (ev.reason ? ": " + ev.reason : ""));
        break;
      case "status":
        this.queueState(500);
        break;
      default:
        break;
    }
  }

  queueXfers() {
    if (this._xferTimer) return;
    this._xferTimer = this.page.setTimeout(() => {
      this._xferTimer = null;
      this.renderXfers();
    }, 400);
  }

  setOnline(online, error) {
    const dot = this.$(".sc-dot");
    dot.classList.toggle("on", Boolean(online));
    dot.classList.toggle("off", !online);
    const nodes = this.$(".sc-nodes");
    if (online && this.info) {
      this.$(".sc-id").textContent = (this.info.id || "").slice(0, 8);
      const up = this.nodes.filter((n) => n.online).length;
      nodes.textContent = this.nodes.length ? `nodes ${up}/${this.nodes.length}` : "";
      nodes.title = "";
      this._wasOffline = false;
    } else if (!online) {
      const reason = error ? String(error) : "";
      this.$(".sc-id").textContent = "offline";
      nodes.textContent = reason.length > 70 ? reason.slice(0, 70) + "…" : reason;
      nodes.title = reason;
      if (!this._wasOffline) {
        this._wasOffline = true;
        if (reason) this.toast(reason, 8000);
      }
    }
  }

  // ---------- rendering ----------
  renderHeader() {
    if (!this.info) return;
    this.$(".sc-id").textContent = (this.info.id || "").slice(0, 8);
    const up = this.nodes.filter((n) => n.online).length;
    this.$(".sc-nodes").textContent = this.nodes.length ? `nodes ${up}/${this.nodes.length}` : "";
  }

  renderChats() {
    const box = this.side.query(".sc-chats");
    box.replaceChildren();
    if (!this.chats.length) {
      box.append(el("div", "sc-empty", "No chats yet"));
      return;
    }
    for (const chat of this.chats) {
      const item = el("button", "sc-chat");
      if (chat.peer === this.selected) item.classList.add("sel");
      const mark = el("span", "mark", chat.state === "open" ? (chat.p2p ? "=" : "*") : "-");
      if (chat.state === "open") mark.classList.add("on");
      item.append(mark, el("span", "name", chat.name || chat.peer.slice(0, 8)));
      if (chat.unread > 0) item.append(el("span", "sc-badge", String(chat.unread)));
      item.addEventListener("click", () => this.select(chat.peer));
      box.append(item);
    }
  }

  renderHead() {
    const title = this.page.query(".sc-title");
    const callBtn = this.page.query('[data-act="call"]');
    const hangBtn = this.page.query('[data-act="hangup"]');
    const muteBtn = this.page.query('[data-act="mute"]');

    if (!this.selected) {
      title.textContent = "No chat selected";
      callBtn.hidden = true;
      hangBtn.hidden = true;
      muteBtn.hidden = true;
      return;
    }
    const chat = this.chats.find((c) => c.peer === this.selected);
    const name = chat ? chat.name : this.selected.slice(0, 8);
    const state = chat ? (chat.state === "open" ? (chat.p2p ? "direct link" : "relayed") : chat.state) : "";
    title.textContent = state ? `${name} · ${state}` : name;

    const inCall = Boolean(this.call);
    callBtn.hidden = inCall;
    hangBtn.hidden = !inCall;
    muteBtn.hidden = !inCall;
    muteBtn.textContent = this.muted ? "Unmute" : "Mute";
    this.renderCallTime();
  }

  renderCallTime() {
    const time = this.page.query(".sc-calltime");
    if (!time) return;
    if (this.call) {
      const label = this.call.state === "ringing" ? "ringing " : "";
      time.textContent = label + fmtClock(Date.now() - this.call.since);
    } else {
      time.textContent = "";
    }
  }

  renderLog() {
    const log = this.page.query(".sc-log");
    const atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
    log.replaceChildren();

    if (!this.selected) {
      log.append(el("div", "sc-placeholder", "Pick a chat in the sidebar"));
      return;
    }
    if (!this.lines.length) {
      log.append(el("div", "sc-placeholder", "No messages yet"));
      return;
    }
    for (const line of this.lines) {
      const note = line.kind === "note";
      const row = el("div", "sc-line " + (note ? "note" : line.me ? "me" : "them"));
      row.append(el("div", "sc-bubble", line.text || ""));
      const meta = [fmtTime(line.time)];
      if (line.me && line.status) meta.push(line.status);
      row.append(el("div", "sc-meta", meta.filter(Boolean).join(" · ")));
      log.append(row);
    }
    if (atBottom) log.scrollTop = log.scrollHeight;
  }

  renderBanner() {
    const box = this.page.query(".sc-banner");
    box.replaceChildren();

    const request = this.requests[0];
    if (request) {
      const row = el("div", "sc-banner-row");
      const label = request.nick || request.name || request.peer.slice(0, 8);
      row.append(el("span", "grow", `Connection request from ${label}`));
      const accept = el("button", "sc-btn", "Accept");
      accept.addEventListener("click", () => this.answerRequest(request, true));
      const reject = el("button", "sc-btn danger", "Reject");
      reject.addEventListener("click", () => this.answerRequest(request, false));
      row.append(accept, reject);
      box.append(row);
      if (this.requests.length > 1) {
        box.append(el("div", "sc-banner-row", `and ${this.requests.length - 1} more`));
      }
      box.hidden = false;
      return;
    }

    if (this.incomingCall) {
      const row = el("div", "sc-banner-row");
      const who = this.incomingCall.name || this.incomingCall.peer.slice(0, 8);
      row.append(el("span", "grow", `Incoming call from ${who}`));
      const accept = el("button", "sc-btn", "Answer");
      accept.addEventListener("click", () => this.answerCall(true));
      const reject = el("button", "sc-btn danger", "Decline");
      reject.addEventListener("click", () => this.answerCall(false));
      row.append(accept, reject);
      box.append(row);
      box.hidden = false;
      return;
    }

    box.hidden = true;
  }

  renderXfers() {
    const list = this.page.query(".sc-xfer-list");
    list.replaceChildren();

    for (const offer of this.offers) {
      const row = el("div", "sc-xfer-row");
      row.append(el("span", "grow", `${offer.peer.slice(0, 8)} offers ${offer.file} (${fmtBytes(offer.size)})`));
      const accept = el("button", "sc-btn", "Accept");
      accept.addEventListener("click", () => this.answerOffer(offer, true));
      const reject = el("button", "sc-btn danger", "Decline");
      reject.addEventListener("click", () => this.answerOffer(offer, false));
      row.append(accept, reject);
      list.append(row);
    }

    for (const [fid, tr] of this.transfers) {
      const row = el("div", "sc-xfer-row");
      const arrow = tr.dir === "in" ? "↓" : "↑";
      const pct = Number.isFinite(tr.percent) ? tr.percent.toFixed(1) + "%" : "";
      const speed = Number.isFinite(tr.speed) ? fmtBytes(tr.speed) + "/s" : "";
      row.append(el("span", "grow", `${arrow} ${tr.name || fid}`));
      row.append(el("span", "pct", [pct, speed].filter(Boolean).join(" · ")));
      list.append(row);
    }
  }

  // ---------- actions ----------
  onClick(e) {
    const target = e.target.closest("[data-act]");
    if (!target) return;
    const act = target.dataset.act;
    const map = {
      new: () => this.toggleNew(),
      card: () => this.showCard(),
      hide: () => this.hideAll(),
      connect: () => this.connectRef(),
      send: () => this.sendText(),
      sendfile: () => this.sendFile(),
      call: () => this.startCall(),
      hangup: () => this.hangup(),
      mute: () => this.toggleMute(),
      copycard: () => this.copyCard(),
      closemodal: () => { this.page.query(".sc-modal").hidden = true; }
    };
    if (map[act]) map[act]();
  }

  toggleNew() {
    const box = this.page.query(".sc-new");
    box.hidden = !box.hidden;
    if (!box.hidden) this.page.query(".sc-new-ref").focus();
  }

  async connectRef() {
    const input = this.page.query(".sc-new-ref");
    const msg = this.page.query(".sc-new-msg");
    const ref = input.value.trim();
    if (!ref) return;
    msg.textContent = "asking…";
    try {
      await this.api("connect", { ref });
      msg.textContent = "request sent";
      input.value = "";
    } catch (e) {
      msg.textContent = e.message || String(e);
    }
  }

  async answerRequest(request, accept) {
    this.requests = this.requests.filter((r) => r.peer !== request.peer);
    this.renderBanner();
    const method = accept ? "accept" : "reject";
    const params = accept
      ? { ref: request.peer, save_as: request.nick || request.name || undefined }
      : { ref: request.peer };
    await this.run(() => this.api(method, params));
    this.queueState(100);
  }

  async sendText() {
    const box = this.page.query(".sc-text");
    const text = box.value.trim();
    if (!text || !this.selected) return;
    box.value = "";
    const peer = this.selected;
    await this.run(() => this.api("send_text", { ref: peer, text }));
    this.queueHistory(150);
  }

  async sendFile() {
    const input = this.page.query(".sc-file-path");
    const path = input.value.trim();
    if (!path || !this.selected) return;
    await this.run(() => this.api("send_file", { ref: this.selected, path }));
    input.value = "";
    this.queueHistory(300);
  }

  async answerOffer(offer, accept) {
    this.offers = this.offers.filter((o) => o.fid !== offer.fid);
    this.renderXfers();
    const method = accept ? "accept_file" : "reject_file";
    await this.run(() => this.api(method, { id: offer.fid }));
  }

  async startCall() {
    if (!this.selected) return;
    await this.run(() => this.api("call", { ref: this.selected }));
  }

  async hangup() {
    const ref = this.call ? this.call.peer : this.selected;
    if (!ref) return;
    await this.run(() => this.api("hangup", { ref }));
  }

  async toggleMute() {
    await this.run(() => this.api("mute", { on: !this.muted }));
  }

  async answerCall(accept) {
    const call = this.incomingCall;
    this.incomingCall = null;
    this.renderBanner();
    const method = accept ? "accept_call" : "reject_call";
    const params = call && call.cid ? { cid: call.cid } : {};
    await this.run(() => this.api(method, params));
  }

  async showCard() {
    const card = await this.run(() => this.api("my_card"));
    if (!card) return;
    const modal = this.page.query(".sc-modal");
    const area = this.page.query(".sc-card");
    area.value = card;
    modal.hidden = false;
    area.focus();
    area.select();
  }

  async copyCard() {
    const area = this.page.query(".sc-card");
    try {
      await navigator.clipboard.writeText(area.value);
      this.toast("Card copied");
    } catch (e) {
      area.focus();
      area.select();
      this.toast("Press Ctrl+C to copy the selected card");
    }
  }
}

// =========================================================
// 4. Start
// =========================================================
removeStaleOverlays();

const app = new SecChatApp();
app.attach();

window.secchatApp = app;
window.secchatCurtains = {
  show: () => app.showAll(),
  hide: () => app.hideAll(),
  toggle: () => app.toggleAll()
};

if (window.__devLoader) {
  window.__devLoader.registerCleanup(() => {
    app.destroy();
    delete window.secchatApp;
    delete window.secchatCurtains;
  });
}
