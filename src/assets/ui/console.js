import { $, api, esc, state } from "./core.js?v=20270101c";
import { inIndonesian } from "./i18n.js?v=20270101c";

let _consoleRenderMain = () => {};
export function setConsoleRenderMain(fn) { _consoleRenderMain = fn; }
export function hasActiveConsole() { return Boolean(shellWs || inlineRfb); }
export function getActiveRfb() { return activeRfb; }
export function clearActiveRfb() { if (activeRfb) { try { activeRfb.disconnect(); } catch {} activeRfb = null; } }
export function getInlineRfb() { return inlineRfb; }
export function getShellWs() { return shellWs; }

export function sendRfbCombo(rfb, combo) {
  if (!rfb || !combo) return;
  const combos = {
    "alt-tab": [[0xffe9, "AltLeft"], [0xff09, "Tab"]],
    "ctrl-alt-f1": [[0xffe3, "ControlLeft"], [0xffe9, "AltLeft"], [0xffbe, "F1"]],
    "ctrl-alt-f2": [[0xffe3, "ControlLeft"], [0xffe9, "AltLeft"], [0xffbf, "F2"]],
    "ctrl-alt-bs": [[0xffe3, "ControlLeft"], [0xffe9, "AltLeft"], [0xff08, "Backspace"]],
    "printscreen": [[0xff61, "PrintScreen"]],
  };
  const seq = combos[combo];
  if (!seq) return;
  for (const [ks, code] of seq) rfb.sendKey(ks, code, true);
  for (const [ks, code] of [...seq].reverse()) rfb.sendKey(ks, code, false);
}

let activeRfb = null;
let inlineRfb = null;
let shellWs = null;
let xtermTerm = null;
let shellResizeObs = null;
// Aborted when a console is closed: removes the listeners that its
// connect call added to elements that stay on the page.
let shellAbort = null;
// Counts up with every connect and close. A connect that had to wait for
// a script goes on only when it is still the latest one.
let consoleSeq = 0;
export function closeActiveConsoles() {
  consoleSeq++;
  if (shellAbort) { shellAbort.abort(); shellAbort = null; }
  if (shellResizeObs) { try { shellResizeObs.disconnect(); } catch {} shellResizeObs = null; }
  if (shellWs) { try { shellWs.close(); } catch {} shellWs = null; }
  if (xtermTerm) { try { xtermTerm.dispose(); } catch {} xtermTerm = null; }
  if (inlineRfb) { try { inlineRfb.disconnect(); } catch {} inlineRfb = null; }
  if (activeRfb) { try { activeRfb.disconnect(); } catch {} activeRfb = null; }
}

const TERM_KEYS = [
  ["esc", "Esc"], ["tab", "Tab"], ["ctrl", "Ctrl"], ["alt", "Alt"],
  ["up", "\u2191"], ["down", "\u2193"], ["left", "\u2190"], ["right", "\u2192"],
  ["home", "Home"], ["end", "End"], ["pgup", "PgUp"], ["pgdn", "PgDn"],
  ["ctrl-c", "^C"], ["ctrl-d", "^D"], ["ctrl-z", "^Z"], ["ctrl-l", "^L"],
  ["paste", "Paste"], ["copy", "Copy"],
];

export function renderShellPane(target) {
  state.shellTarget = target;
  return `
    <section class="panel console-panel" id="console-panel">
      <div class="panel-head console-head">
        <h2>Console <span class="console-target">${esc(target)}</span></h2>
        <div class="action-row">
          <button type="button" class="btn-secondary btn-sm" id="shell-keys-btn" aria-pressed="true">Keys</button>
          <button type="button" class="btn-secondary btn-sm" id="shell-full-btn">Full</button>
          <button type="button" class="btn-secondary btn-sm" id="shell-connect-btn">Reconnect</button>
        </div>
      </div>
      <div id="shell-output-box" class="shell-box">${esc(state.shellOutput || "Connecting to terminal...")}</div>
      <button type="button" id="shell-copy-chip" class="shell-copy-chip" hidden>Copy selection</button>
      <div class="term-toolbar" id="term-toolbar" role="toolbar" aria-label="Terminal keys">
        ${TERM_KEYS.map(([k, label]) => `<button type="button" class="term-key" data-term-key="${k}" ${k === "ctrl" || k === "alt" ? 'aria-pressed="false"' : ""}>${label}</button>`).join("")}
      </div>
      <form id="shell-input-form" class="action-row" hidden>
        <input id="shell-cmd-input" type="text" placeholder="Type command, press Enter" style="flex:1;min-height:34px;padding:4px 10px;font-family:var(--font-mono);" />
        <button type="submit" class="btn-primary btn-sm">Send</button>
      </form>
    </section>`;
}

// Limits of a console, the same as console_size() in the daemon.
const clampCols = (n) => Math.max(20, Math.min(400, n));
const clampRows = (n) => Math.max(5, Math.min(200, n));

let xtermLoading = null;
// Offline Debian libjs-xterm (/xterm/*), else the CDN.
function loadXterm() {
  const loadScript = (src) => new Promise((res, rej) => {
    const s = document.createElement("script");
    s.src = src;
    s.onload = res;
    s.onerror = rej;
    document.head.appendChild(s);
  });
  const ensureXtermCss = (href) => {
    let link = document.getElementById("xterm-css");
    if (!link) {
      link = document.createElement("link");
      link.id = "xterm-css";
      link.rel = "stylesheet";
      document.head.appendChild(link);
    }
    if (link.getAttribute("href") === href) return Promise.resolve();
    // Without its rules the terminal is measured wrong.
    return new Promise((res) => { link.onload = link.onerror = res; link.href = href; });
  };
  if (!xtermLoading) {
    xtermLoading = (async () => {
      try {
        await Promise.all([ensureXtermCss("/xterm/xterm.css"), loadScript("/xterm/xterm.js")]);
        if (window.Terminal) return window.Terminal;
      } catch {}
      await ensureXtermCss("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css");
      const mod = await import("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/+esm");
      return mod.Terminal;
    })();
    xtermLoading.catch(() => { xtermLoading = null; });
  }
  return xtermLoading;
}

// Removes blank lines and control echoes before the first visible text, so
// that a login prompt is on the first line. Works across chunks. Byte-exact
// live getty stream: Ctrl+L echoes "\x0c", then Ctrl+U+Enter answers
// "\x08 \x08\r\r\r\r\n<host> login: ". Escape sequences are passed on: they
// switch the screen, cursor keys or paste mode. A program that places its
// text itself (full screen, cursor position) is not touched any more.
function leadingBlankFilter() {
  let held = "";
  let done = false;
  return (chunk) => {
    if (done) return chunk;
    let rest = held + chunk;
    let out = "";
    held = "";
    let more = true;
    while (rest && more) {
      const blank = /^[\x00-\x1a\x1c-\x1f\x7f]+|^[ \t]+(?=[\x00-\x1f\x7f])/.exec(rest);
      if (blank) { rest = rest.slice(blank[0].length); continue; }
      // Spaces at the end of a chunk may belong to the prompt.
      if (/^[ \t]+$/.test(rest) || /^\x1b(?:\[[0-?]*[ -/]*|\][^\x07\x1b]*\x1b?|[ -/])?$/.test(rest)) {
        if (rest.length < 4096) { held = rest; return out; }
      }
      const seq = /^\x1b(?:\[([0-?]*)[ -/]*([@-~])|\][^\x07\x1b]*(?:\x07|\x1b\\)|[ -/][0-~]|[0-Z\\^-~])/.exec(rest);
      if (!seq) { more = false; break; }
      out += seq[0];
      rest = rest.slice(seq[0].length);
      const [, params, final] = seq;
      if (final === "h" && /^\?(?:.*;)?(?:47|1047|1049)(?:;|$)/.test(params)) more = false;
      if (/[Hf]/.test(final || "") && !/^1?(?:;1?)?$/.test(params)) more = false;
      if (/[BCEGade`]/.test(final || "")) more = false;
    }
    if (more && !rest) return out;
    done = true;
    return out + rest;
  };
}

export async function connectShell(target) {
  closeActiveConsoles();
  const seq = consoleSeq;
  const abort = new AbortController();
  shellAbort = abort;
  const on = (el, type, fn, opts = {}) => el.addEventListener(type, fn, { ...opts, signal: abort.signal });
  state.shellTarget = target;
  state.shellOutput = "";
  const box = $("#shell-output-box");
  const fallbackForm = $("#shell-input-form");
  if (!box) return;

  // Fit the terminal to the pane: smaller font on phones so columns
  // never overflow the right edge (was fixed 52+ cols at 13px).
  const termFont = (box.clientWidth || 720) < 520 ? 12 : 13;
  const TERM_FONT = '"Nerd Symbols", "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  // The glyph font changes the height of a line, so it has to be there
  // before the terminal is measured. A slow one is measured again below.
  const glyphFont = document.fonts?.load
    ? document.fonts.load(`${termFont}px "Nerd Symbols"`, "\ue0b0").catch(() => {})
    : Promise.resolve();
  let glyphsReady = false;
  glyphFont.then(() => { glyphsReady = true; });

  let usingXterm = false;
  let term = null;
  let TermCtor = null;
  try {
    [TermCtor] = await Promise.all([
      loadXterm(),
      Promise.race([glyphFont, new Promise((res) => setTimeout(res, 800))]),
    ]);
  } catch {}
  // Another connect, or leaving the view, was faster.
  if (seq !== consoleSeq || !box.isConnected) return;
  try {
    if (TermCtor) {
      box.innerHTML = "";
      box.className = "xterm-host";
      if (fallbackForm) fallbackForm.hidden = true;
      term = new TermCtor({
        cursorBlink: true,
        fontFamily: TERM_FONT,
        fontSize: termFont,
        lineHeight: 1.3,
        scrollback: 1000,
        cols: 80,
        rows: 24,
        theme: { background: "#0c0c0e", foreground: "#ececf0", cursor: "#f4f4f5", selectionBackground: "#f4f4f5", selectionForeground: "#0a0a0b", selectionInactiveBackground: "#c9c9d0" },
      });
      xtermTerm = term;
      term.open(box);
      // Wheel over the terminal scrolls its scrollback only, never the panel.
      on(box, "wheel", (ev) => ev.stopPropagation(), { passive: true });
      // No auto-focus on touch devices: it pops the keyboard open,
      // visualViewport oscillates, and the resize/redraw chain made
      // the prompt repeat endlessly on phones. Tap focuses instead.
      if (!window.matchMedia("(pointer: coarse)").matches) term.focus();
      usingXterm = true;
    }
  } catch {
    term = null;
    xtermTerm = null;
  }
  if (!usingXterm && fallbackForm) fallbackForm.hidden = false;

  let viewOnly = false;
  // Measure what xterm really draws instead of guessing the size of a
  // character: a wrong one cuts off the last rows or the right edge.
  const probe = document.createElement("div");
  probe.style.cssText = "position:absolute;visibility:hidden;overflow:scroll;width:60px;height:60px;";
  box.appendChild(probe);
  const scrollbarW = probe.offsetWidth - probe.clientWidth;
  probe.remove();
  const cellSize = () => {
    const screen = term && box.querySelector(".xterm-screen");
    const w = screen ? parseFloat(screen.style.width) || screen.offsetWidth : 0;
    const h = screen ? parseFloat(screen.style.height) || screen.offsetHeight : 0;
    if (w > 0 && h > 0) return { w: w / term.cols, h: h / term.rows };
    return { w: termFont * 0.6, h: termFont * 1.6 };
  };
  const paneSize = () => {
    const cs = getComputedStyle(box);
    return {
      w: (box.clientWidth || 720) - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight) - scrollbarW,
      h: (box.clientHeight || 420) - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom),
    };
  };
  // A serial line has no size. The guest assumes 80x24 there, so the terminal
  // is never smaller: the font shrinks first, then the box can be scrolled.
  const serial = /(?:^|:)serial:/.test(target);
  const fitDims = () => {
    const pane = paneSize();
    let cell = cellSize();
    if (serial && term) {
      for (let size = termFont; size >= 9; size--) {
        if (term.options.fontSize !== size) term.options.fontSize = size;
        cell = cellSize();
        if (pane.w >= 80 * cell.w && pane.h >= 24 * cell.h) break;
      }
      return {
        cols: clampCols(Math.max(80, Math.floor(pane.w / cell.w + 0.01))),
        rows: clampRows(Math.max(24, Math.floor(pane.h / cell.h + 0.01))),
      };
    }
    // The epsilon is for sizes that are only rounded below a whole cell.
    return {
      cols: clampCols(Math.floor(pane.w / cell.w + 0.01)),
      rows: clampRows(Math.floor(pane.h / cell.h + 0.01)),
    };
  };
  // More rows than fit (see the small changes on phones below): show the
  // last ones, where the prompt is.
  const anchorRows = () => {
    const cell = cellSize();
    const pane = paneSize();
    const over = term.rows * cell.h > pane.h + 1;
    const pan = (serial || viewOnly) && (over || term.cols * cell.w > pane.w + 1);
    box.classList.toggle("pan", pan);
    box.classList.toggle("rows-overflow", over && !pan);
    if (pan) showCursor();
  };
  const showCursor = () => {
    if (!box.classList.contains("pan")) return;
    const cell = cellSize();
    const pane = paneSize();
    const { cursorX, cursorY } = term.buffer.active;
    const [x, y] = [cursorX * cell.w, cursorY * cell.h];
    if (y < box.scrollTop) box.scrollTop = y;
    else if (y + cell.h > box.scrollTop + pane.h) box.scrollTop = y + cell.h - pane.h;
    if (x < box.scrollLeft) box.scrollLeft = x - pane.w / 4;
    else if (x + cell.w > box.scrollLeft + pane.w) box.scrollLeft = x + cell.w - pane.w * 0.75;
  };
  const { cols: fitCols, rows: fitRows } = fitDims();
  if (term) {
    term.resize(fitCols, fitRows);
    anchorRows();
    if (term.onCursorMove) term.onCursorMove(showCursor);
  }

  // --- Selection + copy -------------------------------------------------
  // xterm has no touch selection and no copy affordance of its own:
  // on phones a long-press did nothing visible, and the toolbar Copy
  // key had no handler at all. A floating chip appears whenever text
  // is selected (mouse drag on desktop, long-press + drag on touch)
  // and copies it; the toolbar Copy key does the same.
  const copyChip = document.getElementById("shell-copy-chip");
  const selectedText = () => (term && term.getSelection ? term.getSelection() : "");
  const refreshCopyChip = () => {
    if (!copyChip) return;
    const has = Boolean(selectedText());
    copyChip.hidden = !has;
    if (has) copyChip.textContent = "Copy selection";
  };
  const copySelection = async () => {
    const sel = selectedText();
    if (!sel) return false;
    let ok = false;
    try { await navigator.clipboard.writeText(sel); ok = true; } catch {}
    if (!ok) {
      // Clipboard API needs a secure context; the Batam panel is a
      // self-signed IP origin, so keep the legacy path working.
      try {
        const ta = document.createElement("textarea");
        ta.value = sel;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        ta.remove();
      } catch {}
    }
    if (copyChip && ok) {
      copyChip.textContent = "Copied";
      setTimeout(refreshCopyChip, 1400);
    }
    return ok;
  };
  if (copyChip) {
    // pointerdown preventDefault keeps the selection (and focus)
    // alive until the click lands.
    copyChip.hidden = true;
    on(copyChip, "pointerdown", (ev) => ev.preventDefault());
    on(copyChip, "click", async (ev) => {
      ev.preventDefault();
      await copySelection();
    });
  }
  if (usingXterm && term) {
    if (term.onSelectionChange) term.onSelectionChange(refreshCopyChip);
    on(box, "mouseup", () => setTimeout(refreshCopyChip, 0));
    // Long-press + drag selection for touch. A plain swipe still
    // scrolls the scrollback; holding ~450ms without moving starts
    // a selection at that cell, dragging extends it, lifting keeps
    // it and shows the copy chip.
    const cellAt = (clientX, clientY) => {
      const screen = box.querySelector(".xterm-screen") || box;
      const rect = screen.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      const col = Math.max(0, Math.min(term.cols - 1, Math.floor(((clientX - rect.left) / rect.width) * term.cols)));
      const rowVp = Math.max(0, Math.min(term.rows - 1, Math.floor(((clientY - rect.top) / rect.height) * term.rows)));
      return { col, row: rowVp + term.buffer.active.viewportY };
    };
    const selectRange = (a, b) => {
      const ai = a.row * term.cols + a.col;
      const bi = b.row * term.cols + b.col;
      const start = Math.min(ai, bi);
      term.select(start % term.cols, Math.floor(start / term.cols), Math.abs(bi - ai) + 1);
    };
    let pressTimer = null;
    let pressStart = null;
    let anchor = null;
    let selecting = false;
    const cancelPress = () => { if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; } };
    // Pointer events with touch-action:none (coarse pointers, CSS)
    // so the browser cannot steal the gesture for scrolling or the
    // long-press callout mid-selection — that takeover is why the
    // highlight never appeared/extended on phones. A plain swipe
    // scrolls the scrollback manually instead.
    on(box, "contextmenu", (ev) => ev.preventDefault());
    let lastX = 0;
    let lastY = 0;
    on(box, "pointerdown", (ev) => {
      if (ev.pointerType === "mouse") return;
      pressStart = { x: ev.clientX, y: ev.clientY };
      lastX = ev.clientX;
      lastY = ev.clientY;
      selecting = false;
      anchor = null;
      cancelPress();
      try { box.setPointerCapture(ev.pointerId); } catch {}
      pressTimer = setTimeout(() => {
        anchor = cellAt(pressStart.x, pressStart.y);
        if (!anchor) return;
        selecting = true;
        // Start on the whole word under the finger so the highlight
        // is unmistakable immediately, then dragging extends it.
        try {
          const line = term.buffer.active.getLine(anchor.row);
          const text = line ? line.translateToString(false) : "";
          if (text[anchor.col] && !/\s/.test(text[anchor.col])) {
            let s = anchor.col;
            let e = anchor.col;
            while (s > 0 && !/\s/.test(text[s - 1])) s--;
            while (e < text.length - 1 && !/\s/.test(text[e + 1])) e++;
            selectRange({ col: s, row: anchor.row }, { col: e, row: anchor.row });
            anchor = { col: s, row: anchor.row };
          } else {
            selectRange(anchor, anchor);
          }
        } catch { selectRange(anchor, anchor); }
        if (navigator.vibrate) navigator.vibrate(10);
        refreshCopyChip();
      }, 450);
    });
    on(box, "pointermove", (ev) => {
      if (ev.pointerType === "mouse" || !pressStart) return;
      if (selecting) {
        const cell = cellAt(ev.clientX, ev.clientY);
        if (cell && anchor) { selectRange(anchor, cell); refreshCopyChip(); }
        return;
      }
      if (Math.hypot(ev.clientX - pressStart.x, ev.clientY - pressStart.y) > 12) cancelPress();
      const vp = box.querySelector(".xterm-viewport");
      if (vp) vp.scrollTop -= ev.clientY - lastY;
      if (box.classList.contains("pan")) box.scrollBy(lastX - ev.clientX, lastY - ev.clientY);
      lastX = ev.clientX;
      lastY = ev.clientY;
    });
    const endTouch = (ev) => {
      if (ev.pointerType === "mouse") return;
      cancelPress();
      if (selecting) setTimeout(refreshCopyChip, 0);
      selecting = false;
      anchor = null;
      pressStart = null;
    };
    on(box, "pointerup", endTouch);
    on(box, "pointercancel", endTouch);
  }

  // A WebSocket cannot say why it was refused, so the question comes before it.
  if (target === "host" || /^peer:[^:]+:host$/.test(target)) {
    try {
      await api("/auth/confirm");
    } catch (err) {
      if (seq !== consoleSeq || !box.isConnected || err.message === "AUTH_REQUIRED") return;
      // Consoles are not translated, but this is not from the shell.
      const said = state.uiLang === "id" ? inIndonesian(err.message) : err.message;
      if (usingXterm && term) term.writeln(`\x1b[33m[${said}]\x1b[0m`);
      else appendShell(`\n[${said}]\n`);
      return;
    }
    if (seq !== consoleSeq || !box.isConnected) return;
  }
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${window.location.host}/api/v1/shell/ws?target=${encodeURIComponent(target)}&cols=${fitCols}&rows=${fitRows}`);
  shellWs = ws;
  const targetLabel = document.querySelector("#console-panel .console-target");
  if (targetLabel) targetLabel.textContent = target;
  const sendSize = () => {
    if (ws === shellWs && ws.readyState === WebSocket.OPEN) ws.send(`\x1btimely-resize:${term.cols}x${term.rows}`);
  };
  if (usingXterm && term) {
    // The terminal and the PTY always change together.
    const refit = () => {
      if (ws !== shellWs || term !== xtermTerm || viewOnly) return;
      const { cols: c, rows: r } = fitDims();
      // Mobile layout jitter (URL bar, keyboard, scrollbar)
      // fires RO repeatedly; only a real dimension change may
      // reach the PTY, and never with an automatic Ctrl+L —
      // that clear/redraw cycle is what repeated the prompt
      // endlessly on phones. SIGWINCH alone redraws the prompt;
      // the backend width-gate handles desktop->mobile attach.
      // Scrolling on a phone shows/hides the URL bar, which
      // changes only the row count by a line or two. Resizing
      // the PTY for that makes the shell redraw its prompt,
      // appending lines to scrollback on every scroll — the
      // scroll area grew forever and never reached an end.
      // Like a real console, ignore small row-only changes there;
      // only a real geometry change (keyboard, rotate,
      // fullscreen, width change) resizes the PTY.
      const jitter = !serial && window.matchMedia("(pointer: coarse)").matches && c === term.cols && Math.abs(r - term.rows) <= 3;
      if (!jitter && (c !== term.cols || r !== term.rows)) {
        try { term.resize(c, r); } catch { return; }
        sendSize();
      }
      anchorRows();
    };
    if (typeof ResizeObserver !== "undefined") {
      let rTimer = null;
      shellResizeObs = new ResizeObserver(() => {
        clearTimeout(rTimer);
        rTimer = setTimeout(refit, 250);
      });
      shellResizeObs.observe(box);
    }
    if (!glyphsReady) {
      glyphFont.then(() => {
        if (term !== xtermTerm) return;
        // A changed font name makes xterm measure again.
        term.options.fontFamily = `${TERM_FONT}, "Nerd Symbols"`;
        refit();
      });
    }
    // The daemon says when this console only watches: another user owns
    // it, or it was opened again elsewhere. It then has the owner's size.
    if (term.parser?.registerOscHandler) {
      term.parser.registerOscHandler(7799, (data) => {
        const m = /^view;(\d+)x(\d+)$/.exec(data);
        if (!m || term !== xtermTerm) return true;
        viewOnly = true;
        const label = document.querySelector("#console-panel .console-target");
        if (label) label.textContent = `${target} (view only)`;
        const [c, r] = [clampCols(Number(m[1])), clampRows(Number(m[2]))];
        // Not while xterm is still parsing this chunk.
        setTimeout(() => { if (term === xtermTerm) { try { term.resize(c, r); anchorRows(); } catch {} } }, 0);
        return true;
      });
    }
  }

  // Mobile terminal toolbar + keyboard-aware sizing.
  let ctrlArmed = false;
  let altArmed = false;
  const sendRaw = (d) => { if (ws === shellWs && ws.readyState === WebSocket.OPEN) ws.send(d); };
  const setArmed = (kind, on) => {
    if (kind === "ctrl") ctrlArmed = on; else altArmed = on;
    const btn = document.querySelector(`[data-term-key="${kind}"]`);
    if (btn) { btn.classList.toggle("armed", on); btn.setAttribute("aria-pressed", String(on)); }
  };
  const appCursor = () => Boolean(term && term.modes && term.modes.applicationCursorKeysMode);
  const keySeq = {
    esc: "\x1b", tab: "\t",
    up: () => appCursor() ? "\x1bOA" : "\x1b[A",
    down: () => appCursor() ? "\x1bOB" : "\x1b[B",
    right: () => appCursor() ? "\x1bOC" : "\x1b[C",
    left: () => appCursor() ? "\x1bOD" : "\x1b[D",
    home: "\x1b[H", end: "\x1b[F", pgup: "\x1b[5~", pgdn: "\x1b[6~",
    "ctrl-c": "\x03", "ctrl-d": "\x04", "ctrl-z": "\x1a", "ctrl-l": "\x0c",
  };
  const toolbar = document.getElementById("term-toolbar");
  if (toolbar) {
    toolbar.querySelectorAll("[data-term-key]").forEach((btn) => {
      if (btn.hasAttribute("aria-pressed")) setArmed(btn.dataset.termKey, false);
      on(btn, "pointerdown", (ev) => ev.preventDefault());
      on(btn, "click", async () => {
        const k = btn.dataset.termKey;
        if (k === "ctrl" || k === "alt") { setArmed(k, k === "ctrl" ? !ctrlArmed : !altArmed); }
        else if (k === "copy") {
          const ok = await copySelection();
          if (ok) {
            const old = btn.textContent;
            btn.textContent = "Copied";
            setTimeout(() => { btn.textContent = old; }, 1400);
          } else if (copyChip) {
            copyChip.hidden = false;
            copyChip.textContent = "Select text first";
            setTimeout(refreshCopyChip, 1400);
          }
        }
        else if (k === "paste") {
          try {
            const text = await navigator.clipboard.readText();
            if (text) { if (term && term.paste) term.paste(text); else sendRaw(text); }
          } catch { if (term) term.focus(); }
        } else {
          const seq = typeof keySeq[k] === "function" ? keySeq[k]() : keySeq[k];
          if (seq) sendRaw(seq);
        }
        if (term) term.focus();
      });
    });
  }
  const keysBtn = document.getElementById("shell-keys-btn");
  if (keysBtn && toolbar) {
    on(keysBtn, "click", () => {
      const show = toolbar.hidden;
      toolbar.hidden = !show;
      keysBtn.setAttribute("aria-pressed", String(show));
      if (term) term.focus();
    });
  }
  const fullBtn = document.getElementById("shell-full-btn");
  const panel = document.getElementById("console-panel");
  if (fullBtn && panel) {
    on(fullBtn, "click", () => {
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if (panel.requestFullscreen) panel.requestFullscreen().catch(() => {});
      setTimeout(() => { if (term) term.focus(); }, 250);
    });
  }
  // Keep the prompt above the phone keyboard: size the pane from the
  // visual viewport and let the ResizeObserver refit the TTY.
  if (window.visualViewport && panel) {
    const vv = window.visualViewport;
    let lastVvH = 0;
    const onVv = () => {
      // Ignore small vv jitter (URL bar show/hide): reacting to it
      // resized the pane, which moved the vv again — a loop.
      if (Math.abs(vv.height - lastVvH) < 40) return;
      lastVvH = vv.height;
      const open = vv.height < window.innerHeight * 0.82;
      if (open) {
        // What is left between the top of the box and the keyboard, with
        // the key bar still visible below it.
        const top = box.getBoundingClientRect().top;
        const below = panel.getBoundingClientRect().bottom - box.getBoundingClientRect().bottom;
        panel.style.setProperty("--kb-box", `${Math.max(140, Math.round(vv.offsetTop + vv.height - Math.max(0, top) - below - 4))}px`);
      }
      panel.classList.toggle("kb-open", open);
    };
    on(vv, "resize", onVv);
    onVv();
  }
  if (usingXterm && term) {
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "C" || ev.key === "c")) {
        copySelection();
        return false;
      }
      return true;
    });
    term.onData((d) => {
      if (ctrlArmed && d.length === 1) {
        const code = d.toUpperCase().charCodeAt(0);
        if (code >= 64 && code <= 95) { sendRaw(String.fromCharCode(code - 64)); setArmed("ctrl", false); return; }
        setArmed("ctrl", false);
      }
      if (altArmed && d.length === 1) { sendRaw("\x1b" + d); setArmed("alt", false); return; }
      sendRaw(d);
    });
  }

  ws.onopen = () => {
    if (ws !== shellWs) return;
    if (!usingXterm) appendShell(`[Connected to ${target}]\n`);
    // The pane may have changed while connecting. The PTY gets the size
    // that the terminal really has.
    if (usingXterm && term) {
      sendSize();
      if (!window.matchMedia("(pointer: coarse)").matches) term.focus();
    }
  };
  const dropLeadingBlanks = leadingBlankFilter();
  ws.onmessage = (ev) => {
    if (ws !== shellWs || typeof ev.data !== "string") return;
    const data = dropLeadingBlanks(ev.data);
    if (!data) return;
    if (usingXterm && term && term === xtermTerm) term.write(data);
    else appendShell(data);
  };
  ws.onclose = () => {
    if (ws !== shellWs) return;
    if (usingXterm && term && term === xtermTerm) term.writeln("\r\n\x1b[33m[Console disconnected - click Reconnect]\x1b[0m");
    else appendShell("\n[Disconnected]\n");
  };
}

export async function loadRfbClass() {
  try {
    const localMod = await import("/novnc/core/rfb.js");
    if (localMod?.default) return localMod.default;
  } catch {}
  const cdnMod = await import("https://cdn.jsdelivr.net/npm/@novnc/novnc@1.5.0/core/rfb.js");
  return cdnMod.default;
}

export async function connectInlineVnc(vmId, peerNode = "") {
  closeActiveConsoles();
  if (state.shellTarget) {
    state.shellTarget = "";
    _consoleRenderMain();
  }
  const screen = $("#inline-vnc-screen");
  const status = $("#inline-vnc-status");
  if (!screen) return;
  const seq = consoleSeq;
  screen.innerHTML = "";
  if (status) status.textContent = "Connecting to noVNC...";
  try {
    const RFB = await loadRfbClass();
    if (seq !== consoleSeq || !screen.isConnected) return;
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const qs = peerNode ? `?node=${encodeURIComponent(peerNode)}` : "";
    inlineRfb = new RFB(screen, `${proto}://${window.location.host}/api/v1/vms/${vmId}/vnc${qs}`);
    inlineRfb.scaleViewport = true;
    inlineRfb.resizeSession = true;
    inlineRfb.addEventListener("connect", () => { if (status) status.textContent = `Connected inline to VM ${vmId}${peerNode ? ` (${peerNode})` : ""}`; });
    inlineRfb.addEventListener("disconnect", () => { if (status) status.textContent = "Disconnected."; });
  } catch (err) {
    if (status) status.textContent = `noVNC unavailable (${err.message}). Install Debian 'novnc' package for offline console.`;
  }
}

export function appendShell(txt) {
  state.shellOutput += txt;
  if (state.shellOutput.length > 24000) state.shellOutput = state.shellOutput.slice(-20000);
  const box = $("#shell-output-box");
  if (box) { box.textContent = state.shellOutput; box.scrollTop = box.scrollHeight; }
}

export async function openVncConsole(vmId, vmName, peerNode = "") {
  clearActiveRfb();
  const seq = ++consoleSeq;
  const modal = $("#vnc-modal");
  const screen = $("#vnc-screen");
  const status = $("#vnc-status");
  state.activeVnc = { id: vmId, name: vmName, node: peerNode };
  $("#vnc-modal-title").textContent = `Console: VM ${vmId} (${vmName})${peerNode ? ` @ ${peerNode}` : ""}`;
  screen.innerHTML = "";
  status.textContent = "Connecting to WebSocket VNC...";
  if (!modal.open) modal.showModal();
  try {
    const RFB = await loadRfbClass();
    if (seq !== consoleSeq || !modal.open) return;
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const qs = peerNode ? `?node=${encodeURIComponent(peerNode)}` : "";
    activeRfb = new RFB(screen, `${proto}://${window.location.host}/api/v1/vms/${vmId}/vnc${qs}`);
    activeRfb.scaleViewport = true;
    activeRfb.resizeSession = true;
    activeRfb.addEventListener("connect", () => { status.textContent = `Connected to VM ${vmId}${peerNode ? ` (${peerNode})` : ""}`; });
    activeRfb.addEventListener("disconnect", () => { status.textContent = "Disconnected."; });
  } catch (err) {
    status.textContent = `noVNC unavailable (${err.message}). Install Debian 'novnc' package for offline console.`;
  }
}

