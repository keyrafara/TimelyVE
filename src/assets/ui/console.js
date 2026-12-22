import { $, api, esc, state } from "./core.js?v=20261222r";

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
export function closeActiveConsoles() {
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

export async function connectShell(target) {
  closeActiveConsoles();
  state.shellTarget = target;
  state.shellOutput = "";
  const box = $("#shell-output-box");
  const fallbackForm = $("#shell-input-form");
  if (!box) return;

  // Fit the terminal to the pane: smaller font on phones so columns
  // never overflow the right edge (was fixed 52+ cols at 13px).
  const termFont = (box.clientWidth || 720) < 520 ? 12 : 13;
  const TERM_FONT = '"Nerd Symbols", "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  // Measure the real glyph advance instead of guessing 0.62em: a wrong
  // estimate makes the PTY wider than the pane and fastfetch/ASCII art
  // gets cut at the right edge.
  const measureCharW = () => {
    try {
      const cv = document.createElement("canvas").getContext("2d");
      cv.font = `${termFont}px ${TERM_FONT}`;
      const w = cv.measureText("MMMMMMMMMM").width / 10;
      if (w > 4 && w < 20) return w;
    } catch {}
    return termFont * 0.6;
  };
  const lineH = termFont * 1.3;
  const fitDims = () => ({
    cols: Math.max(20, Math.floor(((box.clientWidth || 720) - 26) / measureCharW())),
    rows: Math.max(14, Math.floor(((box.clientHeight || 420) - 24) / lineH)),
  });
  const { cols: fitCols, rows: fitRows } = fitDims();

  // Load offline Debian libjs-xterm (/xterm/*) or CDN before connecting WebSocket so early output renders cleanly
  let usingXterm = false;
  let term = null;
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
    if (link.href !== href) link.href = href;
  };
  try {
    let TermCtor = window.Terminal;
    if (!TermCtor) {
      try {
        ensureXtermCss("/xterm/xterm.css");
        await loadScript("/xterm/xterm.js");
        TermCtor = window.Terminal;
      } catch {}
    }
    if (!TermCtor) {
      ensureXtermCss("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css");
      const mod = await import("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/+esm");
      TermCtor = mod.Terminal;
    }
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
        cols: fitCols,
        rows: fitRows,
        theme: { background: "#101114", foreground: "#ece9e2", cursor: "#e0a458", selectionBackground: "#f0b35e", selectionForeground: "#101114", selectionInactiveBackground: "#f0b35e" },
      });
      xtermTerm = term;
      term.open(box);
      // Wheel over the terminal scrolls its scrollback only, never the panel.
      box.addEventListener("wheel", (ev) => ev.stopPropagation(), { passive: true });
      // No auto-focus on touch devices: it pops the keyboard open,
      // visualViewport oscillates, and the resize/redraw chain made
      // the prompt repeat endlessly on phones. Tap focuses instead.
      if (!window.matchMedia("(pointer: coarse)").matches) term.focus();
      usingXterm = true;
    }
  } catch {
    if (fallbackForm) fallbackForm.hidden = false;
  }
  if (!usingXterm && fallbackForm) fallbackForm.hidden = false;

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
    copyChip.addEventListener("pointerdown", (ev) => ev.preventDefault());
    copyChip.addEventListener("click", async (ev) => {
      ev.preventDefault();
      await copySelection();
    });
  }
  if (usingXterm && term) {
    if (term.onSelectionChange) term.onSelectionChange(refreshCopyChip);
    box.addEventListener("mouseup", () => setTimeout(refreshCopyChip, 0));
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
    box.addEventListener("contextmenu", (ev) => ev.preventDefault());
    let lastY = 0;
    box.addEventListener("pointerdown", (ev) => {
      if (ev.pointerType === "mouse") return;
      pressStart = { x: ev.clientX, y: ev.clientY };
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
    box.addEventListener("pointermove", (ev) => {
      if (ev.pointerType === "mouse" || !pressStart) return;
      if (selecting) {
        const cell = cellAt(ev.clientX, ev.clientY);
        if (cell && anchor) { selectRange(anchor, cell); refreshCopyChip(); }
        return;
      }
      if (Math.hypot(ev.clientX - pressStart.x, ev.clientY - pressStart.y) > 12) cancelPress();
      const vp = box.querySelector(".xterm-viewport");
      if (vp) vp.scrollTop -= ev.clientY - lastY;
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
    box.addEventListener("pointerup", endTouch);
    box.addEventListener("pointercancel", endTouch);
  }

  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${window.location.host}/api/v1/shell/ws?target=${encodeURIComponent(target)}&cols=${fitCols}&rows=${fitRows}`);
  shellWs = ws;
  if (usingXterm && term) {
    if (typeof ResizeObserver !== "undefined") {
      let rTimer = null;
      let lastSent = `${fitCols}x${fitRows}`;
      shellResizeObs = new ResizeObserver(() => {
        if (ws !== shellWs || term !== xtermTerm) return;
        clearTimeout(rTimer);
        rTimer = setTimeout(() => {
          const { cols: c, rows: r } = fitDims();
          const dims = `${c}x${r}`;
          // Mobile layout jitter (URL bar, keyboard, scrollbar)
          // fires RO repeatedly; only a real dimension change may
          // reach the PTY, and never with an automatic Ctrl+L —
          // that clear/redraw cycle is what repeated the prompt
          // endlessly on phones. SIGWINCH alone redraws the prompt;
          // the backend width-gate handles desktop->mobile attach.
          if (dims === lastSent) return;
          // Scrolling on a phone shows/hides the URL bar, which
          // changes only the row count by a line or two. Resizing
          // the PTY for that makes the shell redraw its prompt,
          // appending lines to scrollback on every scroll — the
          // scroll area grew forever and never reached an end.
          // Like a real console, ignore small row-only changes;
          // only a real geometry change (keyboard, rotate,
          // fullscreen, width change) resizes the PTY.
          const [pc, pr] = lastSent.split("x").map(Number);
          if (c === pc && Math.abs(r - pr) <= 3) return;
          lastSent = dims;
          try { term.resize(c, r); } catch {}
          if (ws === shellWs && ws.readyState === WebSocket.OPEN) {
            ws.send(`\x1btimely-resize:${dims}`);
          }
        }, 250);
      });
      shellResizeObs.observe(box);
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
      btn.addEventListener("pointerdown", (ev) => ev.preventDefault());
      btn.addEventListener("click", async () => {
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
    keysBtn.addEventListener("click", () => {
      const show = toolbar.hidden;
      toolbar.hidden = !show;
      keysBtn.setAttribute("aria-pressed", String(show));
      if (term) term.focus();
    });
  }
  const fullBtn = document.getElementById("shell-full-btn");
  const panel = document.getElementById("console-panel");
  if (fullBtn && panel) {
    fullBtn.addEventListener("click", () => {
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if (panel.requestFullscreen) panel.requestFullscreen().catch(() => {});
      setTimeout(() => { if (term) term.focus(); }, 250);
    });
  }
  // Keep the prompt above the phone keyboard: size the pane from the
  // visual viewport and let the ResizeObserver refit the TTY.
  if (window.visualViewport && panel) {
    let lastVvH = 0;
    const onVv = () => {
      if (ws !== shellWs) { window.visualViewport.removeEventListener("resize", onVv); return; }
      const vv = window.visualViewport;
      // Ignore small vv jitter (URL bar show/hide): reacting to it
      // resized the pane, which moved the vv again — a loop.
      if (Math.abs(vv.height - lastVvH) < 40) return;
      lastVvH = vv.height;
      panel.style.setProperty("--vvh", `${Math.round(vv.height)}px`);
      panel.classList.toggle("kb-open", vv.height < window.innerHeight * 0.82);
    };
    window.visualViewport.addEventListener("resize", onVv);
    onVv();
  }
  if (usingXterm && term) {
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "C" || ev.key === "c")) {
        const sel = term.getSelection ? term.getSelection() : "";
        if (sel) navigator.clipboard?.writeText(sel).catch(() => {});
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
    const { cols: c, rows: r } = fitDims();
    // Old-UI mechanism: nudge the PTY size once on open so the guest
    // redraws its prompt immediately instead of a blank console.
    try { ws.send(`\x1btimely-resize:${c}x${r}`); } catch {}
    if (usingXterm && term) { try { term.resize(c, r); if (!window.matchMedia("(pointer: coarse)").matches) term.focus(); } catch {} }
  };
  // Swallow leading blank lines/ANSI/control echoes until the first
  // visible character, across chunk boundaries. Byte-exact live getty
  // stream: Ctrl+L echoes "\x0c", then Ctrl+U+Enter answers
  // "\x08 \x08\r\r\r\r\n<host> login: " — the backspace-space-backspace
  // echo is not blank to a plain \r\n trim, so it survived and pushed
  // the prompt to line two.
  let seenVisible = false;
  ws.onmessage = (ev) => {
    if (ws !== shellWs) return;
    let data = ev.data;
    if (!seenVisible && typeof data === "string") {
      data = data.replace(/^(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|[\x00-\x1a\x1c-\x1f\x7f]|[ \t]+(?=[\x00-\x1f\x7f]|$))+/,"");
      if (/[^\s\x1b]/.test(data)) seenVisible = true;
      if (!data) return;
    }
    if (usingXterm && term && term === xtermTerm) term.write(data);
    else appendShell(data);
  };
  ws.onclose = () => {
    if (ws !== shellWs) return;
    if (usingXterm && term && term === xtermTerm) term.writeln("\r\n\x1b[33m[Console terputus - klik Reconnect]\x1b[0m");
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
  screen.innerHTML = "";
  if (status) status.textContent = "Connecting to noVNC...";
  try {
    const RFB = await loadRfbClass();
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
  const modal = $("#vnc-modal");
  const screen = $("#vnc-screen");
  const status = $("#vnc-status");
  state.activeVnc = { id: vmId, name: vmName, node: peerNode };
  $("#vnc-modal-title").textContent = `Console: VM ${vmId} (${vmName})${peerNode ? ` @ ${peerNode}` : ""}`;
  screen.innerHTML = "";
  status.textContent = "Connecting to WebSocket VNC...";
  modal.showModal();
  try {
    const RFB = await loadRfbClass();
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

