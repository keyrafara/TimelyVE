// A change of the host network takes itself back unless somebody confirms it in
// time: the question before it, and the bar that asks for the confirmation.
import { $, api, esc, flash, state } from "./core.js?v=20270101c";

const USUAL = 90;
const MOVED = 300;
let refresh = async () => {};
/** The change that waits, and until when by the clock of this browser. */
let waiting = null;
let until = 0;
let answers = true;
let seen = "";
/** Where the panel is after the change, as far as that is known. */
let there = [];
let timer = null;

const panelAt = (ip) => `${location.protocol}//${ip.includes(":") ? `[${ip}]` : ip}${location.port ? `:${location.port}` : ""}/`;

/** What the host is called after the change, for each address that goes. */
function movesHtml(moves) {
  return moves.map((m) => {
    const to = m.asks
      ? "<span>It asks the network for its address, so the new one is not known yet.</span>"
      : m.to.length
        ? `<span>New address:</span> ${m.to.map((ip) => `<a href="${esc(panelAt(ip))}" target="_blank" rel="noopener" data-raw>${esc(panelAt(ip))}</a>`).join(", ")}`
        : "<span>It has no address any more.</span>";
    return `<div class="net-move"><code>${esc(m.name)}</code> ${m.from.length ? `<code>${esc(m.from.join(", "))}</code> ` : ""}<br>${to}</div>`;
  }).join("");
}

export function askNetworkApply() {
  const moves = state.netMoves || [];
  const time = $("#net-apply-time");
  time.value = String(moves.length ? MOVED : USUAL);
  $("#net-apply-moves").innerHTML = moves.length ? `<strong>The address of this host changes.</strong>${movesHtml(moves)}<span>Open the panel there, sign in and confirm the change.</span>` : "";
  $("#net-apply-moves").hidden = !moves.length;
  $("#net-apply-error").hidden = true;
  $("#net-apply-ok").disabled = false;
  $("#net-apply-modal").showModal();
}

async function apply(e) {
  e.preventDefault();
  const moves = state.netMoves || [], seconds = Number($("#net-apply-time").value), error = $("#net-apply-error");
  $("#net-apply-ok").disabled = true;
  error.hidden = true;
  let r = null;
  try {
    r = await api("/network/apply", "POST", { undo_after: seconds });
  } catch (err) {
    // The answer can be lost with the connection, and the change is made all the same.
    if (!(await look())) {
      error.textContent = err.message;
      error.hidden = false;
      $("#net-apply-ok").disabled = false;
      // Refused, and not merely silent.
      if (err.status) return;
      answers = false;
      guess(seconds);
    }
  }
  $("#net-apply-modal").close();
  there = moves.flatMap((m) => m.to);
  if (r?.waiting) take(r.waiting);
  if (r?.guests_without_network?.length) flash(r.message, true);
  refresh().catch(() => {});
}

/** Ask the host. Answers whether a change waits; throws nothing. */
async function look() {
  try {
    const r = await api("/network/waiting");
    answers = true;
    tell(r);
  } catch (err) {
    if (err.message === "AUTH_REQUIRED") { stop(); return false; }
    // An account that may not see the host has no business here.
    if (err.status === 403) { stop(); return false; }
    answers = false;
    draw();
  }
  return Boolean(waiting);
}

/** What the host says: also what became of a change that was waiting here. */
function tell({ waiting: w, ended }) {
  const before = waiting;
  if (w) take(w);
  else if (before) {
    stop();
    if (ended && (ended.id === before.id || !before.id) && ended.id !== seen) {
      seen = ended.id;
      const undone = ended.outcome === "undone";
      flash(undone ? "The network change was undone. The configuration from before is in use again." : "The network change is kept.", undone);
    }
    refresh().catch(() => {});
  }
}

function take(w) {
  waiting = w;
  until = Date.now() + w.left * 1000;
  answers = true;
  timer ||= setInterval(tick, 1000);
  draw();
}

/** The host went silent before it said anything: the time runs there by now. */
function guess(seconds) {
  take({ id: "", phase: "guess", user: state.currentUser, left: seconds });
  answers = false;
  draw();
}

function stop() {
  waiting = null;
  there = [];
  clearInterval(timer);
  timer = null;
  draw();
}

let turn = 0;
function tick() {
  draw();
  if (++turn % 3 === 0) look();
}

function draw() {
  const bar = $("#net-waiting");
  if (!bar) return;
  bar.hidden = !waiting;
  if (!waiting) return;
  const left = Math.max(0, Math.round((until - Date.now()) / 1000));
  $("#net-waiting-left").textContent = `${left} s`;
  $("#net-waiting-silent").hidden = answers;
  $("#net-waiting-by").textContent = waiting.user;
  $("#net-waiting-there").hidden = !there.length;
  const links = there.map((ip) => `<a href="${esc(panelAt(ip))}" target="_blank" rel="noopener" data-raw>${esc(panelAt(ip))}</a>`).join(", ");
  if ($("#net-waiting-links").innerHTML !== links) $("#net-waiting-links").innerHTML = links;
  for (const b of bar.querySelectorAll("button")) b.disabled = waiting.phase !== "waiting" || !left;
}

async function answer(path, body) {
  for (const b of $("#net-waiting").querySelectorAll("button")) b.disabled = true;
  try {
    await api(path, "POST", body);
  } catch (err) {
    flash(err.message, true);
  }
  await look();
}

/** With every refresh of the page, so that each administrator sees it. */
export const lookAtNetwork = () => (timer ? null : look());

export function bindNetworkUndo(refreshAll) {
  refresh = refreshAll;
  $("#net-apply-form")?.addEventListener("submit", apply);
  for (const id of ["net-apply-cancel", "net-apply-x"]) $(`#${id}`)?.addEventListener("click", () => $("#net-apply-modal").close());
  $("#net-waiting-keep")?.addEventListener("click", () => answer("/network/confirm", { id: waiting?.id }));
  $("#net-waiting-undo")?.addEventListener("click", () => answer("/network/undo"));
}
