// Datacenter → API: every route with what it needs and takes.
import { $, api, esc, state } from "./core.js?v=20270101c";

const open = new Set();
let words = "";

const matches = (r) => {
  const text = `${r.method} ${r.path} ${r.needs} ${r.text}`.toLowerCase();
  return words.toLowerCase().split(/\s+/).every((w) => text.includes(w));
};

function example(r) {
  const body = r.params.filter((p) => p.in === "body" && p.required);
  const value = (p) => (p.type === "integer" || p.type === "number" ? 1 : p.type === "boolean" ? true : p.type.startsWith("list") ? [] : p.type.startsWith("object") ? {} : p.name);
  const json = body.length ? ` \\\n  -H 'Content-Type: application/json' -d '${JSON.stringify(Object.fromEntries(body.map((p) => [p.name, value(p)])))}'` : "";
  return `curl -X ${r.method} -H 'Authorization: TimelyAPIToken=USER!TOKEN=SECRET'${json} \\\n  '${location.origin}/api/v1${r.path}'`;
}

function details(r) {
  const rows = r.params.map((p) => `<tr><td><code>${esc(p.name)}</code></td><td>${esc(p.in)}</td><td>${esc(p.type)}</td><td>${p.required ? "Yes" : "No"}</td><td>${esc(p.text || "-")}</td></tr>`).join("");
  return `<div class="api-details">
    <p class="helper-text"><span>Needs</span>: <span>${esc(r.needs)}</span></p>
    ${rows ? `<div class="table-wrap"><table data-say><thead><tr><th>Parameter</th><th>Where</th><th>Type</th><th>Required</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="helper-text">No parameters.</p>`}
    <pre>${esc(example(r))}</pre>
  </div>`;
}

function route(r) {
  const key = `${r.method} ${r.path}`;
  const shown = open.has(key);
  return `<div class="api-route">
    <button type="button" class="api-line" data-api-route="${esc(key)}" aria-expanded="${shown}">
      <span class="api-method api-${r.method.toLowerCase()}">${r.method}</span><code>${esc(r.path)}</code><span class="api-text">${esc(r.text)}</span>
    </button>${shown ? details(r) : ""}</div>`;
}

export function renderApiDoc() {
  const list = state.apiDoc;
  if (!list) return `<section class="panel"><div class="panel-head"><h2>API</h2></div><p class="helper-text">Loading...</p></section>`;
  const groups = new Map();
  for (const r of list.filter(matches)) groups.set(r.group, [...(groups.get(r.group) || []), r]);
  return `<section class="panel">
      <div class="panel-head"><h2>API</h2><input type="search" id="api-doc-filter" data-own value="${esc(words)}" placeholder="Filter routes..." aria-label="Filter routes..." /></div>
      <p class="helper-text">The panel itself uses these routes. Other programs sign in with an API token: Datacenter → Permissions → API Tokens. All paths begin with <code>/api/v1</code>, answers are JSON.</p>
    </section>
    ${[...groups].map(([name, routes]) => `<section class="panel"><div class="panel-head"><h2>${esc(name)}</h2></div>${routes.map(route).join("")}</section>`).join("") || `<section class="panel"><p class="helper-text">No route has these words.</p></section>`}`;
}

/** The list stays the same as long as the page is open. */
export async function loadApiDoc() {
  if (!state.apiDoc) state.apiDoc = (await api("/doc")).data || [];
}

export function bindApiDoc(renderMain) {
  document.addEventListener("click", (e) => {
    const line = e.target.closest?.("[data-api-route]");
    if (!line) return;
    const key = line.dataset.apiRoute;
    if (!open.delete(key)) open.add(key);
    renderMain();
    [...document.querySelectorAll("[data-api-route]")].find((b) => b.dataset.apiRoute === key)?.focus();
  });
  document.addEventListener("input", (e) => {
    if (e.target.id !== "api-doc-filter") return;
    words = e.target.value;
    const at = e.target.selectionStart;
    renderMain();
    const field = $("#api-doc-filter");
    field?.focus();
    field?.setSelectionRange(at, at);
  });
}
