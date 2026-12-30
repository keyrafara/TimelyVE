// Node -> Files: the folders behind the shares and volumes of the NAS.
import { $, api, esc, flash, formatBytes, formatDateTime, openQuickFormModal, state, uiConfirm } from "./core.js?v=20261230f";

const PART = 8 * 1048576;
// More would only be slow to read.
const TEXT_SHOWN = 512 * 1024;

const nas = {
  places: null, root: "", path: "", entries: [], loaded: "", at: 0, error: "",
  find: "", view: "files", trash: [], picked: new Set(), uploads: [], next: 1,
};

const here = () => `${nas.root}|${nas.path}|${nas.find}|${nas.view}`;
const join = (dir, name) => (dir ? `${dir}/${name}` : name);
const query = (o) => new URLSearchParams(o).toString();
const place = () => nas.places?.find((p) => p.id === nas.root);
const pathOf = (e) => e.path || join(nas.path, e.name);
const fileUrl = (path, download) => `/api/v1/nas/file?${query({ root: nas.root, path, ...(download ? { download: "true" } : {}) })}`;

const ICONS = {
  dir: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
  file: '<path d="M6 3h8l4 4v14H6Z"/><path d="M14 3v4h4"/>',
  image: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><circle cx="9" cy="10" r="1.6"/><path d="m5 17 4.5-4 3 2.5L16 12l4 4"/>',
  video: '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><path d="m10.5 9.5 4 2.5-4 2.5Z"/>',
  audio: '<path d="M9 17V6l10-2v11"/><circle cx="6.5" cy="17" r="2.5"/><circle cx="16.5" cy="15" r="2.5"/>',
};
const icon = (kind) => `<svg class="nas-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[kind] || ICONS.file}</svg>`;

/** How a file is shown here; "" when it can only be downloaded. */
function shownAs(name) {
  const end = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
  if (["png", "jpg", "jpeg", "jfif", "gif", "webp", "avif", "bmp"].includes(end)) return "image";
  if (["mp4", "m4v", "mov", "webm", "ogv", "mkv"].includes(end)) return "video";
  if (["mp3", "m4a", "aac", "ogg", "oga", "opus", "wav", "flac"].includes(end)) return "audio";
  if (end === "pdf") return "pdf";
  if (["txt", "md", "log", "csv", "json", "xml", "yml", "yaml", "ini", "conf", "cfg", "toml", "sh", "bash", "py", "js", "ts", "css", "html", "htm", "svg", "rs", "go", "c", "h", "cpp", "java", "php", "sql", "srt", "vtt", "env", "service", "diff", "patch"].includes(end)) return "text";
  return "";
}

export async function loadNas(force = false) {
  if (!force && nas.loaded === here() && Date.now() - nas.at < 10000) return;
  try {
    nas.places = (await api("/nas")).data;
    if (!place()) {
      nas.root = nas.places[0]?.id || "";
      nas.path = "";
    }
    const want = here();
    if (nas.root) {
      const res = nas.view === "trash" ? await api(`/nas/trash?${query({ root: nas.root })}`) : await api(`/nas/list?${query({ root: nas.root, path: nas.path, q: nas.find })}`);
      // Somebody went on to another folder meanwhile.
      if (want !== here()) return;
      if (nas.view === "trash") nas.trash = res.data;
      else nas.entries = res.data;
    }
    nas.error = "";
  } catch (err) {
    if (err.message === "AUTH_REQUIRED") throw err;
    nas.error = err.message;
    nas.entries = [];
  }
  nas.loaded = here();
  nas.at = Date.now();
}

function crumbs() {
  const parts = nas.path ? nas.path.split("/") : [];
  const link = (path, label) => `<button type="button" class="nas-crumb" data-nas-go="${esc(path)}" data-raw>${esc(label)}</button>`;
  return `<nav class="nas-crumbs" aria-label="Folder">${[link("", place()?.name || ""), ...parts.map((p, i) => link(parts.slice(0, i + 1).join("/"), p))].join('<span aria-hidden="true">/</span>')}</nav>`;
}

function row(e) {
  const path = pathOf(e);
  const about = e.kind === "dir" ? "" : e.kind === "file" ? formatBytes(e.size) : "Link";
  return `<li class="nas-row"><input type="checkbox" data-own data-nas-pick="${esc(path)}" aria-label="${esc(e.name)}" ${nas.picked.has(path) ? "checked" : ""} />
    <button type="button" class="nas-open" data-nas-open="${esc(path)}" data-kind="${e.kind}">${icon(e.kind === "dir" ? "dir" : shownAs(e.name))}<span data-raw><strong>${esc(e.name)}</strong>${e.path && e.path !== e.name ? `<small>${esc(e.path)}</small>` : ""}</span></button>
    <span class="nas-size">${about}</span><time class="nas-time">${formatDateTime(e.modified)}</time></li>`;
}

function trashRow(t) {
  return `<li class="nas-row"><input type="checkbox" data-own data-nas-pick="${esc(t.id)}" aria-label="${esc(t.path)}" ${nas.picked.has(t.id) ? "checked" : ""} />
    <span class="nas-open">${icon(t.dir ? "dir" : shownAs(t.path))}<span data-raw><strong>${esc(t.path.split("/").pop())}</strong>${t.path.includes("/") ? `<small>${esc(t.path)}</small>` : ""}</span></span>
    <span class="nas-size">${t.dir ? "" : formatBytes(t.size)}</span><time class="nas-time">${formatDateTime(t.at)}</time></li>`;
}

function uploadRow(u) {
  const pct = u.size ? Math.floor((u.sent / u.size) * 100) : u.state === "done" ? 100 : 0;
  const says = { wait: "Waiting", send: `${pct}%`, lost: "Connection lost, trying again", done: "Uploaded", failed: u.error };
  return `<li id="nas-up-${u.id}"><div class="nas-up-head"><span data-raw>${esc(u.name)}</span><span class="muted">${esc(says[u.state])}</span>${u.state === "done" || u.state === "failed" ? "" : `<button type="button" class="btn-secondary btn-xs" data-nas-cancel="${u.id}">Cancel</button>`}</div><div class="gauge-bar"><i style="width:${pct}%;background:var(--${u.state === "failed" ? "danger" : u.state === "done" ? "ok" : "blue"})"></i></div></li>`;
}

export function renderNasView() {
  if (!nas.places) return `<section class="panel"><p class="helper-text">Loading...</p></section>`;
  if (!nas.places.length) return `<section class="panel"><div class="panel-head"><h2>Files</h2></div><p class="helper-text">There is no share and no volume yet. Add a share under NAS / SMB Shares, or mount a disk.</p></section>`;
  const p = place();
  const group = (kinds, label) => {
    const all = nas.places.filter((x) => kinds.includes(x.kind));
    return all.length ? `<optgroup label="${label}">${all.map((x) => `<option value="${esc(x.id)}" ${x.id === nas.root ? "selected" : ""} data-raw>${esc(x.name)}</option>`).join("")}</optgroup>` : "";
  };
  const trash = nas.view === "trash";
  const n = nas.picked.size;
  const one = n === 1 ? nas.entries.find((e) => nas.picked.has(pathOf(e))) : null;
  const bar = !n ? "" : `<div class="nas-bar"><strong>${n} selected</strong><div class="action-row">${trash
    ? `<button type="button" class="btn-primary btn-sm" data-nas-do="restore">Restore</button><button type="button" class="btn-danger btn-sm" data-nas-do="delete">Delete for good</button>`
    : `${one?.kind === "file" ? `<a class="btn-secondary btn-sm" href="${esc(fileUrl(pathOf(one), true))}" download>Download</a>` : ""}${one ? `<button type="button" class="btn-secondary btn-sm" data-nas-do="rename">Rename</button>` : ""}<button type="button" class="btn-secondary btn-sm" data-nas-do="move">Move</button><button type="button" class="btn-danger btn-sm" data-nas-do="trash">To the trash</button>`}
    <button type="button" class="btn-secondary btn-sm" data-nas-do="none">Clear</button></div></div>`;
  const rows = trash ? nas.trash.map(trashRow) : nas.entries.map(row);
  const empty = nas.error ? esc(nas.error) : trash ? "The trash is empty." : nas.find ? "Nothing found." : "This folder is empty. Drop files here to upload them.";
  return `<section class="panel nas" id="nas-drop">
    <div class="panel-head"><h2>Files</h2><div class="action-row">
      ${trash ? `<button type="button" class="btn-secondary btn-sm" data-nas-do="files">Back to the files</button>${nas.trash.length ? `<button type="button" class="btn-danger btn-sm" data-nas-do="empty">Empty the trash</button>` : ""}`
        : `<button type="button" class="btn-primary btn-sm" data-nas-do="upload">Upload</button><button type="button" class="btn-secondary btn-sm" data-nas-do="folder">New folder</button><button type="button" class="btn-secondary btn-sm" data-nas-do="see-trash">Trash</button>`}
    </div></div>
    <div class="nas-top"><select data-own id="nas-root" aria-label="Share or volume">${group(["share"], "Shares")}${group(["pool", "disk"], "Volumes")}</select>
      ${trash ? "" : `<input type="search" id="nas-find" value="${esc(nas.find)}" placeholder="Search in this folder" autocapitalize="none" spellcheck="false" />`}
      <span class="muted">${esc(`${formatBytes(p?.free || 0)} of ${formatBytes(p?.total || 0)} free`)}</span></div>
    ${trash ? "" : crumbs()}${bar}
    ${rows.length ? `<ul class="nas-list"><li class="nas-row nas-head"><input type="checkbox" data-own id="nas-all" aria-label="Select all" ${n && n === rows.length ? "checked" : ""} /><span>Name</span><span class="nas-size">Size</span><span class="nas-time">${trash ? "Deleted" : "Changed"}</span></li>${rows.join("")}</ul>` : `<p class="nas-empty">${empty}</p>`}
    <input type="file" id="nas-files" multiple hidden />
  </section>
  ${nas.uploads.length ? `<section class="panel"><div class="panel-head"><h2>Uploads</h2>${nas.uploads.some((u) => ["done", "failed"].includes(u.state)) ? `<button type="button" class="btn-secondary btn-sm" data-nas-do="clear-uploads">Clear finished</button>` : ""}</div><ul class="nas-ups">${nas.uploads.map(uploadRow).join("")}</ul></section>` : ""}`;
}

let draw = () => {};
async function reload() {
  await loadNas(true);
  draw();
}

function go(path) {
  Object.assign(nas, { path, find: "", view: "files" });
  nas.picked.clear();
  return reload();
}

async function change(body, done) {
  try {
    await api("/nas/change", "POST", { root: nas.root, ...body });
    $("#quick-form-modal")?.close();
    nas.picked.clear();
    if (done) flash(done);
  } catch (err) {
    flash(err.message, true);
  }
  await reload();
}

// --- Looking at a file ---

async function show(path) {
  const name = path.split("/").pop();
  const kind = shownAs(name);
  let box = $("#nas-view");
  if (!box) {
    box = document.createElement("dialog");
    box.id = "nas-view";
    box.className = "modal nas-view";
    box.setAttribute("aria-labelledby", "nas-view-title");
    document.body.append(box);
    // Sound and film end with it. Another file may be open already.
    box.addEventListener("close", () => { if (!box.open) box.innerHTML = ""; });
  }
  const url = esc(fileUrl(path));
  const inside = {
    image: `<img src="${url}" alt="" />`,
    video: `<video src="${url}" controls autoplay playsinline></video>`,
    audio: `<audio src="${url}" controls autoplay></audio>`,
    pdf: `<iframe src="${url}" title="PDF"></iframe>`,
    text: `<pre id="nas-text" tabindex="0">...</pre>`,
  }[kind] || `<p class="helper-text">This kind of file cannot be shown here.</p>`;
  const files = nas.entries.filter((e) => e.kind === "file" && shownAs(e.name)).map(pathOf);
  const at = files.indexOf(path);
  const step = (to, label, sign) => `<button type="button" class="icon-btn" data-nas-show="${esc(files[to] || "")}" aria-label="${label}" ${at >= 0 && files[to] ? "" : "disabled"}>${sign}</button>`;
  box.innerHTML = `<div class="modal-card"><div class="modal-header"><h2 id="nas-view-title" data-raw>${esc(name)}</h2><div class="action-row">${step(at - 1, "Previous", "&lsaquo;")}${step(at + 1, "Next", "&rsaquo;")}<a class="btn-secondary btn-sm" href="${esc(fileUrl(path, true))}" download>Download</a><button type="button" class="icon-btn" data-nas-close="1" aria-label="Close">&times;</button></div></div><div class="nas-stage">${inside}</div></div>`;
  if (!box.open) box.showModal();
  if (kind !== "text") return;
  const res = await fetch(fileUrl(path), { credentials: "include", headers: { Range: `bytes=0-${TEXT_SHOWN - 1}` } }).catch(() => null);
  const pre = $("#nas-text");
  if (!pre || $("#nas-view-title").textContent !== name) return;
  pre.textContent = res?.ok ? await res.text() : "";
  const whole = Number(res?.headers.get("Content-Range")?.split("/")[1] || 0);
  if (!res?.ok || whole > TEXT_SHOWN) pre.insertAdjacentHTML("afterend", `<p class="helper-text">${res?.ok ? "Only the beginning is shown. Download the file to see all of it." : "The file could not be read."}</p>`);
}

// --- Uploads: in parts, one file after the other, on where it stopped ---

const wait = (ms) => new Promise((done) => {
  const timer = setTimeout(done, ms);
  window.addEventListener("online", () => { clearTimeout(timer); done(); }, { once: true });
});

function paint(u) {
  const li = $(`#nas-up-${u.id}`);
  if (li) li.outerHTML = uploadRow(u);
}

const asked = (u, more = {}) => query({ root: u.root, path: u.path, name: u.name, size: u.size, modified: u.file.lastModified || 0, ...more });

function sendPart(u) {
  return new Promise((done, fail) => {
    const xhr = new XMLHttpRequest();
    u.xhr = xhr;
    xhr.open("PUT", `/api/v1/nas/upload?${asked(u, { offset: u.offset })}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.timeout = 600000;
    xhr.upload.onprogress = (e) => { u.sent = u.offset + e.loaded; paint(u); };
    const lost = () => fail(Object.assign(new Error("lost"), { lost: true }));
    xhr.onerror = lost;
    xhr.ontimeout = lost;
    xhr.onabort = () => fail(new Error("Canceled"));
    xhr.onload = () => {
      let json = {};
      try { json = JSON.parse(xhr.responseText); } catch { /* a proxy in between */ }
      if (xhr.status === 200 && json.data) done(json.data);
      else if (xhr.status >= 500 || xhr.status === 429) lost();
      else fail(new Error(json.error || `HTTP ${xhr.status}`));
    };
    xhr.send(u.file.slice(u.offset, u.offset + PART));
  });
}

async function upload(u) {
  let tries = 0;
  u.state = "send";
  while (!u.stop) {
    try {
      if (u.offset === null) {
        const at = (await api(`/nas/upload?${asked(u)}`)).data;
        if (at.done) break;
        u.offset = at.offset;
      }
      u.sent = u.offset;
      u.state = "send";
      paint(u);
      const res = await sendPart(u);
      tries = 0;
      if (res.done) break;
      u.offset = res.offset;
    } catch (err) {
      if (u.stop) break;
      // fetch has no better word for a lost connection than TypeError.
      if (!err.lost && !["TypeError", "TimeoutError", "AbortError"].includes(err.name)) {
        Object.assign(u, { state: "failed", error: err.message === "AUTH_REQUIRED" ? "Sign in again, then upload the file once more to go on" : err.message });
        return;
      }
      u.state = "lost";
      u.offset = null;
      paint(u);
      await wait(Math.min(30000, 1000 * 2 ** tries));
      tries += 1;
    }
  }
  if (u.stop) await api(`/nas/upload?${asked(u)}`, "DELETE").catch(() => {});
  else Object.assign(u, { state: "done", sent: u.size });
}

let running = false;
async function runUploads() {
  if (running) return;
  running = true;
  for (let u; (u = nas.uploads.find((x) => x.state === "wait")); ) {
    await upload(u);
    if (u.stop) nas.uploads = nas.uploads.filter((x) => x !== u);
    if (u.root === nas.root && u.path === nas.path) await loadNas(true).catch(() => {});
    draw();
  }
  running = false;
}

function addUploads(files) {
  for (const file of files) nas.uploads.push({ id: nas.next++, file, name: file.name, size: file.size, root: nas.root, path: nas.path, offset: null, sent: 0, state: "wait", error: "" });
  draw();
  runUploads();
}

window.addEventListener("beforeunload", (e) => {
  if (nas.uploads.some((u) => ["wait", "send", "lost"].includes(u.state))) e.preventDefault();
});

// --- Moving ---

async function pickFolder(at) {
  const all = (await api(`/nas/list?${query({ root: nas.root, path: at })}`)).data.filter((e) => e.kind === "dir" && !nas.picked.has(join(at, e.name)));
  const up = at ? `<li><button type="button" class="nas-open" data-nas-into="${esc(at.split("/").slice(0, -1).join("/"))}">${icon("dir")}<span>One folder up</span></button></li>` : "";
  openQuickFormModal(`Move ${nas.picked.size} selected`, `<p class="helper-text" data-raw>${esc([place()?.name, at].filter(Boolean).join("/"))}</p><ul class="nas-list nas-pick">${up}${all.map((e) => `<li><button type="button" class="nas-open" data-nas-into="${esc(join(at, e.name))}">${icon("dir")}<span data-raw>${esc(e.name)}</span></button></li>`).join("")}</ul><div class="action-row" style="margin-top:14px;"><button type="button" class="btn-primary" data-nas-here="${esc(at)}">Move here</button></div>`);
}

const askName = (title, id, value, label) => {
  openQuickFormModal(title, `<form id="${id}"><div class="field-group"><label>Name</label><input name="name" required maxlength="255" autocapitalize="none" spellcheck="false" value="${esc(value)}" /></div><div class="action-row" style="margin-top:14px;"><button type="submit" class="btn-primary">${label}</button></div></form>`);
  const input = $(`#${id} input`);
  input.focus();
  const dot = value.lastIndexOf(".");
  input.setSelectionRange(0, dot > 0 ? dot : value.length);
};

const actions = {
  upload: () => $("#nas-files").click(),
  folder: () => askName("New folder", "nas-folder-form", "", "Create"),
  "see-trash": () => { nas.view = "trash"; nas.find = ""; nas.picked.clear(); return reload(); },
  files: () => go(nas.path),
  none: () => { nas.picked.clear(); draw(); },
  rename: () => askName("Rename", "nas-rename-form", [...nas.picked][0].split("/").pop(), "Rename"),
  move: () => pickFolder(nas.path),
  trash: () => change({ action: "trash", paths: [...nas.picked] }, "Moved to the trash."),
  restore: () => change({ action: "restore", ids: [...nas.picked] }, "Restored."),
  delete: async () => { if (await uiConfirm("Delete for good", `Delete ${nas.picked.size} selected for good? They cannot be brought back.`, { danger: true, actionLabel: "Delete" })) await change({ action: "delete", ids: [...nas.picked] }); },
  empty: async () => { if (await uiConfirm("Empty the trash", "Delete everything in the trash for good?", { danger: true, actionLabel: "Delete" })) await change({ action: "delete", ids: nas.trash.map((t) => t.id) }); },
  "clear-uploads": () => { nas.uploads = nas.uploads.filter((u) => !["done", "failed"].includes(u.state)); draw(); },
};

export async function handleNasClick(e) {
  const on = (name) => e.target.closest?.(`[data-nas-${name}]`);
  let b;
  try {
    if ((b = on("do"))) await actions[b.dataset.nasDo]?.();
    else if ((b = on("go"))) await go(b.dataset.nasGo);
    else if ((b = on("show"))) await show(b.dataset.nasShow);
    else if (on("close")) $("#nas-view").close();
    else if ((b = on("into"))) await pickFolder(b.dataset.nasInto);
    else if ((b = on("here"))) await change({ action: "move", paths: [...nas.picked], to: b.dataset.nasHere }, "Moved.");
    else if ((b = on("open"))) await (b.dataset.kind === "dir" ? go(b.dataset.nasOpen) : b.dataset.kind === "file" ? show(b.dataset.nasOpen) : null);
    else if ((b = on("cancel"))) {
      const u = nas.uploads.find((x) => x.id === Number(b.dataset.nasCancel));
      if (u) {
        u.stop = true;
        u.xhr?.abort();
        if (u.state !== "send") nas.uploads = nas.uploads.filter((x) => x !== u);
        draw();
      }
    } else return false;
  } catch (err) {
    flash(err.message, true);
  }
  return true;
}

export async function handleNasSubmit(formId, form) {
  const name = String(new FormData(form).get("name") || "").trim();
  if (formId === "nas-folder-form") await change({ action: "folder", path: nas.path, name });
  else if (formId === "nas-rename-form") await change({ action: "rename", path: [...nas.picked][0], name });
  else return false;
  return true;
}

let typing;
export function initNas(render) {
  draw = () => { if (state.tab === "nas" && state.scopeType === "node") render(); };
  document.addEventListener("change", (e) => {
    const t = e.target;
    if (t.id === "nas-root") { nas.root = t.value; go(""); }
    else if (t.id === "nas-files") { addUploads([...t.files]); t.value = ""; }
    else if (t.id === "nas-all") {
      nas.picked = new Set(!t.checked ? [] : nas.view === "trash" ? nas.trash.map((x) => x.id) : nas.entries.map(pathOf));
      draw();
    } else if (t.dataset?.nasPick !== undefined) {
      nas.picked[t.checked ? "add" : "delete"](t.dataset.nasPick);
      draw();
    }
  });
  document.addEventListener("input", (e) => {
    if (e.target.id !== "nas-find") return;
    nas.find = e.target.value;
    clearTimeout(typing);
    typing = setTimeout(() => { nas.picked.clear(); reload(); }, 350);
  });
  const files = (e) => state.tab === "nas" && nas.view === "files" && nas.root && [...(e.dataTransfer?.types || [])].includes("Files");
  document.addEventListener("dragover", (e) => { if (files(e)) { e.preventDefault(); $("#nas-drop")?.classList.add("nas-over"); } });
  document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("#nas-drop")?.classList.remove("nas-over"); });
  document.addEventListener("drop", (e) => {
    if (!files(e)) return;
    e.preventDefault();
    $("#nas-drop")?.classList.remove("nas-over");
    // A folder has no type and cannot be read this way.
    const items = [...(e.dataTransfer.items || [])];
    const folders = new Set(items.map((i) => i.webkitGetAsEntry?.()).filter((x) => x?.isDirectory).map((x) => x.name));
    if (folders.size) flash("Folders cannot be uploaded, only files.", true);
    addUploads([...e.dataTransfer.files].filter((f) => !folders.has(f.name)));
  });
}
