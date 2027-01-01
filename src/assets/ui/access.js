// Datacenter → Permissions: roles with chosen privileges, and resource pools
// with their storages, networks and limits.
import { $, api, esc, flash, openQuickFormModal, state, uiConfirm } from "./core.js?v=20270101c";

export function renderRoles() {
  return `<section class="panel"><div class="panel-head"><h2>RBAC Roles &amp; Privileges (Proxmox VE Compatible)</h2><button type="button" class="btn-primary btn-sm" data-role-edit="">Create Role</button></div>
    <div class="table-wrap"><table><thead><tr><th>Role</th><th>Privileges</th><th>Description</th><th>Action</th></tr></thead>
    <tbody>${(state.roles || []).map((r) => `<tr><td><strong>${esc(r.name)}</strong></td><td><code>${esc((r.privileges || []).join(", "))}</code></td><td>${esc(r.description || "-")}</td><td>${r.built_in ? "Built-in" : `<div class="action-row"><button type="button" class="btn-secondary btn-xs" data-role-edit="${esc(r.name)}">Edit</button><button type="button" class="btn-danger btn-xs" data-role-del="${esc(r.name)}">Remove</button></div>`}</td></tr>`).join("") || `<tr><td colspan="4">Loading roles...</td></tr>`}</tbody></table></div></section>`;
}

function roleForm(name) {
  const role = (state.roles || []).find((r) => r.name === name);
  const has = new Set(role?.privileges || []);
  const groups = new Map();
  for (const p of state.rolePrivileges || []) {
    const group = p.split(".")[0];
    groups.set(group, [...(groups.get(group) || []), p]);
  }
  openQuickFormModal(role ? `Edit role '${name}'` : "Create Role", `<form id="role-form" data-role="${esc(name)}">
    <div class="field-row"><div class="field-group"><label for="role-name">Role</label><input id="role-name" name="name" required maxlength="63" value="${esc(name)}" ${role ? "disabled" : ""} placeholder="operators" autocapitalize="none" spellcheck="false" /></div>
    <div class="field-group"><label for="role-text">Description</label><input id="role-text" name="description" maxlength="200" value="${esc(role?.description || "")}" /></div></div>
    ${[...groups].map(([group, list]) => `<fieldset class="choices"><legend data-raw>${esc(group)}</legend>${list.map((p) => `<label class="check-row"><input type="checkbox" name="privilege" value="${esc(p)}" ${has.has(p) ? "checked" : ""} /> <code>${esc(p)}</code></label>`).join("")}</fieldset>`).join("")}
    <p class="helper-text">Changes of the host, of users and of permissions always need an Administrator.</p>
    <div class="action-row"><button type="submit" class="btn-primary">Save</button></div></form>`);
}

const LIMITS = [["cores", "CPU", ""], ["memory_mb", "RAM", " MiB"], ["disk_gb", "Disk", " GiB"]];

function used(pool) {
  return LIMITS.map(([key, label, unit]) => {
    const now = pool.usage?.[key] ?? 0;
    const most = pool.limits?.[key];
    const part = most ? Math.min(100, Math.round((now / most) * 100)) : 0;
    return `<div class="pool-use"><span>${label}</span><span data-raw>${now}${most === undefined ? "" : ` / ${most}`}${unit}</span>${most === undefined ? "" : `<div class="bar"><div class="bar-fill" style="width:${part}%"></div></div>`}</div>`;
  }).join("");
}

export function renderPools() {
  const list = (names) => (names?.length ? `<code>${esc(names.join(", "))}</code>` : "-");
  return `<section class="panel">
    <div class="panel-head"><h2>Resource Pools (Visible in Pool View)</h2><button type="button" class="btn-primary btn-sm" data-rpool-edit="">Create Pool</button></div>
    <p class="helper-text">A permission on <code>/pool/NAME</code> is for the guests of the pool, its storages and its networks. With the role <code>PVEPoolAdmin</code> somebody, or an API token, can run everything in the pool.</p>
    <div class="table-wrap"><table><thead><tr><th>Pool</th><th>Guests</th><th>In use</th><th>Storage</th><th>Networks</th><th>Comment</th><th>Action</th></tr></thead>
    <tbody>${state.rpools.map((p) => `<tr><td><strong>${esc(p.id)}</strong></td><td>${list([...(p.vms || []), ...(p.cts || [])])}</td><td>${used(p)}</td><td>${list(p.storage)}</td><td>${list(p.networks)}</td><td>${esc(p.comment || "-")}</td><td><div class="action-row"><button type="button" class="btn-secondary btn-xs" data-rpool-edit="${esc(p.id)}">Edit</button><button type="button" class="btn-secondary btn-xs" data-rpool-nets="${esc(p.id)}">Private networks</button><button type="button" class="btn-danger btn-xs" data-rpool-del="${esc(p.id)}">Remove</button></div></td></tr>`).join("") || `<tr><td colspan="7">No resource pools defined.</td></tr>`}</tbody></table></div>
  </section>`;
}

const isPrivate = (name) => name.startsWith("tpriv");

function choices(title, name, all, chosen) {
  const list = [...new Set([...all, ...chosen])];
  return `<fieldset class="choices"><legend>${title}</legend>${list.map((v) => `<label class="check-row"><input type="checkbox" name="${name}" value="${esc(v)}" ${chosen.includes(v) ? "checked" : ""} /> <span data-raw>${esc(v)}</span></label>`).join("") || `<span class="muted">None</span>`}</fieldset>`;
}

function poolForm(id) {
  const pool = state.rpools.find((p) => p.id === id);
  const networks = pool?.networks || [];
  openQuickFormModal(pool ? `Edit pool '${id}'` : "Create Pool", `<form id="rpool-form" data-pool="${esc(id)}">
    <div class="field-row"><div class="field-group"><label for="rp-id">Pool Name</label><input id="rp-id" name="id" required value="${esc(id)}" ${pool ? "disabled" : ""} placeholder="Production" autocapitalize="none" spellcheck="false" /></div>
    <div class="field-group"><label for="rp-comment">Comment</label><input id="rp-comment" name="comment" value="${esc(pool?.comment || "")}" /></div></div>
    <div class="field-row"><div class="field-group"><label for="rp-vms">VM IDs (comma)</label><input id="rp-vms" name="vms" value="${esc((pool?.vms || []).join(", "))}" placeholder="100, 101" /></div>
    <div class="field-group"><label for="rp-cts">CT Names (comma)</label><input id="rp-cts" name="cts" value="${esc((pool?.cts || []).join(", "))}" /></div></div>
    <div class="field-row limits">${LIMITS.map(([key, label]) => `<div class="field-group"><label for="rp-${key}">${label === "Disk" ? "Disk limit (GiB)" : label === "RAM" ? "RAM limit (MiB)" : "CPU limit (cores)"}</label><input id="rp-${key}" name="${key}" type="number" min="0" step="1" value="${pool?.limits?.[key] ?? ""}" placeholder="unlimited" /></div>`).join("")}</div>
    ${choices("Storages its guests may use", "storage", (state.pools || []).map((s) => s.id), pool?.storage || [])}
    ${choices("Networks its guests may use", "network", [...(state.telemetry?.bridges || []), ...(state.sdn || []).map((v) => v.name)].filter((n) => !isPrivate(n)), networks.filter((n) => !isPrivate(n)))}
    <p class="helper-text">The limits count all guests of the pool, also those that are switched off. Swap of containers counts as RAM. Snapshots and backups are not counted against the disk limit. What a pool already has over a limit stays.</p>
    <div class="action-row"><button type="submit" class="btn-primary">Save</button></div></form>`);
}

async function networksOf(id) {
  const nets = (await api(`/resource-pools/${encodeURIComponent(id)}/networks`)).data || [];
  openQuickFormModal(`Private networks of '${id}'`, `<p class="helper-text">Guests in a private network reach each other and the internet, but no other pool, not this host and not the LAN. Choose it as the bridge of a guest.</p>
    <div class="table-wrap"><table><thead><tr><th>Name</th><th>Addresses</th><th>Guests</th><th>Comment</th><th>Action</th></tr></thead>
    <tbody>${nets.map((n) => `<tr><td><strong>${esc(n.name)}</strong></td><td><code>${esc(n.cidr)}</code></td><td><code>${esc(n.guests.join(", ") || "-")}</code></td><td>${esc(n.comment || "-")}</td><td><button type="button" class="btn-danger btn-xs" data-rpool-net-del="${esc(n.name)}" data-pool="${esc(id)}">Remove</button></td></tr>`).join("") || `<tr><td colspan="5">No private networks.</td></tr>`}</tbody></table></div>
    <form id="rpool-net-form" data-pool="${esc(id)}" class="field-row" style="margin-top:12px;align-items:end;"><div class="field-group"><label for="rp-net">Comment</label><input id="rp-net" name="comment" maxlength="200" /></div><button type="submit" class="btn-primary">Add Private Network</button></form>`);
}

export async function handleAccessClick(e, { refreshAll }) {
  const at = (name) => e.target.closest(`[data-${name}]`)?.getAttribute(`data-${name}`);
  const role = at("role-edit");
  if (role !== undefined && role !== null) { roleForm(role); return true; }
  const pool = at("rpool-edit");
  if (pool !== undefined && pool !== null) {
    if (!state.sdn?.length) state.sdn = (await api("/sdn").catch(() => ({}))).data || [];
    if (!state.pools?.length) state.pools = (await api("/storage").catch(() => ({}))).data || [];
    poolForm(pool);
    return true;
  }
  try {
    const nets = at("rpool-nets");
    if (nets) { await networksOf(nets); return true; }
    const gone = at("role-del");
    if (gone) {
      if (await uiConfirm("Remove Role", `Remove role '${gone}'?`)) { await api(`/access/roles/${encodeURIComponent(gone)}`, "DELETE"); await refreshAll(); }
      return true;
    }
    const net = at("rpool-net-del");
    if (net) {
      const id = at("pool");
      if (await uiConfirm("Remove Private Network", `Remove the private network '${net}'?`)) {
        await api(`/resource-pools/${encodeURIComponent(id)}/networks/${encodeURIComponent(net)}`, "DELETE");
        await refreshAll();
      }
      await networksOf(id);
      return true;
    }
  } catch (err) { flash(err.message, true); return true; }
  return false;
}

export async function handleAccessSubmit(e, formId, { refreshAll }) {
  if (!["role-form", "rpool-form", "rpool-net-form"].includes(formId)) return false;
  e.preventDefault();
  const form = e.target;
  const fd = new FormData(form);
  const text = (name) => String(fd.get(name) || "").trim();
  const list = (name) => text(name).split(",").map((s) => s.trim()).filter(Boolean);
  try {
    if (formId === "role-form") {
      const { role } = form.dataset;
      const body = { privileges: fd.getAll("privilege").map(String), description: text("description") };
      if (role) await api(`/access/roles/${encodeURIComponent(role)}`, "PUT", body);
      else await api("/access/roles", "POST", { ...body, name: text("name") });
      flash("Role saved.");
    } else if (formId === "rpool-form") {
      const old = state.rpools.find((p) => p.id === form.dataset.pool);
      const vms = list("vms").map(Number);
      if (vms.some((n) => !Number.isInteger(n) || n < 1)) throw new Error("VM IDs are numbers, with a comma between them");
      const limits = Object.fromEntries(LIMITS.filter(([key]) => text(key) !== "").map(([key]) => [key, Number(text(key))]));
      const networks = [...fd.getAll("network").map(String), ...(old?.networks || []).filter(isPrivate)];
      if (!old && state.rpools.some((p) => p.id === text("id"))) throw new Error(`The pool '${text("id")}' exists already`);
      await api("/resource-pools", "POST", { id: old?.id ?? text("id"), comment: text("comment"), vms, cts: list("cts"), storage: fd.getAll("storage").map(String), networks, limits });
      flash("Resource pool saved.");
    } else {
      await api(`/resource-pools/${encodeURIComponent(form.dataset.pool)}/networks`, "POST", { comment: text("comment") });
      flash("Private network added.");
      await refreshAll();
      await networksOf(form.dataset.pool);
      return true;
    }
    $("#quick-form-modal")?.close();
    await refreshAll();
  } catch (err) { flash(err.message, true); }
  return true;
}
