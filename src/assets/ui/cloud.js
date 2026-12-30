// What the public website may use of this host. Its token is an API token
// (Datacenter -> Permissions -> API Tokens) with the role "Timely Cloud".
import { $, api, esc, flash, formatBytes, state } from "./core.js?v=20261230c";

export const CLOUD_ROLE = "TimelyCloud";

const n = (v) => Number(v) || 0;
const gib = (mb) => formatBytes(n(mb) * 1048576);

export async function openCloudSettings() {
  const c = (await api("/cloud")).data;
  const pools = (state.pools || []).filter((p) => p.enabled !== false && !["lvmthin", "rbd"].includes(p.kind));
  const limit = (key, label) => `<div class="field-group" style="margin:0;"><label>${label}</label><input name="total_${key}" type="number" min="0" value="${n(c.total[key])}" required /></div>`;
  $("#qfm-title").textContent = "Timely Cloud";
  $("#qfm-body").innerHTML = `<form id="cloud-settings-form">
      <div class="field-group"><label>Storage for new servers</label><select name="storage">${pools.map((p) => `<option value="${esc(p.id)}" ${p.id === c.storage ? "selected" : ""}>${esc(p.id)}</option>`).join("")}</select></div>
      <div class="field-group"><label>Images on offer</label><input name="images" value="${esc(c.images.join(", "))}" placeholder="debian/trixie, ubuntu/noble" /></div>
      <h3 class="cloud-sub">Limits for everything together</h3>
      <p class="helper-text">${esc(`This host has ${n(c.host?.cores)} cores and ${gib(c.host?.memory_mb)} of memory, and ${n(c.host?.disk_gb)} GiB of its disk are free.`)}</p>
      <div class="cloud-limits">${limit("servers", "Servers")}${limit("cores", "Cores")}${limit("memory_mb", "Memory (MiB)")}${limit("disk_gb", "Disk (GiB)")}</div>
      <h3 class="cloud-sub">How people reach their servers</h3>
      <div class="cloud-reach">
        <div class="field-group" style="margin:0;"><label>Public name or address</label><input name="public_host" value="${esc(c.public_host)}" placeholder="${esc(c.found_host || "cloud.example.com")}" autocapitalize="none" spellcheck="false" /></div>
        <div class="field-group" style="margin:0;"><label>First port</label><input name="port_from" type="number" min="1024" max="65535" value="${n(c.ports?.from)}" required /></div>
        <div class="field-group" style="margin:0;"><label>Last port</label><input name="port_to" type="number" min="1024" max="65535" value="${n(c.ports?.to)}" required /></div>
      </div>
      <p class="helper-text">Every new server gets a port of this host for SSH, and customers can open more. If the host is behind a router, forward these ports there.</p>
      <div class="field-group"><label>Connections per server</label><input name="connections" type="number" min="0" max="${n(c.connections_most)}" value="${n(c.connections)}" required /></div>
      <p class="helper-text">${esc(`All guests and the host share one table of connections. 0 is the usual limit of this host, ${n(c.connections_usual)}.`)}</p>
      <div class="action-row" style="margin-top:14px;"><button type="submit" class="btn-primary">Save</button></div>
    </form>`;
  $("#quick-form-modal").showModal();
}

export async function saveCloudSettings(form) {
  const fd = new FormData(form);
  const button = form.querySelector("[type=submit]");
  button.disabled = true;
  try {
    await api("/cloud", "PUT", {
      storage: String(fd.get("storage") || "local"),
      images: String(fd.get("images") || "").split(","),
      total: Object.fromEntries(["servers", "cores", "memory_mb", "disk_gb"].map((key) => [key, Math.max(0, Math.round(n(fd.get(`total_${key}`))))])),
      public_host: String(fd.get("public_host") || ""),
      ports: { from: n(fd.get("port_from")), to: n(fd.get("port_to")) },
      connections: n(fd.get("connections")),
    });
    $("#quick-form-modal").close();
    flash("Timely Cloud settings saved.");
  } catch (err) {
    flash(err.message, true);
  }
  button.disabled = false;
}
