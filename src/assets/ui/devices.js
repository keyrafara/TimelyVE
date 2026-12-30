// The devices of the user who is signed in: see them, and sign them out.
import { $, api, esc, formatDateTime, uiConfirm } from "./core.js?v=20261230d";

const PHONES = ["iPhone", "Android"];

function row(d) {
  const phone = PHONES.includes(d.system);
  const icon = phone
    ? '<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M11 18h2"/>'
    : '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/>';
  const name = `${d.browser || "Unknown browser"}${d.system ? ` on ${d.system}` : ""}`;
  const used = d.current ? "In use now" : `Last used ${formatDateTime(d.last_used)}`;
  return `<li class="device">
    <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">${icon}</svg>
    <div>
      <div class="device-name"><span>${esc(name)}</span>${d.current ? '<span class="status-tag status-running">This device</span>' : ""}</div>
      <div class="device-meta">${d.ip ? `<span>${esc(d.ip)}</span> · ` : ""}<span>${esc(used)}</span><br><span>${esc(`Signed in until ${formatDateTime(d.expires_at)}`)}</span></div>
    </div>
    ${d.current ? "" : `<button type="button" class="btn-secondary btn-xs" data-device-out="${esc(d.id)}">Sign out</button>`}
  </li>`;
}

async function show() {
  const list = (await api("/auth/devices")).data || [];
  $("#devices-list").innerHTML = list.map(row).join("");
  $("#devices-others-btn").disabled = list.every((d) => d.current);
}

/** Runs it and shows what went wrong in the window itself. */
async function tried(run) {
  const error = $("#devices-error");
  error.hidden = true;
  // The list is read again in any case: it may be why it went wrong.
  for (const step of [run, show]) {
    try {
      await step();
    } catch (err) {
      if (err.message === "AUTH_REQUIRED") { $("#devices-modal").close(); return; }
      error.textContent = err.message;
      error.hidden = false;
    }
  }
}

export async function openDevices() {
  $("#devices-list").innerHTML = "";
  $("#devices-modal").showModal();
  await tried(async () => {});
}

async function onClick(e) {
  const one = e.target.closest?.("[data-device-out]");
  if (one) {
    one.disabled = true;
    await tried(() => api(`/auth/devices/${encodeURIComponent(one.dataset.deviceOut)}`, "DELETE"));
  } else if (e.target.id === "devices-others-btn") {
    await tried(() => api("/auth/devices", "DELETE"));
  } else if (e.target.id === "devices-all-btn") {
    if (await uiConfirm("Sign out everywhere", "This device is signed out as well.", { danger: true, actionLabel: "Sign out" })) {
      // Showing the list again then finds nobody signed in.
      await tried(() => api("/auth/devices?all=1", "DELETE"));
    }
  }
}

export function bindDevices() {
  document.addEventListener("click", onClick);
}
