// A file for somebody who looks for a problem on this host. What is in it is said
// before it is made, and it is only ever downloaded.
import { $ } from "./core.js?v=20270101c";

export function askReport() {
  $("#report-error").hidden = true;
  $("#report-modal").showModal();
}

async function download(e) {
  e.preventDefault();
  const button = $("#report-ok"), error = $("#report-error");
  button.disabled = true;
  error.hidden = true;
  $("#report-wait").hidden = false;
  try {
    const r = await fetch(`/api/v1/node/report${$("#report-hide").checked ? "?hide=1" : ""}`, { credentials: "include" });
    if (!r.ok) throw new Error((await r.json().catch(() => null))?.error || `HTTP ${r.status}`);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await r.blob());
    link.download = /filename="([^"]+)"/.exec(r.headers.get("content-disposition") || "")?.[1] || "timely-report.tar.gz";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    $("#report-modal").close();
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
  button.disabled = false;
  $("#report-wait").hidden = true;
}

export function bindReport() {
  $("#report-form")?.addEventListener("submit", download);
}
