import { $, api, esc, flash, formatBytes, state, syncCtNetModeFields, syncVmNetModeFields, uiPrompt } from "./core.js?v=20261222s";
import { clearActiveRfb, getActiveRfb, sendRfbCombo } from "./console.js?v=20261222s";

// Default guest bridge: vmbr1 (isolated guest network) when present,
// otherwise the first bridge (vmbr0 on a plain install).
export function defaultBridge(bridges) {
  if (!bridges || !bridges.length) return "vmbr0";
  return bridges.includes("vmbr1") ? "vmbr1" : bridges[0];
}

export function bindWizards(ctx) {
  const { refreshAll, renderMain } = ctx;


  // ---- Staged create progress: Creating -> Provisioning -> Starting -> Running.
  // Stage values come from the backend create job (real extract/disk and
  // identity/config steps), then guest status polling confirms Running.
  // No fake timers: the bar only moves when a stage actually changes.
  const CREATE_STAGE_LABELS = { creating: "Creating", provisioning: "Provisioning", starting: "Starting", running: "Running", created: "Created" };
  function createStageUI(boxSel, finishBtn, startAfter) {
    const box = $(boxSel);
    const stages = startAfter ? ["creating", "provisioning", "starting", "running"] : ["creating", "provisioning", "created"];
    let current = "creating";
    function render(failedStage) {
      if (!box) return;
      box.hidden = false;
      const idx = stages.indexOf(current);
      const pctDone = failedStage ? Math.round(((stages.indexOf(failedStage)) / stages.length) * 100)
        : Math.round(((idx + (current === stages[stages.length - 1] ? 1 : 0.5)) / stages.length) * 100);
      box.innerHTML = `<div class="create-steps">${stages.map((s, i) => {
        const cls = failedStage === s ? "failed" : i < idx || current === stages[stages.length - 1] && i <= idx ? "done" : i === idx ? "active" : "";
        return `<span class="create-step ${cls}"><span class="create-dot"></span>${CREATE_STAGE_LABELS[s]}</span>`;
      }).join("")}</div><div class="progress-bar"><span class="progress-fill" style="width:${pctDone}%"></span></div>`;
      if (finishBtn && !failedStage) finishBtn.textContent = `${CREATE_STAGE_LABELS[current]}...`;
    }
    render();
    return {
      set(stage) { if (stages.includes(stage) && stages.indexOf(stage) >= stages.indexOf(current)) { current = stage; render(); } },
      fail(stage) { current = stage; render(stage); },
      hide() { if (box) { box.hidden = true; box.innerHTML = ""; } },
      get current() { return current; },
    };
  }
  async function runCreateJob({ isPeer, targetNode, path, payload, ui }) {
    const start = isPeer
      ? await api("/cluster/proxy", "POST", { node: targetNode, method: "POST", path: `/api/v1${path}?job=1`, body: payload })
      : await api(`${path}?job=1`, "POST", payload);
    const jobId = start.data?.job_id || start.data?.data?.job_id;
    if (!jobId) return start; // older peer without job support: blocking response already final
    for (;;) {
      await new Promise((r) => setTimeout(r, 700));
      const res = isPeer
        ? await api("/cluster/proxy", "POST", { node: targetNode, method: "GET", path: `/api/v1/create-jobs/${jobId}` })
        : await api(`/create-jobs/${jobId}`);
      const job = res.data?.stage ? res.data : res.data?.data;
      if (!job) throw new Error("Create job status unavailable");
      if (job.stage && job.stage !== "created") ui.set(job.stage);
      if (job.done) {
        if (job.error) { const e = new Error(job.error); e.stage = job.stage; throw e; }
        return job;
      }
    }
  }
  async function startAndWaitRunning({ isPeer, targetNode, startPath, statusPath, ui }) {
    ui.set("starting");
    try {
      if (isPeer) await api("/cluster/proxy", "POST", { node: targetNode, method: "POST", path: `/api/v1${startPath}` });
      else await api(startPath, "POST");
    } catch (err) { err.stage = "starting"; err.created = true; throw err; }
    const deadline = Date.now() + 120000;
    for (;;) {
      const res = isPeer
        ? await api("/cluster/proxy", "POST", { node: targetNode, method: "GET", path: `/api/v1${statusPath}` }).catch(() => null)
        : await api(statusPath).catch(() => null);
      const d = res?.data?.data || res?.data;
      const status = d?.status || d?.state;
      if (status === "running") { ui.set("running"); return; }
      if (Date.now() > deadline) {
        const e = new Error("Guest was created and start was requested, but it did not reach Running within 120s. Check its console/status.");
        e.stage = "starting"; e.created = true; throw e;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  }

  function getSelectedTpl() {
    return (state.lxcTemplates || []).find((t) => t.id === state.selectedTplId) || null;
  }

  function renderTplDetail() {
    const sel = getSelectedTpl();
    const box = $("#ct-tpl-detail");
    const dlBtn = $("#ct-tpl-download-btn");
    if (dlBtn) dlBtn.disabled = !sel;
    if (!box) return;
    if (!sel) {
      box.innerHTML = `<span class="muted">Select a template row above to inspect package details and description.</span>`;
      return;
    }
    const metaParts = [
      sel.section ? `Section: ${sel.section}` : "",
      sel.source ? `Source: ${sel.source}` : "",
      sel.arch ? `Arch: ${sel.arch}` : "",
      sel.cached ? `Cached (${formatBytes(sel.size_bytes)})` : "Not cached locally",
    ].filter(Boolean).join(" · ");
    box.innerHTML = `<strong>${esc(sel.package || sel.id)}</strong> <span class="muted">${esc(sel.version || sel.release)}</span><br><span class="muted" style="font-size:0.76rem;">${esc(metaParts)}</span><br>${esc(sel.description || sel.headline || sel.id)}`;
  }

  function renderTplCatalog() {
    const q = (state.tplSearch || "").toLowerCase();
    const secSel = $("#ct-tpl-section");
    if (secSel) {
      const secs = ["all", ...Array.from(new Set((state.lxcTemplates || []).map((t) => t.section || "system").filter(Boolean))).sort()];
      const cur = state.tplSection || "all";
      secSel.innerHTML = secs.map((s) => `<option value="${esc(s)}" ${cur === s ? "selected" : ""}>${s === "all" ? "All" : esc(s)}</option>`).join("");
    }
    const secFilter = state.tplSection || "all";
    const filtered = (state.lxcTemplates || []).filter((t) => {
      if (secFilter !== "all" && (t.section || "system") !== secFilter) return false;
      if (!q) return true;
      return [t.id, t.package, t.dist, t.release, t.version, t.headline, t.description].some((f) => String(f || "").toLowerCase().includes(q));
    });
    if (state.selectedTplId && !filtered.some((t) => t.id === state.selectedTplId)) {
      state.selectedTplId = "";
    }
    const rows = filtered.map((t) => {
      const selCls = t.id === state.selectedTplId ? "hw-row-selected" : "";
      return `<tr class="${selCls}" data-tpl-select="${esc(t.id)}" tabindex="0" role="button" aria-pressed="${t.id === state.selectedTplId ? "true" : "false"}">
        <td>lxc</td>
        <td><code>${esc(t.package || t.id)}</code></td>
        <td><code>${esc(t.version || t.release)}</code></td>
        <td>${esc(t.headline || t.id)}</td>
        <td>${t.cached ? `<span class="status-tag status-running">${formatBytes(t.size_bytes)}</span>` : `<span class="muted">Available</span>`}</td>
      </tr>`;
    });
    const tbody = $("#ct-tpl-catalog-body");
    if (tbody) tbody.innerHTML = rows.join("") || `<tr><td colspan="5">No matching templates.</td></tr>`;
    if ($("#ct-tpl-count")) $("#ct-tpl-count").textContent = `${filtered.length} / ${(state.lxcTemplates || []).length} templates`;
    const tgt = state.tplModalTarget;
    if ($("#ct-tpl-target-badge")) $("#ct-tpl-target-badge").textContent = tgt?.peerNode ? `${tgt.peerNode}:${tgt.storageId}` : (tgt?.storageId || state.scopeId || "local");
    renderTplDetail();
  }

  async function downloadSelectedTemplate(tpl) {
    if (!tpl) return;
    const tgt = state.tplModalTarget;
    const stId = tgt?.storageId || (state.scopeType === "storage" ? state.scopeId : "local");
    const stQs = stId ? `?storage=${encodeURIComponent(stId)}` : "";
    const payload = {
      dist: tpl.dist || "",
      release: tpl.release || "",
      url: tpl.download_url || "",
      filename: tpl.download_url ? (tpl.id || "") : "",
    };
    $("#ct-tpl-modal")?.close();
    flash(`Downloading CT template ${tpl.package || tpl.id}...`);
    try {
      if (tgt?.peerNode) {
        await api("/cluster/proxy", "POST", {
          node: tgt.peerNode,
          method: "POST",
          path: `/api/v1/storage/lxc-templates/download${stQs}`,
          body: payload,
        });
      } else {
        await api(`/storage/lxc-templates/download${stQs}`, "POST", payload);
      }
      flash(`Downloaded ${tpl.package || tpl.id}.`);
      await refreshAll();
    } catch (err) {
      state.error = err.message;
      renderMain();
    }
  }

  $("#ct-tpl-search")?.addEventListener("input", (e) => {
    state.tplSearch = e.target.value;
    renderTplCatalog();
  });
  $("#ct-tpl-section")?.addEventListener("change", (e) => {
    state.tplSection = e.target.value || "all";
    renderTplCatalog();
  });
  $("#ct-tpl-download-btn")?.addEventListener("click", () => {
    downloadSelectedTemplate(getSelectedTpl());
  });
  $("#ct-tpl-catalog-body")?.addEventListener("dblclick", (e) => {
    const tr = e.target.closest("[data-tpl-select]");
    if (!tr) return;
    state.selectedTplId = tr.dataset.tplSelect;
    downloadSelectedTemplate(getSelectedTpl());
  });
  $("#ct-tpl-catalog-body")?.addEventListener("keydown", (e) => {
    const tr = e.target.closest("[data-tpl-select]");
    if (!tr) return;
    if (e.key === " " || e.key === "Enter") {
      e.preventDefault();
      const id = tr.dataset.tplSelect;
      if (e.key === "Enter" && state.selectedTplId === id) {
        downloadSelectedTemplate(getSelectedTpl());
        return;
      }
      state.selectedTplId = id;
      renderTplCatalog();
      document.querySelector(`#ct-tpl-catalog-body tr[data-tpl-select="${CSS.escape(id)}"]`)?.focus();
    }
  });
  $("#ct-tpl-update-btn")?.addEventListener("click", async () => {
    const btn = $("#ct-tpl-update-btn");
    const statusEl = $("#ct-tpl-modal-status");
    const tgt = state.tplModalTarget;
    const stId = tgt?.storageId || (state.scopeType === "storage" ? state.scopeId : "local");
    const stQs = stId ? `?storage=${encodeURIComponent(stId)}` : "";
    if (btn) { btn.disabled = true; btn.textContent = "Updating..."; }
    if (statusEl) statusEl.textContent = "Fetching Proxmox, TurnKey & LXC indexes...";
    try {
      const r = tgt?.peerNode
        ? await api("/cluster/proxy", "POST", { node: tgt.peerNode, method: "POST", path: `/api/v1/storage/lxc-templates/update${stQs}` })
        : await api(`/storage/lxc-templates/update${stQs}`, "POST");
      state.lxcTemplates = r.data || state.lxcTemplates || [];
      if (r.local) state.localTemplates = r.local;
      if (statusEl) statusEl.textContent = `Updated catalog (${r.count || state.lxcTemplates.length} templates).`;
      renderTplCatalog();
    } catch (err) {
      if (statusEl) statusEl.textContent = `Update failed: ${err.message}`;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Update"; }
    }
  });
  $("#main-content")?.addEventListener("input", (e) => {
    if (e.target.id === "ct-local-tpl-search") {
      state.tplLocalSearch = e.target.value;
      renderMain();
      const inp = $("#ct-local-tpl-search");
      if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
    }
  });

  $("#toggle-theme-btn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("timely-native-theme", next);
    const tbtn = $("#toggle-theme-btn");
    if (tbtn) tbtn.setAttribute("aria-checked", next === "dark" ? "true" : "false");
  });

  $("#open-tree-btn").addEventListener("click", () => { $("#pve-tree-pane").classList.add("open"); $("#tree-backdrop").hidden = false; });
  const closeTree = () => { $("#pve-tree-pane").classList.remove("open"); $("#tree-backdrop").hidden = true; };
  $("#close-tree-btn").addEventListener("click", closeTree);
  $("#tree-backdrop").addEventListener("click", closeTree);

  $("#vnc-close-btn").addEventListener("click", () => { clearActiveRfb(); $("#vnc-modal").close(); });
  $("#vnc-modal")?.addEventListener("cancel", (ev) => { if (getActiveRfb()) ev.preventDefault(); });
  $("#vnc-modal")?.addEventListener("close", () => { clearActiveRfb(); });
  $("#task-viewer-modal")?.addEventListener("close", () => {
    if (state.taskPollTimer) { clearTimeout(state.taskPollTimer); state.taskPollTimer = null; }
    state.activeTaskId = null;
    state.activeTaskNode = "";
  });
  $("#vnc-cad-btn").addEventListener("click", () => { if (getActiveRfb()) getActiveRfb().sendCtrlAltDel(); });
  $("#vnc-keys-sel")?.addEventListener("change", (ev) => {
    if (ev.target.value && getActiveRfb()) sendRfbCombo(getActiveRfb(), ev.target.value);
    ev.target.value = "";
  });
  $("#vnc-clip-btn")?.addEventListener("click", async () => {
    if (!getActiveRfb()) return;
    const txt = await uiPrompt("Clipboard", "Send clipboard text to VM:", "");
    if (txt !== null) getActiveRfb().clipboardPasteFrom(txt);
  });
  $("#vnc-popout-btn")?.addEventListener("click", () => {
    const v = state.activeVnc;
    if (!v) return;
    const qs = v.node ? `&node=${encodeURIComponent(v.node)}` : "";
    window.open(`/?vnc=${encodeURIComponent(v.id)}${qs}`, "_blank", "width=1024,height=720");
  });
  $("#vnc-scale-btn")?.addEventListener("click", () => {
    if (!getActiveRfb()) return;
    getActiveRfb().scaleViewport = !getActiveRfb().scaleViewport;
    flash(`VNC scaling: ${getActiveRfb().scaleViewport ? "On" : "Off"}`);
  });
  $("#vnc-fs-btn")?.addEventListener("click", () => {
    $("#vnc-screen")?.requestFullscreen?.().catch(() => {});
  });

  function clusterNodeOptions(selectedNode = "") {
    const localHost = state.telemetry?.hostname || "timelyve";
    const defNode = selectedNode || (state.scopeType === "peernode" ? state.scopeId : localHost);
    const nodes = [localHost, ...(state.clusterPeers || []).filter((p) => p.online).map((p) => p.name)];
    return [...new Set(nodes)].map((n) => `<option value="${esc(n)}" ${n === defNode ? "selected" : ""}>${esc(n)}</option>`).join("");
  }

  function validateWizardStep(panelSelector) {
    const panel = document.querySelector(panelSelector);
    if (!panel) return true;
    for (const el of panel.querySelectorAll("input, select, textarea")) {
      if (!el.disabled && !el.checkValidity()) {
        el.reportValidity();
        return false;
      }
    }
    return true;
  }

  async function loadVmWizardNodeResources(targetNode) {
    const localHost = state.telemetry?.hostname || "timelyve";
    const isPeer = Boolean(targetNode && targetNode !== localHost);
    const peer = isPeer ? (state.clusterPeers || []).find((p) => p.name === targetNode) : null;
    const bridges = peer?.telemetry?.bridges?.length ? peer.telemetry.bridges : (state.telemetry?.bridges || ["vmbr0"]);
    const pools = peer?.pools?.length ? peer.pools : (state.pools.length ? state.pools : [{ id: "local" }]);
    if ($("#vm-bridge")) $("#vm-bridge").innerHTML = bridges.map((b) => `<option value="${esc(b)}" ${b === defaultBridge(bridges) ? "selected" : ""}>${esc(b)}</option>`).join("");
    const poolOpts = pools.map((p) => `<option value="${esc(p.id)}">${esc(p.id)}${p.kind ? ` (${esc(p.kind)})` : ""}</option>`).join("");
    if ($("#vm-iso-storage")) $("#vm-iso-storage").innerHTML = poolOpts;
    if ($("#vm-disk-storage")) $("#vm-disk-storage").innerHTML = poolOpts;
    const r = isPeer
      ? await api("/cluster/proxy", "POST", { node: targetNode, method: "GET", path: "/api/v1/storage/isos" }).catch(() => ({ data: [] }))
      : await api("/storage/isos").catch(() => ({ data: [] }));
    state.isos = r.data || [];
    if ($("#vm-iso")) {
      $("#vm-iso").innerHTML = [`<option value="">-- Select ISO image --</option>`, ...state.isos.map((i) => `<option value="${esc(i.name)}">${esc(i.name)} (${formatBytes(i.size_bytes)})</option>`)].join("");
    }
  }

  async function loadCtWizardNodeResources(targetNode) {
    const localHost = state.telemetry?.hostname || "timelyve";
    const isPeer = Boolean(targetNode && targetNode !== localHost);
    const peer = isPeer ? (state.clusterPeers || []).find((p) => p.name === targetNode) : null;
    const bridges = peer?.telemetry?.bridges?.length ? peer.telemetry.bridges : (state.telemetry?.bridges || ["vmbr0"]);
    const pools = peer?.pools?.length ? peer.pools : (state.pools.length ? state.pools : [{ id: "local" }]);
    if ($("#ct-bridge")) $("#ct-bridge").innerHTML = bridges.map((b) => `<option value="${esc(b)}" ${b === defaultBridge(bridges) ? "selected" : ""}>${esc(b)}</option>`).join("");
    const poolOpts = pools.map((p) => `<option value="${esc(p.id)}">${esc(p.id)}</option>`).join("");
    if ($("#ct-tpl-storage")) $("#ct-tpl-storage").innerHTML = poolOpts;
    if ($("#ct-disk-storage")) $("#ct-disk-storage").innerHTML = poolOpts;
    const r = isPeer
      ? await api("/cluster/proxy", "POST", { node: targetNode, method: "GET", path: "/api/v1/storage/lxc-templates" }).catch(() => ({ data: [], local: [] }))
      : await api("/storage/lxc-templates").catch(() => ({ data: [], local: [] }));
    state.lxcTemplates = r.data || state.lxcTemplates || [];
    state.localTemplates = r.local || [];
    renderCtTemplateSelect();
  }

  $("#open-vm-modal-btn").addEventListener("click", openCreateVmModal);
  async function openCreateVmModal(overrideNode = "") {
    const _vp = $("#vm-create-progress"); if (_vp) { _vp.hidden = true; _vp.innerHTML = ""; }
    if (!state.rpools.length) {
      const rp = await api("/resource-pools").catch(() => ({ data: [] }));
      state.rpools = rp.data || [];
    }
    if ($("#vm-node")) $("#vm-node").innerHTML = clusterNodeOptions(overrideNode);
    const selNode = $("#vm-node")?.value || state.telemetry?.hostname || "timelyve";
    await loadVmWizardNodeResources(selNode);
    if ($("#vm-rpool")) $("#vm-rpool").innerHTML = [`<option value="">None</option>`, ...state.rpools.map((r) => `<option value="${esc(r.id)}">${esc(r.id)}</option>`)].join("");
    const isoRadio = $("#create-vm-form")?.querySelector('input[name="os_media"][value="iso"]');
    if (isoRadio) isoRadio.checked = true;
    if ($("#vm-iso-row")) $("#vm-iso-row").style.opacity = "1";
    $("#vm-iso").disabled = false;
    $("#vm-iso-storage").disabled = false;
    if ($("#vm-net-mode")) $("#vm-net-mode").value = "bridge";
    syncVmNetModeFields($("#create-vm-form"));
    $("#vm-error").hidden = true;
    setWizStep(0);
    $("#vm-modal").showModal();
  }
  function renderCtTemplateSelect() {
    const localOpts = (state.localTemplates || [])
      .map((lt) => `<option value="local:${esc(lt.name)}">${esc(lt.volid || lt.name)} (${formatBytes(lt.size_bytes)})</option>`)
      .join("");
    const tpls = (state.lxcTemplates || []).length
      ? state.lxcTemplates
      : [
          { id: "debian-trixie-amd64", dist: "debian", release: "trixie", package: "debian-trixie", cached: false, source: "builtin" },
          { id: "ubuntu-noble-amd64", dist: "ubuntu", release: "noble", package: "ubuntu-noble", cached: false, source: "builtin" },
          { id: "alpine-3.21-amd64", dist: "alpine", release: "3.21", package: "alpine-3.21", cached: false, source: "builtin" },
        ];
    const catalogOpts = tpls
      .filter((tpl) => !tpl.cached && (!tpl.download_url || tpl.source === "linuxcontainers" || tpl.source === "builtin"))
      .map((tpl) => `<option value="${esc(tpl.dist)}|${esc(tpl.release)}">${esc(tpl.package || tpl.id)} [Auto-Download]</option>`)
      .join("");
    $("#ct-template").innerHTML = `${localOpts ? `<optgroup label="Local Uploaded / Downloaded Templates (vztmpl)">${localOpts}</optgroup>` : ""}<optgroup label="Online Catalog (images.linuxcontainers.org)">${catalogOpts}</optgroup>`;
  }

  $("#open-ct-modal-btn").addEventListener("click", openCreateCtModal);
  async function openCreateCtModal(overrideNode = "") {
    const _cp = $("#ct-create-progress"); if (_cp) { _cp.hidden = true; _cp.innerHTML = ""; }
    if (!state.rpools.length) {
      const rp = await api("/resource-pools").catch(() => ({ data: [] }));
      state.rpools = rp.data || [];
    }
    if ($("#ct-node")) $("#ct-node").innerHTML = clusterNodeOptions(overrideNode);
    const selNode = $("#ct-node")?.value || state.telemetry?.hostname || "timelyve";
    await loadCtWizardNodeResources(selNode);
    if ($("#ct-rpool")) $("#ct-rpool").innerHTML = [`<option value="">None</option>`, ...state.rpools.map((r) => `<option value="${esc(r.id)}">${esc(r.id)}</option>`)].join("");
    $("#ct-error").hidden = true;
    const isStatic4 = $("#create-ct-form")?.querySelector('input[name="ct_ip4_mode"]:checked')?.value === "static";
    if ($("#ct-ip4-row")) $("#ct-ip4-row").style.opacity = isStatic4 ? "1" : "0.55";
    if ($("#ct-ip")) $("#ct-ip").disabled = !isStatic4;
    if ($("#ct-gw")) $("#ct-gw").disabled = !isStatic4;
    if ($("#ct-net-mode")) $("#ct-net-mode").value = "bridge";
    syncCtNetModeFields($("#create-ct-form"));
    setCtWizStep(0);
    $("#ct-modal").showModal();
  }

  function setCtWizStep(step) {
    const nextStep = Math.max(0, Math.min(7, step));
    if (nextStep > (state.ctWizStep || 0) && !validateWizardStep(`[data-ctwiz-panel="${state.ctWizStep || 0}"]`)) return;
    state.ctWizStep = nextStep;
    document.querySelectorAll("[data-ctwiz-step]").forEach((b) => b.classList.toggle("active", Number(b.dataset.ctwizStep) === state.ctWizStep));
    document.querySelector("[data-ctwiz-step].active")?.scrollIntoView({ block: "nearest", inline: "center", behavior: "smooth" });
    document.querySelectorAll("[data-ctwiz-panel]").forEach((p) => { p.hidden = Number(p.dataset.ctwizPanel) !== state.ctWizStep; });
    $("#ctwiz-back-btn").disabled = state.ctWizStep === 0;
    $("#ctwiz-next-btn").hidden = state.ctWizStep === 7;
    $("#ctwiz-finish-btn").hidden = state.ctWizStep !== 7;
    if (state.ctWizStep === 7) {
      const fd = new FormData($("#create-ct-form"));
      const tplRaw = String(fd.get("template") || "debian|trixie");
      const tplLabel = tplRaw.startsWith("local:") ? tplRaw.slice(6) : tplRaw.replace("|", " / ");
      const rows = [
        ["Node", fd.get("node") || state.telemetry?.hostname || "local"],
        ["CT ID", fd.get("ctid") || "Auto"],
        ["Hostname", fd.get("name") || "-"],
        ["Resource Pool", fd.get("resource_pool") || "None"],
        ["Tags", fd.get("tags") || "-"],
        ["Template", `${fd.get("tpl_storage") || "local"}: ${tplLabel}`],
        ["Root Disk", `${fd.get("disk_storage") || "local"} (${fd.get("disk_gb") || 8} GiB)`],
        ["CPU", `${fd.get("cores")} core(s)${Number(fd.get("cpu_limit") || 0) ? ` (limit ${fd.get("cpu_limit")})` : ""}`],
        ["Memory / Swap", `${fd.get("memory_mb")} MiB / ${fd.get("swap_mb")} MiB`],
        ["Network", (() => {
          const nm = String(fd.get("net_mode") || "bridge");
          if (nm === "none") return "None (No NIC)";
          const brLabel = nm === "nat" ? "NAT" : `${fd.get("bridge")}${fd.get("vlan") ? ` (VLAN ${fd.get("vlan")})` : ""}`;
          return `${brLabel} · ${fd.get("ct_ip4_mode") === "static" && fd.get("ip_cidr") ? `${fd.get("ip_cidr")} gw ${fd.get("gateway") || "-"}` : "DHCP"}${fd.get("ipv6_cidr") ? ` · IPv6 ${fd.get("ipv6_cidr")}` : ""}${fd.get("rate_mbps") ? ` · ${fd.get("rate_mbps")} MB/s` : ""}`;
        })()],
        ["DNS", `${fd.get("searchdomain") ? `domain=${fd.get("searchdomain")} ` : ""}${fd.get("dns") || "Host default"}`],
        ["SSH Key", String(fd.get("ssh_key") || "").trim() ? "Configured" : "None"],
        ["Start at Boot", `${fd.get("onboot") === "1" ? "Yes" : "No"} (order ${fd.get("startup_order") || 0})`],
      ];
      $("#ct-confirm-summary").innerHTML = `<table class="kv-table"><tbody>${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td><strong>${esc(String(v))}</strong></td></tr>`).join("")}</tbody></table>`;
    }
  }
  $("#ctwiz-back-btn").addEventListener("click", () => setCtWizStep(state.ctWizStep - 1));
  $("#ctwiz-next-btn").addEventListener("click", () => setCtWizStep(state.ctWizStep + 1));
  $("#ct-wizard-tabs").addEventListener("click", (e) => {
    const b = e.target.closest("[data-ctwiz-step]");
    if (b) setCtWizStep(Number(b.dataset.ctwizStep));
  });

  function setWizStep(step) {
    const nextStep = Math.max(0, Math.min(7, step));
    if (nextStep > (state.wizStep || 0) && !validateWizardStep(`[data-wiz-panel="${state.wizStep || 0}"]`)) return;
    state.wizStep = nextStep;
    document.querySelectorAll("[data-wiz-step]").forEach((b) => b.classList.toggle("active", Number(b.dataset.wizStep) === state.wizStep));
    document.querySelector("[data-wiz-step].active")?.scrollIntoView({ block: "nearest", inline: "center", behavior: "smooth" });
    document.querySelectorAll("[data-wiz-panel]").forEach((p) => { p.hidden = Number(p.dataset.wizPanel) !== state.wizStep; });
    $("#wiz-back-btn").disabled = state.wizStep === 0;
    $("#wiz-next-btn").hidden = state.wizStep === 7;
    $("#wiz-finish-btn").hidden = state.wizStep !== 7;
    if (state.wizStep === 7) {
      const fd = new FormData($("#create-vm-form"));
      const rows = [
        ["Node", fd.get("node") || state.telemetry?.hostname || "local"],
        ["VM ID", fd.get("id") || "Auto"],
        ["Name", fd.get("name") || "-"],
        ["Resource Pool", fd.get("resource_pool") || "None"],
        ["Tags / Order", `${fd.get("tags") || "-"} (order ${fd.get("startup_order") || 0}, delay ${fd.get("startup_delay") || 0}s)`],
        ["ISO", fd.get("os_media") === "none" ? "Do not use any media" : (fd.get("iso") || "None")],
        ["OS / BIOS", `${fd.get("os_type") || "linux"} · ${fd.get("machine")} / ${fd.get("bios")}${fd.get("secure_boot") === "1" ? " (Secure Boot)" : ""}`],
        ["Disk", `${fd.get("storage") || "local"}: ${fd.get("disk_gb")} GiB (${fd.get("disk_bus")}, cache=${fd.get("disk_cache") || "default"}${fd.get("iothread") === "1" ? ", iothread" : ""})`],
        ["CPU", `${fd.get("sockets")} socket x ${fd.get("cores")} cores (${fd.get("cpu_type")})${Number(fd.get("cpu_limit") || 0) ? ` limit=${fd.get("cpu_limit")}` : ""}`],
        ["Memory", `${fd.get("memory_mb")} MiB${Number(fd.get("balloon_min_mb") || 0) ? ` (min ${fd.get("balloon_min_mb")} MiB)` : ""}${fd.get("numa") === "1" ? " · NUMA" : ""}`],
        ["Network", (() => {
          const nm = String(fd.get("net_mode") || "bridge");
          if (nm === "none") return "None (No NIC)";
          if (nm === "nat") return `NAT (User-mode) · ${fd.get("nic_model") || "virtio"} [${fd.get("mac_addr") || "auto MAC"}]`;
          return `${fd.get("nic_model") || "virtio"} on ${fd.get("bridge")}${fd.get("vlan") ? ` (VLAN ${fd.get("vlan")})` : ""}${Number(fd.get("net0_rate_mbps") || 0) ? ` · ${fd.get("net0_rate_mbps")} MB/s` : ""} [${fd.get("mac_addr") || "auto MAC"}]`;
        })()],
      ];
      $("#vm-confirm-summary").innerHTML = `<table class="kv-table"><tbody>${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td><strong>${esc(String(v))}</strong></td></tr>`).join("")}</tbody></table>`;
    }
  }
  $("#wiz-back-btn").addEventListener("click", () => setWizStep(state.wizStep - 1));
  $("#wiz-next-btn").addEventListener("click", () => setWizStep(state.wizStep + 1));
  $("#vm-wizard-tabs").addEventListener("click", (e) => {
    const b = e.target.closest("[data-wiz-step]");
    if (b) setWizStep(Number(b.dataset.wizStep));
  });

  $("#create-vm-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const finishBtn = $("#wiz-finish-btn");
    if (finishBtn?.disabled) return;
    const fd = new FormData(e.target);
    $("#vm-error").hidden = true;
    if (finishBtn) { finishBtn.disabled = true; finishBtn.textContent = "Creating..."; }
    const startAfter = fd.get("start_after") === "1";
    const ui = createStageUI("#vm-create-progress", finishBtn, startAfter);
    try {
      const localHost = state.telemetry?.hostname || "timelyve";
      const targetNode = String(fd.get("node") || localHost).trim();
      const isPeer = targetNode && targetNode !== localHost;
      const idRaw = String(fd.get("id") || "").trim();
      const vlanRaw = String(fd.get("vlan") || "").trim();
      const tags = String(fd.get("tags") || "").split(",").map((s) => s.trim()).filter(Boolean);
      const rpoolId = String(fd.get("resource_pool") || "").trim();
      const payload = {
        id: idRaw ? Number(idRaw) : null,
        name: String(fd.get("name") || "").trim(), sockets: Number(fd.get("sockets")), cores: Number(fd.get("cores")),
        cpu_type: String(fd.get("cpu_type")),
        cpu_limit: Number(fd.get("cpu_limit") || 0),
        cpu_units: Number(fd.get("cpu_units") || 1024),
        memory_mb: Number(fd.get("memory_mb")),
        balloon_min_mb: Number(fd.get("balloon_min_mb") || 0),
        numa: fd.get("numa") === "1",
        disk_gb: Number(fd.get("disk_gb")),
        storage: String(fd.get("storage") || "local"),
        disk_bus: String(fd.get("disk_bus")), machine: String(fd.get("machine")), bios: String(fd.get("bios")),
        bridge: String(fd.get("bridge") || "vmbr0"), net_mode: String(fd.get("net_mode") || "bridge"), vlan: vlanRaw ? Number(vlanRaw) : null,
        net0_rate_mbps: Number(fd.get("net0_rate_mbps") || 0),
        iso: fd.get("os_media") === "none" ? null : (String(fd.get("iso")) || null),
        onboot: fd.get("onboot") === "1",
        agent: fd.get("agent") === "1",
        tpm2: fd.get("tpm2") === "1",
        disk_cache: String(fd.get("disk_cache") || ""),
        iothread: fd.get("iothread") === "1",
        nic_model: String(fd.get("nic_model") || "virtio"),
        mac_addr: String(fd.get("mac_addr") || "").trim(),
        startup_order: Number(fd.get("startup_order") || 0),
        startup_delay: Number(fd.get("startup_delay") || 0),
        os_type: String(fd.get("os_type") || "linux"),
        secure_boot: fd.get("secure_boot") === "1",
        tags,
      };
      const job = await runCreateJob({ isPeer, targetNode, path: "/vms", payload, ui });
      const newId = job.result_id ?? job.data?.id;
      if (newId && startAfter) {
        await startAndWaitRunning({ isPeer, targetNode, startPath: `/vms/${newId}/start`, statusPath: `/vms/${newId}/status`, ui });
      } else ui.set("created");
      if (rpoolId && newId && !isPeer) {
        const rp = state.rpools.find((p) => p.id === rpoolId);
        if (rp) {
          const nextVms = Array.from(new Set([...(rp.vms || []), newId]));
          await api("/resource-pools", "POST", { id: rp.id, comment: rp.comment || "", vms: nextVms, cts: rp.cts || [] }).catch(() => {});
        }
      }
      $("#vm-modal").close();
      e.target.reset();
      state.scopeType = isPeer ? "peervm" : "vm";
      state.scopeId = isPeer ? `${targetNode}::${newId}` : newId;
      state.tab = "summary";
      flash(`${startAfter ? "VM running" : "Created VM"} ${newId}${isPeer ? ` on ${targetNode}` : ""}`);
      await refreshAll();
    } catch (err) {
      ui.fail(err.stage || ui.current);
      $("#vm-error").textContent = `${CREATE_STAGE_LABELS[err.stage || ui.current] || "Create"} failed: ${err.message}`;
      $("#vm-error").hidden = false;
      if (err.created) { await refreshAll().catch(() => {}); }
    }
    finally {
      if (finishBtn) { finishBtn.disabled = false; finishBtn.textContent = "Finish"; }
    }
  });

  $("#create-ct-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const finishBtn = $("#ctwiz-finish-btn");
    if (finishBtn?.disabled) return;
    const fd = new FormData(e.target);
    $("#ct-error").hidden = true;
    if (finishBtn) { finishBtn.disabled = true; finishBtn.textContent = "Creating..."; }
    const startAfter = fd.get("start_after") === "1";
    const ui = createStageUI("#ct-create-progress", finishBtn, startAfter);
    try {
      const localHost = state.telemetry?.hostname || "timelyve";
      const targetNode = String(fd.get("node") || localHost).trim();
      const isPeer = targetNode && targetNode !== localHost;
      const name = String(fd.get("name") || "").trim();
      const ctidRaw = String(fd.get("ctid") || "").trim();
      const tags = String(fd.get("tags") || "").split(",").map((s) => s.trim()).filter(Boolean);
      const rpoolId = String(fd.get("resource_pool") || "").trim();
      const tplRaw = String(fd.get("template") || "debian|trixie");
      const isLocalTpl = tplRaw.startsWith("local:");
      const [dist, release] = isLocalTpl ? ["debian", "local"] : tplRaw.split("|");
      const vlanRaw = String(fd.get("vlan") || "").trim();
      const rateRaw = String(fd.get("rate_mbps") || "").trim();
      const isStatic4 = fd.get("ct_ip4_mode") === "static";
      const payload = {
        ctid: ctidRaw ? Number(ctidRaw) : null,
        name,
        dist: dist || "debian",
        release: release || "trixie",
        local_template: isLocalTpl ? tplRaw.slice(6) : null,
        tpl_storage: String(fd.get("tpl_storage") || "local"),
        storage: String(fd.get("disk_storage") || fd.get("storage") || "local"),
        disk_gb: Number(fd.get("disk_gb") || 8),
        cores: Number(fd.get("cores") || 1),
        cpu_limit: Number(fd.get("cpu_limit") || 0) || null,
        cpu_units: Number(fd.get("cpu_units") || 1024),
        memory_mb: Number(fd.get("memory_mb") || 512),
        swap_mb: Number(fd.get("swap_mb") || 512),
        net_mode: String(fd.get("net_mode") || "bridge"),
        bridge: String(fd.get("bridge") || "vmbr0"),
        ip_cidr: isStatic4 ? (String(fd.get("ip_cidr") || "").trim() || null) : null,
        gateway: isStatic4 ? (String(fd.get("gateway") || "").trim() || null) : null,
        ipv6_cidr: String(fd.get("ipv6_cidr") || "").trim() || null,
        ipv6_gateway: String(fd.get("ipv6_gateway") || "").trim() || null,
        vlan: vlanRaw ? Number(vlanRaw) : null,
        mac_addr: String(fd.get("mac_addr") || "").trim() || null,
        rate_mbps: rateRaw ? Number(rateRaw) : null,
        dns: String(fd.get("dns") || "") || null,
        searchdomain: String(fd.get("searchdomain") || "").trim() || null,
        password: String(fd.get("password") || "") || null,
        onboot: fd.get("onboot") === "1",
        unprivileged: fd.get("unprivileged") === "1",
        nesting: fd.get("nesting") === "1",
        startup_order: Number(fd.get("startup_order") || 0),
        ssh_key: String(fd.get("ssh_key") || "").trim() || null,
        tags,
      };
      await runCreateJob({ isPeer, targetNode, path: "/containers", payload, ui });
      if (startAfter) {
        await startAndWaitRunning({ isPeer, targetNode, startPath: `/containers/${encodeURIComponent(name)}/start`, statusPath: `/containers/${encodeURIComponent(name)}/status`, ui });
      } else ui.set("created");
      if (rpoolId && !isPeer) {
        const rp = state.rpools.find((p) => p.id === rpoolId);
        if (rp) {
          const nextCts = Array.from(new Set([...(rp.cts || []), name]));
          await api("/resource-pools", "POST", { id: rp.id, comment: rp.comment || "", vms: rp.vms || [], cts: nextCts }).catch(() => {});
        }
      }
      $("#ct-modal").close();
      e.target.reset();
      state.scopeType = isPeer ? "peerct" : "ct";
      state.scopeId = isPeer ? `${targetNode}::${name}` : name;
      state.tab = "summary";
      flash(`${startAfter ? "CT running" : "Created CT"} ${name}${isPeer ? ` on ${targetNode}` : ""}`);
      await refreshAll();
    } catch (err) {
      ui.fail(err.stage || ui.current);
      $("#ct-error").textContent = `${CREATE_STAGE_LABELS[err.stage || ui.current] || "Create"} failed: ${err.message}`;
      $("#ct-error").hidden = false;
      if (err.created) { await refreshAll().catch(() => {}); }
    }
    finally {
      if (finishBtn) { finishBtn.disabled = false; finishBtn.textContent = "Finish"; }
    }
  });

  return { openCreateVmModal, openCreateCtModal, renderTplCatalog, loadVmWizardNodeResources, loadCtWizardNodeResources, renderCtTemplateSelect, closeTree };
}
