import { ICONS, esc, state } from "./core.js?v=20261226b";

const GAUGE_ICONS = {
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9.5 2.5V6M14.5 2.5V6M9.5 18v3.5M14.5 18v3.5M2.5 9.5H6M2.5 14.5H6M18 9.5h3.5M18 14.5h3.5"/>',
  memory: '<rect x="2.5" y="7" width="19" height="10" rx="2"/><path d="M7 11v2M12 11v2M17 11v2M6 17v2.5M18 17v2.5"/>',
  disk: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  guests: '<rect x="3" y="4" width="18" height="6.5" rx="2"/><rect x="3" y="13.5" width="18" height="6.5" rx="2"/><path d="M7 7.250h.01M7 16.750h.01"/>',
};

/* One fact per card: label and icon, the figure, one line about it. */
export function renderFigureCard(title, icon, value, sub, bar = "") {
  return `<div class="gauge-card">
    <div class="gauge-head"><span class="gauge-title">${esc(title)}</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icon}</svg></div>
    <span class="gauge-val${String(value).length > 9 ? " is-long" : ""}">${esc(value)}</span>
    <span class="gauge-sub">${esc(sub)}</span>
    ${bar}
  </div>`;
}

export function renderRingGauge(title, pctVal, sub, strokeColor) {
  const p = Math.max(0, Math.min(100, Number(pctVal) || 0));
  const icon = /cpu/i.test(title) ? GAUGE_ICONS.cpu : /mem|ram/i.test(title) ? GAUGE_ICONS.memory : GAUGE_ICONS.disk;
  return renderFigureCard(title, icon, `${p}%`, sub, `<div class="gauge-bar"><i style="width:${p}%;background:${strokeColor}"></i></div>`);
}

export function renderGuestsCard(value, sub) {
  return renderFigureCard("Guests Running", GAUGE_ICONS.guests, value, sub);
}

export function renderPowerCard(tel, nodeKey) {
  const key = String(nodeKey || "local");
  const prev = state.lastPower[key] || {};
  const hasW = tel?.power_watts != null;
  const hasKwh = tel?.energy_kwh != null;
  const watts = hasW ? Number(tel.power_watts) : (prev.watts ?? null);
  const kwh = hasKwh ? Number(tel.energy_kwh) : (prev.kwh ?? null);
  const source = tel?.power_source || prev.source || null;
  if (hasW || hasKwh || tel?.power_source) {
    state.lastPower[key] = { watts, kwh, source };
  }
  const valText = watts != null ? `${watts.toFixed(1)} W` : (source ? "Measuring..." : "N/A");
  const subText = kwh != null
    ? `${kwh.toFixed(2)} kWh lifetime`
    : (watts != null ? "Realtime draw" : (source ? "Sampling delta" : "No power sensor"));
  return renderFigureCard("Power Usage", ICONS.power, valText, subText);
}

export function renderSvgChart(title, values, fixedMax, strokeColor, unit) {
  const w = 280;
  const h = 76;
  values = (values || []).map((v) => (Number.isFinite(Number(v)) ? Number(v) : 0));
  const latest = values.length ? values[values.length - 1] : 0;
  const peak = values.length ? Math.max(0, ...values) : 0;
  // Proxmox-style dynamic Y-axis auto-scale so low 1-5% waves remain clearly visible
  const scaledPeak = Math.max(5, Math.ceil(peak * 1.35));
  const maxVal = fixedMax ? Math.min(fixedMax, scaledPeak) : Math.max(10, scaledPeak);
  const pts = values.length > 1
    ? values
        .map((v, idx) => {
          const x = (idx / (values.length - 1)) * w;
          const y = h - Math.min(1, Math.max(0, v / maxVal)) * (h - 10) - 5;
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ")
    : `0,${h - 5} ${w},${h - 5}`;

  const encodedVals = esc(JSON.stringify(values));
  return `
    <div class="metric-block">
      <div class="metric-label"><span>${esc(title)} <span class="muted" style="font-size:0.72rem;">(max ${maxVal}${unit})</span></span><strong>${latest}${unit}</strong></div>
      <svg class="perf-svg" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" style="display:block;" data-chart-title="${esc(title)}" data-chart-unit="${esc(unit)}" data-chart-max="${maxVal}" data-chart-vals="${encodedVals}">
        <line x1="0" y1="${(h * 0.25).toFixed(0)}" x2="${w}" y2="${(h * 0.25).toFixed(0)}" stroke="var(--border)" stroke-dasharray="2,3" stroke-width="1" />
        <line x1="0" y1="${(h * 0.5).toFixed(0)}" x2="${w}" y2="${(h * 0.5).toFixed(0)}" stroke="var(--border)" stroke-dasharray="2,3" stroke-width="1" />
        <line x1="0" y1="${(h * 0.75).toFixed(0)}" x2="${w}" y2="${(h * 0.75).toFixed(0)}" stroke="var(--border)" stroke-dasharray="2,3" stroke-width="1" />
        <polyline fill="none" stroke="${strokeColor}" stroke-width="2" points="${pts}" />
        <line class="chart-cross" y1="0" y2="${h}" stroke="var(--accent)" stroke-dasharray="2,2" stroke-width="1" hidden />
        <circle class="chart-dot" r="3" fill="${strokeColor}" hidden />
      </svg>
    </div>`;
}

