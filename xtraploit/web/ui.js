export const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const paths = {
  Overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  Projects: "M2 6V4h8l2 3h10v13H2z",
  Assets: "M3 4h18v12H3zM12 16v4m-5 0h10",
  Reconnaissance: "M12 3a9 9 0 1 0 9 9M12 8a4 4 0 1 0 4 4M12 12l9-9",
  Intelligence: "M12 3l10 17H2zM12 9v4m0 3v.5",
  Modules: "M12 2L2 7l10 5 10-5zM2 12l10 5 10-5M2 17l10 5 10-5",
  Posture: "M12 2l9 4v6q-1 7-9 10-8-3-9-10V6zM8 12l3 3 5-6",
  Components: "M12 3l9 5v8l-9 5-9-5V8zM3 8l9 5 9-5M12 13v8",
  Traffic: "M3 7h18M15 3l4 4-4 4M3 17h18M9 13l-4 4 4 4",
  Triage: "M4 4h16v16H4zM8 9h8M8 13h8M8 17h4",
  Lab: "M9 3h6m-5 0v7L3 21h18l-7-11V3M7 15h10",
  Studio: "M4 4h16v16H4zM10 8l6 4-6 4z",
  Detection: "M12 2l9 4v6q-1 7-9 10-8-3-9-10V6zM8 12l3 3 5-6",
  Campaigns: "M4 22V3q5-2 8 0t8 0v11q-4 2-8 0t-8 0",
  Jobs: "M2 12h5l3-8 4 16 3-8h5",
  Reports: "M5 2h9l5 5v15H5zM9 12h6M9 16h6M14 2v6h5",
  Activity: "M9 6h12M9 12h12M9 18h12M3 6h1m-1 6h1m-1 6h1",
  Plugins: "M8 2v5m8-5v5M5 7h14v4a7 7 0 0 1-14 0zM12 18v4",
  Settings:
    "M4 6h6m4 0h6M4 12h10m4 0h2M4 18h2m4 0h10M10 4h4v4h-4zM14 10h4v4h-4zM6 16h4v4H6z",
  find: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
  bell: "M4 17h16l-2-4V9a6 6 0 1 0-12 0v4zM10 21h4",
  help: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M9 9a3 3 0 1 1 4 3l-1 1v1m0 3v.1",
  plus: "M12 5v14M5 12h14",
};
export const icon = (k) =>
  `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[k]}"/></svg>`;
export const btn = (label, act, cls = "", attr = "") =>
  `<button type="button" data-act="${esc(act)}" class="${cls}" ${attr}>${label}</button>`;
export const pill = (v) =>
  `<span class="pill ${esc(v.toLowerCase())}">${esc(v)}</span>`;
export const title = (s, action = "") =>
  `<div class="row"><h2 class="grow">${esc(s)}</h2>${action}</div>`;
export const card = (s, body, action = "") =>
  `<section class="card">${title(s, action)}${body}</section>`;
export const list = (rows, render, empty = "No records yet.") =>
  rows.length
    ? rows
        .map((r, i) => '<div class="list">' + render(r, i) + "</div>")
        .join("")
    : "<p>" + esc(empty) + "</p>";
export const field = (s, name, value = "", kind = "text") =>
  `<label>${esc(s)}<input required type="${kind}" name="${name}" value="${esc(value)}"></label>`;
export const area = (s, name, value) =>
  `<label>${esc(s)}<textarea required name="${name}">${esc(value)}</textarea></label>`;
export const select = (s, name, options) =>
  `<label>${esc(s)}<select required name="${name}">${options.map((o) => "<option>" + esc(o) + "</option>").join("")}</select></label>`;
export const pre = (v) => "<pre>" + esc(JSON.stringify(v, null, 2)) + "</pre>";
export function severity(rows) {
  const counts = ["Critical", "High", "Medium", "Low", "None"].map((s, i) => [
    s,
    rows.filter((f) => f.severity === s).length,
    ["#fa657f", "#ff9859", "#f5ca58", "#538dff", "#798698"][i],
  ]);
  let offset = 0;
  return (
    '<div class="row"><svg width="154" height="154" viewBox="0 0 120 120"><circle cx="60" cy="60" r="48" fill="none" stroke="#253247" stroke-width="11"/>' +
    counts
      .map(([s, n, color]) => {
        const pct = (n * 100) / (rows.length || 1),
          start = offset;
        offset += pct;
        return `<circle cx="60" cy="60" r="48" pathLength="100" fill="none" stroke="${color}" stroke-width="11" stroke-dasharray="${Math.max(0, pct - 0.6)} 100" stroke-dashoffset="-${start}" transform="rotate(-90 60 60)"/>`;
      })
      .join("") +
    `<text x="60" y="62" font-size="26" text-anchor="middle" fill="white">${rows.length}</text><text x="60" y="77" font-size="10" text-anchor="middle" fill="#aabcd2">Open</text></svg><div class="grow">` +
    counts
      .map(
        ([s, n, c]) =>
          `<div class="row"><svg width="9" height="9"><circle cx="4" cy="4" r="4" fill="${c}"/></svg><p class="grow">${s}</p>${n}</div>`,
      )
      .join("") +
    "</div></div>"
  );
}
export function trend(jobs) {
  const days = Array.from({ length: 7 }, (_, i) =>
    new Date(Date.now() - (6 - i) * 86400000).toISOString().slice(0, 10),
  );
  const a = days.map((d) => jobs.filter((j) => j.at.startsWith(d)).length);
  const max = Math.max(4, Math.ceil(Math.max(...a) / 4) * 4);
  return (
    '<svg class="chart" viewBox="0 0 500 170" fill="#9aacbf" font-size="11">' +
    [0, 1, 2, 3, 4]
      .map(
        (i) =>
          `<path stroke="#283346" d="M31 ${140 - 31 * i}h460"/><text x="0" y="${144 - 31 * i}">${(max * i) / 4}</text>`,
      )
      .join("") +
    days
      .map((d, i) => {
        const x = 60 + 67 * i,
          h = (a[i] * 124) / max;
        return `<rect x="${x - 17}" y="${140 - h}" width="34" height="${h}" fill="#548fff" rx="4"><title>${a[i]} jobs</title></rect><text x="${x}" y="160" text-anchor="middle">${d.slice(5)}</text>`;
      })
      .join("") +
    "</svg>"
  );
}
