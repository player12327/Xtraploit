import {
  esc,
  btn,
  pill,
  card,
  title,
  list,
  icon,
  field,
  select,
  pre,
  severity,
  trend,
} from "./ui.js";
const $ = (s) => document.querySelector(s),
  dialog = $("dialog");
let token = "",
  pid = 0,
  page = "Overview",
  p,
  user,
  projects,
  modules = [],
  postures = [],
  inventories = [],
  trafficRows = [],
  triageData = null,
  submit,
  timer,
  expiry;
const path = () => "/api/projects/" + pid;
async function api(url, data, method = data ? "POST" : "GET") {
  const result = await fetch(url, {
    method,
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (result.status === 401) login();
  const value = await result.json();
  if (!result.ok) throw Error(value.detail || "Request failed");
  return value;
}
function toast(s) {
  const el = $("#toast");
  el.textContent = s;
  clearTimeout(timer);
  timer = setTimeout(() => (el.textContent = ""), 4000);
}
function fail(e) {
  const error = $("dialog[open] .error") || $("main .error");
  if (error) error.textContent = e.message;
  else toast(e.message);
}
function modal(name, body, fn, button = "Save") {
  submit = fn;
  dialog.innerHTML =
    title(name, btn("✕", "close", "clear", 'aria-label="Close"')) +
    "<form>" +
    body +
    '<p class="error" role="alert"></p>' +
    (fn ? '<button class="primary">' + esc(button) + "</button>" : "") +
    "</form>";
  dialog.showModal();
}
function login() {
  token = "";
  pid = 0;
  p = null;
  modules = [];
  postures = [];
  inventories = [];
  trafficRows = [];
  triageData = null;
  projects = [];
  user = null;
  submit = null;
  page = "Overview";
  clearTimeout(expiry);
  sequence++;
  dialog.close();
  dialog.innerHTML = "";
  $("nav").innerHTML = $("header").innerHTML = "";
  document.body.className = "locked";
  $("main").innerHTML =
    '<form class="login">' +
    $(".brand").outerHTML +
    "<h1>Research workspace</h1><p>Connect with your local API key. It stays in memory for up to 30 minutes.</p>" +
    field("Access key", "token", "", "password") +
    '<p class="error" role="alert"></p><button class="primary">Open workspace</button></form>';
}
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const values = Object.fromEntries(new FormData(e.target));
  const button = e.submitter;
  if (button) button.disabled = true;
  try {
    if (e.target.classList.contains("login")) {
      token = values.token.trim();
      await refresh();
      expiry = setTimeout(login, 1800000);
    } else if (submit) {
      await submit(values);
      dialog.close();
      await refresh();
    }
  } catch (e) {
    fail(e);
  } finally {
    if (button) button.disabled = false;
  }
});
const activity = (rows) =>
  list(
    rows,
    (r) =>
      `<span class="dot"></span><div class="grow">${esc(r.event)}<p>${esc(r.actor)}</p></div><time>${r.at.slice(0, 16).replace("T", " ")}</time>`,
  );
const findings = (rows) =>
  list(
    rows,
    (f) =>
      `${pill(f.severity)}<div class="grow">${esc(f.title)}<p>${esc(f.target)}</p></div>${pill(f.status)}${btn("Details", "finding:" + f.id, "clear")}`,
    "No findings recorded.",
  );
const pending = () =>
  p.jobs.filter((j) => ["queued", "running"].includes(j.status));
const write = () => (user.project_roles?.[String(pid)] || user.role) !== "viewer",
  admin = () => user.role === "admin";
const metric = (k, label, v, note) =>
  `<section class="card stat"><div class="row">${icon(k)}${label}</div><b class="metric">${v}</b><p>${esc(note)}</p></section>`;
function overview() {
  const open = p.findings.filter((f) => f.status === "open"),
    done = p.jobs.filter((j) => j.status === "completed");
  const covered = p.rules.filter((r) => r.hit && !r.false_positive).length;
  const progress = new Set(done.map((j) => j.evidence.target)).size;
  return (
    '<div class="stats">' +
    metric(
      "Assets",
      "Registered assets",
      p.assets.length,
      p.scope.length + " approved identifiers",
    ) +
    metric(
      "Intelligence",
      "Open findings",
      open.length,
      open.filter((f) => ["High", "Critical"].includes(f.severity)).length +
        " high or critical",
    ) +
    metric(
      "Detection",
      "Detection coverage",
      p.rules.length ? Math.round((covered * 100) / p.rules.length) + "%" : "—",
      covered + " of " + p.rules.length + " rules passed",
    ) +
    metric(
      "Jobs",
      "Active jobs",
      pending().length,
      done.length + " completed",
    ) +
    "</div>" +
    '<div class="split">' +
    card("Assessment activity", trend(p.jobs), "<p>7 days · UTC</p>") +
    card("Finding severity", severity(open)) +
    '</div><div class="split">' +
    card(
      "Recent findings",
      findings(p.findings.slice(-5).reverse()),
      btn("View all →", "go:Intelligence", "clear"),
    ) +
    card(
      "Project progress",
      `<p>${progress} of ${p.scope.length} identifiers assessed</p><progress max="${p.scope.length}" value="${progress}"></progress><div class="list">${icon("Modules")}${modules.length} modules · ${p.plugins.length} plugins</div>` +
        activity(p.history.slice(0, 3)),
      btn("Events", "go:Activity", "clear"),
    ) +
    "</div>"
  );
}
function moduleCards(term = "") {
  return (
    modules
      .filter((m) =>
        JSON.stringify(m).toLowerCase().includes(term.toLowerCase()),
      )
      .map((m) =>
        card(
          m.name,
          "<p>" +
            esc(m.description) +
            "</p><br>" +
            pill(m.category) +
            " " +
            pill(m.version) +
            "<br><br>" +
            btn("Inspect", "inspect:" + m.id) +
            (write() && p.assets.length
              ? " " + btn("Run check", "run:" + m.id, "primary")
              : ""),
        ),
      )
      .join("") || "<p>No matching modules.</p>"
  );
}
const runForm = (id) =>
  modal(
    "Queue assessment",
    select(
      "Registered evidence",
      "target",
      p.assets.map((a) => a.target),
    ) + select("Module", "module", id ? [id] : modules.map((m) => m.id)),
    async (v) => {
      await api(path() + "/jobs", v);
      page = "Jobs";
    },
    "Queue job",
  );
const pages = {
  Overview: [
    "Overview",
    "Evidence, risk and validation across the selected project.",
    overview,
    () =>
      write() && p.assets.length
        ? btn(icon("plus") + " Run assessment", "run", "primary")
        : btn("View projects", "go:Projects"),
  ],
  Projects: [
    "Projects",
    "Each project has a fixed allowlist.",
    () =>
      card(
        "Accessible projects",
        list(
          projects,
          (r) =>
            '<div class="grow">' +
            esc(r.name) +
            "</div>" +
            btn("Open", "project:" + r.id),
        ),
      ) + (p ? card("Approved scope", pre(p.scope)) : ""),
    () => (admin() ? btn("+ New project", "new", "primary") : ""),
  ],
  Intelligence: [
    "Vulnerability intelligence",
    "Review advisory associations and evidence findings.",
    () => card("All findings", findings([...p.findings].reverse())),
  ],
  Modules: [
    "Module browser",
    "Search by identifier, category, description or author.",
    () =>
      '<label>Search modules<input id="filter" type="search"></label><div class="grid" id="cards">' +
      moduleCards() +
      "</div>",
  ],
  Campaigns: [
    "Campaigns",
    "Run selected checks for one asset as a single batch.",
    () =>
      card(
        "Campaign history",
        list(
          [...p.campaigns].reverse(),
          (r) => esc(r.name) + " · Job IDs " + r.jobs.join(", "),
        ),
      ),
    () =>
      write() && p.assets.length
        ? btn("New campaign", "campaign", "primary")
        : "",
  ],
  Jobs: [
    "Jobs and task queue",
    "Review captured inputs, check versions and decisions.",
    () =>
      card(
        "Job history",
        list(
          [...p.jobs].reverse(),
          (j) =>
            `#${j.id} <div class="grow">${esc(j.rule.name)}<p>${esc(j.evidence.target)} · v${j.rule.version}</p></div>${pill(j.result || j.status)}${btn("Evidence", "job:" + j.id)}${write() && pending().includes(j) ? btn("Cancel", "cancel:" + j.id) : ""}`,
        ),
      ),
    () => (write() && pending().length ? btn("Cancel all", "cancel:0") : ""),
  ],
  Activity: [
    "Activity logs",
    "Most recent 100 project events in UTC.",
    () => card("Event history", activity(p.history)),
  ],
  Plugins: [
    "Plugin manager",
    "Only data-only, project-scoped manifests are accepted.",
    () =>
      card(
        "Installed plugins",
        list(
          p.plugins,
          (r) =>
            '<div class="grow">' +
            esc(r.name) +
            " · " +
            r.version +
            "</div>" +
            btn("Inspect", "inspect:" + r.id) +
            (admin() ? btn("Remove", "remove:" + r.id) : ""),
        ),
      ),
    () => (admin() ? btn("Install or upgrade", "install", "primary") : ""),
  ],
  Settings: [
    "Settings",
    "Access is configured by the local service operator.",
    () => card("Current principal", pre(user) + btn("Sign out", "logout")),
  ],
};
const groups = {
  Workspace: ["Overview", "Projects"],
  Research: ["Assets", "Reconnaissance", "Intelligence", "Modules", "Posture", "Components", "Traffic", "Triage"],
  Validation: ["Lab", "Studio", "Detection"],
  Operations: ["Campaigns", "Jobs", "Reports", "Activity"],
  System: ["Plugins", "Settings"],
};
const actions = {
  new: () =>
    modal(
      "New project",
      field("Project name", "name") +
        field("Approved identifiers · comma separated", "scope"),
      async (v) => {
        const r = await api("/api/projects", {
          name: v.name,
          scope: v.scope.split(",").map((x) => x.trim()),
        });
        pid = r.id;
        page = "Overview";
      },
      "Create project",
    ),
  inspect: (id) => modal(id, pre(modules.find((m) => m.id === id))),
  run: runForm,
  job: (id) => modal("Job evidence", pre(p.jobs.find((j) => j.id == id))),
  finding: (id) => modal("Finding", pre(p.findings.find((f) => f.id == id))),
  install: () =>
    modal(
      "Install manifest",
      '<label>Plugin JSON<textarea name="manifest" required></textarea></label>',
      (v) => api(path() + "/plugins", JSON.parse(v.manifest)),
      "Validate and install",
    ),
  remove: (id) =>
    modal(
      "Remove " + id,
      "<p>Recorded results will remain available.</p><br>",
      () => api(path() + "/plugins/" + id, null, "DELETE"),
      "Remove",
    ),
  campaign: () =>
    modal(
      "New campaign",
      field("Campaign name", "name") +
        select(
          "Asset",
          "target",
          p.assets.map((a) => a.target),
        ) +
        "<p>Select up to 20 checks.</p>" +
        modules
          .map(
            (m, i) =>
              "<label class=choice><input type=checkbox name=module" +
              i +
              (i < 20 ? " checked" : "") +
              ">" +
              esc(m.name) +
              "</label>",
          )
          .join(""),
      (v) =>
        api(path() + "/campaigns", {
          name: v.name,
          checks: modules
            .filter((m, i) => v["module" + i])
            .map((m) => ({ module: m.id, target: v.target })),
        }),
      "Run campaign",
    ),
  cancel: (id) => api(path() + "/cancel/" + id, {}),
  logout: login,
  menu: () => $("aside").classList.toggle("show"),
  help: () =>
    modal(
      pages[page][0],
      "<p>" +
        esc(pages[page][1]) +
        "</p><br><p>Create a project, register approved evidence and queue a module. No asset traffic is generated. Use Ctrl / ⌘ K to change pages.</p>",
    ),
  notices: () =>
    modal(
      "Notifications",
      p ? activity(p.history.slice(0, 10)) : "No project selected.",
    ),
  search: () =>
    modal(
      "Command palette",
      '<label>Find a page<input id="command" type="search" autofocus></label><div class="palette">' +
        available()
          .map((k) => btn(icon(k) + pages[k][0], "go:" + k, "clear"))
          .join("") +
        "</div>",
    ),
};
function available() {
  return Object.keys(pages).filter(
    (k) => p || ["Settings", "Projects"].includes(k),
  );
}
function render() {
  document.body.className = "";
  $("nav").innerHTML = Object.entries(groups)
    .map(([group, keys]) => {
      const ks = keys.filter((k) => available().includes(k));
      return ks.length
        ? "<strong>" +
            group +
            "</strong>" +
            ks
              .map((k) =>
                btn(icon(k) + k, "go:" + k, k === page ? "active" : ""),
              )
              .join("")
        : "";
    })
    .join("");
  $("header").innerHTML =
    btn(icon("Activity"), "menu", "clear", 'id="menu" aria-label="Menu"') +
    '<small>Project</small><select id="pid" aria-label="Project">' +
    projects
      .map(
        (o) =>
          `<option value="${o.id}" ${o.id == pid ? "selected" : ""}>${esc(o.name)}</option>`,
      )
      .join("") +
    "</select>" +
    btn(
      icon("find") + "<span>Search workspace</span><kbd>Ctrl K</kbd>",
      "search",
      "search",
      'aria-label="Command palette"',
    ) +
    btn(icon("help"), "help", "clear", 'aria-label="Help"') +
    btn(icon("bell"), "notices", "clear", 'aria-label="Notifications"') +
    btn(
      esc(user.actor[0].toUpperCase()),
      "go:Settings",
      "avatar",
      'aria-label="Account"',
    );
  const [name, hint, body, cta] = pages[page];
  $("main").innerHTML =
    '<div class="head"><div><h1>' +
    name +
    "</h1><p>" +
    hint +
    "</p></div>" +
    (cta?.() || "") +
    "</div>" +
    body();
}
let sequence = 0;
async function refresh() {
  const n = ++sequence,
    auth = token;
  const data = await api("/api/projects");
  if (n !== sequence || token !== auth) return;
  user = data.user;
  projects = data.projects;
  if (!projects.find((x) => x.id == pid)) pid = projects[0]?.id || 0;
  if (pid) {
    const [state, registry, postureRows, inventoryRows, traffic, triage] = await Promise.all([
      api(path()),
      api(path() + "/modules"),
      page === "Posture" ? api(path() + "/posture") : Promise.resolve([]),
      page === "Components" ? api(path() + "/sboms") : Promise.resolve([]),
      page === "Traffic" ? api(path() + "/traffic") : Promise.resolve([]),
      page === "Triage" ? api(path() + "/triage") : Promise.resolve(null),
    ]);
    if (n !== sequence || token !== auth) return;
    p = state;
    modules = registry.modules;
    postures = postureRows;
    inventories = inventoryRows;
    trafficRows = traffic;
    triageData = triage;
  } else {
    p = null;
    postures = [];
    inventories = [];
    trafficRows = [];
    triageData = null;
    if (page !== "Settings") page = "Projects";
  }
  render();
}
async function dispatch(action) {
  const [k, id] = action.split(":");
  if (k === "close") {
    dialog.close();
    return;
  }
  if (k !== "menu") $("aside").classList.remove("show");
  if (k === "go" || k === "project") {
    dialog.close();
    page = k === "go" ? id : "Overview";
    if (k === "project") pid = Number(id);
    await refresh();
    scrollTo(0, 0);
  } else {
    await actions[k](id);
    if (token && !dialog.open && k !== "menu") await refresh();
  }
}
document.addEventListener("click", (e) => {
  const action = e.target.closest("[data-act]")?.dataset.act;
  if (action) dispatch(action).catch(fail);
  else if (!e.target.closest("aside")) $("aside").classList.remove("show");
});
document.addEventListener("change", (e) => {
  if (e.target.id === "pid") dispatch("project:" + e.target.value).catch(fail);
});
document.addEventListener("input", (e) => {
  if (e.target.id === "filter")
    $("#cards").innerHTML = moduleCards(e.target.value);
  if (e.target.id === "command")
    document
      .querySelectorAll(".palette button")
      .forEach(
        (b) =>
          (b.hidden = !b.textContent
            .toLowerCase()
            .includes(e.target.value.toLowerCase())),
      );
});
document.addEventListener("keydown", (e) => {
  if (
    (e.ctrlKey || e.metaKey) &&
    e.key.toLowerCase() === "k" &&
    user &&
    !dialog.open
  ) {
    e.preventDefault();
    actions.search();
  }
  if (e.target.id === "command" && e.key === "Enter") {
    e.preventDefault();
    $(".palette button:not([hidden])")?.click();
  }
  if (e.key === "Escape") $("aside").classList.remove("show");
});
setInterval(() => {
  if (
    token &&
    p &&
    pending().length &&
    !dialog.open &&
    ["Overview", "Jobs", "Campaigns"].includes(page)
  )
    refresh().catch(fail);
}, 1800);
login();
import { area } from "./ui.js";
const exampleAsset = () => ({
  target: p.scope[0],
  source: "Synthetic fixture",
  dns: ["192.0.2.4"],
  services: ["HTTPS"],
  technology: ["Demo"],
  headers: { "content-type": "text/html" },
  tls_days: 12,
});
const jsonForm = (name, url, sample) =>
  modal(
    name,
    area(
      "JSON document · replace example values",
      "data",
      JSON.stringify(sample, null, 2),
    ),
    (v) => api(path() + url, JSON.parse(v.data)),
    "Import",
  );
pages.Assets = [
  "Assets",
  "Import sanitized evidence. Reimporting an identifier replaces its current capture.",
  () =>
    card(
      "Inventory",
      list(
        p.assets,
        (a) =>
          '<div class="grow">' +
          esc(a.target) +
          "<p>" +
          esc(a.source) +
          "</p></div>" +
          pill(a.services.length + " services") +
          btn("Inspect", "asset:" + a.target) +
          (write() ? btn("Assess", "assess:" + a.target) : ""),
      ),
    ) + card("Approved identifiers", pre(p.scope)),
  () => (write() ? btn("+ Import evidence", "assetform", "primary") : ""),
];
actions.assetform = () => jsonForm("Register asset", "/assets", exampleAsset());
actions.asset = (id) =>
  modal("Capture", pre(p.assets.find((a) => a.target === id)));
actions.assess = (id) =>
  modal(
    "Assess " + id,
    select(
      "Module",
      "module",
      modules.map((m) => m.id),
    ),
    async (v) => {
      await api(path() + "/jobs", { ...v, target: id });
      page = "Jobs";
    },
    "Queue check",
  );
pages.Reconnaissance = [
  "Reconnaissance",
  "Offline service map and technology inventory from registered evidence.",
  () =>
    '<div class="grid">' +
    p.assets
      .map((a) =>
        card(
          a.target,
          "<p>" +
            esc(a.dns.join(" · ") || "No DNS records") +
            "</p><br>" +
            a.services.map((s) => pill(s)).join(" ") +
            "<br><br>" +
            esc(a.technology.join(" · ")) +
            "<p>TLS days remaining · " +
            (a.tls_days ?? "unknown") +
            "</p>",
          btn("Details", "asset:" + a.target),
        ),
      )
      .join("") +
    "</div>" +
    (!p.assets.length ? btn("Register evidence", "go:Assets") : ""),
];
pages.Intelligence[3] = () =>
  write() && p.assets.length
    ? '<div class="row">' +
      btn("Import NVD", "nvd") +
      btn("Add advisory", "advisory", "primary") +
      "</div>"
    : "";
actions.advisory = () =>
  jsonForm("Associate an advisory", "/advisories", {
    target: p.assets[0].target,
    cve: "",
    cvss: null,
    epss: null,
    cwe: null,
    exploit_listed: null,
    source: "",
    remediation: "",
  });
actions.nvd = () =>
  jsonForm("Import one NVD record", "/nvd", {
    target: p.assets[0].target,
    cve: {},
    epss: null,
    remediation: "",
  });
actions.finding = (id) => {
  const f = p.findings.find((f) => f.id == id),
    status = f.status === "open" ? "resolved" : "open";
  modal(
    f.title,
    pre(f) + (f.job ? pre(p.jobs.find((j) => j.id === f.job)) : ""),
    write() ? () => api(path() + "/findings/" + id, { status }) : null,
    "Mark " + status,
  );
};
pages.Overview[3] = () =>
  p.assets.length && write()
    ? btn(icon("plus") + " Run assessment", "run", "primary")
    : btn("View assets", "go:Assets");

pages.Lab = [
  "Security validation lab",
  "The simulation gate only applies to app.test. Docker runs separately on the CLI.",
  () =>
    card(
      "Simulation gate",
      p.scope.includes("app.test")
        ? "<p>Open the gate to generate inert events or collect the isolated fixture.</p><br>" +
            pill(p.lab ? "Enabled" : "Disabled") +
            (write()
              ? " " + btn(p.lab ? "Stop lab" : "Start lab", "gate", "primary")
              : "")
        : "<p>Create a project explicitly allowing app.test to use the lab.</p>",
    ) +
    card(
      "Isolated fixture",
      "<p>From a trusted local terminal, run this command with the gate open. It replaces the current app.test capture. Reload the project after import.</p><pre>xtraploit --project " +
        pid +
        " lab capture</pre>" +
        btn("Refresh project", "go:Lab"),
    ),
];
actions.gate = () => api(path() + "/lab", { enabled: !p.lab });
pages.Studio = [
  "Payload simulation studio",
  "Synthetic event templates only. Platform and architecture are metadata labels.",
  () =>
    card(
      "Execution telemetry",
      list(
        [...p.simulations].reverse(),
        (s) =>
          '<div class="grow">#' +
          s.id +
          " · " +
          s.sample.event +
          "<p>" +
          s.sample.platform +
          " / " +
          s.sample.arch +
          " · " +
          s.at +
          "</p></div>" +
          btn("Sample", "sample:" + s.id),
      ),
    ) +
    card(
      "Compatible labels",
      "<p>Linux, Windows and macOS · x86_64 or arm64. Both templates produce JSON locally. Callback events have no destination.</p>",
    ),
  () =>
    !p.lab
      ? btn("Open lab", "go:Lab")
      : write()
        ? btn("Generate sample", "simulate", "primary")
        : "",
];
actions.simulate = () =>
  modal(
    "Synthetic sample",
    select("Platform", "platform", ["linux", "windows", "macos"]) +
      select("Architecture", "arch", ["x86_64", "arm64"]) +
      select("Template", "event", ["process_start", "callback_simulated"]),
    (v) => api(path() + "/simulations", v),
    "Generate",
  );
actions.sample = (id) =>
  modal("Sample JSON", pre(p.simulations.find((s) => s.id == id)));
pages.Detection = [
  "Detection engineering",
  "Each rule is tested against one simulation and a benign heartbeat control.",
  () =>
    card(
      "Detection tests",
      list(
        [...p.rules].reverse(),
        (r) =>
          '<div class="grow">' +
          esc(r.name) +
          "<p>" +
          r.kind +
          " · " +
          r.technique +
          " · Sample #" +
          r.simulation +
          "</p></div>" +
          pill(r.false_positive ? "False positive" : r.hit ? "Pass" : "Miss") +
          btn("Details", "rule:" + r.id) +
          (write() ? btn("Remove", "deleteRule:" + r.id) : ""),
      ),
    ),
  () =>
    !p.lab || !p.simulations.length
      ? btn("View studio", "go:Studio")
      : write()
        ? '<div class="row">' +
          btn("Test Sigma", "test:Sigma", "primary") +
          btn("Test YARA", "test:YARA") +
          "</div>"
        : "",
];
actions.test = (kind) =>
  modal(
    "Test " + kind,
    field("Rule name", "name", "Marker check") +
      field("ATT&CK technique · analyst mapping", "technique") +
      select(
        "Simulation ID",
        "simulation",
        p.simulations.map((s) => s.id),
      ) +
      area(
        "Restricted " + kind + " source",
        "source",
        kind === "Sigma"
          ? JSON.stringify(
              {
                title: "Marker",
                logsource: { product: "xtraploit" },
                detection: {
                  selection: { marker: "XTRAPLOIT_DEMO" },
                  condition: "selection",
                },
              },
              null,
              2,
            )
          : 'rule Demo { strings: $a = "XTRAPLOIT_DEMO" condition: $a }',
      ),
    (v) => api(path() + "/rules", { kind, ...v }),
    "Evaluate",
  );
actions.rule = (id) =>
  modal("Test result", pre(p.rules.find((r) => r.id == id)));
actions.deleteRule = (id) =>
  modal(
    "Remove test",
    "<p>This deletes the selected test from the active project.</p><br>",
    () => api(path() + "/rules/" + id, null, "DELETE"),
    "Remove",
  );

pages.Reports = [
  "Reports",
  "Download a frozen report or choose ZIP for all formats and a checksum manifest.",
  () =>
    card(
      "Report archive",
      list(
        [...p.reports].reverse(),
        (r) =>
          '<div class="grow">Report #' +
          r.id +
          " · " +
          r.at +
          "<p>" +
          esc(r.summary) +
          "</p></div>" +
          ["pdf", "html", "json", "zip"]
            .map((fmt) =>
              btn(fmt.toUpperCase(), "download:" + r.id + "." + fmt),
            )
            .join(""),
      ),
    ),
  () =>
    '<div class="row">' +
    (p.reports.length >= 2 ? btn("Compare reports", "reportdiff") : "") +
    (write() ? btn("Create report", "report", "primary") : "") +
    "</div>",
];
actions.reportdiff = () => comparison("Compare reports", "/reports", p.reports);
actions.report = () => api(path() + "/reports", {});
actions.download = async (name) => {
  const project = pid;
  const r = await fetch(path() + "/reports/" + name, {
    headers: { Authorization: "Bearer " + token },
  });
  if (!r.ok) throw Error("Unable to export report");
  const a = document.createElement("a");
  const blob = await r.blob();
  if (!token || project !== pid) return;
  a.href = URL.createObjectURL(blob);
  a.download = "xtraploit-" + project + "-" + name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  if (name.endsWith(".zip")) {
    const hash = r.headers.get("X-Report-SHA256");
    if (hash && /^[0-9a-f]{64}$/.test(hash))
      modal(
        "Report bundle checksum",
        "<p>Keep this SHA-256 value separately to verify the ZIP file later.</p>" +
          "<pre>" + esc(hash) + "</pre>",
      );
  }
};


    
// Offline posture and composition research; never contacts the target.
pages.Posture = [
  "Security posture",
  "Record sanitized control observations and compare evidence over time.",
  () => card("Assessment snapshots", list([...postures].reverse(), (r) =>
    '<div class="grow"><b>' + esc(r.target) + '</b><p>' +
    esc(r.domains.join(" · ")) + ' · ' + esc(r.at) + '</p></div>' +
    pill(r.summary.review + " review") + pill(r.summary.unknown + " unknown") +
    btn("Evidence", "posturedetail:" + r.id) + btn("SARIF", "posturesarif:" + r.id),
    "No posture assessment recorded.")) +
    card("Compare snapshots", postures.length >= 2
      ? '<p>Compare two snapshots for the same target and domains.</p><br>' +
        btn("Compare", "posturediff")
      : "<p>Record at least two snapshots to compare changes.</p>"),
  () => '<div class="row">' + btn("Control catalog", "posturecatalog") +
    (write() ? btn("New assessment", "postureform", "primary") : "") + "</div>",
];
pages.Components = [
  "Software composition",
  "Compare exact package identifiers and analyst-supplied advisory associations.",
  () => card("Component inventory", list([...inventories].reverse(), (r) =>
    '<div class="grow"><b>' + esc(r.target) + '</b><p>' + esc(r.at) + '</p></div>' +
    pill(r.summary.components + " components") + pill(r.summary.candidate_matches + " candidates") +
    btn("Evidence", "sbomdetail:" + r.id), "No inventory imported.")) +
    card("Compare inventories", inventories.length >= 2
      ? btn("Compare", "sbomdiff")
      : "<p>Import at least two inventories for the same target.</p>"),
  () => write() ? btn("Import inventory", "sbomform", "primary") : "",
];
actions.postureform = () => jsonForm("Record posture assessment", "/posture", {
  target: p.scope[0], source: "Replace with sanitized evidence source",
  domains: ["web", "tls"], observations: {"web.csp": null, "tls.chain": null},
});
actions.sbomform = () => jsonForm("Import normalized inventory", "/sboms", {
  target: p.scope[0], source: "Replace with sanitized evidence source",
  components: [{"purl": "pkg:pypi/example@1.0.0", "license": null}], advisories: [],
});
async function showEvidence(name, suffix) {
  const project = pid, auth = token;
  const result = await api(path() + suffix);
  if (project !== pid || auth !== token) return;
  modal(name, pre(result));
}
actions.posturecatalog = () => showEvidence("Control catalog", "/posture/catalog");
actions.posturedetail = (id) => showEvidence("Posture evidence", "/posture/" + id);
actions.sbomdetail = (id) => showEvidence("Component evidence", "/sboms/" + id);
actions.posturesarif = async (id) => {
  const project = pid, auth = token;
  const result = await api(path() + "/posture/" + id + "/sarif");
  if (project !== pid || auth !== token) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], {type:"application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "xtraploit-posture-" + id + ".sarif";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
async function comparison(name, endpoint, rows) {
  const values = rows.map((r) => String(r.id));
  // The existing modal submit handler closes the form, so surface the result
  // in the page rather than opening a second dialog inside submit.
  modal(name, select("Baseline ID", "baseline", values) +
    select("Current ID", "current", [...values].reverse()), async (v) => {
    const project = pid, auth = token;
    const result = await api(path() + endpoint + "/diff?" + new URLSearchParams(v));
    if (project !== pid || auth !== token) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], {type:"application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = "xtraploit-comparison.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("Comparison ready");
  }, "Download comparison");
}
actions.posturediff = () => comparison("Compare posture assessments", "/posture", postures);
actions.sbomdiff = () => comparison("Compare component inventories", "/sboms", inventories);

pages.Traffic = [
  "Offline network evidence",
  "Import a sanitized UShark projection, not packet payloads or live traffic.",
  () => card("Traffic projections", list([...trafficRows].reverse(), (r) =>
    '<div class="grow"><b>' + esc(r.target) + '</b><p>' + esc(r.source) +
    ' · ' + esc(r.summary.record_count) + ' frames</p></div>' +
    btn("Evidence", "trafficdetail:" + r.id), "No projections imported.")),
  () => write() ? btn("Import projection", "trafficform", "primary") : "",
];
pages.Triage = [
  "Evidence triage",
  "Deterministic prioritization; candidate findings need independent verification.",
  () => card("Review queue", list(triageData?.tasks || [], (r) =>
    pill(r.priority) + '<div class="grow"><b>' + esc(r.reference) +
    '</b><p>' + esc(r.target) + ' · ' + esc(r.certainty) + '</p><p>' +
    esc(r.action) + '</p></div>', "No review tasks.")) +
    (triageData?.truncated ? "<p>First 100 tasks shown.</p>" : ""),
  () => btn("Anonymized AI handoff", "triagehandoff"),
];
actions.trafficform = () => jsonForm("Import UShark projection", "/traffic", {
  target: p.scope[0], source: "Synthetic offline example",
  format: "ushark-3-projection",
  frames: [{"frame.number": 1, "frame.len": 64, "frame.protocols": "ethernet:ipv4:udp:dns"}],
});
actions.trafficdetail = (id) => showEvidence("Traffic projection", "/traffic/" + id);
actions.triagehandoff = () => showEvidence("Anonymized AI handoff", "/triage/ai-handoff");
actions.sbomstandard = () => jsonForm("Import standard component JSON", "/sboms/standard", {
  target: p.scope[0], source: "Replace with evidence source",
  format: "cyclonedx",
  document: {bomFormat: "CycloneDX", components: [{purl: "pkg:pypi/example@1.0.0"}]},
});
pages.Components[3] = () => write()
  ? '<div class="row">' + btn("Standard JSON", "sbomstandard") +
    btn("Import inventory", "sbomform", "primary") + '</div>' : "";
actions.signedform = () => jsonForm("Install signed manifest", "/plugins/signed", {
  signer: "", manifest: {}, signature: "",
});
pages.Plugins[3] = () => admin()
  ? '<div class="row">' + btn("Signed manifest", "signedform") +
    btn("Install or upgrade", "install", "primary") + '</div>' : "";
