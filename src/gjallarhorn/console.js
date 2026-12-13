"use strict";
const $ = (q) => document.querySelector(q);
const app = $("#app"),
  root = $("#content"),
  dialog = $("dialog"),
  gate = $("#gate");
let expiry;
let session = "",
  member,
  teams = [],
  page = "Overview",
  dirty = false,
  busy = false;
let auditQuery = {},
  pageCursor = null,
  past = [];
const icons = {
  Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  Devices: "M3 4h18v13H3z M12 17v4 M7 21h10",
  Audit: "M2 12h5l3-9 4 18 3-9h5",
  Policies: "M5 3h10l4 4v14H5z M14 3v6h5 M9 13h6 M9 17h4",
  Reviews: "M4 13l4 4L20 5 M12 18l3 3 6-7",
  Access: "M15 21v-2a6 6 0 0 0-12 0v2 M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M17 4q6 4 0 8 M18 15q4 1 4 6",
};
const views = {
  Overview: overview,
  Devices: devices,
  Audit: audit,
  Policies: policies,
  Reviews: reviews,
  Access: members,
};
const admin = () => member.kind === "admin";
const ts = (t) => (t ? new Date(t).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "—");
const time = (t) => (t ? ts(t).slice(11, 19) : "—");
const count = (n) => n.toLocaleString("en-US");
function el(tag, cls, ...kids) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of kids) node.append(child ?? "—");
  return node;
}
const div = (cls, ...kids) => el("div", cls, ...kids);
const txt = (text) => el("p", "", text);
const small = (text) => el("small", "", text);
const title = (text) => el("h2", "", text);
const badge = (s) => el("span", "badge " + s, String(s).replaceAll("_", " "));
function btn(name, fn, cls = "") {
  const b = el("button", cls, name);
  b.type = "button";
  b.onclick = () => task(fn);
  return b;
}
function select(values, initial) {
  const s = el("select");
  for (const v of values) s.add(new Option(v || "All", v));
  if (initial !== undefined) s.value = initial;
  return s;
}
function svg(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}
function panel(name, extra, ...children) {
  return div("panel", div("row", title(name), extra || ""), ...children);
}
function table(head, rows, empty = "No records yet") {
  if (!rows.length) return div("empty", txt(empty));
  const body = el("tbody");
  for (const row of rows) {
    body.append(
      el(
        "tr",
        "",
        ...row.map((cell, i) => {
          const td = el("td", "", cell);
          td.dataset.label = head[i];
          return td;
        }),
      ),
    );
  }
  return div(
    "table",
    el("table", "", el("thead", "", el("tr", "", ...head.map((h) => el("th", "", h)))), body),
  );
}
function details(fields) {
  const dl = el("dl");
  for (const [k, v] of Object.entries(fields)) dl.append(el("dt", "", k), el("dd", "", v));
  return dl;
}
function modal(name, ...children) {
  $("#modal-heading").textContent = name;
  $("#detail").replaceChildren(...children);
  dialog.showModal();
}
$("#close").onclick = () => dialog.close();
function notice(message = "", error = false) {
  const n = $("#notice");
  n.hidden = !message;
  n.textContent = message;
  n.className = error ? "failure" : "success";
}
function lock(message) {
  clearTimeout(expiry);
  session = "";
  dirty = false;
  dialog.close();
  $("#detail").replaceChildren();
  root.replaceChildren();
  $("#code").value = "";
  app.hidden = true;
  gate.hidden = false;
  $("#login-error").textContent = message;
  $("#code").focus();
}
async function rpc(op, params = {}) {
  const response = await fetch("/rpc", {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "X-Console-Session": session, "Content-Type": "application/json" },
    body: JSON.stringify({ op, team: member?.team, ...params }),
  });
  if (!response.ok) {
    const messages = {
      401: "Your API credential has expired or was revoked.",
      403: "Session invalid or access denied. Check the code and your team permissions.",
      404: "Record unavailable. Refresh to see the latest team state.",
      409: "This change conflicts with the current policy or review state. Reload and compare again.",
      413: "Input too large. Keep each file below 1 MiB.",
      422: "Check the policy, fresh revision, labeled cases and current team state. Reload if another admin made a change.",
    };
    if (response.status === 401 || response.status === 403) lock(messages[response.status]);
    throw new Error(
      messages[response.status] || "Request failed. Verify the current team state before retrying.",
    );
  }
  if (op === "teams") {
    clearTimeout(expiry);
    const remaining = Number(response.headers.get("X-Console-Seconds"));
    expiry = setTimeout(
      () => lock("Console expired. Start a new session from the terminal."),
      remaining * 1000,
    );
  }
  const result = await response.json();
  if (!session) throw Error("Console expired.");
  return result;
}
async function task(fn) {
  if (busy) return;
  busy = true;
  app.inert = true;
  notice();
  try {
    await fn();
  } catch (error) {
    dialog.close();
    if (app.hidden) $("#login-error").textContent = error.message;
    else {
      notice(error.message, true);
      $("#notice").scrollIntoView({ block: "nearest" });
    }
  } finally {
    busy = false;
    app.inert = false;
  }
}
function canLeave() {
  return !dirty || confirm("Discard the unsaved policy and cases?");
}
window.addEventListener("beforeunload", (e) => {
  if (dirty) {
    e.preventDefault();
    e.returnValue = true;
  }
});
function nav() {
  const bar = $("nav");
  bar.replaceChildren();
  for (const [name, path] of Object.entries(icons)) {
    if (!admin() && ["Reviews", "Access"].includes(name)) continue;
    const b = btn(name, () => go(name));
    if (name === page) b.setAttribute("aria-current", "page");
    const icon = svg("svg", { viewBox: "0 0 24 24", "aria-hidden": true });
    icon.append(svg("path", { d: path }));
    b.prepend(icon);
    bar.append(b);
  }
}
async function go(name, force = false) {
  if (!force && !canLeave()) return;
  dirty = false;
  dialog.close();
  page = name;
  nav();
  $("#context").textContent = member.organization + " / " + member.team;
  $("#title").textContent =
    page === "Audit"
      ? "Decision log"
      : page === "Reviews"
        ? "Policy reviews"
        : page === "Access"
          ? "Team access"
          : page;
  $("#sync").textContent = "Loading…";
  root.replaceChildren();
  if (name === "Audit") {
    past = [];
    auditQuery = {};
    pageCursor = null;
  }
  await views[page]();
  $("#sync").textContent = "Updated " + time(new Date()) + " UTC";
}
async function switchTeam(next) {
  member = next;
  $("#org").textContent = next.organization;
  $("#person").replaceChildren(next.id, small(next.kind === "admin" ? "Team admin" : "Reader"));
  $("#team").value = next.team;
  await go("Overview", true);
}
$("#team").onchange = () =>
  task(async () => {
    const next = teams.find((t) => t.team === $("#team").value);
    if (!canLeave()) {
      $("#team").value = member.team;
      return;
    }
    await switchTeam(next);
  });
$("#refresh").onclick = () => task(() => go(page));
$("#logout").onclick = () =>
  task(async () => {
    if (canLeave()) {
      try {
        await rpc("close");
      } finally {
        lock("Session ended. Start a new console from your terminal.");
      }
    }
  });
$("#login").onsubmit = (e) => {
  e.preventDefault();
  task(async () => {
    session = $("#code").value.trim();
    $("#code").value = "";
    teams = await rpc("teams");
    $("#team").replaceChildren(...teams.map((t) => new Option(t.team, t.team)));
    gate.hidden = true;
    app.hidden = false;
    await switchTeam(teams[0]);
  });
};
function activity(metrics) {
  const hours = metrics.last_24h.hours,
    max = Math.max(1, ...hours.map((h) => h.total));
  const graph = svg("svg", {
    class: "chart",
    viewBox: "0 0 480 160",
    preserveAspectRatio: "none",
    role: "img",
    "aria-label": "Hourly decisions with blocked responses highlighted",
  });
  for (const y of [5, 55, 105, 155])
    graph.append(svg("line", { x1: 0, x2: 480, y1: y, y2: y, stroke: "#e5eceb" }));
  const labels = [24, 18, 12, 6, 0].map((n) =>
    time(Date.parse(metrics.as_of) - n * 3600000).slice(0, 5),
  );
  for (const [i, h] of hours.entries()) {
    const height = (150 * h.total) / max,
      stop = (150 * h.blocked) / max;
    const bar = svg("g", {});
    const tip = svg("title", {});
    tip.textContent =
      time(Date.parse(metrics.as_of) - (24 - i) * 3600000) +
      " UTC · " +
      h.total +
      " events · " +
      h.blocked +
      " blocked";
    bar.append(
      tip,
      svg("rect", { x: i * 20 + 2, y: 155 - height, width: 15, height, fill: "#198c7a", rx: 2 }),
      svg("rect", { x: i * 20 + 2, y: 155 - stop, width: 15, height: stop, fill: "#cf6535", rx: 1 }),
    );
    graph.append(bar);
  }
  const legend = div(
    "inline",
    el("span", "legend", el("i", "dot"), "Continue / approve"),
    el("span", "legend", el("i", "dot orange"), "Block"),
  );
  return panel(
    "Decision activity",
    legend,
    metrics.last_24h.events ? graph : div("empty", txt("No decisions received in the last 24 hours.")),
    div("axis", ...labels.map((t) => el("span", "", t))),
    small("Hourly receipts · UTC · Peak " + count(Math.max(...hours.map((h) => h.total))) + " / hour"),
  );
}
function rollout(report) {
  const all = report.devices.filter((d) => d.active).length,
    current = report.metrics.devices.current;
  const pct = all ? Math.round((current * 100) / all) : 0;
  const ring = svg("svg", { viewBox: "0 0 120 120", "aria-hidden": true });
  const base = { cx: 60, cy: 60, r: 53, fill: "none", "stroke-width": 10, pathLength: 100 };
  ring.append(
    svg("circle", { ...base, stroke: "#e8eeee" }),
    svg("circle", {
      ...base,
      stroke: "#198c7a",
      "stroke-dasharray": pct + " 100",
      transform: "rotate(-90 60 60)",
    }),
  );
  const list = div("list");
  for (const [name, n] of [
    ["Current", current],
    ["Needs attention", all - current],
    ["Revoked", report.metrics.devices.revoked],
  ])
    list.append(div("row", el("span", "", name), el("b", "", n)));
  return panel(
    "Device rollout",
    btn("Devices →", () => go("Devices"), "text"),
    div("ring", ring, div("", el("strong", "", all ? pct + "%" : "—"), small("current"))),
    list,
  );
}
function decisions(rows) {
  return table(
    ["Received · UTC", "Device", "Action", "Mode", "Verdict", "Response", "Rule", ""],
    rows.map((r) => {
      const e = r.event;
      return [
        ts(r.received_at).slice(5, 19),
        r.device,
        e.kind,
        e.mode,
        badge(e.verdict),
        badge(e.response),
        e.rule_id,
        btn("Trace →", () => trace(e), "text"),
      ];
    }),
    "No matching decisions.",
  );
}
async function trace(e) {
  const r = await rpc("trace", { id: e.request_id, device: e.device });
  modal(
    "Decision trace",
    details({
      Request: e.request_id,
      Device: e.device,
      Source: e.source,
      Action: e.kind,
      Received: ts(r.received_at),
      Reported: ts(e.timestamp),
      Mode: e.mode,
      Verdict: badge(e.verdict),
      Response: badge(e.response),
      Reason: e.reason,
      Rule: e.rule_id,
      ...(r.guidance ? {
        Description: r.guidance.description,
        Rationale: r.guidance.rationale,
        Impact: r.guidance.impact,
        Alternative: r.guidance.alternative,
        Owner: r.guidance.owner,
      } : {}),
      "Team revision": e.revision,
      "Authored by": r.team_author,
      "Reviewed by": r.team_reviewer,
      "Published at": ts(r.team_published_at),
      "Organization revision": e.baseline_revision,
      Judge: e.advice?.status,
      "Model risk": e.advice?.risk,
      "Judge time": ({under_1s:"<1 s",under_3s:"1–<3 s",at_least_3s:"≥3 s"})[e.judge_delay],
      "Human review": e.confirmation?.outcome,
      "Confirmed steps": e.confirmation?.count,
    }),
    txt("This record describes a requested response. The host controls execution."),
  );
}
function canaryPanel(trial) {
  const count = trial.members.filter((m) => m.confirmed).length;
  const actions = div("inline");
  const block = panel(
    "Canary · " + trial.revision,
    badge(trial.ready ? "ready" : "pending"),
    txt(
      "Stable · " + trial.stable_revision + "   /   Rollback · " + trial.rollback_revision +
      "   /   Confirmed · " + count + " of " + trial.members.length,
    ),
    table(
      ["Device", "Installation", "Generation", "Last report", "Expires"],
      trial.members.map((m) => [
        m.id, badge(!m.active ? "revoked" : m.confirmed ? "current" : "pending"),
        m.generation, ts(m.last_report), ts(m.expires_at),
      ]),
    ),
  );
  const reasons = {
    baseline_changed: "Organization rules changed. Abort and review again.",
    review_changed: "The review requirement changed. Abort and review again.",
    admin_revoked: "A publication grant was revoked. Abort and review again.",
    device_revoked: "A test device was revoked. Abort and review a new cohort.",
    missing_confirmations: "Waiting for current installation reports from all test devices.",
  };
  for (const reason of trial.blockers) block.append(txt(reasons[reason] || reason));
  if (trial.ready)
    block.append(txt("All installations reported. Review observed behavior before promotion."));
  if (!admin()) return block;
  function decide(op, label, explanation) {
    return btn(label, () =>
      modal(label, txt(member.organization + " / " + member.team + " · " + explanation),
        div("inline", btn("Cancel", () => dialog.close()), btn(label, async () => {
          dialog.close();
          const result = await rpc(op, { id: trial.id });
          await go("Overview", true);
          notice("Team policy · " + result.revision + " on next sync.");
        }, "primary"))),
      op === "promote" ? "primary" : "",
    );
  }
  actions.append(decide("abort", "Abort canary",
    "Restore " + trial.stable_revision + " as " + trial.rollback_revision +
    " for every device on next sync. Offline devices retain their current snapshot until expiry."));
  if (trial.reviewer && trial.author === member.id)
    block.append(txt("A different administrator must promote this revision."));
  else if (trial.ready)
    actions.append(decide("promote", "Promote to team",
      "Assign " + trial.revision + " to all devices on next sync. This ends the canary."));
  block.append(actions);
  return block;
}
async function overview() {
  const r = await rpc("report"),
    m = r.metrics.last_24h;
  function card(label, value, note) {
    return div("panel stat", el("span", "", label), el("strong", "", value), small(note));
  }
  const latest = r.history[0], reviews = m.review_activity;
  root.append(
    div(
      "stats",
      card("Decisions · 24h", count(m.events), count(m.kiro_replays) + " Kiro replays"),
      card("Blocked · 24h", count(m.responses.block), count(m.verdicts.deny) + " deny verdicts"),
      card("Review · 24h", count(m.verdicts.review), count(m.verdicts.error) + " errors"),
      card(
        r.rollout?.active ? "Stable policy" : "Team policy",
        r.rollout?.stable_revision || latest?.revision || "—",
        r.rollout?.active ? "Testing " + r.rollout.revision :
          latest ? "Generation " + latest.generation : "No published revision",
      ),
    ),
    ...(r.rollout?.active ? [canaryPanel(r.rollout)] : []),
    div("split", activity(r.metrics), rollout(r)),
    ...(m.judge_timing?.measured ? [txt("Unmatched requests · " + count(m.judge_timing.at_least_3s) + " of " + count(m.judge_timing.measured) + " measured assessments took at least 3 seconds.")] : []),
    ...(reviews ? [
      div("stats",
        card("Confirmed · 24h", count(reviews.confirmed), count(reviews.exceptions) + " confirmed twice"),
        card("Declined · 24h", count(reviews.declined), count(reviews.unavailable) + " reviewer unavailable"),
        card("Valid assessments · 24h", count(reviews.assessed), "Includes cache hits · " + count(reviews.fallback) + " without usable advice"),
        card("Escalated · 24h", count(reviews.escalations), "High model risk, including observation"),
      ),
    ] : []),
    panel(
      "Recent decisions",
      btn("Decision log →", () => go("Audit"), "text"),
      decisions(r.events.slice(0, 7)),
    ),
  );
}
async function devices() {
  const report = await rpc("report"),
    health = new Map((report.integrity || []).map((r) => [r.id, r])),
    filter = select(["", "Needs attention", "Current", "Revoked"]),
    target = div("");
  function show() {
    const rows = report.devices.filter(
      (d) =>
        !filter.value ||
        (d.active ? (d.status === "current" ? "Current" : "Needs attention") : "Revoked") ===
          filter.value,
    );
    target.replaceChildren(
      table(
        ["Device", "Status", "Integrity", "Revision", "Team gen.", "Org gen.", "Last report", "Expires"],
        rows.map((d) => [
          d.id,
          badge(d.status),
          health.has(d.id) ? badge(health.get(d.id).status) : "—",
          d.revision ?? "—",
          (d.generation ?? "—") + " / " + (d.target ?? "—"),
          (d.baseline_generation ?? "—") + " / " + (d.baseline_target ?? "—"),
          ts(d.last_report),
          ts(d.expires_at),
        ]),
        "No devices in this group.",
      ),
    );
  }
  filter.setAttribute("aria-label", "Rollout status");
  filter.onchange = show;
  show();
  root.append(
    panel(
      "Installation reports",
      filter,
      txt(
        "Installed / target generations · A revoked device may retain an unexpired local assignment.",
      ),
      target,
    ),
  );
}
async function audit() {
  const fields = {
    device: "Device",
    kind: "Action",
    verdict: "Verdict",
    response: "Response",
    mode: "Mode",
    rule_id: "Rule",
  };
  const options = {
    kind: ["shell.exec", "file.read", "file.write", "file.edit", "file.patch", "http.request", "mcp.call", "unknown"],
    verdict: ["allow", "deny", "review", "error"],
    response: ["continue", "block", "approve"],
    mode: ["enforce", "guard", "advise", "observe", "delegate"],
  };
  const form = el("form", "filters");
  for (const [key, name] of Object.entries(fields)) {
    const input = options[key] ? select(["", ...options[key]], auditQuery[key]) : el("input");
    input.name = key;
    if (!options[key]) {
      input.maxLength = 64;
      input.value = auditQuery[key] || "";
    }
    form.append(el("label", "", name, input));
  }
  form.append(
    el("button", "primary", "Filter"),
    btn("Clear", () => go("Audit")),
  );
  form.onsubmit = (e) => {
    e.preventDefault();
    task(async () => {
      auditQuery = Object.fromEntries([...new FormData(form)].filter(([, v]) => v));
      past = [];
      pageCursor = null;
      await audit();
    });
  };
  const data = await rpc("audit", { filters: { ...auditQuery, ...pageCursor } });
  const next = btn("Older →", () => {
      past.push(pageCursor);
      pageCursor = data.after;
      return audit();
    }),
    prev = btn("← Newer", () => {
      pageCursor = past.pop();
      return audit();
    });
  next.disabled = !data.after;
  prev.disabled = !past.length;
  root.replaceChildren(
    panel(
      "Audit receipts",
      small("Page " + (past.length + 1)),
      form,
      decisions(data.rows),
      div("row", prev, next),
    ),
  );
}
async function members() {
  const rows = await rpc("members");
  root.append(
    panel(
      "Human grants",
      small("Admin view"),
      table(
        ["Principal", "Role", "Authentication", "Status"],
        rows.map((r) => [r.id, r.kind, r.source, badge(r.active ? "active" : "revoked")]),
      ),
      txt(
        "These are configured grants. A narrower token scope can limit effective access. Operators manage grants separately.",
      ),
    ),
  );
}
function editor(state, row = null) {
  const proposal = row !== null,
    isAuthor = proposal && row.author === member.id;
  const policy = el("textarea"),
    cases = el("textarea"),
    mode = select(["enforce", "guard", "advise", "observe", "delegate"], "enforce");
  const results = div("stack");
  results.id = "results";
  policy.value = proposal ? row.policy : state.policy || 'revision = "first"\n';
  policy.readOnly = proposal;
  policy.spellcheck = cases.spellcheck = false;
  cases.placeholder = '[[cases]]\nid = "status"\ncommand = "git status"\nexpected = "allow"';
  function input(name, area, editable) {
    const group = div("", el("label", "", name, area));
    if (editable) {
      const file = el("input");
      file.type = "file";
      file.accept = ".toml";
      file.setAttribute("aria-label", "Load " + name);
      file.onchange = () =>
        task(async () => {
          const f = file.files[0];
          if (!f) return;
          if (f.size > 1048576) throw Error("Files must fit in 1 MiB.");
          area.value = new TextDecoder("utf-8", { fatal: true }).decode(await f.arrayBuffer());
          change();
          file.value = "";
        });
      group.append(file);
    }
    return group;
  }
  const change = () => {
    dirty = true;
    results.replaceChildren();
  };
  const delivery = select(["Whole team", "Canary"], "Whole team"),
    cohort = el("input"),
    fallback = el("textarea"),
    trial = div("stack");
  cohort.placeholder = "workstation, laptop";
  fallback.spellcheck = false;
  fallback.value = state.policy || "";
  delivery.onchange = () => {
    trial.replaceChildren();
    if (delivery.value === "Canary")
      trial.append(
        txt("Enter active device IDs separated by commas. Leave at least one device outside the test."),
        el("label", "", "Canary devices", cohort),
        txt("Change only the rollback revision ID. The previous policy is restored under this new ID if the trial is stopped."),
        input("Rollback TOML", fallback, true),
      );
    change();
  };
  for (const field of [policy, cases, mode, cohort, fallback]) field.oninput = change;
  const params = () => ({
    base: state.digest,
    id: row?.id,
    policy: proposal ? undefined : policy.value,
    canary: !proposal && delivery.value === "Canary" ? {
      devices: cohort.value.split(",").map((id) => id.trim()),
      rollback: fallback.value,
    } : undefined,
    cases: cases.value,
    mode: mode.value,
  });
  const actions = div("inline", el("label", "", "Simulated mode", mode));
  const info = proposal
    ? "Proposed by " + row.author + " · " + row.revision
    : state.review.required
      ? "An independent admin must approve any change."
      : "A reviewed plan can publish directly for this team.";
  const name = proposal ? "Review candidate" : "Prepare a revision";
  function confirmAction(label, summary, run) {
    modal(
      label,
      txt(summary),
      div(
        "inline",
        btn("Cancel", () => dialog.close()),
        btn(
          label,
          async () => {
            dialog.close();
            await run();
          },
          "primary",
        ),
      ),
    );
  }
  async function finish(message) {
    dirty = false;
    await go("Overview", true);
    notice(message);
  }
  async function preview() {
    results.replaceChildren();
    const data = params(),
      result = await rpc("preview", data);
    const summary = result.summary;
    const action = {
      approve: result.canary ? "Approve canary" : "Approve and publish",
      publish: result.canary ? "Start canary" : "Publish revision",
      propose: "Submit for review",
    }[result.action];
    const missing = result.coverage.uncovered_new_allows;
    const judge = (x) => (x ? x.profile + " / " + x.share + (x.escalate ? " / escalate unknown actions" : "") : "Off");
    results.append(
      title("Simulation · " + result.candidate),
      txt(
        [
          "Cases · " + summary.cases,
          "Mismatches · " + summary.mismatches,
          "New allows · " + summary.new_allows,
          "Response changes · " + summary.response_changes,
        ].join("   /   "),
      ),
      ...(result.interventions ? [
        txt("Expected allows blocked before confirmation · " +
          result.interventions.blocked_before + " → " + result.interventions.blocked_after +
          " of " + result.interventions.expected_allow + " cases"),
        txt("Expected denials with a weaker verdict · " +
          result.interventions.weaker_than_deny.length + " of " + result.interventions.expected_deny +
          " cases · Simulation uses the fallback without calling a model."),
      ] : []),
      ...(result.classes ? [txt("Class rules · " + JSON.stringify(result.classes.before) + " → " + JSON.stringify(result.classes.after))] : []),
      txt("Judge disclosure · " + judge(result.judge.before) + " → " + judge(result.judge.after)),
      table(
        ["Case", "Expected", "Before", "Candidate", "Response", "Rule"],
        result.results.map((c) => [
          c.case,
          badge(c.expected),
          badge(c.before),
          badge(c.after),
          badge(c.after_response),
          c.after_rule,
        ]),
      ),
    );
    const scope = result.canary
      ? "Test only · " + result.canary.devices.join(", ") + " · Rollback " + result.canary.rollback_revision
      : "Whole team";
    results.prepend(txt(scope));
    if (result.coverage.uncovered_changes.length)
      results.append(
        title("Changes outside the cases"),
        table(
          ["Before", "Previous rule", "After", "New rule"],
          result.coverage.uncovered_changes.map((c) => [
            badge(c.before),
            c.before_rule,
            badge(c.after),
            c.after_rule,
          ]),
        ),
      );
    if (missing.length)
      results.append(txt("Add labeled cases for these allows · " + missing.join(", ")));
    if (result.plan) {
      const apply = btn(
        action,
        () =>
          confirmAction(
            action,
            member.organization +
              " / " +
              member.team +
              " · " +
              (result.current || "No policy") +
              " → " +
              result.candidate +
              " · " +
              summary.new_allows +
              " newly allowed. Judge disclosure · " +
              judge(result.judge.after) + " · " + scope,
            async () => {
              const saved = await rpc("apply", { ...data, plan: result.plan });
              if (!saved.applied) throw Error("Plan invalidated. Review again.");
              await finish(
                saved.proposal
                  ? "Submitted " + result.candidate + " for independent review."
                  : result.canary ? "Canary started · " + result.candidate
                  : "Published " + result.candidate + ". Devices receive it on their next sync.",
              );
            },
          ),
        "primary",
      );
      results.append(div("row", small("Plan " + result.plan.slice(0, 16)), apply));
    } else results.append(txt("Resolve all mismatches and uncovered allows before proceeding."));
    results.scrollIntoView({ block: "start" });
  }
  if (!proposal || (!isAuthor && row.status === "pending"))
    actions.append(btn("Run simulation", preview, "primary"));
  if (proposal && !row.reviewer) {
    const label = isAuthor ? "Withdraw proposal" : "Reject proposal";
    actions.append(
      btn(label, () =>
        confirmAction(label, "Close " + row.revision + " without publishing?", async () => {
          await rpc(isAuthor ? "withdraw" : "reject", { id: row.id, base: row.base_digest });
          await finish("Proposal closed.");
        }),
      ),
    );
  }
  const block = panel(
    name,
    proposal ? badge(row.status) : small("Current · " + (state.revision || "None")),
    txt(info),
  );
  if (row?.canary)
    block.append(
      txt("Test only · " + row.canary.devices.join(", ")),
      el("details", "", el("summary", "", "Preauthorized rollback"), el("pre", "", row.canary.rollback)),
    );
  if (!proposal && state.generation)
    block.append(el("label", "", "Distribution", delivery), trial);
  if (state.baseline)
    block.append(
      el(
        "details",
        "",
        el("summary", "", "Organization rules · " + state.baseline.revision),
        el("pre", "", state.baseline.policy),
      ),
    );
  if (state.policy)
    block.append(
      el(
        "details",
        "",
        el("summary", "", "Current team rules · " + state.revision),
        el("pre", "", state.policy),
      ),
    );
  if (proposal && (isAuthor || row.status !== "pending")) {
    block.append(el("pre", "", row.policy), actions);
  } else {
    block.append(
      txt(
        proposal
          ? "Supply independent labeled cases. The candidate is read only."
          : "Use a new revision ID. Test cases stay on this machine.",
      ),
      div("editor", input("Policy TOML", policy, !proposal), input("Labeled cases TOML", cases, true)),
      actions,
      results,
    );
  }
  return block;
}
async function policies() {
  const report = await rpc("report");
  const testing = report.rollout?.active;
  if (testing) root.append(canaryPanel(report.rollout));
  else if (admin()) {
    const state = await rpc("policy");
    if (state.rollout_id) throw Error("A canary started. Refresh for details.");
    root.append(editor(state));
  }
  const head = ["Generation", "Revision", "Author", "Reviewer", "Canary", "Published"];
  if (admin()) head.push("");
  root.append(
    panel(
      "Revision history",
      small("Latest 100"),
      table(
        head,
        report.history.map((r) => {
          const stage = r.rollout ? r.rollout + (r.rollout_actor ? " · " + r.rollout_actor : "") : "—";
          const vals = [r.generation, r.revision, r.author, r.reviewer, stage, ts(r.created_at)];
          if (admin())
            vals.push(
              btn(
                "Inspect →",
                async () => {
                  const revision = await rpc("revision", { generation: r.generation });
                  modal(
                    "Revision " + revision.revision,
                    el("pre", "", revision.policy),
                    testing ? "" : btn(
                      "Use as draft",
                      () => {
                        if (!canLeave()) return;
                        const policy = $(".editor textarea");
                        policy.value = revision.policy;
                        policy.dispatchEvent(new Event("input"));
                        dialog.close();
                        policy.focus();
                      },
                      "primary",
                    ),
                  );
                },
                "text",
              ),
            );
          return vals;
        }),
      ),
    ),
  );
}
async function reviews() {
  const rows = await rpc("proposals");
  root.append(
    panel(
      "Review queue",
      small("Latest 100"),
      table(
        ["Revision", "Author", "Submitted", "Status", "Reviewer", ""],
        rows.map((r) => [
          r.staged ? r.revision + " · Canary" : r.revision,
          r.author,
          ts(r.created_at),
          badge(r.status),
          r.reviewer,
          btn(
            "Inspect →",
            async () => {
              if (!canLeave()) return;
              const [row, state] = await Promise.all([rpc("proposal", { id: r.id }), rpc("policy")]);
              if (row.status === "pending" && row.base_digest !== state.digest)
                throw Error("Policy changed. Refresh the review queue.");
              dirty = false;
              root.replaceChildren(
                div(
                  "inline",
                  btn("← All proposals", () => go("Reviews")),
                ),
                editor(state, row),
              );
            },
            "text",
          ),
        ]),
        "No proposals yet.",
      ),
    ),
  );
}
