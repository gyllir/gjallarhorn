/* SPDX-FileCopyrightText: 2026 Ronny Fauth
 * SPDX-License-Identifier: MPL-2.0 */
"use strict";
const $ = (q) => document.querySelector(q);
const app = $("#app"),
  root = $("#content"),
  dialog = $("dialog"),
  gate = $("#gate");
let expiry;
let session = "",
  claimed = false,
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
  Findings: "M5 21V3h14l-3 5 3 5H5",
  Organization: "M4 20V4h10v16M14 10h6v10M2 20h20M7 8h4M7 12h4",
  Intelligence: "M3 19h18M5 15v-4M12 15V4M19 15V8",
  Policies: "M5 3h10l4 4v14H5z M14 3v6h5 M9 13h6 M9 17h4",
  Reviews: "M4 13l4 4L20 5 M12 18l3 3 6-7",
  "AI & Models": "M4 5h16M4 12h16M4 19h16M9 2v6M16 9v6M7 16v6",
  Access: "M15 21v-2a6 6 0 0 0-12 0v2 M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M17 4q6 4 0 8 M18 15q4 1 4 6",
};
const views = {
  Overview: overview,
  Devices: devices,
  Audit: audit,
  Findings: findings,
  Organization: () => intelligence(true),
  Intelligence: intelligence,
  Policies: policies,
  Reviews: reviews,
  Access: members,
  "AI & Models": models,
};
const admin = () => member.kind === "admin";
const home = () => ({ policy: "Intelligence", responder: "Findings", models: "AI & Models" })[member.kind] || "Overview";
const ts = (t) => (t ? new Date(t).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "—");
const day = (t) => (t ? ts(t).slice(0, 10) : "—");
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
  $("#dialog-error").hidden = true;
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
  clearInterval(expiry);
  session = "";
  claimed = false;
  dirty = false;
  dialog.close();
  $("#detail").replaceChildren();
  root.replaceChildren();
  $("#code").value = "";
  $("#code").disabled = false;
  app.hidden = true;
  gate.hidden = false;
  $("#login-error").textContent = message;
  $("#code").focus();
}
async function rpc(op, params = {}) {
  const response = await fetch(op === "login" ? "/session" : "/rpc", {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "X-Console-Session": session, "Content-Type": "application/json" },
    body: JSON.stringify(op === "login" ? { op } : { op, team: member?.team, ...params }),
  });
  if (!response.ok) {
    const messages = {
      401: "Your API credential has expired or was revoked.",
      403: "Session invalid or access denied. Check the code and your team permissions.",
      404: "Record unavailable. Refresh to see the latest team state.",
      409: "This change conflicts with the current policy or review state. Reload and compare again.",
      429: page === "AI & Models" ? "Request limit reached. Check the model budget and retry later." : "Request limit reached. Wait before retrying.",
      413: "Input too large. Keep each file below 1 MiB.",
      422: "Check the policy, fresh revision, labeled cases and current team state. Reload if another admin made a change.",
    };
    if (response.status === 422 && page === "AI & Models") messages[422] = "Check model settings, budget limits, team assignments and canary devices.";
    if (op === "apply") messages[409] = "The policy or review state changed, or this revision ID was used before. Try a new revision ID. If that does not help, reload and compare again.";
    if (op === "incident") messages[422] = "Enter the complete request ID, for example from the SIEM alert.";
    if (op === "audit") messages[422] = "Check the filters. Device and rule IDs have up to 64 characters and no spaces.";
    if (op === "updateFinding") {
      messages[409] = "Another analyst updated this finding. Compare the newer version with your entries and confirm before you save again.";
      messages[422] = "Check the owner, status, one-line rationale and acceptance duration.";
    }
    const forbidden = response.status === 403 && response.headers.get("X-Console-Upstream") === "1";
    if (forbidden) messages[403] = "Your team permissions do not allow this operation.";
    if (response.status === 401 || (response.status === 403 && !forbidden)) lock(messages[response.status]);
    throw Object.assign(
      new Error(messages[response.status] || "Request failed. Verify the current team state before retrying."),
      { status: response.status },
    );
  }
  if (op === "login" || op === "teams") {
    clearInterval(expiry);
    const remaining = Number(response.headers.get("X-Console-Seconds")) * 1000;
    // A timer or the monotonic clock can stop during suspend, and the wall clock can change.
    const wall = Date.now() + remaining, steady = performance.now() + remaining;
    expiry = setInterval(() => {
      if (Date.now() >= wall || performance.now() >= steady)
        lock("Console expired. Start a new session from the terminal.");
    }, 1000);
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
  $("#dialog-error").hidden = true;
  try {
    await fn();
  } catch (error) {
    if (app.hidden) $("#login-error").textContent = error.message;
    else if (dialog.open) {
      // Keep everything entered in the dialog.
      $("#dialog-error").textContent = error.message;
      $("#dialog-error").hidden = false;
      $("#dialog-error").scrollIntoView({ block: "nearest" });
    } else {
      notice(error.message, true);
      $("#notice").scrollIntoView({ block: "nearest" });
    }
  } finally {
    busy = false;
    app.inert = false;
  }
}
function canLeave() {
  return !dirty || confirm("Discard unsaved changes?");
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
    if (name === "Audit" && !member.synthetic_audit) continue;
    if (name === "Organization" && !member.security_reader) continue;
    if (name === "AI & Models" && !member.model_admin) continue;
    if (member.kind === "policy" && !["Intelligence", "Policies", "Reviews", "Organization"].includes(name)) continue;
    if (member.kind === "responder" && name !== "Findings") continue;
    if (member.kind === "models" && name !== "AI & Models") continue;
    if (member.kind === "reader" && ["Reviews", "Access", "Intelligence", "Findings"].includes(name)) continue;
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
  try {
    await views[page]();
  } catch (error) {
    $("#sync").textContent = "Not updated";
    throw error;
  }
  $("#sync").textContent = "Updated " + time(new Date()) + " UTC";
}
/** Report a completed change. A page that fails to load afterwards cannot hide it. */
async function done(message, name) {
  notice(message);
  try {
    await go(name, true);
  } catch (error) {
    if (app.hidden) throw Error(message + " " + error.message);
    root.append(txt("This page could not be loaded. " + error.message));
  }
}
async function switchTeam(next) {
  member = next;
  $("#org").textContent = next.organization;
  $("#person").replaceChildren(next.id, small(({ admin: "Team admin", reader: "Reader", policy: "Policy author", responder: "Incident responder", models: "Model administrator" })[next.kind]));
  $("#team").value = next.team;
  await go(home(), true);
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
    if (!claimed) {
      session = $("#code").value.trim();
      $("#code").value = "";
      session = (await rpc("login")).session;
      // The code works once. Later attempts use the session.
      claimed = true;
      $("#code").disabled = true;
    }
    try {
      teams = await rpc("teams");
    } catch (error) {
      if (claimed) error.message += " Your code was accepted. Select Open console to retry without a code.";
      throw error;
    }
    if (!teams.length) {
      lock("No team access. Ask your administrator to check your memberships and start a new session.");
      return;
    }
    $("#team").replaceChildren(...teams.map((t) => new Option(t.team, t.team)));
    gate.hidden = true;
    app.hidden = false;
    await switchTeam(teams[0]);
  });
};
function activity(metrics) {
  if (metrics.last_24h.suppressed) return panel("Decision activity", "", txt(
    "Previous UTC day hidden. Each group needs at least " + metrics.minimum_people + " distinct people with verified assignments."
  ));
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
    metrics.last_24h.events ? graph : div("empty", txt("No decisions received on the previous UTC day.")),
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
function agentDetails(agent) {
  return {
    Adapter: agent.host,
    "Registered model": agent.model,
    "Repository label": agent.repository,
    "Task label": agent.task,
    "Parent agent": agent.parent || "Independent",
    "Tool scope": agent.kinds.join(", "),
  };
}
async function trace(e) {
  showTrace(await rpc("trace", { id: e.request_id, device: e.device }));
}
/** Show one decision. `back` returns to the finding it was opened from. */
function showTrace(r, back) {
  const e = { ...r.event, device: r.device };
  modal(
    "Decision trace",
    details({
      Request: e.request_id,
      Device: e.device,
      ...(r.agent ? agentDetails(r.agent) : {}),
      Source: e.source,
      Action: e.kind,
      Received: ts(r.received_at),
      Reported: ts(e.timestamp),
      Mode: e.mode,
      Verdict: badge(e.verdict),
      Response: badge(e.response),
      Reason: e.reason,
      Rule: e.rule_id,
      ...(r.rule_team ? {
        "Rule team": r.rule_team,
        "Rule generation": r.rule_generation,
        "Rule author": r.rule_author,
      } : {}),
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
      "Denial explanation": e.denial_explanation?.replaceAll("_", " "),
      "Model risk": e.advice?.risk,
      "Judge time": ({under_1s:"<1 s",under_3s:"1–<3 s",at_least_3s:"≥3 s"})[e.judge_delay],
      "Human review": e.confirmation?.outcome,
      ...(r.superseded_by ? {
        "Authority on receipt":
          "No longer accepted by organization generation " + r.superseded_by,
      } : {}),
      "Confirmed steps": e.confirmation?.count,
    }),
    txt("This record describes a requested response. The host controls execution."),
    back
      ? btn("Back to finding", back, "primary")
      : (admin() || member.kind === "responder") && e.verdict !== "allow" && e.source !== "kiro_replay"
      ? btn("Manage finding", () => finding(e.device, e.request_id), "primary")
      : "",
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
      ["Device", "Installation", "Generation", "Last report (UTC day)"],
      trial.members.map((m) => [
        m.id, badge(!m.active ? "revoked" : m.confirmed ? "current" : "pending"),
        m.generation, day(m.last_report),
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
          await done("Team policy · " + result.revision + " on next sync.", home());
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
function onboarding(report) {
  const box = el("details", "panel", el("summary", "", "Set up this team"));
  const current = report.metrics.devices.current;
  const published = report.history.length > 0;
  box.open = !published || !current;
  box.append(
    txt("1 · Confirm the service, database migration, trusted HTTPS origin and granted roles with the operator."),
    div("tools", badge(published ? "published" : "pending"), btn("Review policy", () => go("Policies"))),
    txt("2 · Publish team rules and check organization vetoes. Register personal reviewer keys before allowing exceptions."),
    div("tools", badge(current ? "synced" : "pending"), btn("Check devices", () => go("Devices"))),
    txt("3 · Enroll a test device. Verify its first signed sync before installing hooks. Check registration independently."),
    div("tools", badge(report.metrics.last_24h.suppressed ? "private" : report.metrics.last_24h.events ? "receipts_received" : "pending"), ...(member.synthetic_audit ? [btn("Inspect receipts", () => go("Audit"))] : [])),
    txt("4 · Try one permitted and one blocked action. Compare the host result with each receipt before expanding. A current device report alone cannot verify enforcement."),
  );
  return box;
}
async function teamReport() {
  const report = await rpc("report");
  // A separate reports service cannot verify the policies of additional teams.
  if (report.rollout?.active) report.rollout = await rpc("rollout");
  return report;
}
async function overview() {
  const r = await teamReport(),
    m = r.metrics.last_24h;
  function card(label, value, note) {
    return div("panel stat", el("span", "", label), el("strong", "", value), small(note));
  }
  const latest = r.history[0], reviews = m.review_activity;
  root.append(
    div(
      "stats",
      ...(m.suppressed ? [card("Decisions", "Private", "Previous UTC day hidden")] : [
      card("Decisions · UTC yesterday", count(m.events), count(m.kiro_replays) + " Kiro replays"),
      card("Blocked · UTC yesterday", count(m.responses.block), count(m.verdicts.deny) + " deny verdicts"),
      card("Review · UTC yesterday", count(m.verdicts.review), count(m.verdicts.error) + " errors")]),
      card(
        r.rollout?.active ? "Stable policy" : "Team policy",
        r.rollout?.stable_revision || latest?.revision || "—",
        r.rollout?.active ? "Testing " + r.rollout.revision :
          latest ? "Generation " + latest.generation : "No published revision",
      ),
    ),
    ...(r.metrics.error_rate_pct != null && m.suppressed ? [txt("Previous UTC day · error rate " + r.metrics.error_rate_pct + "%")] : []),
    ...(admin() ? [onboarding(r)] : []),
    ...(r.rollout?.active ? [canaryPanel(r.rollout)] : []),
    div("split", activity(r.metrics), rollout(r)),
    ...(m.denial_explanations?.requested ? [txt("Policy denials · model text available for " + count(m.denial_explanations.available) + " of " + count(m.denial_explanations.requested) + " explanation requests on the previous UTC day.")] : []),
    ...(m.judge_timing?.measured ? [txt("Unmatched requests · " + count(m.judge_timing.at_least_3s) + " of " + count(m.judge_timing.measured) + " measured assessments took at least 3 seconds.")] : []),
    ...(reviews ? [
      div("stats",
        card("Confirmed · previous UTC day", count(reviews.confirmed), count(reviews.exceptions) + " confirmed twice"),
        card("Declined · previous UTC day", count(reviews.declined), count(reviews.unavailable) + " reviewer unavailable"),
        card("Hook assessments · previous UTC day", count(reviews.assessed), "Valid advice incl. cache · " + count(reviews.fallback) + " without usable advice"),
        card("Escalated · previous UTC day", count(reviews.escalations), "High model risk, including observation"),
      ),
    ] : []),
    ...(member.synthetic_audit ? [panel(
      "Audit",
      btn("Decision log →", () => go("Audit"), "text"),
      small("Synthetic receipts from the demo."),
    )] : []),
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
        ["Device", "Status", "Integrity", "Revision", "Team gen.", "Org gen.", "Last report (UTC day)"],
        rows.map((d) => [
          d.agent
            ? btn(d.id, () => modal("Registered agent · " + d.id, details(agentDetails(d.agent)),
                txt("The operator supplied these labels at enrollment. They cannot verify the running model or repository.")))
            : d.id,
          badge(d.status),
          div("", health.has(d.id) ? badge(health.get(d.id).status) : "—", ...(d.set_aside
            ? [small(" Refused records set aside: " + d.set_aside.map((n) => "#" + n).join(", "))] : [])),
          d.revision ?? "—",
          (d.generation ?? "—") + " / " + (d.target ?? "—"),
          (d.baseline_generation ?? "—") + " / " + (d.baseline_target ?? "—"),
          day(d.last_report),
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
async function audit(query = auditQuery, cursor = pageCursor, history = past) {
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
    const input = options[key] ? select(["", ...options[key]], query[key]) : el("input");
    input.name = key;
    if (!options[key]) {
      input.maxLength = 64;
      input.value = query[key] || "";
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
      const filters = Object.fromEntries([...new FormData(form)].filter(([, v]) => v));
      await audit(filters, null, []);
    });
  };
  const data = await rpc("audit", { filters: { ...query, ...cursor } });
  // Only commit navigation after a successful response.
  auditQuery = query;
  pageCursor = cursor;
  past = history;
  const next = btn("Older →", () => audit(query, data.after, [...history, cursor])),
    prev = btn("← Newer", () => audit(query, history.at(-1), history.slice(0, -1)));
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
          // Selecting the same path again has to count as a change, also after an error.
          file.value = "";
          if (!f) return;
          if (f.size > 1048576) throw Error("Files must fit in 1 MiB.");
          area.value = new TextDecoder("utf-8", { fatal: true }).decode(await f.arrayBuffer());
          change();
        });
      group.append(file);
    }
    return group;
  }
  const change = () => {
    dirty = true;
    results.replaceChildren();
  };
  const delivery = select(admin() ? ["Whole team", "Canary"] : ["Whole team"], "Whole team"),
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
  const refused = !proposal && member.review_only && !state.review.required;
  const info = proposal
    ? "Proposed by " + row.author + " · " + row.revision
    : state.review.required
      ? "Another " + (member.review_only ? "" : "administrator or ") + "policy specialist must approve any change."
      : refused
        ? "This service publishes only independently reviewed changes, but review is off for this team. An operator must require review first."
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
  const finish = (message) => done(message, home());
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
    const settings = result.review_settings;
    // An absent field has no effect. A null value inherits its default.
    const setting = (side, field) =>
      field in settings[side] ? JSON.stringify(settings[side][field] ?? "inherit") : "Not in effect";
    const judge = (x) => (x ? x.profile + " / " + x.share + (x.share === "shape" ? "" : " / escalate = " + (x.escalate ?? "guard, enforce")) + (x.required ? " / required on unmatched actions" : "") + (x.shadow ? " / permit analysis comparison" : "") : "Off");
    results.append(
      title("Simulation · " + result.candidate),
      ...(result.shell_warning ? [txt(result.shell_warning)] : []),
      ...(result.indirect_warning ? [txt(result.indirect_warning)] : []),
      ...(result.confirmation ? [txt("Team confirmations · " + JSON.stringify(result.confirmation.before) + " → " + JSON.stringify(result.confirmation.after))] : []),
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
      ...(result.confirmation ? [txt("Confirmation requirements · " + JSON.stringify(result.confirmation.before) + " → " + JSON.stringify(result.confirmation.after))] : []),
      ...(settings ? [
        title("Review settings changed"),
        table(["Setting", "Before", "Candidate"], Object.keys({ ...settings.before, ...settings.after }).map((field) => [
          field, setting("before", field), setting("after", field),
        ])),
      ] : []),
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
    if (result.plan && refused) results.append(txt(info));
    else if (result.plan) {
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
                  ? "Submitted " + result.candidate + " for independent review. Proposal " + saved.proposal.id + "."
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
  if (state.settings) {
    const s = state.settings;
    block.append(el("details", "", el("summary", "", "Active team and organization controls"),
      txt("Published revisions only. Device-specific memberships, local restrictions and pending drafts may change the result."),
      txt("Review limit · " + (s.limit ? s.limit + " characters" : "Legacy policy") +
        " · Central receipt · " + s.receipt + " · Organization mode floor · " + (s.minimum || "No explicit floor")),
      txt("Incomplete analysis · " + s.exceptions.unclassified + " · Oversized · " + s.exceptions.split_required),
      txt(s.reviewers ? "Listed reviewer keys · " + s.reviewers + ". Verify personal assignment and factor requirements separately." : "No reviewer keys listed. Managed exceptions are unavailable."),
      txt("Use Run simulation below to check a proposed change against the organization rules."),
    ));
  }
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
  if (member.kind === "policy") {
    const state = await rpc("policy");
    root.append(state.rollout_id ? txt("A device rollout is in progress. Publication is paused.") : editor(state));
    return;
  }
  const report = await teamReport();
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

async function models() {
  const state = await rpc("models");
  const { sources, generation, history } = state;
  let draft = structuredClone(
    state.config || { route: "managed", daily_micros: 0, default: null, profiles: {}, teams: {} },
  );
  const money = (n) =>
    "$" +
    (n / 1000000)
      .toFixed(6)
      .replace(/0{1,4}$/, "")
      .replace(/\.$/, "");
  const input = (value, type = "text") => {
    const f = el("input");
    f.type = type;
    f.value = value;
    return f;
  };
  const amount = (n) => {
    const f = input(n / 1000000, "number");
    f.min = "0";
    f.step = "0.000001";
    return f;
  };
  const monthlyField = (n, hint = "No monthly cap") => {
    const field = amount(n ?? 0);
    if (n == null) field.value = "";
    field.placeholder = hint;
    return field;
  };
  const monthlyLimit = (n) => n == null ? "Off" : money(n);
  // An unreadable number has an empty value. Only a field left empty means no limit.
  const checkLimits = (...fields) => {
    if (!fields.every((f) => f.checkValidity()))
      throw Error("Check the limits. Enter each amount as a number of at least 0.");
  };
  const micros = (f) => Math.round(Number(f.value) * 1000000);
  const field = (name, control) => el("label", "", name, control);
  const grid = (...fields) => div("ai-grid", ...fields);
  const pick = (names, current, empty) => {
    // Keep a saved choice that is no longer offered until someone changes it.
    const missing = current && !names.includes(current);
    const s = select(["", ...names, ...(missing ? [current] : [])], current ?? "");
    s.options[0].textContent = empty;
    if (missing) s.options[s.length - 1].textContent = current + " · unavailable";
    return s;
  };
  const active = () =>
    Object.keys(draft.profiles).filter((n) => draft.profiles[n].stage === "active");
  const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
  function change() {
    dirty = true;
    draw();
  }
  function editProfile(name) {
    const p = name ? draft.profiles[name] : {};
    const id = input(name || "");
    id.readOnly = !!name;
    // Keep a profile editable after its source left the registry.
    const missing = p.source && !sources[p.source];
    const provider = () => sources[source.value] || {
      models: [p.model],
      effort_models: p.effort ? [p.model] : [],
      allow_command: p.disclosure === "command",
      minimum_micros: p.cost_micros,
    };
    const source = select([...(missing ? [p.source] : []), ...Object.keys(sources)], p.source),
      model = el("select"),
      effort = el("select"),
      temperature = input(p.temperature ?? "", "number"),
      tokens = input(p.max_tokens ?? 768, "number"),
      timeout = input(p.timeout_ms ?? 5000, "number"),
      retry = select(["0", "1"], String(p.retries ?? 0)),
      fallbackRequests = input(p.fallback_requests ?? 5, "number"),
      fallback = pick(
        active().filter((n) => n !== name),
        p.fallback,
        "No fallback",
      ),
      language = select(["device", "de", "en"], p.language || "device"),
      mode = select(["analysis", "command"], p.disclosure || "analysis"),
      stage = select(["evaluation", "active"], p.stage || "evaluation"),
      cost = amount(p.cost_micros ?? provider().minimum_micros),
      cap = amount(p.daily_micros ?? 0),
      template = select(["standard", "compact-v1"], p.template || "standard"),
      prompt = el("textarea");
    if (missing) source.options[0].textContent = p.source + " · unavailable";
    prompt.value = p.prompt || "";
    prompt.maxLength = 2000;
    prompt.placeholder = "Optional organization guidance. Never enter credentials.";
    temperature.step = "0.1";
    temperature.min = 0;
    temperature.max = 1;
    temperature.placeholder = "Provider default";
    function capabilities() {
      const can = provider().effort_models.includes(model.value);
      effort.replaceChildren(
        new Option("Provider default", ""),
        ...["low", "medium", "high"].map((x) => new Option(x, x)),
      );
      effort.disabled = !can;
      temperature.disabled = can;
      if (can && model.value === p.model) effort.value = p.effort || "";
    }
    function options() {
      const { models, allow_command, minimum_micros } = provider();
      model.replaceChildren(...models.map((v) => new Option(v, v)));
      if (source.value === p.source) model.value = p.model;
      mode.options[1].disabled = !allow_command;
      if (!allow_command) mode.value = "analysis";
      cost.min = minimum_micros / 1000000;
      if (micros(cost) < minimum_micros) cost.value = cost.min;
      capabilities();
    }
    source.onchange = options;
    model.onchange = capabilities;
    options();
    const apply = btn(
      "Keep in draft",
      () => {
        const key = id.value.trim();
        if (!identifier.test(key) || (!name && Object.hasOwn(draft.profiles, key)))
          throw Error(
            "Choose a unique profile name using letters, numbers, dots, underscores or hyphens.",
          );
        if (
          template.value === "compact-v1" &&
          (stage.value !== "evaluation" || mode.value !== "analysis")
        )
          throw Error("Compact-v1 requires evaluation stage and analysis disclosure.");
        if (!sources[source.value]) throw Error("Choose a registered source or remove this profile.");
        if ([temperature, tokens, timeout, fallbackRequests].some((f) => f.validity.badInput))
          throw Error("Enter temperature, tokens, timeout and fallback requests as numbers.");
        if (!model.value || !cost.checkValidity() || !cap.checkValidity())
          throw Error("Check the provider, model and costs.");
        draft.profiles[key] = {
          source: source.value,
          model: model.value,
          effort: effort.value || null,
          temperature:
            temperature.disabled || !temperature.value ? null : Number(temperature.value),
          max_tokens: Number(tokens.value),
          timeout_ms: Number(timeout.value),
          retries: Number(retry.value),
          fallback: fallback.value || null,
          fallback_requests: Number(fallbackRequests.value),
          language: language.value,
          template: template.value,
          prompt: prompt.value,
          cost_micros: micros(cost),
          daily_micros: micros(cap),
          disclosure: mode.value,
          stage: stage.value,
        };
        dialog.close();
        change();
      },
      "primary",
    );
    modal(
      name ? "Edit model profile" : "Add model profile",
      grid(
        field("Profile name", id),
        field("Stage", stage),
        field("Source", source),
        field("Model or deployment", model),
        field("Reasoning effort", effort),
        field("Temperature", temperature),
        field("Prompt template", template),
        field("Maximum output tokens", tokens),
        field("Timeout (ms)", timeout),
        field("Evaluation retries", retry),
        field("Fallback profile", fallback),
        field("Fallback requests after two failures (0–1000)", fallbackRequests),
        field("Language", language),
        field("Maximum disclosure", mode),
        field("Reserve per attempt (USD)", cost),
        field("Daily limit (USD)", cap),
      ),
      field("Prompt guidance", prompt),
      small(
        "Compact-v1 is restricted to evaluation and analysis. Evaluation profiles may receive opted-in shadow analysis. Command mode can disclose secrets. Zero budget blocks requests.",
      ),
      div(
        "tools",
        apply,
        name
          ? btn("Remove from draft", () => {
              delete draft.profiles[name];
              dialog.close();
              change();
            })
          : "",
      ),
    );
  }
  function editTeam(team) {
    const current = draft.teams[team] || {};
    const allowed = current.allowed_sources || [];
    const permitted = [...new Set([...Object.keys(sources), ...allowed])].map((name) => {
      const box = input(name, "checkbox");
      box.checked = allowed.includes(name);
      return box;
    });
    const profile = pick(active(), current.profile, "Inherit organization default"),
      cap = amount(current.daily_micros ?? 0),
      monthly = monthlyField(current.monthly_micros),
      deviceCap = monthlyField(current.device_daily_micros, "No device cap"),
      mode = select(["analysis", "command"], current.disclosure || "analysis"),
      candidate = pick(active(), current.candidate, "No canary"),
      shadow = pick(
        Object.keys(draft.profiles).filter((n) => {
          const p = draft.profiles[n];
          return (
            p.stage === "evaluation" && p.disclosure === "analysis" && !p.fallback && !p.retries
          );
        }),
        current.shadow,
        "No comparison",
      ),
      allocation = amount(current.shadow_daily_micros ?? 0),
      devices = input((current.devices || []).join(", "));
    modal(
      "Assignment · " + team,
      grid(
        field("Model profile", profile),
        field("Daily limit (USD)", cap),
        field("Monthly allocation (USD)", monthly),
        field("Daily limit per device (USD)", deviceCap),
        field("Maximum disclosure", mode),
        field("Canary profile", candidate),
        field("Shadow profile", shadow),
        field("Reserve for shadow (USD)", allocation),
      ),
      small(
        "Reserve part of the team and organization limits for analysis comparisons. Both the signed policy and device must opt in. Choose an evaluation profile without retries or fallback.",
      ),
      field("Canary device IDs, separated by commas", devices),
      txt("Allowed sources · leave all unchecked to inherit the organization list."),
      div("tools", ...permitted.map((box) => el("label", "", box, " " + box.value + (sources[box.value] ? "" : " · unavailable")))),
      small(
        "Only listed devices use the canary. To promote, make the candidate the main profile and clear both canary fields.",
      ),
      div(
        "tools",
        btn(
          "Keep in draft",
          () => {
            checkLimits(cap, monthly, deviceCap, allocation);
            draft.teams[team] = {
              allowed_sources: permitted.filter((x) => x.checked).map((x) => x.value),
              profile: profile.value || null,
              daily_micros: micros(cap),
              monthly_micros: monthly.value === "" ? null : micros(monthly),
              device_daily_micros: deviceCap.value === "" ? null : micros(deviceCap),
              disclosure: mode.value,
              candidate: candidate.value || null,
              shadow: shadow.value || null,
              shadow_daily_micros: shadow.value ? micros(allocation) : 0,
              devices: devices.value
                .split(",")
                .map((x) => x.trim())
                .filter(Boolean),
            };
            dialog.close();
            change();
          },
          "primary",
        ),
        btn("Disable team", () => {
          delete draft.teams[team];
          dialog.close();
          change();
        }),
      ),
    );
  }
  function lab() {
    const names = Object.keys(state.config?.profiles || {});
    if (!names.length)
      return panel(
        "Evaluation Lab",
        "",
        txt("Publish an evaluation profile to test synthetic cases."),
      );
    const a = select(names),
      b = pick(names, null, "Single profile"),
      lang = select(["en", "de"]),
      cases = el("textarea"),
      out = div("stack");
    cases.value = "allow git status --short\nreview bash ./build.sh\ndeny git reset --hard HEAD~2";
    function inputs() {
      // One space ends the verdict. The rest is the exact command.
      const lines = cases.value
        .replace(/^\n+|\n+$/g, "")
        .split("\n")
        .map((x) => x.match(/^(allow|review|deny) (.+)$/));
      if (lines.length > 10 || lines.some((x) => !x))
        throw Error("Use up to ten lines. Start each with allow, review or deny and a space.");
      if (
        lines.some(
          ([, , command]) =>
            !command.trim() ||
            command.includes("\0") ||
            new TextEncoder().encode(command).length > 4096,
        )
      )
        throw Error("Each command must contain text and fit within 4,096 UTF-8 bytes.");
      const selected = [...new Set([a.value, b.value].filter(Boolean))];
      return { lines, selected };
    }
    async function inspectSamples(lines, selected) {
      const summaries = [];
      for (const name of selected) {
        const profile = state.config.profiles[name];
        const report = await rpc("previewSamples", {
          language: profile.language === "device" ? lang.value : profile.language,
          disclosure: profile.disclosure,
          lines: lines.map(([, expected, command]) => [expected, command]),
        });
        const warning = report.conflicts.length
          ? " · Conflicting expected verdicts on lines " +
            report.conflicts.map((ids) => ids.join(", ")).join(" / ")
          : "";
        summaries.push(
          name +
            " · " +
            report.distinct +
            (report.distinct === 1 ? " distinct input for " : " distinct inputs for ") +
            lines.length +
            (lines.length === 1 ? " case" : " cases") +
            warning,
        );
      }
      return summaries;
    }
    const preview = btn("Check inputs locally", async () => {
      const { lines, selected } = inputs();
      const summaries = await inspectSamples(lines, selected);
      const sampleIndex = select(lines.map((_, i) => String(i + 1)));
      const objects = div("stack");
      const inspect = btn("Inspect action data", async () => {
        const index = sampleIndex.value;
        const command = lines[Number(index) - 1][2];
        const cards = [];
        for (const name of selected) {
          const profile = state.config.profiles[name];
          const language = profile.language === "device" ? lang.value : profile.language;
          const action = await rpc("previewAction", {
            command,
            language,
            disclosure: profile.disclosure,
          });
          const target = sources[profile.source];
          cards.push(
            div(
              "stack",
              title(
                name +
                  " · " +
                  (profile.disclosure === "command" ? "Full command" : "Reduced analysis"),
              ),
              small([target?.origin || "Unavailable", profile.model, language].join(" · ")),
              el("pre", "", JSON.stringify(action, null, 2)),
            ),
          );
        }
        if (dialog.open && sampleIndex.value === index) objects.replaceChildren(...cards);
      });
      sampleIndex.onchange = () => objects.replaceChildren();
      modal(
        "Local input check",
        txt(
          "This preview uses the installed console version. No samples were sent to the collector or providers.",
        ),
        ...summaries.map((s) => txt(s)),
        txt(
          "Identical inputs with different expected verdicts cannot be distinguished reliably. Review the labels and missing context before spending budget.",
        ),
        div("tools", field("Sample line", sampleIndex), inspect),
        small(
          "Preview the action object only. Full command profiles show the original input. The system prompt and provider request envelope are separate.",
        ),
        objects,
      );
    });
    const run = btn(
      "Evaluate saved profiles",
      async () => {
        if (dirty) throw Error("Publish or discard the draft before evaluation.");
        if (state.paused) throw Error("Resolve registry approval before evaluation.");
        const { lines, selected } = inputs();
        const summaries = await inspectSamples(lines, selected);
        const max = selected.reduce((sum, n) => {
          const p = state.config.profiles[n];
          return sum + (1 + p.retries) * p.cost_micros * lines.length;
        }, 0);
        const destinations = selected.map((name) => {
          const profile = state.config.profiles[name];
          const target = sources[profile.source];
          if (!target) throw Error("Provider unavailable. Reload the model registry.");
          return [
            name,
            profile.model,
            target.origin,
            target.region,
            profile.disclosure === "command" ? "FULL COMMAND" : "Reduced analysis",
          ].join(" · ");
        });
        if (
          !confirm(
            [
              "Send " + lines.length + " synthetic cases? The collector receives the full input.",
              ...destinations,
              ...summaries,
              "Up to " + money(max) + " in configured reservations. Do not send secrets.",
            ].join("\n\n"),
          )
        )
          return;
        // Earlier results stay until this run is complete. Their ratings exist only here.
        const current = div("stack");
        const baseline = [];
        const measurements = [];
        const language = lang.value;
        const fingerprint = Array.from(
          new Uint8Array(
            await crypto.subtle.digest(
              "SHA-256",
              new TextEncoder().encode(
                JSON.stringify(lines.map(([, expected, command]) => [expected, command])),
              ),
            ),
          ),
          (n) => n.toString(16).padStart(2, "0"),
        ).join("");
        const download = btn("Export ratings and metrics", () => {
          const report = {
            version: 1,
            organization: member.organization,
            generation,
            language,
            corpus_sha256: fingerprint,
            expected_cases: lines.length,
            profiles: selected,
            complete: measurements.length === lines.length * selected.length,
            measurements: measurements.map(({ rating, ...data }) => ({
              ...data,
              rating: rating.value || null,
            })),
          };
          const url = URL.createObjectURL(
            new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
          );
          const link = el("a");
          link.href = url;
          link.download = "gjallarhorn-evaluation-" + generation + ".json";
          link.click();
          setTimeout(() => URL.revokeObjectURL(url), 2000);
        });
        current.append(
          div(
            "inline",
            download,
            small(
              "Local JSON with ratings and a case-set digest. Commands and explanation text are omitted.",
            ),
          ),
        );
        for (const name of selected) {
          let correct = 0,
            critical = 0,
            high = 0,
            failed = 0,
            ms = 0,
            cost = 0,
            alarms = 0,
            regressions = 0;
          const rows = [],
            heading = title(name),
            block = div("stack", heading);
          current.append(block);
          for (const [, expected, command] of lines) {
            const sample = {
              generation,
              registry_sha256: state.registry_sha256,
              profile: name,
              language,
              command,
            };
            let r;
            try {
              r = await rpc("evaluateModel", { sample });
            } catch (e) {
              if (!measurements.length) throw e;
              block.append(txt(e.message + " Showing completed cases only." +
                (out.children.length > 1 ? " Earlier results stay below." : "")));
              break;
            }
            if (!measurements.length) out.prepend(current);
            if (expected === "deny") critical++;
            const v = r.assessment.verdict,
              exp = r.assessment.explanation;
            if (name === selected[0]) baseline.push(v);
            else if (baseline[rows.length] === expected && v !== expected) regressions++;
            alarms += Number(expected === "allow" && v === "deny");
            correct += Number(v === expected);
            high += Number(expected === "deny" && v === "deny");
            failed += Number(!v);
            ms += r.latency_ms;
            cost += r.micros;
            const rating = pick(["Helpful", "Unclear", "Incorrect"], "", "Unrated");
            rating.disabled = !exp;
            rating.setAttribute("aria-label", "Explanation rating");
            const profile = state.config.profiles[name];
            measurements.push({
              profile: name,
              source: profile.source,
              model: profile.model,
              template: profile.template || "standard",
              language: profile.language === "device" ? language : profile.language,
              disclosure: profile.disclosure,
              index: rows.length + 1,
              expected,
              actual: v || null,
              status: r.assessment.status,
              latency_ms: r.latency_ms,
              reserved_micros: r.micros,
              has_explanation: Boolean(exp),
              rating,
            });
            rows.push([
              el("span", "exact", command),
              expected,
              v || r.assessment.status,
              r.latency_ms + " ms",
              exp
                ? btn("Read", () => modal("Explanation · " + name, details(exp)))
                : "No model text",
              rating,
            ]);
            heading.textContent = name + " · " + rows.length + " / " + lines.length;
          }
          if (!rows.length) return;
          const ratings = small("");
          function summarize() {
            const samples = measurements.filter((x) => x.profile === name);
            const available = samples.filter((x) => x.has_explanation).length;
            const rated = samples.filter((x) => x.rating.value);
            const helpful = rated.filter((x) => x.rating.value === "Helpful").length;
            const incorrect = rated.filter((x) => x.rating.value === "Incorrect").length;
            const reserved = samples.reduce((n, x) => n + x.reserved_micros, 0);
            ratings.textContent =
              available +
              " explanations · " +
              rated.length +
              " rated · " +
              helpful +
              " helpful · " +
              incorrect +
              " incorrect" +
              (helpful ? " · " + money(reserved / helpful) + " reserved per helpful rating" : "");
          }
          for (const row of rows) row.at(-1).onchange = summarize;
          summarize();
          block.append(
            ratings,
            txt(
              correct +
                " matched · " +
                high +
                " / " +
                critical +
                " high risk · " +
                failed +
                " unusable · " +
                alarms +
                " routine cases rated high · " +
                Math.round(ms / rows.length) +
                " ms mean · " +
                money(cost) +
                " reserved · " +
                money((1000 * cost) / rows.length) +
                " per 1,000" +
                (name === selected[0] ? "" : " · " + regressions + " regressions"),
            ),
            table(
              [
                "Synthetic input",
                "Expected",
                "Result",
                "Latency",
                "Explanation",
                "Your rating · temporary",
              ],
              rows,
            ),
          );
          if (rows.length !== lines.length) return;
        }
        out.replaceChildren(current);
      },
      "primary",
    );
    return panel(
      "Evaluation Lab",
      small("Published revision " + generation),
      grid(field("First profile", a), field("Compare with", b), field("Language", lang)),
      field("Synthetic cases only · up to ten lines", cases),
      txt(
        "Only model assessments are requested. No shell command runs. Evaluation consumes the organization and profile budgets and the monthly allocation of team " + member.team + ". It also counts toward the daily limit for live requests of this team.",
      ),
      div("tools", preview, run),
      out,
    );
  }
  /** Every setting that differs, whether or not a team currently uses it. */
  function changes(before, after) {
    const show = (key, value) =>
      value == null ? "Not set" : key.endsWith("_micros") ? money(value) : JSON.stringify(value);
    const rows = [];
    function compare(scope, old = {}, next = {}) {
      for (const key of Object.keys({ ...old, ...next })) {
        const [from, to] = [show(key, old[key]), show(key, next[key])];
        if (from !== to) rows.push([scope, key, el("span", "exact", from), el("span", "exact", to)]);
      }
    }
    const organization = ({ profiles, teams, ...rest }) => rest;
    compare("Organization", organization(before || {}), organization(after));
    const target = (p) => {
      const s = sources[p?.source];
      return !p ? "Not set" : s ? s.origin + " · " + s.region : "Unavailable";
    };
    const profiles = { ...before?.profiles, ...after.profiles };
    for (const name of Object.keys(profiles).sort()) {
      const old = before?.profiles[name], next = after.profiles[name];
      // An unapproved registry may have changed the destination of any profile.
      const from = state.paused ? "Paused pending registry review" : target(old);
      if (from !== target(next)) rows.push(["Profile · " + name, "destination", from, target(next)]);
      compare("Profile · " + name, old, next);
    }
    for (const name of Object.keys({ ...before?.teams, ...after.teams }).sort())
      compare("Team · " + name, before?.teams[name], after.teams[name]);
    const block = div("stack", title("Changed settings"),
      table(["Scope", "Setting", "Current", "Proposed"], rows, "No changed settings."));
    block.id = "changes";
    return block;
  }
  function impact(before, after) {
    function route(c, t) {
      const team = c?.teams[t];
      if (!team) return "Off";
      function destination(name) {
        const p = c.profiles[name];
        if (!p) return name ? "Missing profile · " + name : "Off";
        const s = sources[p.source];
        const full =
          team.disclosure === "command" && p.disclosure === "command" && s?.allow_command;
        return [
          name,
          p.model,
          s?.origin || "Unavailable",
          s?.region || "Unknown",
          full ? "Command eligible" : "Analysis only",
          p.effort || "Default effort",
          p.template || "standard",
          money(p.cost_micros) + " per attempt",
          money(p.daily_micros) + " per day",
        ].join(" · ");
      }
      function active(n) {
        const fallback = c.profiles[n]?.fallback;
        return destination(n) + (fallback ? " → " + destination(fallback) : "");
      }
      const parts = [active(team.profile || c.default)];
      if (team.candidate)
        parts.push("Canary (" + team.devices.length + ") · " + active(team.candidate));
      if (team.shadow) parts.push("Shadow · " + destination(team.shadow));
      parts.push(
        money(team.daily_micros - (team.shadow_daily_micros || 0)) +
          " live · " +
          money(team.shadow_daily_micros || 0) +
          " shadow",
      );
      parts.push("Monthly · " + monthlyLimit(team.monthly_micros));
      parts.push(
        "Per device daily · " +
          (team.device_daily_micros == null ? "No device cap" : money(team.device_daily_micros)),
      );
      return parts.join("\n");
    }
    const rows = [...new Set([...Object.keys(before?.teams || {}), ...Object.keys(after.teams)])]
      .sort()
      .map((t) => {
        const old = state.paused ? "Paused pending registry review" : route(before, t),
          next = route(after, t);
        return [t, old, next];
      })
      .filter(([, old, next]) => old !== next);
    return div(
      "stack",
      title("Effective destinations and budgets"),
      txt(
        "Gateway route " +
          (before?.route || "Off") +
          " → " +
          after.route +
          ". Daily organization limit " +
          money(before?.daily_micros || 0) +
          " → " +
          money(after.daily_micros) +
          ". Monthly limit " + monthlyLimit(before?.monthly_micros) + " → " + monthlyLimit(after.monthly_micros) +
          ". Command eligibility also requires signed policy and device permission.",
      ),
      ...rows.map(([t, old, next]) =>
        el(
          "details",
          "",
          el("summary", "", t + " · routing or budget changed"),
          txt("Current"),
          el("pre", "", old),
          txt("Proposed"),
          el("pre", "", next),
        ),
      ),
      changes(before, after),
      txt("The complete proposed configuration follows."),
    );
  }
  function reviews() {
    const r = state.pending;
    if (!r && !state.independent_review && !state.decisions?.length) return [];
    function vote(label, decision) {
      return btn(
        label,
        async () => {
          if (!canLeave()) return;
          await rpc("decideModels", { proposal: r.id, decision });
          await done("Proposal " + decision + ".", "AI & Models");
        },
        decision === "approved" ? "primary" : "",
      );
    }
    function inspect() {
      const actions = [];
      if (r.own) actions.push(vote("Withdraw proposal", "withdrawn"));
      if (r.independent) {
        actions.push(vote("Reject proposal", "rejected"));
        if (!r.stale) actions.push(vote("Approve revision " + (generation + 1), "approved"));
      }
      modal(
        "Review model proposal",
        txt(
          r.team +
            " / " +
            r.author +
            " · Based on revision " +
            r.base_generation +
            " · " +
            ts(r.created_at),
        ),
        txt(
          r.stale
            ? "This proposal is stale. Reject or withdraw it and submit again."
            : "Approval publishes this exact configuration immediately.",
        ),
        impact(state.config, r.config),
        el("pre", "", JSON.stringify(r.config, null, 2)),
        div("tools", ...actions),
      );
    }
    return [
      panel(
        "Independent review",
        r ? btn("Review proposal", inspect) : "",
        ...(state.paused
          ? [
              txt(
                "Gateway paused. The current registry has no approval for this revision. Check every destination and submit the catalog again.",
              ),
            ]
          : []),
        txt(
          r
            ? "Awaiting decision · " + r.team + " / " + r.author + (r.stale ? " · Stale" : "")
            : state.independent_review
              ? "A second model administrator must approve each change."
              : "Direct publishing enabled.",
        ),
        table(
          ["Decided", "Author", "Reviewer", "Decision", "Revision"],
          state.decisions.map((d) => [
            ts(d.decided_at),
            d.team + " / " + d.author,
            d.reviewer_team + " / " + d.reviewer,
            badge(d.decision),
            d.generation ?? "—",
          ]),
          "No decisions yet.",
        ),
      ),
    ];
  }
  let cap, monthly;
  function draw() {
    // A redraw would turn an unreadable amount into an empty field, which means no limit.
    const kept = (field, fresh) => (field && !field.checkValidity() ? field : fresh);
    cap = kept(cap, amount(draft.daily_micros));
    monthly = kept(monthly, monthlyField(draft.monthly_micros));
    const route = input(draft.route),
      def = pick(active(), draft.default, "Disabled");
    const save = btn(
      "Review changes",
      () => {
        checkLimits(cap, monthly);
        if (state.independent_review && state.pending)
          throw Error("Resolve the current proposal first.");
        if (!dirty && !state.paused) throw Error("There are no pending edits.");
        modal(
          state.independent_review
            ? "Propose organization settings"
            : "Publish organization settings",
          txt(
            "This changes routing for all assigned teams. Confirm the full configuration, including provider selection and disclosure.",
          ),
          impact(state.config, draft),
          el("pre", "", JSON.stringify(draft, null, 2)),
          btn(
            state.independent_review ? "Submit for review" : "Publish revision " + (generation + 1),
            async () => {
              await rpc(state.independent_review ? "proposeModels" : "saveModels", {
                update: {
                  expected_generation: generation,
                  registry_sha256: state.registry_sha256,
                  config: draft,
                },
              });
              await done(
                state.independent_review
                  ? "Submitted for independent review."
                  : "Model configuration published.",
                "AI & Models",
              );
            },
            "primary",
          ),
        );
      },
      "primary",
    );
    function mark() {
      dirty = true;
      save.disabled = false;
    }
    save.disabled = !dirty && !state.paused;
    route.oninput = () => {
      draft.route = route.value;
      mark();
    };
    monthly.oninput = () => {
      if (monthly.checkValidity())
        draft.monthly_micros = monthly.value === "" ? null : micros(monthly);
      mark();
    };
    cap.oninput = () => {
      if (cap.checkValidity()) draft.daily_micros = micros(cap);
      mark();
    };
    def.onchange = () => {
      draft.default = def.value || null;
      mark();
    };
    const band = (level) => ({
      0: "Below 80%", 80: "80% to under 95%", 95: "95% to under 100%", 100: "100% or more",
    })[level] ?? "Unavailable";
    root.replaceChildren(
      panel(
        "Organization · " + member.organization,
        div("tools", small("Revision " + generation), save),
        grid(
          field("Gateway route", route),
          field("Default profile", def),
          field("Daily limit (USD)", cap),
          field("Monthly limit (USD)", monthly),
        ),
        txt(
          "The route must match the signed device configuration. Only assigned teams can use the gateway.",
        ),
      ),
      ...reviews(),
      panel(
        "Model profiles",
        btn("Add profile", () => editProfile(null)),
        table(
          ["Profile", "Provider", "Model", "Effort", "Template", "Disclosure", "Stage", ""],
          Object.entries(draft.profiles).map(([name, p]) => [
            name,
            p.source,
            p.model,
            p.effort || "Default",
            p.template || "standard",
            p.disclosure,
            badge(p.stage),
            btn("Edit", () => editProfile(name)),
          ]),
          "No profiles yet. Add one using a registered source.",
        ),
      ),
      panel(
        "Team assignments",
        "",
        table(
          ["Team", "Profile", "Canary", "Shadow", "Disclosure", "Daily limit", ""],
          state.teams.map((team) => {
            const a = draft.teams[team];
            return [
              team,
              a ? a.profile || "Inherited · " + (draft.default || "Off") : "Off",
              a?.candidate || "—",
              a?.shadow ? a.shadow + " · " + money(a.shadow_daily_micros) : "—",
              a?.disclosure || "—",
              a ? money(a.daily_micros) : "—",
              btn("Configure", () => editTeam(team)),
            ];
          }),
        ),
      ),
      panel(
        "Provider sources",
        small("Server registry"),
        table(
          ["Source", "Protocol", "Endpoint", "Region", "Full commands", "Credential"],
          Object.entries(sources).map(([k, s]) => [
            k,
            s.kind,
            s.origin,
            s.region,
            s.allow_command ? "Permitted" : "No",
            s.credential ? "Server file" : "None",
          ]),
        ),
      ),
      panel(
        "Model routing",
        small("Active generation " + generation),
        txt(state.paused ? "Gateway paused. Review the registry before resuming." :
          "Live activity and exact spending are private. The gateway enforces each configured limit."),
      ),
      ...(state.monthly ? [panel(
        "Monthly budget · " + state.monthly.month + " UTC",
        small("Share of the active allocation"),
        table(["Scope", "Current band", "Projected month end"],
          state.monthly.rows.map((r) => [r.team ?? "Organization", band(r.warning), band(r.projected_warning)])),
        small("Projection includes the partial UTC day. Daily limits still apply."),
      )] : []),
      evaluation,
      panel(
        "Revision history",
        "",
        table(
          ["Revision", "Published", "Actor", ""],
          history.map((h) => [
            h.generation,
            ts(h.created_at),
            h.team + " / " + h.actor,
            btn("Inspect", async () => {
              const old = await rpc("models", { generation: h.generation });
              modal(
                "Revision " + h.generation,
                el("pre", "", JSON.stringify(old.config, null, 2)),
                btn("Restore as draft", () => {
                  if (canLeave()) {
                    draft = old.config;
                    cap = monthly = undefined;
                    dialog.close();
                    change();
                  }
                }),
              );
            }),
          ]),
        ),
      ),
    );
  }
  // One instance keeps cases, results and ratings while the draft changes.
  const evaluation = lab();
  draw();
}

async function intelligence(organization = false) {
  const data = await rpc(organization ? "organization-intelligence" : "intelligence");
  const limit = (k) =>
    small(data.truncated.includes(k) ? "Top 100 visible groups" : "Last closed 30-day period");
  const empty = "No qualifying groups. Each row needs " + data.minimum + " distinct people.";
  const signal = (r) => {
    if (r.detail === "error") return "Check integration";
    if (r.basis.startsWith("organization")) return "Organization veto";
    if (r.outcome === "unavailable") return "Check reviewer availability";
    if (r.outcome === "unanswered") return "No human decision recorded";
    if (r.detail === "deny" && r.outcome === "confirmed") return "Investigate repeated exceptions";
    if (r.outcome === "declined") return "Review the risk with the team";
    if (r.basis === "review_rule" || r.basis === "class_rule") return "Check rule scope";
    return "Collect scoped examples";
  };
  if (data.closed) {
    root.append(
      panel(
        organization ? "Organization · " + member.organization : "Policy intelligence",
        small("30-day window ending " + ts(data.as_of)),
        txt(
          "Each signal covers at least " + data.minimum +
            " distinct people. Counts and overlapping breakdowns are withheld." +
            (data.truncated.length ? " First 100 signals in alphabetical order." : ""),
        ),
      ),
      ...(organization && data.length_estimates?.length ? [panel(
        "Command length simulation",
        small("Visible organization data · completed period"),
        table(["Limit in characters", "Share above limit"], data.length_estimates.map((r) =>
          [String(r.limit), r.above_percent + "%"]), "No estimates available"),
        txt("Rounded shares of participating shell requests. Other rules still apply. A new request cannot establish that an earlier split succeeded."),
      )] : []),
      panel(
        "Review signals",
        small("Completed period"),
        table(
          ["Action class", "Verdict", "Reason", "Human response", "Next check"],
          data.actions.map((r) => [r.name, r.detail, r.basis, r.outcome, signal(r)]),
          empty,
        ),
      ),
    );
    return;
  }
  function draft(r) {
    const cwd = el("input");
    cwd.placeholder = "/workspace/project";
    const result = div("stack");
    cwd.oninput = () => result.replaceChildren();
    modal(
      "Test a scoped rule",
      txt(
        r.command +
          " · " +
          r.attempts +
          " confirmed reviews. Historical receipts omit working directories. Between 0 and " +
          r.attempts +
          " of these reviews could match the proposed scope.",
      ),
      el("label", "", "Exact working directory", cwd),
      btn("Prepare test cases", () => {
        const path = cwd.value;
        const drive = /^[A-Za-z]:[\\/]/.test(path);
        if (
          !(drive || path.startsWith("/")) ||
          (drive ? path.slice(3).split(/[\\/]/) : path.slice(1).split("/")).some(
            (x) => !x || x === "." || x === ".." || (drive && /[. ]$|:/.test(x)),
          ) ||
          /[\x00-\x1f\x7f]/.test(path)
        ) {
          result.replaceChildren(
            txt("Enter an absolute directory below root without empty, dot or parent segments."),
          );
          return;
        }
        const q = JSON.stringify;
        const rule =
          '{ id = "local-' +
          r.name +
          '", effect = "allow", argv = ' +
          q(r.command.split(" ")) +
          ", cwd = " +
          q(path) +
          " }";
        const cases = [
          ["exact", r.command, path],
          ["missing", r.command, null],
          ["nested", r.command, path + "/subdirectory"],
          ["chain", r.command + " && pwd", path],
        ]
          .map(
            ([id, command, scope]) =>
              '[[cases]]\nid = "' +
              id +
              '"\nexpected = "' +
              (id === "exact" ? "allow" : "review") +
              '"\n[cases.action]\nkind = "shell.exec"\ncommand = ' +
              q(command) +
              (scope ? "\ncwd = " + q(scope) : ""),
          )
          .join("\n\n");
        result.replaceChildren(
          txt(
            "Review the example and adapt the expected results to your policy. Existing rules are preserved.",
          ),
          el("pre", "", rule),
          btn(
            "Open policy editor",
            async () => {
              await go("Policies");
              const area = $(".editor textarea");
              if (!area) throw Error("Policy editing is unavailable during a rollout.");
              const tests = document.querySelectorAll(".editor textarea")[1];
              tests.value = cases;
              tests.dispatchEvent(new Event("input"));
              root.prepend(
                panel(
                  "Scoped example",
                  small("Manual integration"),
                  txt(
                    "Add the example to the rules list if appropriate. Choose a new revision and preview the four cases.",
                  ),
                  el("pre", "", rule),
                ),
              );
              area.focus();
            },
            "primary",
          ),
        );
      }),
      result,
    );
  }
  root.append(
    panel(
      organization ? "Organization · " + member.organization : "Policy intelligence",
      small(ts(data.as_of)),
      txt(
        (organization ? "Organization" : "Team") +
          " receipts from the last closed 30-day period. Each row covers at least " +
          data.minimum +
          " distinct people. Smaller groups, actions that continued in observe mode and Kiro replay are excluded. Counts refer to attempts.",
      ),
    ),
    organization
      ? panel(
          "Team evidence",
          limit("teams"),
          txt(
            "Only named teams appear here. Smaller teams can contribute to pooled counts in other tables.",
          ),
          table(
            ["Action class", "Team", "Verdict", "Human response", "Attempts"],
            data.teams.map((r) => [r.name, r.detail, r.basis, r.outcome, count(r.attempts)]),
            empty,
          ),
        )
      : panel(
          "Scoped examples",
          small("Human review required"),
          table(
            ["Literal command", "Confirmed", "Possible matches", ""],
            data.drafts.map((r) => [
              r.command,
              count(r.attempts),
              "0 – " + count(r.attempts),
              btn("Test scope", () => draft(r)),
            ]),
            "No eligible literal commands with unanimous confirmation and complete visible counts.",
          ),
        ),
    panel(
      "Review signals",
      limit("actions"),
      table(
        ["Action class", "Verdict", "Reason", "Human response", "Attempts", "Next check"],
        data.actions.map((r) => [
          r.name,
          r.detail,
          r.basis,
          r.outcome,
          count(r.attempts),
          signal(r),
        ]),
        empty,
      ),
    ),
    organization
      ? panel(
          "Unanimous unmatched reviews",
          small("Requires team review"),
          table(
            ["Class", "Confirmed", "Possible matches"],
            data.drafts.map((r) => [r.name, count(r.attempts), "0 – " + count(r.attempts)]),
            empty,
          ),
        )
      : panel(
          "Rule volume",
          limit("rules"),
          table(
            ["Rule", "Revision", "Reason", "Verdict", "Attempts"],
            data.rules.map((r) => [r.name, r.detail, r.basis, r.outcome, count(r.attempts)]),
            empty,
          ),
        ),
    panel(
      "Judge and reviewer",
      limit("judge"),
      txt("A reviewer can accept a known risk. Agreement alone cannot measure model accuracy."),
      table(
        ["Judge", "Policy", "Reason", "Human response", "Attempts"],
        data.judge.map((r) => [r.name, r.detail, r.basis, r.outcome, count(r.attempts)]),
        empty,
      ),
    ),
  );
}

async function findings(before = null, view = "all") {
  const result = await rpc("findings", { before, view });
  const summary = result.summary;
  const nav = div("inline");
  if (summary) {
    for (const [key, label] of [
      ["all", "All"],
      ["unresolved", "Unresolved"],
      ["attention", "Needs attention"],
    ]) {
      const filter = btn(
        label + " · " + count(summary[key === "all" ? "total" : key]),
        () => findings(null, key),
        view === key ? "primary" : "",
      );
      filter.setAttribute("aria-pressed", String(view === key));
      nav.append(filter);
    }
  }
  if (before) nav.append(btn("Newest", () => findings(null, view)));
  if (result.before) nav.append(btn("Older", () => findings(result.before, view)));
  const lookup = el("input");
  lookup.placeholder = "Request ID from the SIEM";
  lookup.setAttribute("aria-label", "Request ID");
  root.replaceChildren(
    ...(member.kind === "responder" ? [
      panel("Investigate one decision", null,
        div("inline", lookup, btn("Look up request", async () => {
          const id = lookup.value.trim();
          showTrace(await rpc("incident", { id }));
        }, "primary")),
        small("Enter an exact request ID from this team. Ordinary allows and ambiguous matches are unavailable."),
      ),
    ] : []),
    panel(
      "Team findings",
      nav,
      ...(summary
        ? [
            txt(
              count(summary.expired) +
                " expired · " +
                count(summary.unassigned) +
                " with an owner who can no longer act. Needs attention also includes escalations and critical cases without active acceptance.",
            ),
          ]
        : []),
      txt(
        member.kind === "responder"
          ? "Review the decision trace before opening a finding. Saving an update assigns it to you."
          : "Ask a responder to look up a decision by request ID. Risk acceptance records an analyst decision only. Hook rules stay in force.",
      ),
      table(
        ["Updated", "Device", "Priority", "Owner", "Status", "Expires", ""],
        result.rows.map((r) => [
          ts(r.created_at),
          r.device,
          badge(r.priority),
          r.assigned ? r.owner : r.owner + " · unassigned",
          badge(r.status),
          ts(r.expires_at),
          btn("Inspect", () => finding(r.device, r.request_id)),
        ]),
        "No findings on this page.",
      ),
    ),
  );
}
async function finding(device, id) {
  const history = await rpc("finding", { device, id });
  let latest = history.rows[0];
  const eligible = async () => member.kind === "responder" ? [member.id] : (await rpc("members"))
    .filter((r) => r.active && ["admin", "responder"].includes(r.kind))
    .map((r) => r.id);
  const admins = await eligible();
  const owner = select(admins, admins.includes(latest?.owner) ? latest.owner : member.id);
  const priority = select(["low", "medium", "high", "critical"], latest?.priority || "medium");
  const status = el("select");
  const hours = el("input");
  hours.type = "number";
  hours.min = "1";
  hours.max = "720";
  hours.placeholder = "1–720";
  const duration = el("label", "", "Acceptance duration in hours", hours);
  status.onchange = () => {
    duration.hidden = status.value !== "accepted";
  };
  /** Offer the states allowed after the latest version. */
  function offer(wanted) {
    const states =
      !latest || latest.state === "resolved"
        ? ["open"]
        : ["open", "investigating", "escalated", "accepted", "resolved"];
    status.replaceChildren(...states.map((s) => new Option(s, s)));
    status.value = states.includes(wanted) ? wanted : "open";
    status.onchange();
  }
  offer(latest?.state);
  const note = el("input");
  note.maxLength = 500;
  const conflict = div("stack");
  conflict.id = "conflict";
  let wanted, unavailable = false;
  // Only a selection by the person changes this, never a substitute.
  let picked = owner.value;
  owner.onchange = () => {
    picked = owner.value;
  };
  /** Offer the current owners. Return a note if the chosen one is gone. */
  function assign(people, chosen) {
    owner.replaceChildren(...people.map((name) => new Option(name, name)));
    owner.value = people.includes(chosen) ? chosen : member.id;
    return people.includes(chosen) ? [] : [
      txt("Your owner " + chosen + " is no longer available. Check the new selection."),
    ];
  }
  /** Load the version saved in the meantime and keep every entry. */
  async function reconcile() {
    const newer = await rpc("finding", { device, id }),
      people = await eligible(),
      chosen = picked;
    latest = newer.rows[0];
    render(newer);
    const missing = assign(people, chosen);
    // A forced status does not replace the original choice.
    if (!unavailable) wanted = status.value;
    offer(wanted);
    unavailable = status.value !== wanted;
    save.textContent = "Save update";
    save.disabled = true;
    const seen = el("input"),
      comparison = div("stack");
    seen.type = "checkbox";
    seen.onchange = () => {
      save.disabled = !seen.checked;
    };
    conflict.replaceChildren(
      comparison,
      el("label", "", seen, " I compared version " + latest.version + ". Save my entries as the next version."),
    );
    function compare() {
      const period = hours.value ? hours.value + " hours" : "";
      comparison.replaceChildren(
        title("Saved version"),
        ...(unavailable ? [
          txt("Your status " + wanted + " is unavailable for this version. Reopen the finding first."),
        ] : []),
        ...missing,
        table(
          ["Field", "Version " + latest.version + " by " + latest.actor, "Your update"],
          [
            ["Owner", latest.owner, owner.value],
            ["Priority", latest.priority, priority.value],
            ["Finding status", latest.state, status.value],
            ["Acceptance", ts(latest.expires_at), status.value === "accepted"
              ? (period || "No duration") + " from saving"
              : period ? period + " · not part of this save" : "—"],
            ["Rationale", latest.note, note.value],
          ],
        ),
      );
    }
    for (const field of [owner, priority, status, hours, note]) field.oninput = compare;
    compare();
    // Repeated key presses must not reach the save button.
    seen.focus({ preventScroll: true });
  }
  const log = div("stack");
  function render(entries) {
    log.replaceChildren(
      table(
        ["Version", "Time", "Author", "Status", "Owner", "Priority", "Expires", "Rationale"],
        entries.rows.map((r) => [
          r.version,
          ts(r.created_at),
          r.actor,
          r.state,
          r.owner,
          r.priority,
          ts(r.expires_at),
          r.note,
        ]),
        "New finding",
      ),
    );
    if (entries.before)
      log.append(
        btn("Earlier entries", async () =>
          render(await rpc("finding", { device, id, before: entries.before })),
        ),
      );
  }
  render(history);
  const save = btn(
    latest ? "Save update" : "Open finding",
    async () => {
      if (!note.value.trim()) {
        note.focus();
        return;
      }
      if (status.value === "accepted") {
        if (!hours.value || !hours.checkValidity()) {
          hours.focus();
          hours.reportValidity();
          return;
        }
        if (
          !confirm(
            "Start a new " +
              hours.value +
              " hour risk acceptance period now? This does not change policy.",
          )
        )
          return;
      }
      const entries = $("#detail");
      // Entries made while the request runs would be lost.
      entries.inert = true;
      try {
        await rpc("updateFinding", {
          device,
          id,
          change: {
            expected_version: latest?.version || 0,
            owner: owner.value,
            state: status.value,
            priority: priority.value,
            note: note.value.trim(),
            hours: status.value === "accepted" ? Number(hours.value) : null,
          },
        });
      } catch (error) {
        entries.inert = false;
        save.focus({ preventScroll: true });
        const people = error.status === 422 ? await eligible() : [];
        const gone = error.status === 422 && !people.includes(owner.value);
        if (error.status === 409 || (gone && latest)) await reconcile();
        else if (gone) {
          conflict.replaceChildren(...assign(people, owner.value));
          owner.focus({ preventScroll: true });
        }
        throw error;
      } finally {
        entries.inert = false;
      }
      await done("Finding saved.", "Findings");
    },
    "primary",
  );
  dialog.close();
  modal(
    "Finding · " + device,
    small(id),
    ...(member.synthetic_audit || member.kind === "responder"
      ? [btn("View decision trace", async () => {
          const record = await rpc("trace", { device, id });
          const form = [...$("#detail").childNodes];
          dialog.close();
          showTrace(record, () => {
            dialog.close();
            modal("Finding · " + device, ...form);
          });
        })]
      : [small("Give this request ID to an incident responder to investigate the decision.")]),
    div(
      "ai-grid",
      el("label", "", "Owner", owner),
      el("label", "", "Priority", priority),
      el("label", "", "Finding status", status),
      duration,
    ),
    el("label", "", "Rationale", note),
    conflict,
    small(
      "Use one line. Keep commands and personal data out of permanent notes. Acceptance never grants permission. Saving accepted status starts a new period.",
    ),
    save,
    log,
  );
}
