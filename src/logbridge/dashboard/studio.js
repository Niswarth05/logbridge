import { renderHistory, renderReprocessing } from "./reprocessing.js";
import { reviewColumns } from "./columns.js";
import { editMappings } from "./mapping-editor.js";
import { aliasNote, button, sectionHeader, table, types } from "./studio-ui.js";
import { api, node, pageHeading, stateNote } from "./ui.js";

const endpoint = "/unknown/groups";
const sections = ["Overview", "Samples", "Structure", "Columns", "Suggested mappings", "Reprocess samples"];
const evidenceNames = {
  valid_epoch: "Representable Unix times", valid_ip: "Valid IP addresses", valid_port: "Valid ports", valid_http_status: "Valid HTTP codes",
  recognized_protocol: "Recognized protocols", recognized_action: "Recognized actions",
  recognized_authentication: "Recognized outcomes", explicit_utc: "Explicit UTC",
  explicit_offset: "Explicit offsets", unknown_local_offset: "Unknown local offsets",
  without_timezone: "Missing time zones", missing_year: "Missing years", invalid_timestamp: "Invalid timestamps",
};
const format = (value) => value === "key_value" ? "Key-value" : value === "delimited" ? "Delimited" : "Undetermined";
const number = (value) => value.toLocaleString();
const shortId = (id) => id.slice(0, 13) + "…" + id.slice(-5);
const separator = (value) => ({ " ": "Space", "\t": "Tab", "|": "Pipe (|)", ",": "Comma (,)", ";": "Semicolon (;)" })[value] ?? "None";
const labels = {
  inferred: ["Inferred", "success"],
  ambiguous_layout: ["Ambiguous layout", "warning"],
  conflicting_layouts: ["Conflicting layouts", "danger"],
  insufficient_evidence: ["Insufficient evidence", ""],
  suggested: ["Suggested", "success"],
  unresolved: ["Unresolved", "warning"],
  conflicting: ["Conflicting", "danger"],
};

function badge(status) {
  const [label, tone] = labels[status];
  return node("span", "badge badge-" + tone, label);
}

function time(value) {
  const display = node("time", "studio-time");
  display.dateTime = value;
  display.title = value;
  display.append(node("span", "", value.slice(0, 10)), node("span", "mono", value.slice(11, 19) + " UTC"));
  return display;
}

function pager(page, move) {
  const footer = node("div", "pagination");
  const { offset, total, limit } = page;
  const controls = node("div", "pagination-buttons");
  const previous = button("Previous", () => move(Math.max(0, offset - limit)));
  const next = button("Next", () => move(offset + limit));
  previous.disabled = !offset;
  next.disabled = offset + limit >= total;
  controls.append(previous, next);
  const range = offset >= total ? "No results" : (offset + 1) + "–" + Math.min(total, offset + limit);
  footer.append(node("span", "", range + " of " + number(total)), controls);
  return footer;
}

function errorNote(error) {
  const message = {
    404: "This group is no longer retained. Return to all groups to see the latest records.",
    409: "Retained samples changed during inspection. Refresh the group before continuing.",
    503: "The database is unavailable. Check the server database and refresh.",
  }[error.status] || "Could not load discovery data. Check the local server and refresh.";
  return stateNote(message, "error");
}

function groupList(page, params) {
  const summary = node("div", "metrics-grid studio-metrics");
  const stats = page.retention;
  for (const [label, count] of [
    ["Unknown groups", page.group_count], ["Retained samples", stats.retained_samples],
    ["Total observations", stats.observations], ["Evicted samples", stats.evicted_samples],
  ]) {
    const metric = node("div", "metric");
    metric.append(node("span", "metric-label", label), node("strong", "metric-value mono", number(count)));
    summary.append(metric);
  }
  const panel = node("section", "panel");
  const head = node("header", "panel-heading studio-toolbar");
  const title = node("div");
  title.append(node("h2", "panel-title", "Unknown formats"),
    node("p", "panel-description", "Most recent first · " + number(stats.evicted_groups) + " groups evicted"));
  const form = node("form", "studio-search");
  form.setAttribute("role", "search");
  const input = node("input");
  input.type = "search";
  input.maxLength = 80;
  input.pattern = "[a-zA-Z0-9\\-]*";
  input.placeholder = "Search by group ID";
  input.setAttribute("aria-label", "Search by group ID");
  input.title = "Use all or part of a group ID, with letters, digits and hyphens.";
  input.value = params.get("q") || "";
  input.autocomplete = "off";
  const submit = node("button", "button", "Search");
  submit.type = "submit";
  form.append(input, submit);
  const setPage = (offset, query = input.value) => {
    const search = new URLSearchParams();
    if (query) search.set("q", query);
    if (offset) search.set("offset", offset);
    location.hash = search.size ? "#studio?" + search : "#studio";
  };
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    setPage(0);
  });
  if (input.value || page.offset) form.append(button("Reset", () => setPage(0, "")));
  head.append(title, form);
  panel.append(head);
  if (!page.groups.length) {
    panel.append(stateNote(page.group_count
      ? "No groups on this page. Reset the search or try a shorter group ID."
      : "No unknown groups yet. Use --parser auto --retain-unknown with --db when parsing or collecting unfamiliar records."));
  } else {
    const rows = page.groups.map((group) => {
      const id = node("a", "event-link mono", shortId(group.group_id));
      const target = new URLSearchParams(params);
      target.set("group", group.group_id);
      id.href = "#studio?" + target;
      id.title = group.group_id;
      id.setAttribute("aria-label", "Inspect group " + group.group_id);
      const layout = node("div");
      layout.append(node("strong", "", format(group.layout)));
      if (group.key_preview.length) {
        layout.append(node("small", "studio-keys mono", group.key_preview.join(" · ") +
          (group.field_count > group.key_preview.length ? " …" : "")));
      }
      return [id, layout, number(group.occurrences), number(group.retained_samples),
        time(group.first_seen), time(group.last_seen), badge(group.analysis_status)];
    });
    panel.append(table("Unknown formats", ["Group ID", "Format", "Occurrences", "Retained", "First seen", "Last seen", "Analysis"], rows));
  }
  if (page.total || page.offset) panel.append(pager(page, (offset) => setPage(offset, params.get("q"))));
  return [summary, panel];
}

function details(items) {
  const list = node("dl", "studio-details");
  for (const [key, value] of items) {
    const entry = node("div");
    entry.append(node("dt", "", key));
    const content = node("dd");
    content.append(value);
    entry.append(content);
    list.append(entry);
  }
  return list;
}

function overview(group) {
  const head = sectionHeader("Group overview", "Observations include records that retention has since removed.");
  head.append(badge(group.analysis_status));
  const grid = details([
    ["Format", format(group.layout)], ["Delimiter", separator(group.delimiter)],
    ["Aligned fields", group.field_count], ["Occurrences", number(group.occurrences)],
    ["Retained samples", group.retained_samples], ["Distinct bodies", group.distinct_samples],
    ["Duplicate samples", group.duplicate_samples], ["Fingerprint version", "v" + group.fingerprint_version],
    ["First seen", time(group.first_seen)], ["Last seen", time(group.last_seen)],
  ]);
  const identity = node("div", "studio-identity");
  identity.append(node("span", "", "Full group ID"), node("code", "", group.group_id));
  return [head, grid, identity, ...group.warnings.map((message) => stateNote(message))];
}

function structure(report) {
  const header = sectionHeader("Structural evidence",
    report.distinct_samples + " distinct bodies · " + report.duplicate_samples + " duplicates · " +
    report.layout_support + " supporting the layout");
  header.append(badge(report.status));
  const contents = [header, details([
    ["Format", format(report.layout)], ["Delimiter", separator(report.delimiter)],
    ["Assignment", report.assignment || "None"], ["Positions", report.fields.length],
  ])];
  for (const message of report.warnings) contents.push(stateNote(message));
  if (report.native?.candidates.length) contents.push(node("p", "draft-caption",
    "Open Columns to review CSV, TSV or pipe layouts with quoted fields and optional headers."));
  if (report.fields.length) contents.push(table("Structural evidence",
    ["Position", "Original field", "Observed types", "Support", "Distinct values", "Variation"],
    report.fields.map((field) => [
      String(field.position), node("code", "", field.key ?? "Unlabeled"), types(field.types),
      field.support + " / " + report.distinct_samples, String(field.distinct_values),
      field.stable === undefined ? "Undetermined" : field.stable ? "Stable" : "Varies",
    ])));
  return contents;
}

function variants(report) {
  const area = node("section", "variant-evidence");
  area.append(sectionHeader("Structural variants", "Selected group · " + report.variants + " variants · " +
    report.distinct + " distinct bodies in " + report.retained + " samples · " +
    report.duplicates + " duplicates · " + number(report.evictions) + " evictions"));
  if (report.local_only) area.append(stateNote("Comparison limit reached. Only the selected group is shown."));
  if (report.families.length > 1) area.append(stateNote("Different markers or conflicting layouts. Evidence is shown separately."));
  for (const [index, family] of report.families.entries()) {
    const groups = new Set(family.variants.map((v) => v.group_id));
    const label = family.kind === "key_value" ? "Key-value" : family.kind === "columns" ? separator(family.delimiter) + " columns" : "Unaligned fields";
    area.append(node("h3", "panel-title", (report.families.length > 1 ? (index + 1) + ". " : "") + label +
      " · " + family.distinct + " distinct across " + groups.size + (groups.size === 1 ? " group" : " groups")));
    for (const reason of family.explanations) area.append(node("p", "draft-caption", reason));
    if (family.fields.length) area.append(table("Field presence",
      ["Field", "Presence", "Support", "Missing", "Empty", "Observed types"],
      family.fields.map((field) => [
        node("code", "", field.field), field.status === "optional" ? "Optional" : "Always present",
        field.present + " / " + family.distinct, String(field.missing), String(field.empty), types(field.types),
      ])));
    if (family.conflicting_fields.length) area.append(stateNote("Incompatible fields · " + family.conflicting_fields.join(", ")));
    if (family.variants.length > 1) {
      const more = node("details", "variant-list");
      more.append(node("summary", "", "Compare " + family.variants.length + " structural variants"),
        table("Structural variants", ["Group", "Distinct", "Field order", "Types"],
          family.variants.map((v) => [shortId(v.group_id), String(v.distinct),
            v.keys.join(" → ") || v.types.length + " positions", v.types.join(" · ")])));
      area.append(more);
    }
  }
  area.append(node("p", "draft-caption", "Presence describes retained evidence only. Related structures do not change parser rules or mappings."));
  return area;
}

function decision(item) {
  if (item.target) return "suggested";
  if (["target_collision", "conflicting_label", "conflicting_layouts"].includes(item.reason)) return "conflicting";
  if (item.reason === "insufficient_evidence") return item.reason;
  return "unresolved";
}

function optionalReview(comparison) {
  const rows = comparison.families.flatMap(family => family.optional_mappings);
  if (!rows.length) return [];
  return [sectionHeader("Optional fields across variants",
    "Distinct bodies only. Empty values count as present. These candidates require individual review and are excluded from bulk acceptance."),
    table("Optional mappings", ["Original field", "Target", "Present / total", "Missing", "Empty", "Compatible", "Explanation"],
      rows.map(item => {
        const explanation = node("div", "", item.rationale);
        explanation.append(aliasNote(item));
        if (item.normalized_timestamp_eligible !== undefined) explanation.append(node("small", "studio-evidence",
          item.normalized_timestamp_eligible ? "UTC eligible" : "UTC unavailable"));
        return [node("code", "", item.key), item.target || "Withheld", item.present + " / " + item.total,
          String(item.missing), String(item.empty), String(item.compatible ?? "—"), explanation];
      }))];
}

function mappings(report, edit) {
  const contents = [sectionHeader("Suggested mappings", report.suggested.length + " suggested · " +
    report.unresolved.length + " withheld · Based on " + report.distinct_samples + " distinct bodies")];
  for (const warning of report.warnings) contents.push(stateNote(warning.replaceAll("_", " ")));
  const fields = [...report.suggested, ...report.unresolved].sort((a, b) => a.position - b.position);
  if (fields.length && report.analysis_status === "inferred") {
    contents[0].append(button("Edit mappings", () => edit(fields), true));
  }
  if (!fields.length) contents.push(stateNote("No aligned fields to review. Check Structure for analysis warnings."));
  else contents.push(table("Suggested mappings",
    ["Original field", "Observed type", "Target", "Support", "Decision", "Explanation"],
    fields.map((item) => {
      const explanation = node("div", "", item.rationale);
      explanation.append(aliasNote(item));
      if (item.optional) explanation.append(node("small", "studio-evidence", "Optional across variants · individual review"));
      const evidence = [];
      for (const [name, count] of Object.entries(item.evidence || {})) {
        if (name === "normalized_timestamp_eligible") evidence.push(count ? "UTC eligible" : "UTC unavailable");
        else if (count || Object.keys(item.evidence).length === 1) evidence.push(evidenceNames[name] + " · " + count);
      }
      if (evidence.length) explanation.append(node("small", "studio-evidence", evidence.join(" / ")));
      const target = item.target || item.contested_target;
      return [node("code", "", item.key ?? "Position " + item.position), types(item.types),
        target ? node("code", "", target) : "—", item.support + " / " + report.distinct_samples,
        badge(decision(item)), explanation];
    })));
  return contents;
}

function samples(page, hide, move) {
  const header = sectionHeader("Retained samples", "Original text and provenance · Newest first");
  header.append(button("Hide samples", hide));
  const rows = page.samples.map((sample) => {
    const row = node("article", "studio-sample");
    const source = sample.source_type === "file"
      ? (sample.filename || "File") + " · Line " + sample.line_number
      : (sample.transport || "Collector").toUpperCase() + " · Observed peer " + (sample.sender_ip || "unknown") + " · Port " + (sample.sender_port ?? "unknown");
    const meta = node("header");
    meta.append(node("strong", "", source), time(sample.received_at));
    const raw = node("pre", "code-block", sample.raw_record);
    raw.tabIndex = 0;
    row.append(meta, raw, node("p", "studio-digest mono", "SHA-256  " + sample.sha256));
    return row;
  });
  return [header, ...rows, pager(page, move)];
}

function inspect(container, group, signal) {
  const nav = node("nav", "studio-nav");
  nav.setAttribute("aria-label", "Group inspection");
  const body = node("section", "panel studio-inspection");
  const base = endpoint + "/" + encodeURIComponent(group.group_id);
  let request;
  async function show(name, offset = null, leaving = false) {
    if (!leaving && !container.dispatchEvent(new Event("beforeviewchange", { cancelable: true }))) return;
    request?.abort();
    const controller = new AbortController();
    request = controller;
    for (const tab of nav.children) tab.setAttribute("aria-pressed", String(tab.textContent === name));
    body.replaceChildren();
    if (name === "Reprocess samples") return renderReprocessing(body, group, controller.signal);
    if (name === "Overview") return body.append(...overview(group));
    if (name === "Samples" && offset === null) {
      const prompt = node("div", "studio-prompt");
      prompt.append(node("h2", "panel-title", "Raw samples are hidden"),
        node("p", "", "These " + group.retained_samples + " retained samples may contain sensitive data. Reveal them only when needed."),
        button("Reveal samples", () => show("Samples", 0), true));
      body.append(prompt);
      prompt.querySelector("button").focus();
      return;
    }
    body.append(stateNote("Loading " + name.toLowerCase() + "…"));
    const suffix = { Samples: "samples", Structure: "analysis", Columns: "analysis", "Suggested mappings": "suggestions" }[name];
    const query = new URLSearchParams({ revision: group.revision });
    if (offset !== null) query.set("offset", offset);
    try {
      const result = await api(base + "/" + suffix + "?" + query, { signal: controller.signal });
      if (controller.signal.aborted) return;
      if (name === "Columns") {
        reviewColumns(body, result, base, controller.signal, (review) => {
          const fields = [...review.suggested, ...review.unresolved].sort((a, b) => a.position - b.position);
          editMappings(container, body, review, fields, base, controller.signal, () => show(name));
        });
        return;
      }
      let comparison;
      if (name === "Structure" || name === "Suggested mappings") {
        comparison = await api(base + "/variants?" + query, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (name === "Suggested mappings") {
          const optional = new Set(comparison.families.flatMap(f => f.optional_mappings.map(item => item.key)));
          for (const item of result.suggested) item.optional = optional.has(item.key);
        }
      }
      const content = name === "Samples"
        ? samples(result, () => show("Samples"), (next) => show("Samples", next))
        : name === "Structure" ? structure(result) : mappings(result, (fields) => {
          editMappings(container, body, result, fields, base, controller.signal, () => show(name));
        });
      if (name === "Structure") content.push(variants(comparison));
      if (name === "Suggested mappings") content.push(...optionalReview(comparison));
      body.replaceChildren(...content);
      if (name === "Samples") body.querySelector("button")?.focus();
    } catch (error) {
      if (!controller.signal.aborted) body.replaceChildren(errorNote(error));
    }
  }
  for (const name of sections) nav.append(button(name, () => show(name)));
  container.append(nav, body);
  signal.addEventListener("abort", () => request?.abort(), { once: true });
  window.addEventListener("pagehide", () => show("Overview", null, true), { signal });
  show("Overview");
}

export async function renderStudio(container, params, signal) {
  if (params.has("history")) return renderHistory(container, params, signal);
  const groupId = params.get("group");
  const filters = new URLSearchParams();
  const query = params.get("q");
  const offset = params.get("offset");
  if (query && /^[a-zA-Z0-9-]{1,80}$/.test(query)) filters.set("q", query);
  if (offset && /^\d{1,4}$/.test(offset)) filters.set("offset", offset);
  if (groupId) {
    const back = node("a", "studio-back", "← All groups");
    back.href = filters.size ? "#studio?" + filters : "#studio";
    container.append(back);
  }
  const heading = pageHeading(groupId ? "Group " + shortId(groupId) : "Parser Studio");
  heading.classList.add("studio-view");
  if (!groupId) heading.append(node("p", "page-description", "Explore unfamiliar log formats and review field mappings."));
  const history = node("a", "studio-history", "Reprocessing history");
  history.href = "#studio?history=1";
  heading.append(history);
  container.append(heading);
  const pending = stateNote(groupId ? "Loading group…" : "Loading unknown groups…");
  container.append(pending);
  try {
    const result = await api(endpoint + (groupId ? "/" + encodeURIComponent(groupId) : "?" + filters), { signal });
    if (signal.aborted) return;
    if (groupId) inspect(container, result, signal);
    else container.append(...groupList(result, filters));
    pending.remove();
  } catch (error) {
    if (!signal.aborted) container.replaceChild(errorNote(error), pending);
  }
}
