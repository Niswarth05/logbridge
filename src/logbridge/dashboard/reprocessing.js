import { button, sectionHeader, table } from "./studio-ui.js";
import { api, node, pageHeading, stateNote } from "./ui.js";

const base = "/reprocessing";
const short = (id) => id.slice(0, 8) + "…" + id.slice(-4);
const parserName = (batch) => batch.parser_id + " · " + batch.parser_version;
const observed = (total, retained) =>
  total + " historical observations · " + retained + " retained · " + (total - retained) + " unavailable after eviction";

function link(title, href, style = "event-link") {
  const anchor = node("a", style, title);
  anchor.href = href;
  return anchor;
}

async function post(path, json, signal) {
  const { token } = await api("/imports/csrf", { signal });
  return api(base + path, { token, signal, json });
}

function identity(report) {
  const info = node("dl", "registry-details batch-identity");
  const entries = [
    ["Group ID", report.group_id], ["Definition SHA-256", report.definition_sha256],
    ["Batch ID", report.batch_id],
  ];
  if (report.reprocessed_at) entries.push(["Saved (UTC)", report.reprocessed_at]);
  for (const [name, value] of entries) {
    const item = node("dd");
    item.append(node("code", "", value));
    info.append(node("dt", "", name), item);
  }
  return info;
}

function results(panel, report, review = null) {
  const saved = !!report.reprocessed_at;
  const header = sectionHeader(saved ? "Batch saved" : "Reprocessing preview",
    parserName(report) + " · Registry revision " + report.registry_revision);
  if (saved) header.append(link("View batch events", "#events?reprocessing_batch=" +
    encodeURIComponent(report.batch_id), "button button-primary"));
  const summary = node("div", "mapping-summary");
  for (const [label, value] of [
    ["Selected", report.attempted], [saved ? "Saved" : "Parsed", report.successful],
    ["Detection misses", report.detection_misses], ["Parse failures", report.parse_failures],
    ["Warnings", report.warnings], ["Previously processed", report.previously_processed], ["Skipped", report.skipped],
  ]) {
    const entry = node("span");
    entry.append(node("strong", "mono", value), " " + label);
    summary.append(entry);
  }
  panel.replaceChildren(header, identity(report), node("p", "draft-caption batch-count",
    observed(report.occurrences, report.retained)), summary);
  if (report.skipped) panel.append(node("p", "draft-caption",
    "Already processed with this definition. Skipped samples cannot create duplicate events."));
  if (report.repeat_count) panel.append(node("p", "draft-caption",
    report.repeat_count + " observations have prior events from a different definition. Earlier events remain unchanged."));

  const rows = report.samples.map((item) => {
    const sample = node("code", "", short(item.sample_id));
    sample.title = item.sample_id;
    const label = node("label", "draft-check");
    if (review) {
      const check = node("input");
      check.type = "checkbox";
      check.checked = true;
      check.setAttribute("aria-label", "Include sample " + item.sample_id);
      check.addEventListener("change", () => review.toggle(item.sample_id, check.checked));
      label.append(check);
    }
    label.append(sample);
    const status = node("span", "badge badge-" + ({ success: "success", skipped: "" }[item.status] ?? "warning"),
      item.status === "success" ? (saved ? "Saved" : "Parsed") : item.status.replaceAll("_", " "));
    const actions = node("div", "mapping-actions");
    if (item.event_id) actions.append(saved
      ? link("Open event", "#events?event=" + encodeURIComponent(item.event_id))
      : button("Inspect event", () => review.inspect(item.sample_id)));
    if (item.previous_event_id) actions.append(link("Prior event", "#events?event=" + encodeURIComponent(item.previous_event_id)));
    return [label, status, item.warnings, item.diagnostic, actions];
  });
  panel.append(table("Sample results", ["Sample ID", "Result", "Warnings", "Diagnostic", "Event"], rows));
}

function confirmDialog(report, signal, done) {
  const dialog = node("dialog", "registry-dialog");
  dialog.setAttribute("aria-label", "Confirm reprocessing");
  const form = node("div", "draft-form");
  form.append(node("h2", "panel-title", "Confirm reprocessing"),
    node("p", "version-flow", parserName(report)),
    node("p", "panel-description", "Create " + report.successful + " new events from " + report.attempted +
      " selected samples. Failed and skipped samples produce no events. Original evidence stays unchanged."),
    node("code", "registry-digest", "Batch " + report.batch_id));
  const status = node("div", "draft-status");
  const footer = node("div", "draft-footer");
  const cancel = button("Cancel", () => dialog.close());
  const repeat = node("input");
  repeat.type = "checkbox";
  let busy = false;
  const save = button("Confirm and save", async () => {
    busy = save.disabled = cancel.disabled = repeat.disabled = true;
    status.replaceChildren(stateNote("Saving batch…"));
    try {
      const saved = await post("/" + report.batch_id + "/confirm",
        { confirmed: true, allow_repeat: repeat.checked }, signal);
      if (!signal.aborted) {
        dialog.close();
        done(saved);
      }
    } catch (error) {
      if (signal.aborted) return;
      busy = cancel.disabled = repeat.disabled = false;
      save.disabled = [409, 410].includes(error.status);
      status.replaceChildren(stateNote(error.message, "error"));
    }
  }, true);
  if (report.repeat_count) {
    const label = node("label", "draft-check");
    label.append(repeat, "Create additional events for " + report.repeat_count + " previously processed samples.");
    form.append(label);
    save.disabled = true;
    repeat.addEventListener("change", () => { save.disabled = !repeat.checked; });
  }
  footer.append(cancel, save);
  form.append(status, footer);
  dialog.append(form);
  const close = () => dialog.close();
  signal.addEventListener("abort", close, { once: true });
  dialog.addEventListener("cancel", (event) => { if (busy) event.preventDefault(); });
  dialog.addEventListener("close", () => {
    signal.removeEventListener("abort", close);
    dialog.remove();
  }, { once: true });
  document.body.append(dialog);
  dialog.showModal();
  cancel.focus();
}

export async function renderReprocessing(body, group, signal) {
  body.append(stateNote("Checking active parsers…"));
  let registry;
  try {
    registry = await api("/registry/active", { signal });
  } catch (error) {
    if (!signal.aborted) body.replaceChildren(stateNote(error.message, "error"));
    return;
  }
  if (signal.aborted) return;
  body.replaceChildren(sectionHeader("Reprocess samples",
    "Preview retained observations before saving. Inspect event reveals the original log."));
  if (!registry.parsers.length) {
    body.append(stateNote("Activate an approved version in Parsers, then reopen this group to preview historical samples."));
    return;
  }
  const controls = node("div", "draft-footer batch-controls");
  const select = node("select");
  select.id = "batch-parser";
  const label = node("label", "draft-field", "Active parser");
  label.htmlFor = select.id;
  for (const parser of registry.parsers) {
    const option = node("option", "", parser.parser_id + " · " + parser.version);
    option.value = parser.parser_id;
    select.append(option);
  }
  const output = node("div");
  const all = button("Preview retained samples", () => preview(), true);
  controls.append(label, select, all);
  body.append(controls, output);
  select.addEventListener("change", () => output.replaceChildren());
  async function preview(ids) {
    select.disabled = all.disabled = true;
    output.replaceChildren(stateNote("Checking original digests and parsing samples…"));
    const parser = registry.parsers[select.selectedIndex];
    try {
      const report = await post("/preview", {
        group_id: group.group_id, sample_revision: group.revision, sample_ids: ids,
        parser_id: parser.parser_id, parser_version: parser.version, registry_revision: registry.registry_revision,
      }, signal);
      if (signal.aborted) return;
      const selected = new Set(report.samples.map((item) => item.sample_id));
      const footer = node("div", "draft-footer");
      const raw = node("div", "draft-status");
      const update = button("Preview selection", () => preview([...selected]));
      update.disabled = true;
      const confirm = button("Review and save", () => confirmDialog(report, signal, (saved) => {
        results(output, saved);
        output.querySelector("a").focus();
      }), true);
      confirm.disabled = !report.successful;
      function toggle(id, checked) {
        if (checked) selected.add(id);
        else selected.delete(id);
        const changed = selected.size !== report.attempted;
        update.disabled = !changed || !selected.size;
        confirm.disabled = changed || !report.successful;
      }
      let inspection = 0;
      async function inspect(sampleId) {
        const number = ++inspection;
        raw.replaceChildren(stateNote("Loading event…"));
        try {
          const event = await post("/" + report.batch_id + "/inspect", { sample_id: sampleId }, signal);
          if (signal.aborted || inspection !== number || !raw.isConnected) return;
          const hide = button("Hide event", () => raw.replaceChildren());
          const content = node("pre", "code-block", JSON.stringify(event, null, 2));
          content.tabIndex = 0;
          raw.replaceChildren(hide, content);
          hide.focus();
        } catch (error) {
          if (!signal.aborted && number === inspection) raw.replaceChildren(stateNote(error.message, "error"));
        }
      }
      results(output, report, { toggle, inspect });
      footer.append(update, confirm);
      output.append(footer, raw);
    } catch (error) {
      if (!signal.aborted) output.replaceChildren(stateNote(error.message, "error"));
    } finally {
      select.disabled = all.disabled = false;
    }
  }
}

export async function renderHistory(container, params, signal) {
  const heading = pageHeading("Reprocessing history", "Committed batches remain available after sample eviction.");
  heading.classList.add("studio-view");
  const batch = params.get("batch");
  const panel = node("section", "panel studio-inspection");
  container.append(link(batch ? "← Reprocessing history" : "← Parser Studio", batch ? "#studio?history=1" : "#studio", "studio-back"), heading, panel);
  panel.append(stateNote("Loading history…"));
  try {
    if (batch) {
      const detail = await api(base + "/" + encodeURIComponent(batch), { signal });
      if (!signal.aborted) results(panel, detail);
      return;
    }
    const page = await api(base + "?" + new URLSearchParams({ offset: params.get("offset") || "0" }), { signal });
    if (signal.aborted) return;
    if (!page.total) return panel.replaceChildren(stateNote("No batches saved. Preview retained samples in a group to get started."));
    panel.replaceChildren(table("Reprocessing history", ["Saved (UTC)", "Batch", "Group", "Parser", "Saved", "Failed", "Skipped", "Warnings"],
      page.batches.map((item) => [
        item.reprocessed_at.slice(0, 19).replace("T", " "),
        link(short(item.batch_id), "#studio?history=1&batch=" + encodeURIComponent(item.batch_id)),
        short(item.group_id), parserName(item), item.successful, item.failed, item.skipped, item.warnings,
      ])));
    const footer = node("div", "pagination");
    const move = (offset) => { location.hash = "#studio?history=1&offset=" + offset; };
    const previous = button("Previous", () => move(Math.max(0, page.offset - page.limit)));
    const next = button("Next", () => move(page.offset + page.limit));
    previous.disabled = !page.offset;
    next.disabled = page.offset + page.limit >= page.total;
    footer.append(previous, node("span", "", page.total + " batches"), next);
    panel.append(footer);
  } catch (error) {
    if (!signal.aborted) panel.replaceChildren(stateNote(error.message, "error"));
  }
}
