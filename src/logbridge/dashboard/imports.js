import { api, node, pageHeading, stateNote, unknown } from "./ui.js";

const parserOptions = [
  ["auto", "Automatic detection"],
  ["ufw", "Linux UFW"],
  ["ssh", "OpenSSH"],
  ["nginx", "Nginx combined"],
];
const number = new Intl.NumberFormat();

function button(id, label, primary = false) {
  const control = node("button", primary ? "button button-primary" : "button", label);
  control.id = id;
  control.type = "button";
  return control;
}

function panel(title, id) {
  const section = node("section", "panel import-panel");
  section.id = id;
  const heading = node("header", "panel-heading");
  const label = node("h2", "panel-title", title);
  label.id = id + "-title";
  section.setAttribute("aria-labelledby", label.id);
  heading.append(label);
  section.append(heading);
  return section;
}

function eventPreview(events, successful) {
  const section = panel("Normalized event preview", "import-events");
  if (!events.length) {
    section.append(stateNote("No valid events to preview."));
    return section;
  }
  const wrapper = node("div", "table-wrap");
  wrapper.tabIndex = 0;
  wrapper.setAttribute("role", "region");
  wrapper.setAttribute("aria-label", "Normalized event preview table, horizontally scrollable");
  const table = node("table", "event-table import-event-table");
  const headings = node("tr");
  for (const text of ["Line", "Parser", "Event type", "Source IP", "Result", "Normalized fields"]) {
    const heading = node("th", "", text);
    heading.scope = "col";
    headings.append(heading);
  }
  const head = node("thead");
  head.append(headings);
  const body = node("tbody");
  for (const { line_number: line, event } of events) {
    const row = node("tr");
    const result = event.http_status ?? event.action ?? event.outcome;
    const detailCell = node("td");
    const details = node("details", "import-event-details");
    details.append(
      node("summary", "", "View JSON"),
      node("pre", "code-block", JSON.stringify(event, null, 2)),
    );
    detailCell.append(details);
    row.append(
      node("td", "mono", line),
      node("td", "mono", unknown(event.parser_id)),
      node("td", "", unknown(event.event_type)),
      node("td", "mono", unknown(event.source_ip)),
      node("td", "mono", unknown(result)),
      detailCell,
    );
    body.append(row);
  }
  table.append(head, body);
  wrapper.append(table);
  section.append(wrapper);
  if (events.length < successful) {
    section.append(node("p", "import-note",
      `Showing ${number.format(events.length)} of ${number.format(successful)} valid events.`));
  }
  return section;
}

function diagnostics(errors, rejected) {
  const section = panel("Parsing diagnostics", "import-diagnostics");
  if (!errors.length) {
    section.append(stateNote("No records rejected."));
    return section;
  }
  const list = node("ul", "import-diagnostics");
  for (const { line_number: line, message } of errors) {
    const item = node("li");
    item.append(node("strong", "mono", `Line ${line}`), node("span", "", message));
    list.append(item);
  }
  section.append(list);
  if (errors.length < rejected) {
    section.append(node("p", "import-note",
      `Showing ${number.format(errors.length)} of ${number.format(rejected)} rejected records.`));
  }
  return section;
}

async function importRequest(path, token, { method, body, headers, signal, keepalive } = {}) {
  const response = await fetch("/api/v1/imports" + path, {
    method,
    body,
    signal,
    keepalive,
    cache: "no-store",
    credentials: "same-origin",
    headers: { Accept: "application/json", "X-LogBridge-CSRF": token, ...headers },
  });
  if (response.status === 204) return null;
  const payload = await response.json().catch(() => null);
  if (!response.ok || payload === null) {
    const error = new Error(payload?.error?.message || "Unable to complete the import request.");
    error.code = payload?.error?.code;
    error.status = response.status;
    throw error;
  }
  return payload;
}

/** Render an upload and review workflow using server-owned previews. */
export async function renderImport(container, signal) {
  const upload = panel("Select a log file", "import-upload");
  const form = node("form", "import-form");
  const field = node("label", "filter-field");
  const parser = node("select");
  parser.id = "import-parser";
  parser.name = "parser";
  for (const [value, label] of parserOptions) {
    const option = node("option", "", label);
    option.value = value;
    parser.append(option);
  }
  field.append(node("span", "", "Parser"), parser);
  api("/registry/active", { signal }).then(({ parsers }) => {
    if (signal.aborted) return;
    for (const item of parsers) {
      const option = node("option", "", item.parser_id + " · " + item.version);
      option.value = item.parser_id;
      parser.append(option);
    }
  }).catch(() => {
    if (!signal.aborted) field.append(node("span", "import-note", "Active registry unavailable. Refresh before importing."));
  });

  const dropzone = node("div", "import-dropzone");
  const fileInput = node("input", "import-file-input");
  fileInput.id = "import-file";
  fileInput.type = "file";
  fileInput.name = "file";
  fileInput.setAttribute("aria-describedby", "import-file-help import-filename");
  const choose = node("label", "button import-choose", "Choose file");
  choose.htmlFor = fileInput.id;
  const help = node("p", "import-help", "Drop a UTF-8 text log here, or choose a file.");
  help.id = "import-file-help";
  const filename = node("p", "import-filename mono", "No file selected");
  filename.id = "import-filename";
  filename.setAttribute("role", "status");
  dropzone.append(help, fileInput, choose, filename);

  const options = node("div", "import-options");
  const actions = node("div", "import-actions");
  const previewButton = button("import-preview", "Preview file", true);
  previewButton.type = "submit";
  const resetButton = button("import-reset", "Reset");
  actions.append(previewButton, resetButton);
  options.append(field, actions);
  form.append(dropzone, options);
  upload.append(form);

  const feedback = node("div", "import-feedback");
  const output = node("div", "import-output");
  container.append(pageHeading("Import", "Preview a local log file and save valid events to this database."), upload, feedback, output);

  let file = null;
  let preview = null;
  let token = null;
  let active = null;
  let phase = "select";
  let dragDepth = 0;

  function updateForm() {
    const editable = phase === "select";
    fileInput.disabled = !editable;
    parser.disabled = !editable;
    previewButton.disabled = !editable || file === null;
    previewButton.textContent = phase === "upload" ? "Previewing…" : "Preview file";
    resetButton.disabled = !editable || (file === null && parser.value === "auto");
    form.setAttribute("aria-busy", String(phase === "upload"));
    dropzone.dataset.disabled = String(!editable);
  }

  function setFile(selected) {
    file = selected;
    filename.textContent = file ? file.name : "No file selected";
    feedback.replaceChildren();
    updateForm();
  }

  function reset() {
    phase = "select";
    preview = null;
    form.reset();
    output.replaceChildren();
    setFile(null);
    fileInput.focus();
  }

  function removePreview(id, keepalive = false) {
    return importRequest("/" + encodeURIComponent(id), token, {
      method: "DELETE",
      keepalive,
    });
  }

  signal.addEventListener("abort", () => {
    active?.abort();
    if (preview && phase === "review") {
      removePreview(preview.import_id, true).catch(() => {});
    }
  }, { once: true });

  fileInput.addEventListener("change", () => setFile(fileInput.files[0] ?? null));
  parser.addEventListener("change", updateForm);
  resetButton.addEventListener("click", reset);
  dropzone.addEventListener("dragenter", (event) => {
    event.preventDefault();
    if (phase !== "select") return;
    ++dragDepth;
    dropzone.dataset.drag = "true";
  });
  dropzone.addEventListener("dragover", (event) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = phase === "select" ? "copy" : "none";
  });
  dropzone.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) delete dropzone.dataset.drag;
  });
  dropzone.addEventListener("drop", (event) => {
    event.preventDefault();
    dragDepth = 0;
    delete dropzone.dataset.drag;
    if (phase !== "select") return;
    const files = event.dataTransfer.files;
    if (files.length === 1) {
      fileInput.value = "";
      setFile(files[0]);
    } else {
      feedback.replaceChildren(stateNote("Choose one log file at a time.", "error"));
    }
  });

  function showComplete({ import_id: id, committed }) {
    phase = "complete";
    preview = null;
    updateForm();
    feedback.replaceChildren();
    const section = panel("Import complete", "import-result");
    const content = node("div", "import-result-content");
    const plural = committed === 1 ? "event" : "events";
    const message = node("p", "", `${number.format(committed)} ${plural} saved.`);
    message.setAttribute("role", "status");
    const link = node("a", "button button-primary", "View imported events");
    link.id = "import-view-events";
    link.href = "#events?" + new URLSearchParams({ import_id: id });
    const another = button("import-another", "Import another file");
    another.addEventListener("click", reset);
    const controls = node("div", "import-actions");
    controls.append(link, another);
    content.append(message, controls);
    section.append(content);
    output.replaceChildren(section);
    link.focus({ preventScroll: true });
  }

  function showReview() {
    const summary = panel("Processing summary", "import-summary");
    const counts = node("dl", "import-counts");
    for (const [key, label] of [
      ["total", "Total records"],
      ["successful", "Valid events"],
      ["rejected", "Rejected records"],
      ["warnings", "Validation warnings"],
    ]) {
      const metric = node("div", "metric");
      metric.append(
        node("dt", "metric-label", label),
        node("dd", "metric-value mono", number.format(preview[key])),
      );
      counts.append(metric);
    }
    summary.append(counts);
    const review = node("div", "import-review");
    const hasEvents = preview.successful > 0;
    if (preview.duplicate) {
      const notice = node("p", "import-duplicate",
        "This exact file is already imported. Confirm reimport to store another copy of its valid events.");
      notice.id = "import-duplicate";
      notice.setAttribute("role", "status");
      review.append(notice);
    }
    const confirmation = node("label", "import-confirmation");
    const check = node("input");
    check.id = "import-confirm-checkbox";
    check.type = "checkbox";
    confirmation.append(check, node("span", "",
      preview.duplicate ? "Confirm reimport of this file" : "Confirm import of the valid events"));
    if (hasEvents) review.append(confirmation);
    else review.append(node("p", "import-help", "Select a file with valid events to import."));

    const commit = button("import-commit", preview.duplicate ? "Reimport events" : "Import events", true);
    const cancel = button("import-cancel", "Cancel preview");
    const controls = node("div", "import-actions");
    controls.append(commit, cancel);
    review.append(controls);
    const reviewFeedback = node("div", "import-review-feedback");
    review.append(reviewFeedback);
    summary.append(review);
    output.replaceChildren(
      summary,
      eventPreview(preview.events, preview.successful),
      diagnostics(preview.errors, preview.rejected),
    );
    if (!hasEvents) commit.hidden = true;
    commit.disabled = true;
    check.addEventListener("change", () => { commit.disabled = !check.checked; });

    cancel.addEventListener("click", async () => {
      phase = "cancel";
      check.disabled = commit.disabled = cancel.disabled = true;
      reviewFeedback.replaceChildren(stateNote("Discarding preview…"));
      try {
        await removePreview(preview.import_id);
      } catch (error) {
        if (signal.aborted) return;
        if (![404, 410].includes(error.status)) {
          phase = "review";
          check.disabled = cancel.disabled = false;
          commit.disabled = !check.checked;
          reviewFeedback.replaceChildren(stateNote(error.message, "error"));
          return;
        }
      }
      if (!signal.aborted) reset();
    });

    commit.addEventListener("click", async () => {
      if (!check.checked || phase !== "review") return;
      phase = "commit";
      check.disabled = commit.disabled = cancel.disabled = true;
      reviewFeedback.replaceChildren(stateNote("Importing valid events…"));
      active = new AbortController();
      try {
        const result = await importRequest("/" + encodeURIComponent(preview.import_id) + "/commit", token, {
          method: "POST",
          body: JSON.stringify({ allow_duplicate: preview.duplicate }),
          headers: { "Content-Type": "application/json" },
          signal: active.signal,
        });
        if (!signal.aborted) showComplete(result);
      } catch (error) {
        if (signal.aborted) return;
        phase = "review";
        if (error.code === "duplicate_file" && !preview.duplicate) {
          preview.duplicate = true;
          showReview();
          output.querySelector("#import-confirm-checkbox").focus();
          return;
        }
        check.checked = false;
        check.disabled = cancel.disabled = false;
        reviewFeedback.replaceChildren(stateNote(error.message, "error"));
      } finally {
        active = null;
      }
    });
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!file || phase !== "select") return;
    phase = "upload";
    updateForm();
    active = new AbortController();
    const cancelUpload = button("import-cancel-upload", "Cancel upload");
    cancelUpload.addEventListener("click", () => active?.abort());
    feedback.replaceChildren(stateNote("Reading and parsing the log file…"), cancelUpload);
    try {
      ({ token } = await api("/imports/csrf", { signal: active.signal }));
      preview = await importRequest("/preview?" + new URLSearchParams({ parser: parser.value }), token, {
        method: "POST",
        body: file,
        headers: {
          "Content-Type": "application/octet-stream",
          "X-LogBridge-Filename": encodeURIComponent(file.name),
        },
        signal: active.signal,
      });
      if (signal.aborted) {
        removePreview(preview.import_id, true).catch(() => {});
        return;
      }
      phase = "review";
      feedback.replaceChildren();
      showReview();
      output.querySelector("#import-confirm-checkbox, #import-cancel")?.focus({ preventScroll: true });
    } catch (error) {
      if (!signal.aborted) {
        phase = "select";
        feedback.replaceChildren(error.name === "AbortError"
          ? stateNote("Preview canceled.")
          : stateNote(error.message, "error"));
      }
    } finally {
      active = null;
      if (!signal.aborted) updateForm();
    }
  });

  updateForm();
}
