import { configureParser } from "./parser-draft.js";
import { api, node } from "./ui.js";
import { aliasNote, button, sectionHeader, table, types } from "./studio-ui.js";

function rowFor(field, targets, distinct, changed) {
  const name = field.column ? "Column " + field.position + (field.key ? " · " + field.key : "")
    : field.key ?? "Position " + field.position;
  const select = node("select");
  select.setAttribute("aria-label", "Target for " + name);
  select.autocomplete = "off";
  select.add(new Option("Choose target", ""));
  select.options[0].disabled = true;
  select.add(new Option("Leave unmapped", "-"));
  for (const target of targets) select.add(new Option(target, target));
  select.value = "";

  const original = node("div", "mapping-source");
  original.append(node("code", "", name), types(field.types));
  const candidate = node("div");
  candidate.append(node("code", "", field.target || "—"));
  const controls = node("div", "mapping-choice");
  const decision = node("span");
  const status = node("div");
  const explanation = node("div", "mapping-explanation");
  explanation.id = "mapping-note-" + field.position;
  select.setAttribute("aria-describedby", explanation.id);
  const actions = node("div", "mapping-actions");
  function action(text, value) {
    const control = button(text, () => {
      select.value = value;
      changed();
      select.focus();
    });
    control.setAttribute("aria-label", text + " " + name);
    actions.append(control);
    return control;
  }
  const accept = field.target && action("Accept", field.target);
  const reject = field.target && action("Reject", "-");
  const reset = action("Reset", "");
  controls.append(select, actions);
  select.addEventListener("change", changed);

  function paint(result, pending) {
    const value = select.value;
    const assigned = value && value !== "-";
    const errors = result?.errors || [];
    const warnings = result?.warnings || [];
    reset.disabled = !value;
    if (accept) {
      accept.disabled = value === field.target;
      reject.disabled = value === "-";
    }
    const choice = result?.decision ?? (!field.target ? "manual" : value === field.target ? "accepted" : "overridden");
    decision.textContent = value ? choice[0].toUpperCase() + choice.slice(1)
      : field.target ? "Suggested" : "Unresolved";
    const tone = errors.length ? "danger" : warnings.length ? "warning" : assigned && result ? "success" : "";
    const label = errors.length ? "Blocked" : warnings.length ? "Warning" : !assigned ? "Unmapped"
      : result ? "Valid" : pending ? "Checking…" : "Unchecked";
    select.setAttribute("aria-invalid", String(!!errors.length));
    status.replaceChildren(node("span", "badge badge-" + tone, label));
    if (value !== "-") status.append(decision);
    explanation.replaceChildren();
    for (const issue of [...errors, ...warnings]) {
      explanation.append(node("strong", "mapping-" + tone, issue.message));
    }
    if (!warnings.length) explanation.append(node("span", "", field.rationale));
    explanation.append(aliasNote(field));
    if (field.optional) explanation.append(node("strong", "", "Optional across variants. Review individually."));
  }

  return {
    field, select, paint,
    cells: [original, candidate, controls, field.support + " / " + distinct, status, explanation],
  };
}

export function editMappings(container, body, report, fields, base, signal, cancel) {
  if (report.positional) fields = fields.map(field => ({ ...field, column: true }));
  const head = sectionHeader(report.positional ? "Map columns" : "Edit mappings", "Review targets against " + report.distinct_samples +
    " distinct samples. Changes stay in this tab until you leave.");
  const actions = node("div", "mapping-toolbar");
  const bulk = button("Accept all compatible", () => {
    for (const row of available()) row.select.value = row.field.target;
    changed();
  });
  const reset = button("Reset all", () => {
    if (!window.confirm("Reset all mapping decisions?")) return;
    for (const row of rows) row.select.value = "";
    changed();
  });
  const check = button("Validate mappings", validate, true);
  let registered = false;
  const generate = button("Generate parser", () => {
    const editor = [...body.children];
    configureParser(body, base, signal, report, assignments(), () => {
      body.replaceChildren(...editor);
      generate.focus();
    }, () => { registered = true; });
  }, true);
  actions.append(bulk, reset, button("Cancel", cancel), check, generate);
  head.append(actions);
  const summary = node("div", "mapping-summary");
  const feedback = node("div", "mapping-feedback");
  feedback.setAttribute("role", "status");
  const rows = fields.map((field) => rowFor(field, report.targets, report.distinct_samples, changed));
  const grid = table("Mapping editor", ["Field / type", "Suggestion", "Target", "Support", "Validation", "Explanation"],
    rows.map((row) => row.cells));
  body.replaceChildren(head, summary, feedback, grid);
  let timer, request;

  function isMapped({ select }) {
    return select.value !== "" && select.value !== "-";
  }

  function dirty() {
    return !registered && rows.some(({ select }) => !!select.value);
  }

  function available() {
    const taken = new Set(rows.map(({ select }) => select.value));
    return rows.filter(({ select, field }) => field.target && !field.optional && !select.value && !taken.has(field.target));
  }

  function render(result, pending = false, failure = "") {
    const mapped = rows.filter(isMapped).length;
    generate.disabled = !result?.valid;
    check.classList.toggle("button-primary", generate.disabled);
    check.disabled = !mapped || !!request;
    bulk.disabled = !available().length;
    reset.disabled = !dirty();
    summary.replaceChildren();
    const counts = [
      [rows.length === 1 ? "Field" : "Fields", rows.length], ["Mapped", mapped], ["Unmapped", rows.length - mapped],
      [result?.warnings.length === 1 ? "Warning" : "Warnings", result?.warnings.length],
      [result?.errors.length === 1 ? "Blocking error" : "Blocking errors", result?.errors.length],
    ];
    for (const [name, count] of counts) {
      const item = node("span");
      item.append(node("strong", "mono", count ?? (mapped ? "—" : 0)), " " + name);
      summary.append(item);
    }
    rows.forEach((row, i) => row.paint(result?.fields[i], pending));
    feedback.dataset.tone = failure || result?.errors.length ? "danger" : result?.warnings.length ? "warning"
      : result ? "success" : "";
    feedback.textContent = failure || (pending ? "Checking retained evidence…" : !result
      ? "Choose a target or accept a suggestion to begin."
      : !result.valid ? "Resolve the highlighted fields before continuing."
      : result.warnings.length ? "Valid with warnings. Review the highlighted fields."
      : "Mappings valid for the observed types. Confirm field roles before generating a parser. No changes saved.");
    const first = result?.errors[0] || result?.warnings[0];
    if (first?.position != null) {
      feedback.append(button("Go to first issue", () => rows[first.position].select.focus()));
    } else if (first) feedback.textContent = first.message;
  }

  function stop() {
    clearTimeout(timer);
    request?.abort();
    request = null;
  }

  function changed() {
    stop();
    const pending = rows.some(isMapped);
    render(null, pending);
    if (pending) timer = setTimeout(validate, 400);
  }

  function assignments() {
    return rows.map((row) => ({
      position: row.field.position, key: row.field.key ?? null, target: isMapped(row) ? row.select.value : null,
    }));
  }

  async function validate() {
    stop();
    request = new AbortController();
    const { signal } = request;
    const mappings = assignments();
    render(null, true);
    try {
      const { token } = await api("/imports/csrf", { signal });
      const result = await api(base + "/validate-mappings", {
        signal, token, json: { revision: report.revision, mappings, positional: report.positional },
      });
      if (signal.aborted) return;
      request = null;
      render(result);
    } catch (error) {
      if (signal.aborted) return;
      request = null;
      const message = {
        404: "Group no longer retained. Return to All groups.",
        409: "Retained samples changed. Refresh the group and review the new evidence.",
        413: "Draft exceeds the server request limit. Check the local upload limit.",
        422: "Field list rejected. Refresh the group and review the current fields.",
      }[error.status] || "Validation unavailable. Check the local server and select Validate mappings to retry.";
      render(null, false, message);
    }
  }

  signal.addEventListener("abort", stop, { once: true });
  container.addEventListener("beforeviewchange", (event) => {
    if (dirty() && !window.confirm("Discard unsaved mapping changes?")) event.preventDefault();
  }, { signal });
  window.addEventListener("beforeunload", (event) => {
    if (!dirty()) return;
    event.preventDefault();
    event.returnValue = true;
  }, { signal });
  render(null);
  head.querySelector("h2").tabIndex = -1;
  head.querySelector("h2").focus();
}
