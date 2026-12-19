import { api, node, stateNote } from "./ui.js";
import { sectionHeader, table, types } from "./studio-ui.js";

const names = { ",": "Comma (CSV)", "\t": "Tab (TSV)", "|": "Pipe (|)" };

function choice(label, input) {
  const wrap = node("label", "draft-field", label);
  wrap.append(input);
  return wrap;
}

export function reviewColumns(body, report, base, signal, edit) {
  const { candidates, issues, status } = report.native;
  const head = sectionHeader("Review columns", "Inspect decoded cells across distinct records. No rows are skipped.");
  body.replaceChildren(head);
  for (const issue of issues) body.append(stateNote(names[issue.delimiter] + " · " + issue.message));
  if (!candidates.length) {
    body.append(stateNote("No consistent CSV, TSV or pipe layout. Check the retained samples for malformed or multiline records."));
    return;
  }
  const form = node("form", "draft-form column-form");
  form.autocomplete = "off";
  const delimiter = node("select");
  delimiter.required = true;
  if (candidates.length > 1) {
    delimiter.add(new Option("Choose a delimiter", ""));
    body.append(stateNote("Multiple layouts fit. Select a delimiter using the source specification."));
  }
  for (const item of candidates) delimiter.add(new Option(names[item.delimiter] + " · " + item.column_count + " columns", item.delimiter));
  const mode = node("select");
  mode.add(new Option("Explicit selection only", "explicit"));
  mode.add(new Option("Automatic · Network flow", "flow"));
  const grid = node("div", "column-grid");
  grid.append(choice("Delimiter", delimiter), choice("Parser selection", mode));
  const header = node("textarea");
  header.name = "header";
  header.maxLength = 8192;
  header.rows = 2;
  header.placeholder = "Leave blank for numbered positions";
  header.spellcheck = false;
  const note = node("p", "panel-description");
  const check = node("label", "draft-check");
  const confirmed = node("input");
  confirmed.type = "checkbox";
  confirmed.required = true;
  check.append(confirmed, node("span", "", "I confirm the delimiter, column order and any supplied header names."));
  const epoch = node("input");
  epoch.type = "checkbox";
  const timeChoice = node("label", "draft-check");
  timeChoice.append(epoch, node("span", "", "I confirm that Zeek conn ts is Unix seconds, including any fractional seconds."));
  const submit = node("button", "button button-primary", "Map columns");
  submit.type = "submit";
  const feedback = node("div", "draft-status");
  feedback.setAttribute("role", "status");
  const footer = node("div", "draft-footer");
  footer.append(check, submit);
  form.append(grid, note, choice("Column names · Optional", header),
    node("p", "panel-description", "Paste one header row or Zeek #fields with optional metadata. Only enter names safe to include in an approved definition."),
    timeChoice, footer, feedback);
  const evidence = node("div");
  body.append(form, evidence);

  function refresh() {
    const item = candidates.find((entry) => entry.delimiter === delimiter.value);
    evidence.replaceChildren();
    note.textContent = mode.value === "flow"
      ? "Requires two IP addresses, both ports and a supported protocol at reviewed positions. Other formats can share this shape."
      : "Only the selected parser will read these rows. Automatic detection stays off.";
    submit.disabled = !item || item.support < 2;
    if (!item) return;
    evidence.append(sectionHeader("Column evidence", item.support + " distinct records · " + item.column_count +
      " columns in every record · " + item.possible_headers + " possible header rows"));
    if (status === "insufficient_evidence" || item.support < 2) evidence.append(stateNote("Retain at least two distinct data rows to map columns."));
    if (item.possible_headers) evidence.append(stateNote("Some rows look like names. Check Samples before confirming a data-only group."));
    evidence.append(table("Column evidence", ["Position", "Observed types", "Empty", "Support"],
      item.fields.map(f => [String(f.position), types(f.types), f.empty + " / " + f.support, String(f.support)])));
  }
  function syncTime() {
    epoch.checked = false;
    timeChoice.hidden = delimiter.value !== "\t" || !header.value.includes("#path\tconn");
    if (timeChoice.hidden) timeChoice.remove();
    else form.insertBefore(timeChoice, footer);
  }
  syncTime();
  epoch.addEventListener("change", () => { confirmed.checked = false; });
  function revise() {
    syncTime();
    confirmed.checked = false;
    feedback.replaceChildren();
  }
  header.addEventListener("input", revise);
  for (const select of [delimiter, mode]) select.addEventListener("change", () => {
    revise();
    refresh();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const positional = { delimiter: delimiter.value, header: header.value,
      automatic: mode.value === "flow", zeek_time: epoch.checked, confirmed: confirmed.checked };
    for (const control of form.elements) control.disabled = true;
    feedback.textContent = "Checking column evidence…";
    try {
      const { token } = await api("/imports/csrf", { signal });
      const result = await api(base + "/columns", { signal, token, json: { revision: report.revision, positional } });
      if (!signal.aborted) edit({ ...result, positional });
    } catch (error) {
      if (signal.aborted) return;
      for (const control of form.elements) control.disabled = false;
      feedback.replaceChildren(stateNote(error.status ? error.message : "Server unavailable. Check the local server and retry.", "error"));
    }
  });
  refresh();
}
