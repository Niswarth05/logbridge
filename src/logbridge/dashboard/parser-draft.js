import { expectationPicker, semanticResults } from "./semantic-review.js";
import { approvalPanel, receiptPanel } from "./registry.js";
import { api, node, stateNote } from "./ui.js";
import { button, sectionHeader, table } from "./studio-ui.js";

function input(label, name, maxLength, example = "") {
  const wrap = node("label", "draft-field", label);
  const control = node("input");
  control.name = name;
  control.type = "text";
  control.maxLength = maxLength;
  control.required = true;
  control.placeholder = example;
  control.spellcheck = false;
  wrap.append(control);
  return wrap;
}

function checkbox(label, name, value = "") {
  const wrap = node("label", "draft-check");
  const control = node("input");
  control.type = "checkbox";
  control.name = name;
  control.value = value;
  control.required = name !== "contains";
  wrap.append(control, node(name === "contains" ? "code" : "span", "", label));
  return wrap;
}

function configuration(rule) {
  const form = node("form", "draft-form");
  form.autocomplete = "off";
  const identity = node("div", "draft-grid");
  identity.append(input("Parser ID", "parser_id", 64, "lab-firewall"),
    input("Display name", "name", 128, "Lab firewall"), input("Version", "version", 64, "1.0.0"));
  const metadata = node("div", "draft-grid");
  metadata.append(input("Event category", "category", 128, "network"),
    input("Event type", "event_type", 128, "firewall"), input("Source type", "source_type", 128, "lab"));
  form.append(identity, metadata, checkbox("I confirm the event classification for this format.", "confirm_metadata"));
  const review = node("section", "draft-review");
  review.append(node("h3", "panel-title", "Detection rules"),
    node("p", "panel-description", (rule.layout === "key_value" ? "Key-value" : "Delimited") +
      " · Separator " + JSON.stringify(rule.delimiter) + " · " + rule.support + " distinct samples"));
  if (rule.layout === "positional") {
    review.append(node("p", "", "Exactly " + rule.column_count + " columns · Double-quoted fields · Doubled quote escapes"),
      node("p", "", rule.mode === "explicit" ? "Explicit selection only. This definition never matches in automatic mode."
        : "Automatic flow detection checks both IPs, both ports and network protocol at the assigned positions."),
      checkbox("I reviewed the column constraints and parser selection mode.", "confirm_detection"));
  } else if (rule.problem) {
    review.append(stateNote(rule.problem, "error"));
  } else {
    const prefix = input(rule.prefix ? "Required prefix" : "Stable format tag", "prefix", 128, "SYN-FW");
    prefix.querySelector("input").value = rule.prefix || "";
    review.append(prefix);
    if (!rule.prefix) review.append(node("p", "panel-description",
      "Enter a known format tag such as SYN-FW. The separator is appended automatically. Never use an account or identifier."));
    if (rule.contains.length) {
      review.append(node("p", "", "Require every selected literal, including its leading separator. " +
        (rule.prefix ? "Choose 2 to 8." : "Choose up to 8.")));
      const choices = node("div", "draft-literals");
      rule.contains.forEach((literal, i) => {
        const option = checkbox(JSON.stringify(literal), "contains", literal);
        option.querySelector("input").checked = i < 8;
        choices.append(option);
      });
      review.append(choices);
    }
    review.append(checkbox("I reviewed these literals and confirm they identify this format.", "confirm_detection"));
  }
  form.append(review);
  form.addEventListener("input", (event) => {
    const key = event.target.name;
    if (["category", "event_type", "source_type"].includes(key)) form.elements.confirm_metadata.checked = false;
    if (["prefix", "contains"].includes(key)) form.elements.confirm_detection.checked = false;
  });
  return form;
}

function codeBlock(text) {
  const pre = node("pre", "code-block", text);
  pre.tabIndex = 0;
  return pre;
}

function download(id, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const link = node("a");
  link.href = url;
  link.download = id + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function testResults(report, preview) {
  const result = node("section", "draft-results");
  const title = sectionHeader(report.passed ? "Structural checks · Sample tests passed" : "Structural checks · Sample tests failed",
    report.distinct + " distinct records · " + (report.selection === "explicit" ? "Explicit selection only" : report.synthetic_checked + " synthetic controls · " +
    report.other_groups_checked + " other groups checked"));
  title.append(node("span", "badge badge-" + (report.passed ? "success" : "danger"),
    report.parsed + " / " + report.total + " parsed"));
  const counts = node("div", "mapping-summary");
  for (const [label, count] of [["Detection misses", report.detection_misses], ["Parse failures", report.parse_failures],
    ["Field mismatches", report.field_mismatches], ["Warnings", report.warning_count],
    ["Unmapped fields", report.unmapped_fields], ["Unmapped tokens", report.unmapped_tokens]]) {
    const metric = node("span");
    metric.append(label + " ", node("strong", "mono", count));
    counts.append(metric);
  }
  result.append(title, counts, node("p", "draft-caption",
    "Sample tests check extraction against your mappings. Swapped source and destination IPs can pass. Check each field’s meaning against a known record."));
  if (report.unmapped_sources.length) result.append(node("p", "draft-caption",
    "Unmapped sources · " + report.unmapped_sources.join(", ")));
  const hits = report.potential_false_positives;
  if (hits) result.append(stateNote(
    "Detection matched " + hits + " unrelated " + (hits === 1 ? "record" : "records") +
    ". Review the rule for possible false positives.", "error"));
  if (report.parser_collisions.length) result.append(stateNote("Also detected by " + report.parser_collisions.join(", "), "error"));
  result.append(table("Sample results", ["Sample", "Result", "Unmapped", "Diagnostics", "Event"],
    report.samples.map((row) => {
      const issues = [...row.warnings, ...row.mismatches.map((name) => "Check " + name)];
      if (row.message) issues.push(row.message);
      const show = button("Preview event", () => preview(row.index));
      show.disabled = !["parsed", "mismatch"].includes(row.status);
      show.setAttribute("aria-label", "Preview event " + (row.index + 1));
      return ["#" + (row.index + 1), row.status.replaceAll("_", " "), row.unmapped_fields + row.unmapped_tokens,
        issues.join(" ") || "—", show];
    })));
  result.append(node("p", "draft-caption",
    "Tests cover these records only. Previews include the original log and may contain sensitive values."));
  return result;
}

export function configureParser(body, base, signal, report, mappings, back, registered) {
  const rule = report.detection;
  const form = configuration(rule);
  const status = node("div", "draft-status");
  status.setAttribute("role", "status");
  const submit = node("button", "button button-primary", "Generate definition");
  submit.type = "submit";
  submit.disabled = !!rule.problem;
  const footer = node("div", "draft-footer");
  footer.append(button("Edit mappings", () => {
    if (form.dataset.edited && !window.confirm("Discard the parser configuration and return to mappings?")) return;
    stop();
    back();
  }), submit);
  form.append(footer);
  form.addEventListener("input", () => { form.dataset.edited = "true"; stop(); });
  let request;

  function stop() {
    request?.abort();
    request = null;
    submit.disabled = !!rule.problem;
    status.replaceChildren();
  }

  function view(title, ...content) {
    const header = sectionHeader(title, "Parser Studio · Registration and activation are separate");
    header.append(node("span", "badge badge-warning", "Inactive"));
    body.replaceChildren(header, ...content, status);
    const heading = header.querySelector("h2");
    heading.tabIndex = -1;
    heading.focus();
  }

  async function post(route, data, done, failed = () => {}) {
    stop();
    request = new AbortController();
    const current = request;
    submit.disabled = true;
    status.textContent = route === "register-parser" ? "Rechecking evidence and registering…" :
      route === "generate-parser" ? "Checking definition…" : "Testing retained samples…";
    try {
      const { token } = await api("/imports/csrf", { signal: current.signal });
      const response = await api(base + "/" + route, { signal: current.signal, token, json: data });
      if (current.signal.aborted) return;
      stop();
      done(response);
    } catch (error) {
      if (current.signal.aborted) return;
      stop();
      failed();
      const field = mappings[error.position];
      const context = field ? (field.key ?? "Position " + field.position) + " — " : "";
      status.append(stateNote(context + (error.status ? error.message : "Server unavailable. Check the local server and retry."), "error"));
    }
  }

  function edit() {
    stop();
    view("Configure parser", form);
  }

  function generated(data, response) {
    const text = JSON.stringify(response.definition, null, 2) + "\n";
    const testing = { ...data, definition_sha256: response.definition_sha256 };
    let reader;
    const picker = expectationPicker(file => {
      stop();
      reader?.abort();
      output.replaceChildren();
      viewer.open = false;
      run.disabled = true;
      if (!file || file.size > 256 * 1024 || !file.size) {
        status.append(stateNote("Choose a nonempty expectation JSON file up to 256 KiB.", "error"));
        return;
      }
      reader = new FileReader();
      reader.onerror = () => status.append(stateNote("Cannot read this file. Choose a local JSON file.", "error"));
      reader.onload = () => {
        if (!picker.isConnected || signal.aborted) return;
        testing.expectations_base64 = reader.result.split(",")[1];
        run.disabled = false;
        test(null);
      };
      reader.readAsDataURL(file);
    });
    const tools = node("div", "draft-footer");
    const viewer = node("details", "draft-json");
    viewer.open = true;
    viewer.append(node("summary", "", "Definition JSON · Schema v" + response.definition.schema_version), codeBlock(text));
    const output = node("div");
    function test(index) {
      output.replaceChildren();
      post("test-parser", { ...testing, preview_index: index }, (result) => {
        if (result.definition_sha256 !== testing.definition_sha256) {
          status.append(stateNote("Definition changed. Generate it again before review.", "error"));
          return;
        }
        viewer.open = false;
        const results = testResults(result, test);
        const independent = semanticResults(result.semantic);
        output.replaceChildren(results, independent);
        if (result.passed && result.review_token) {
          const footer = node("div", "draft-footer");
          footer.append(button("Review and register", () => {
            output.querySelector(".draft-preview")?.remove();
            const panel = approvalPanel(response.definition, result,
              () => { stop(); view("Generated definition", tools, viewer, picker, output); },
              (approval, retry) => post("register-parser", {
                ...testing, review_token: result.review_token, ...approval,
              }, (saved) => {
                registered();
                view("Parser registered", receiptPanel(saved));
              }, retry));
            view("Review and register", panel);
          }, true));
          output.append(footer);
        }
        if (result.preview) {
          const preview = node("section", "draft-preview");
          const header = sectionHeader("Normalized preview · Sample " + (index + 1), "Temporary event · Includes raw record");
          header.append(button("Hide preview", () => {
            preview.remove();
            results.querySelectorAll("button")[index].focus();
          }));
          preview.append(header, codeBlock(JSON.stringify(result.preview, null, 2)));
          output.append(preview);
          preview.querySelector("button").focus();
        } else {
          results.tabIndex = -1;
          (testing.expectations_base64 ? independent : results).focus();
        }
      });
    }
    const run = button("Test samples", () => test(null), true);
    tools.append(button("Edit configuration", edit), button("Copy definition", async () => {
      try { await navigator.clipboard.writeText(text); status.textContent = "Definition copied."; }
      catch { status.textContent = "Clipboard unavailable. Select the JSON text or download the file."; }
    }), button("Download JSON", () => download(response.definition.parser_id, text)),
    run);
    view("Generated definition", tools, viewer, picker, output);
    for (const warning of response.warnings) status.append(stateNote(warning.message));
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const settings = Object.fromEntries(fields);
    settings.contains = fields.getAll("contains");
    if (report.positional) settings.prefix = "";
    else if (!rule.prefix) settings.prefix += rule.delimiter;
    settings.confirm_detection = fields.has("confirm_detection");
    settings.confirm_metadata = fields.has("confirm_metadata");
    const data = { revision: report.revision, mappings, settings, positional: report.positional };
    post("generate-parser", data, (response) => generated(data, response));
  });
  signal.addEventListener("abort", stop, { once: true });
  edit();
}
