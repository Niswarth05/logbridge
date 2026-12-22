import { semanticEvidence } from "./semantic-review.js";
import { activationStatus, changeButtons, collectorStatus, showHistory } from "./activation.js";
import { api, node, stateNote } from "./ui.js";
import { button, sectionHeader, table } from "./studio-ui.js";

function identity(record) {
  const wrap = node("div", "registry-identity");
  wrap.append(node("strong", "", record.name), node("code", "", record.parser_id + " · " + record.version));
  return wrap;
}

function details(rows) {
  const list = node("dl", "registry-details");
  for (const [key, value] of rows) {
    const entry = node("dd");
    entry.append(value);
    list.append(node("dt", "", key), entry);
  }
  return list;
}

function digest(record) {
  return node("code", "registry-digest", record.definition_sha256);
}

function score(summary) {
  return summary.parsed + "/" + summary.total + " parsed · " + summary.distinct + " distinct";
}

function evidence(summary) {
  return details([
    ...semanticEvidence(summary.semantic),
    ["Structural tests", score(summary) + " · " + summary.detection_misses + " misses · " +
      summary.parse_failures + " failures · " + summary.field_mismatches + " field mismatches"],
    ["Collision checks", summary.selection === "explicit" ? "Explicit selection only · No automatic detector" : summary.potential_false_positives + " potential false positives · " +
      summary.synthetic_checked + " synthetic controls · " + summary.other_groups_checked +
      " other groups · " + summary.parser_collisions.length + " parser collisions"],
    ["Warnings", summary.warnings.join(" ") || "None"],
  ]);
}

function consent(name, label) {
  const wrap = node("label", "draft-check");
  const box = node("input");
  box.name = name;
  box.type = "checkbox";
  box.required = true;
  wrap.append(box, node("span", "", label));
  return wrap;
}

export function approvalPanel(definition, result, back, save) {
  const form = node("form", "draft-form registry-review");
  form.autocomplete = "off";
  const { detect, event, extract, mappings } = definition;
  form.append(identity(definition), details([
    ["Classification", [event.category, event.event_type, event.source_type].join(" · ")],
    ["Detection", node("code", "", detect.mode ? (detect.mode === "explicit"
      ? "Explicit selection only" : "Automatic flow · Both IPs, both ports and protocol")
      : "Starts with " + JSON.stringify(detect.prefix) +
      (detect.contains.length ? " and contains all of " + detect.contains.map(v => JSON.stringify(v)).join(", ") : ""))],
    ["Extraction", node("code", "", JSON.stringify(extract))],
    ["SHA-256", digest(result)],
  ]), table("Reviewed mappings", ["Source", "Normalized target", "Type", "Required"],
    mappings.map(m => [m.source, m.target, m.type, m.required ? "Yes" : "No"])),
  evidence(result.summary), node("p", "panel-description",
    "Verify field roles against the source specification before approval. Sample tests cover limited local evidence. Unseen formats may overlap. Approval saves this version permanently and leaves it inactive. No reviewer identity is authenticated."));
  const json = node("details", "draft-json");
  json.append(node("summary", "", "Full definition and value mappings"), node("pre", "code-block", JSON.stringify(definition, null, 2)));
  form.append(json);
  const label = node("label", "draft-field", "Approval notes (optional) · Omit secrets and sample content");
  const notes = node("textarea");
  notes.maxLength = 1000;
  notes.rows = 2;
  label.append(notes);
  form.append(label);
  if (result.summary.warnings.length) form.append(consent("acknowledge_warnings", "I acknowledge the warnings above."));
  if (result.summary.semantic.status !== "passed") {
    form.append(consent("acknowledge_semantic_risk",
      "I accept the risk of incomplete independent evidence. Incorrect field meanings may go undetected."));
  }
  form.append(consent("approved", "I reviewed the definition and test results and approve this inactive version."));
  const footer = node("div", "draft-footer");
  const submit = node("button", "button button-primary", "Approve and register");
  submit.type = "submit";
  footer.append(button("Back to tests", back), submit);
  form.append(footer);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    const data = new FormData(form);
    const controls = [...form.elements];
    controls.forEach(control => { control.disabled = true; });
    save({ approved: data.has("approved"), acknowledge_semantic_risk: data.has("acknowledge_semantic_risk"), acknowledge_warnings: data.has("acknowledge_warnings"),
      notes: notes.value }, () => controls.forEach(control => { control.disabled = false; }));
  });
  return form;
}

export function receiptPanel(saved) {
  const panel = node("section", "draft-form");
  const link = node("a", "button button-primary", "View registered parsers");
  link.href = "#parsers";
  const footer = node("div", "draft-footer");
  footer.append(link);
  panel.append(identity(saved), details([["Status", "Approved · Registered · Inactive"],
    ["Registered", saved.registered_at], ["SHA-256", digest(saved)], ["Structural tests", score(saved.test_summary)],
    ...semanticEvidence(saved.test_summary.semantic)]),
  node("p", "panel-description", "Saved locally. Collection and automatic detection are unchanged."), footer);
  return panel;
}

function versionPath(item) {
  return "/registry/" + encodeURIComponent(item.parser_id) + "/" + encodeURIComponent(item.version);
}

function differences(left, right) {
  const fields = new Set([...Object.keys(left.definition), ...Object.keys(right.definition)]);
  const rows = [["SHA-256", digest(left), digest(right)]];
  for (const field of fields) {
    const values = [left, right].map(item => JSON.stringify(item.definition[field], null, 2));
    if (values[0] !== values[1]) rows.push([field, ...values.map(value => node("pre", "registry-change", value ?? "Absent"))]);
  }
  return table("Version comparison", ["Changed setting", left.version, right.version], rows);
}

export function renderRegistry(host, signal) {
  async function load(path, render, recovery) {
    host.replaceChildren(stateNote("Loading registered parsers…"));
    try {
      const result = await api(path, { signal });
      if (!signal.aborted) render(result);
    } catch (error) {
      if (!signal.aborted) host.replaceChildren(stateNote(error.status ? error.message : "Registry unavailable. Retry the request.", "error"),
        button("Return to registry", () => list()));
      if (!signal.aborted && recovery && error.code === "integrity_mismatch") recovery();
    }
  }

  function compare(current, other) {
    load(versionPath(other), (target) => {
      const header = sectionHeader("Compare versions", current.parser_id + " · Changed settings only · " + (target.active_version ? "Active " + target.active_version : "Inactive"));
      header.append(button("Back to version", () => inspect(current)));
      host.replaceChildren(header, differences(current, target));
    });
  }

  function inspect(item, receipt) {
    load(versionPath(item), (data) => {
      const header = sectionHeader(data.name, data.parser_id + " · " + data.version + " · Approved · Registry revision " + data.registry_revision);
      header.append(button("All registered parsers", () => list()));
      const tools = node("div", "draft-footer");
      const download = node("a", "button", "Download JSON");
      download.href = "/api/v1" + versionPath(data) + "/export";
      download.download = data.parser_id + "-" + data.version + ".json";
      const verification = node("span", "registry-result", "Definition checked");
      verification.setAttribute("role", "status");
      const verify = button("Verify integrity", async () => {
        verify.disabled = true;
        verification.textContent = "Checking…";
        try {
          const result = await api(versionPath(data) + "/verify", { signal });
          verification.textContent = result.verified && result.definition_sha256 === data.definition_sha256 ?
            "SHA-256 verified" : "Definition changed. Refresh and inspect the registry.";
        } catch { verification.textContent = "Verification unavailable. Retry."; }
        finally { verify.disabled = false; }
      });
      tools.append(verify, download, button("Compare versions", () => list(0, data)),
        button("Activation history", () => showHistory(host, data, load, () => inspect(data))), verification);
      const state = node("div", "registry-state");
      state.append(activationStatus(data), changeButtons(data, signal, saved =>
        inspect({ ...data, version: saved.target_version ?? data.version }, saved)));
      if (receipt) {
        const note = node("span", "registry-result", "Saved revision " + receipt.revision);
        note.setAttribute("role", "status");
        state.append(note);
      }
      const content = node("div", "draft-form");
      content.append(details([["Active version", data.active_version || "None"], ["SHA-256", digest(data)], ["Origin", "Parser Studio · Schema v" + data.schema_version],
        ["Source group", node("code", "", data.group_id)], ["Sample revision", node("code", "", data.revision)],
        ["Approval notes", data.notes || "None"], ["Warnings acknowledged", data.test_summary.warnings.length ? (data.warnings_acknowledged ? "Yes" : "No") : "None required"]]),
      evidence(data.test_summary), node("h3", "panel-title", "Registration history"));
      const json = node("details", "draft-json");
      json.append(node("summary", "", "Registered definition JSON"), node("pre", "code-block", JSON.stringify(data.definition, null, 2)));
      host.replaceChildren(header, state, tools, collectorStatus(data.registry_revision, signal), content, table("Registration history", ["UTC time", "Action", "Result"],
        data.history.map(entry => [entry.occurred_at, entry.action, entry.result])), json);
      header.querySelector("h2").tabIndex = -1;
      header.querySelector("h2").focus();
    }, () => {
      if (item.active && item.active_version === item.version) host.append(changeButtons(item, signal, () => list()));
      host.append(button("Activation history", () => showHistory(host, item, load, () => list())));
    });
  }

  function list(offset = 0, current = null) {
    const params = new URLSearchParams({ offset, limit: 10 });
    if (current) params.set("parser_id", current.parser_id);
    load("/registry?" + params, (page) => {
      const header = current ? sectionHeader("Compare with " + current.version, current.parser_id + " · Choose another version") :
        sectionHeader("Registered custom parsers", page.total + " saved versions · Registry revision " + page.registry_revision);
      if (current) header.append(button("Back to version", () => inspect(current)));
      host.replaceChildren(header);
      if (!page.total) {
        host.append(stateNote("No custom parsers registered. Test and approve a definition in Parser Studio."));
        return;
      }
      host.append(table("Registered versions", ["Parser / version", "Status", "Registered (UTC)", "SHA-256", "Tests", "Review"],
        page.parsers.map(item => [identity(item), activationStatus(item), item.registered_at.slice(0, 10), digest(item),
          score(item.test_summary), !current ? button("Inspect", () => inspect(item)) :
            current.version === item.version ? "Selected" : button("Compare", () => compare(current, item))])));
      if (!current) host.append(collectorStatus(page.registry_revision, signal));
      if (page.total > page.limit) {
        const footer = node("div", "draft-footer");
        const prev = button("Previous", () => list(offset - page.limit, current));
        const next = button("Next", () => list(offset + page.limit, current));
        prev.disabled = !offset;
        next.disabled = offset + page.limit >= page.total;
        footer.append(prev, (offset + 1) + "–" + (offset + page.parsers.length) + " of " + page.total, next);
        host.append(footer);
      }
    });
  }
  list();
}
