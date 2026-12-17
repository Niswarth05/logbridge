import { api, node, stateNote } from "./ui.js";
import { button, sectionHeader, table } from "./studio-ui.js";

export function activationStatus(item) {
  const status = node("div", "registry-identity");
  status.append(node("span", item.active ? "badge badge-success" : "badge", item.active ? "Active" : "Inactive"),
    node("span", "panel-description", "Approved" + (!item.active && item.active_version ? " · Active " + item.active_version : "")));
  return status;
}

function confirmChange(item, action, signal, refresh) {
  const rollback = action === "rollback";
  const disable = action === "deactivate";
  const version = rollback ? item.rollback_version : item.version;
  const digest = rollback ? item.rollback_sha256 : disable ? item.active_sha256 : item.definition_sha256;
  const label = rollback ? "Roll back" : disable ? "Deactivate" : item.active_version ? "Switch version" : "Activate";
  const dialog = node("dialog", "registry-dialog");
  dialog.setAttribute("aria-labelledby", "change-title");
  dialog.setAttribute("aria-describedby", "change-impact");
  const title = node("h2", "panel-title", label + " · " + item.parser_id);
  title.id = "change-title";
  const flow = node("p", "version-flow");
  flow.append(node("span", "", item.active_version || "Inactive"), " → ", node("strong", "", disable ? "Inactive" : version));
  const impact = node("p", "panel-description",
    (disable ? "New files and previews will no longer use this parser. Collectors explicitly using this ID will reject messages." :
      "New files and import previews will use version " + version + ". Automatic detection will include this rule.") +
    " Collectors reload on their next heartbeat. Pending imports need a new preview. Saved events stay unchanged.");
  impact.id = "change-impact";
  const form = node("form", "draft-form");
  const footer = node("div", "draft-footer");
  const cancel = button("Cancel", () => dialog.close());
  const submit = node("button", "button button-primary", "Confirm " + label.toLowerCase());
  submit.type = "submit";
  const result = node("div", "draft-status");
  result.setAttribute("role", "status");
  footer.append(cancel, submit);
  form.append(title, flow, impact, node("p", "panel-description", "Registry revision " + item.registry_revision + " · Definition SHA-256"),
    node("code", "registry-digest", digest), result, footer);
  dialog.append(form);
  const payload = { version, definition_sha256: digest, expected_revision: item.registry_revision,
    confirmed: true, request_id: crypto.randomUUID().replaceAll("-", "") };
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    submit.disabled = cancel.disabled = true;
    result.textContent = "Checking the registry…";
    try {
      const { token } = await api("/imports/csrf", { signal });
      const saved = await api("/registry/" + encodeURIComponent(item.parser_id) + "/" + action,
        { signal, token, json: payload });
      if (signal.aborted) return;
      dialog.close();
      refresh(saved);
    } catch (error) {
      if (signal.aborted) return;
      cancel.disabled = false;
      submit.disabled = error.status >= 400 && error.status < 500;
      result.replaceChildren(stateNote(error.status ? error.message :
        "Response unavailable. Retry this confirmation or refresh to check the registry.", "error"));
      cancel.focus();
    }
  });
  dialog.addEventListener("cancel", event => { if (cancel.disabled) event.preventDefault(); });
  const close = () => dialog.close();
  signal.addEventListener("abort", close, { once: true });
  dialog.addEventListener("close", () => {
    signal.removeEventListener("abort", close);
    dialog.remove();
  }, { once: true });
  document.body.append(dialog);
  dialog.showModal();
  cancel.focus();
}

export function changeButtons(item, signal, refresh) {
  const controls = node("div", "registry-actions");
  const action = (text, key, primary) => button(text, () => confirmChange(item, key, signal, refresh), primary);
  if (item.active) {
    controls.append(action("Deactivate", "deactivate"));
    if (item.rollback_version) controls.append(action("Roll back to " + item.rollback_version, "rollback", true));
  } else {
    controls.append(action(item.active_version ? "Switch to " + item.version : "Activate", "activate", true));
  }
  return controls;
}

export function collectorStatus(revision, signal) {
  const area = node("div", "registry-collectors");
  const link = node("a", "", "View Sources");
  link.href = "#sources";
  area.append("Checking collector revisions…");
  api("/collections/sessions?limit=100", { signal }).then(({ sessions, total }) => {
    const running = sessions.filter(s => s.status === "running");
    const messages = running.map(s => {
      const issue = s.registry_error ? " · Reload failed · " + s.registry_error.replaceAll("_", " ") :
        s.registry_revision === revision ? " · Current" : " · Awaiting reload";
      return s.transport.toUpperCase() + " " + s.listen_host + ":" + s.listen_port +
        " · Revision " + (s.registry_revision ?? "unknown") + issue;
    });
    area.replaceChildren(node("strong", "", "Collector reloads"), link);
    if (!messages.length) messages.push("No running collectors in the latest sessions.");
    if (total > sessions.length) messages.push("Showing the latest " + sessions.length + " sessions.");
    for (const text of messages) area.append(node("span", "panel-description", text));
  }).catch(() => area.replaceChildren("Collector status unavailable. ", link));
  return area;
}

export function showHistory(host, item, load, back, offset = 0) {
  const path = "/registry/" + encodeURIComponent(item.parser_id) + "/history?limit=10&offset=" + offset;
  load(path, (page) => {
    const header = sectionHeader("Activation history", item.parser_id + " · Registry revision " +
      page.registry_revision + " · " + (page.current ? "Active " + page.current.version : "Inactive"));
    header.append(button("Back to version", back));
    host.replaceChildren(header);
    if (!page.total) {
      host.append(stateNote("No activation changes have been recorded for this parser."));
      return;
    }
    host.append(table("Activation history", ["Revision", "UTC time", "Action", "Previous", "Target", "SHA-256"],
      page.history.map(entry => [entry.revision, entry.occurred_at, entry.action, entry.previous_version ?? "Inactive",
        entry.target_version ?? "Inactive", node("code", "registry-digest", entry.definition_sha256)])));
    if (page.total > page.limit) {
      const footer = node("div", "draft-footer");
      const go = delta => showHistory(host, item, load, back, offset + delta);
      const prev = button("Previous", () => go(-page.limit));
      const next = button("Next", () => go(page.limit));
      prev.disabled = !offset;
      next.disabled = offset + page.limit >= page.total;
      footer.append(prev, next);
      host.append(footer);
    }
  });
}
