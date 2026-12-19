import { node } from "./ui.js";

export function button(label, action, primary = false) {
  const control = node("button", primary ? "button button-primary" : "button", label);
  control.type = "button";
  control.addEventListener("click", action);
  return control;
}

export function types(counts) {
  const names = { ipv4: "IPv4", ipv6: "IPv6", quoted_text: "Quoted text" };
  const list = node("div", "studio-types");
  for (const [name, count] of Object.entries(counts)) {
    list.append(node("span", "", (names[name] || name) + " × " + count));
  }
  return list;
}

export function aliasNote(field) {
  const notes = [];
  if (field.basis === "confirmed_header") notes.push("Confirmed header");
  if (field.alias) notes.push("Alias · " + field.alias);
  if (field.timestamp_unit) notes.push("Unix " + field.timestamp_unit.replace("unix_", ""));
  if (!field.target && !field.contested_target) notes.push("Manual review required");
  return node("small", "studio-evidence", notes.join(" / "));
}

export function table(title, headings, rows) {
  const wrap = node("div", "table-wrap");
  const grid = node("table", "event-table studio-table");
  grid.setAttribute("aria-label", title);
  const headers = grid.createTHead().insertRow();
  for (const heading of headings) {
    const th = node("th", "", heading);
    th.scope = "col";
    headers.append(th);
  }
  const body = grid.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    row.forEach((value, index) => {
      const cell = tr.insertCell();
      cell.dataset.label = headings[index];
      const content = node("div", "studio-cell");
      content.append(value);
      cell.append(content);
    });
  }
  wrap.append(grid);
  return wrap;
}

export function sectionHeader(title, description) {
  const header = node("header", "panel-heading");
  const text = node("div");
  text.append(node("h2", "panel-title", title), node("p", "panel-description", description));
  header.append(text);
  return header;
}
