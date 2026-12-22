import { node } from "./ui.js";
import { sectionHeader, table } from "./studio-ui.js";

const names = { passed: "Passed", failed: "Failed", partially_assessed: "Partial", unassessed: "Unassessed" };

function badge(status) {
  const tone = status === "passed" ? "success" : status === "failed" ? "danger" : "warning";
  return node("span", "badge badge-" + tone, names[status]);
}

function coverage(report) {
  return report.total ? report.compared + " / " + report.total + " fields compared" : "No expectation file";
}

export function semanticEvidence(report) {
  if (!report) return [["Semantic review", "No assessment recorded · Historical approval"]];
  const rows = [["Semantic review", names[report.status] + " · " + coverage(report)]];
  for (const warning of report.direction_warnings ?? []) rows.push(["Endpoint direction", warning.message]);
  if (report.expectation_sha256) rows.push(["Expectations SHA-256", node("code", "", report.expectation_sha256)]);
  if (report.risk_acknowledged) rows.push(["Semantic risk", "Acknowledged at approval"]);
  return rows;
}

export function expectationPicker(onChange) {
  const label = node("label", "expectation-picker");
  const description = node("span");
  description.append(node("strong", "", "Independent expectations"),
    node("small", "", "Choose a labeled JSON file to run both checks · 256 KiB maximum"));
  const input = node("input");
  input.type = "file";
  input.accept = ".json,application/json";
  input.addEventListener("change", () => onChange(input.files[0]));
  label.append(description, input);
  return label;
}

function format(row, key) {
  return node("code", "", Object.hasOwn(row, key) ? JSON.stringify(row[key]) : "—");
}

export function semanticResults(report) {
  const section = node("section", "semantic-results");
  section.tabIndex = -1;
  const heading = sectionHeader("Independent validation", coverage(report) +
    " · " + report.mismatches + " mismatches · " + report.parse_errors + " parse errors");
  heading.append(badge(report.status));
  section.append(heading);
  const notes = {
    passed: "All declared fields match. Evidence covers only the supplied examples.",
    failed: "Approval blocked. Check the source specification and correct mismatches or rejected records before retesting.",
    partially_assessed: "Evidence is incomplete. Add evidence or acknowledge the remaining risk at approval.",
    unassessed: "No fields were independently checked. Supply labels or acknowledge this risk at approval.",
  };
  section.append(node("p", "draft-caption", notes[report.status]));
  for (const warning of report.direction_warnings ?? []) {
    section.append(node("p", "draft-caption", warning.message));
  }
  if (!report.samples.length) return section;

  const label = node("label", "semantic-sample", "Labeled sample");
  const select = node("select");
  report.samples.forEach((sample, index) => {
    select.add(new Option(sample.id + " · " + (sample.parse_error ? "Parse error" : names[sample.status]), index));
  });
  select.selectedIndex = Math.max(0, report.samples.findIndex(sample => sample.status === "failed"));
  label.append(select);
  const comparisons = node("div");
  function show() {
    const sample = report.samples[select.selectedIndex];
    comparisons.replaceChildren();
    if (sample.parse_error) comparisons.append(node("p", "draft-caption",
      "No event produced. Check the detector, required fields and value types."));
    comparisons.append(table("Independent field comparisons", ["Field", "Expected", "Actual", "Result"],
      Object.entries(sample.fields).map(([field, row]) => [
        node("code", "", field), format(row, "expected"), format(row, "actual"), badge(row.status),
      ])));
  }
  select.addEventListener("change", show);
  show();
  section.append(label, comparisons);
  return section;
}
