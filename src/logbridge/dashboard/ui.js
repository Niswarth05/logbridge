// Preserve evidence in memory. Make hidden direction changes and terminal
// controls visible in text nodes, including raw samples and event previews.
export function visibleText(value) {
  return String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu,
    ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}

export function node(tag, className = "", text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = visibleText(text);
  return element;
}

export function unknown(value) {
  return value === null || value === undefined || value === "" ? "Unknown" : String(value);
}

export function stateNote(message, kind = "") {
  const note = node("p", kind === "error" ? "state state-error" : "state", message);
  note.setAttribute("role", kind === "error" ? "alert" : "status");
  return note;
}

export function pageHeading(title, description) {
  const heading = node("header", "page-heading");
  heading.append(node("h1", "page-title", title));
  if (description) heading.append(node("p", "page-description", description));
  return heading;
}

export async function api(path, { signal, json, token } = {}) {
  const options = {
    signal,
    cache: "no-store",
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  };
  if (json !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.headers["X-LogBridge-CSRF"] = token;
    options.body = JSON.stringify(json);
  }
  const response = await fetch("/api/v1" + path, options);
  let body;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok || body === null) {
    const error = new Error(body?.error?.message || "Unable to read the API response.");
    error.status = response.status;
    error.code = body?.error?.code;
    error.position = body?.error?.position;
    throw error;
  }
  return body;
}
