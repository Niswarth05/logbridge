import { api, node, pageHeading, stateNote, unknown } from "./ui.js";

const POLL_MS = 3000;
const REQUEST_MS = 10000;
const PAGE_SIZE = 10;
const LABEL_LIMIT = 120;
const number = new Intl.NumberFormat();
const statusTone = { running: "success", stopped: "", stale: "warning", failed: "danger" };
const diagnosticLabels = {
  invalid_utf8: "Invalid UTF-8",
  invalid_message: "Invalid message",
  invalid_priority: "Invalid Syslog priority",
  registry_unavailable: "Parser registry unavailable",
  parser_rejected: "Malformed or unsupported record",
  oversized_datagram: "Oversized datagram",
  invalid_frame: "Malformed frame",
  incomplete_frame: "Incomplete frame",
  queue_full: "Queue full",
  database_error: "Database error",
  listener_error: "Listener error",
  receive_error: "Receive error",
  collector_error: "Collector error",
};

function count(value) {
  return Number.isFinite(value) ? number.format(value) : unknown(value);
}

function timestamp(value) {
  return value ? String(value).replace("T", " ").replace(/(?:Z|\+00:00)$/, "").slice(0, 19) : "Unknown";
}

function button(label, action) {
  const control = node("button", "button", label);
  control.type = "button";
  control.addEventListener("click", action);
  return control;
}

function eventLink(label, params, className = "") {
  const link = node("a", "event-link " + className, label);
  link.href = "#events?" + new URLSearchParams(params);
  link.dataset.collectionFocus = link.href;
  return link;
}

function sessionLink(id) {
  if (!id) return node("span", "", "Unknown");
  const link = eventLink(String(id).slice(0, 8), { collection_session: id }, "mono");
  link.title = id;
  link.setAttribute("aria-label", "Events for session " + id);
  return link;
}

function panel(title, description, className = "") {
  const section = node("section", "panel collection-panel " + className);
  const heading = node("header", "panel-heading");
  const text = node("div");
  text.append(node("h2", "panel-title", title));
  if (description) text.append(node("p", "panel-description", description));
  heading.append(text);
  const body = node("div");
  section.append(heading, body);
  return { section, body, text };
}

function table(title, headings, rows) {
  const outer = node("div", "table-wrap");
  outer.setAttribute("aria-label", title);
  outer.setAttribute("role", "region");
  outer.tabIndex = 0;
  const element = node("table", "event-table collection-table");
  element.setAttribute("role", "table");
  const head = node("thead");
  head.setAttribute("role", "rowgroup");
  const header = node("tr");
  header.setAttribute("role", "row");
  for (const label of headings) {
    const cell = node("th", "", label);
    cell.scope = "col";
    cell.setAttribute("role", "columnheader");
    header.append(cell);
  }
  head.append(header);
  const body = node("tbody");
  body.setAttribute("role", "rowgroup");
  for (const { dataset, values } of rows) {
    const row = node("tr");
    row.setAttribute("role", "row");
    Object.assign(row.dataset, dataset);
    for (const [index, value] of values.entries()) {
      const cell = node("td");
      cell.dataset.label = headings[index];
      cell.setAttribute("role", "cell");
      if (typeof value === "string") cell.textContent = value;
      else cell.append(value);
      row.append(cell);
    }
    body.append(row);
  }
  element.append(head, body);
  outer.append(element);
  return outer;
}

function distributionEntries(values) {
  return Object.entries(values ?? {}).sort(([left], [right]) => left.localeCompare(right));
}

function summary(values) {
  const text = distributionEntries(values).map(([name, total]) => name + " " + count(total)).join(" · ");
  return text || "None";
}

function chart(entries, empty) {
  if (!entries.length) return stateNote(empty);
  const chartBody = node("div", "chart");
  const maximum = Math.max(1, ...entries.map(([, total]) => total));
  for (const [label, total] of entries) {
    const row = node("div", "chart-row");
    const bar = node("progress", "chart-progress");
    bar.max = maximum;
    bar.value = total;
    bar.setAttribute("aria-label", label + ", " + count(total) + " accepted");
    row.append(node("span", "chart-label", label), bar, node("span", "chart-count", count(total)));
    chartBody.append(row);
  }
  return chartBody;
}

function metric(label, key) {
  const card = node("div", "metric");
  const value = node("strong", "metric-value", "—");
  value.dataset.counter = key;
  card.append(node("span", "metric-label", label), value);
  return card;
}

function sourceRow(source, editLabel) {
  const key = source.transport + "/" + source.observed_ip;
  const observed = node("div", "observed-source-name");
  observed.append(eventLink(source.observed_ip, {
    observed_ip: source.observed_ip, transport: source.transport,
  }, "source-event-link mono"));
  if (source.label) observed.append(node("span", "observed-source-label", source.label));
  const edit = button("Edit label", () => editLabel(source));
  edit.setAttribute("aria-label", "Edit label for " + source.observed_ip + " over " + source.transport);
  edit.dataset.collectionFocus = key;
  const sessions = node("div", "observed-source-sessions");
  const ids = (source.session_ids ?? []).slice(0, 3);
  for (const id of ids) sessions.append(sessionLink(id));
  if (source.session_count > ids.length) {
    sessions.append(node("span", "panel-description", "+" + count(source.session_count - ids.length)));
  }
  if (!sessions.childElementCount) sessions.textContent = "None";
  return {
    dataset: { observedIp: source.observed_ip, transport: source.transport },
    values: [observed, String(source.transport).toUpperCase(), count(source.accepted),
      timestamp(source.first_seen), timestamp(source.last_seen), summary(source.parsers), sessions, edit],
  };
}

function sessionRow(session) {
  const status = unknown(session.status);
  const tone = Object.hasOwn(statusTone, status) && statusTone[status];
  const badge = node("span", tone ? "badge badge-" + tone : "badge", status);
  badge.dataset.sessionStatus = status;
  const state = node("div", "collection-session-status");
  state.append(badge);
  if (session.registry_revision != null) state.append(node("span", "panel-description", "Registry r" + session.registry_revision));
  if (session.registry_error) state.append(node("span", "panel-description", "Reload failed · " + diagnostic(session.registry_error)));
  if (session.failure_code) state.append(node("span", "panel-description", diagnostic(session.failure_code)));
  const host = String(session.listen_host).includes(":") ? "[" + session.listen_host + "]" : session.listen_host;
  const transport = String(session.transport).toUpperCase();
  return {
    dataset: { sessionId: session.session_id },
    values: [sessionLink(session.session_id), state, transport + " · " + host + ":" + session.listen_port,
      timestamp(session.started_at), timestamp(session.heartbeat_at),
      session.ended_at ? timestamp(session.ended_at) : "—",
      count(session.received), count(session.accepted), count(session.rejected), count(session.dropped),
      session.transport === "tcp" && session.status === "running" ? count(session.active_connections) : "—"],
  };
}

function diagnostic(code) {
  return Object.hasOwn(diagnosticLabels, code) ? diagnosticLabels[code] : unknown(code).replaceAll("_", " ");
}

function diagnosticRow(entry) {
  return {
    values: [timestamp(entry.timestamp), sessionLink(entry.session_id), diagnostic(entry.code), count(entry.count)],
  };
}

function paginated(view, key, headings, renderRow, empty, changePage) {
  const navigation = node("div", "pagination");
  const positions = node("span", "mono");
  const buttons = node("div", "pagination-buttons");
  const previous = button("Previous", () => changePage(page.offset - PAGE_SIZE));
  const next = button("Next", () => changePage(page.offset + PAGE_SIZE));
  previous.setAttribute("aria-label", "Previous " + key + " page");
  next.setAttribute("aria-label", "Next " + key + " page");
  previous.disabled = next.disabled = true;
  buttons.append(previous, next);
  navigation.append(positions, buttons);
  view.section.append(navigation);
  navigation.hidden = true;
  let page;
  let lastDisplay;
  return {
    draw(result) {
      page = result;
      const items = result[key];
      const data = JSON.stringify(items);
      if (lastDisplay !== data) {
        const active = document.activeElement;
        const focusKey = view.body.contains(active) && active?.dataset.collectionFocus;
        const scroller = view.body.querySelector(".table-wrap");
        const scroll = scroller?.scrollLeft ?? 0;
        view.body.replaceChildren(items.length
          ? table(key, headings, items.map(renderRow))
          : stateNote(result.total ? "This page has no entries." : empty));
        const replacement = view.body.querySelector(".table-wrap");
        if (replacement) replacement.scrollLeft = scroll;
        if (focusKey) {
          const focused = [...view.body.querySelectorAll("[data-collection-focus]")]
            .find((candidate) => candidate.dataset.collectionFocus === focusKey);
          focused?.focus({ preventScroll: true });
        }
        lastDisplay = data;
      }
      positions.textContent = (items.length ? count(result.offset + 1) + "–" + count(result.offset + items.length) : "0")
        + " of " + count(result.total);
      previous.disabled = result.offset === 0;
      next.disabled = result.offset + items.length >= result.total || items.length === 0;
      navigation.hidden = result.total <= PAGE_SIZE && result.offset === 0;
    },
    error(error) {
      if (lastDisplay === undefined) view.body.replaceChildren(stateNote(error.message, "error"));
    },
  };
}

export async function renderSources(container, signal) {
  const heading = pageHeading("Sources");
  const controls = node("div", "collection-controls");
  const toggle = button("Pause refresh", togglePolling);
  toggle.id = "collection-refresh-toggle";
  const refreshed = node("span", "panel-description");
  controls.append(refreshed, toggle);
  heading.append(controls);
  const notices = node("div", "collection-notices");
  const metrics = node("div", "metrics-grid collection-metrics");
  for (const [label, key] of [
    ["Received", "received"], ["Accepted", "accepted"],
    ["Rejected", "rejected"], ["Dropped", "dropped"],
  ]) metrics.append(metric(label, key));

  const sources = panel("Observed sources", "Accepted messages grouped by network peer and transport. Peer addresses do not authenticate the originating device.", "observed-sources");
  const labelEditor = node("div", "collection-label-editor");
  labelEditor.hidden = true;
  sources.section.insertBefore(labelEditor, sources.body);
  const sessions = panel("Collector sessions", undefined, "collection-sessions");
  const tcp = node("p", "panel-description", "Active TCP connections ");
  const tcpCount = node("strong", "mono", "—");
  tcpCount.dataset.counter = "active_tcp_connections";
  tcp.append(tcpCount);
  const statusCounts = node("p", "panel-description");
  sessions.text.append(tcp, statusCounts);
  const grouped = node("div", "overview-grid collection-distribution");
  const transports = panel("By transport");
  const parsers = panel("By parser");
  grouped.append(transports.section, parsers.section);
  const activity = panel("Incoming activity", "Accepted events per UTC minute");
  const diagnostics = panel("Recent collection diagnostics", undefined, "collection-diagnostics");
  container.replaceChildren(heading, notices, metrics, sources.section, sessions.section, activity.section, grouped, diagnostics.section);
  for (const view of [sources, sessions, transports, parsers, activity, diagnostics]) {
    view.body.append(stateNote("Loading…"));
  }

  let paused = false;
  let inFlight = false;
  let redraw = false;
  let timer;
  let cycle;
  let statsAvailable = false;
  const sections = {
    sources: {
      path: "/sources", offset: 0,
      page: paginated(sources, "sources",
        ["Observed peer", "Transport", "Accepted", "First seen (UTC)", "Last seen (UTC)", "Parsers", "Sessions", "Label"],
        (row) => sourceRow(row, editLabel), "No observed sources yet.", (offset) => pageTo("sources", offset)),
    },
    sessions: {
      path: "/collections/sessions", offset: 0,
      page: paginated(sessions, "sessions",
        ["Session", "Status", "Listener", "Started (UTC)", "Heartbeat (UTC)", "Ended (UTC)", "Received", "Accepted",
          "Rejected", "Dropped", "Active TCP"],
        sessionRow, "No collector sessions recorded.", (offset) => pageTo("sessions", offset)),
    },
    diagnostics: {
      path: "/collections/diagnostics", offset: 0,
      page: paginated(diagnostics, "diagnostics", ["Time (UTC)", "Session", "Diagnostic", "Count"],
        diagnosticRow, "No recent collection diagnostics.", (offset) => pageTo("diagnostics", offset)),
    },
  };

  function drawStats(stats) {
    statsAvailable = true;
    for (const counter of container.querySelectorAll("[data-counter]")) {
      counter.textContent = count(stats[counter.dataset.counter]);
    }
    statusCounts.textContent = ["running", "stopped", "stale", "failed"]
      .map((status) => count(stats.statuses?.[status]) + " " + status).join(" · ");
    transports.body.replaceChildren(chart(distributionEntries(stats.by_transport), "No accepted events."));
    parsers.body.replaceChildren(chart(distributionEntries(stats.by_parser), "No accepted events."));
    activity.body.replaceChildren(chart((stats.activity ?? []).map(({ minute, accepted }) => [
      timestamp(minute).slice(11, 16) || unknown(minute), accepted,
    ]), "No recent accepted events."));
  }

  function clearPollTimer() {
    clearTimeout(timer);
  }

  function pageTo(key, offset) {
    sections[key].offset = Math.max(0, offset);
    void poll();
  }

  function togglePolling() {
    paused = !paused;
    toggle.textContent = paused ? "Resume refresh" : "Pause refresh";
    if (paused) {
      refreshed.textContent = "Refresh paused";
      clearPollTimer();
      redraw = false;
      cycle?.abort("refresh paused");
    } else {
      void poll();
    }
  }

  async function poll() {
    if (signal.aborted) return;
    if (inFlight) {
      redraw = true;
      return;
    }
    clearPollTimer();
    const controller = new AbortController();
    cycle = controller;
    const deadline = setTimeout(() => controller.abort(), REQUEST_MS);
    const requests = Object.entries(sections).map(([key, section]) => ({
      key, offset: section.offset,
      path: section.path + "?" + new URLSearchParams({ limit: PAGE_SIZE, offset: section.offset }),
    }));
    inFlight = true;
    try {
      const [stats, ...results] = await Promise.allSettled(
        ["/collections/stats", ...requests.map(({ path }) => path)].map((path) => api(path, { signal: controller.signal })),
      );
      if (signal.aborted || controller.signal.reason === "refresh paused") return;
      if (stats.status === "fulfilled") drawStats(stats.value);
      else if (!statsAvailable) {
        for (const view of [transports, parsers, activity]) {
          view.body.replaceChildren(stateNote("Collection statistics are unavailable.", "error"));
        }
      }
      for (const [index, result] of results.entries()) {
        const { key, offset } = requests[index];
        const section = sections[key];
        if (section.offset !== offset) continue;
        if (result.status === "fulfilled") section.page.draw(result.value);
        else section.page.error(result.reason);
      }
      const failed = stats.status === "rejected" || results.some((result) => result.status === "rejected");
      notices.replaceChildren(...(failed ? [stateNote("Live collection data could not be refreshed.", "error")] : []));
      refreshed.textContent = paused ? "Refresh paused" : failed ? "Refresh incomplete" : "Updates every 3 seconds";
    } finally {
      clearTimeout(deadline);
      cycle = null;
      inFlight = false;
      if (!signal.aborted) {
        if (redraw) {
          redraw = false;
          void poll();
        } else if (!paused) {
          timer = setTimeout(() => void poll(), POLL_MS);
        }
      }
    }
  }

  function editLabel(source) {
    const active = document.activeElement;
    const form = node("form", "collection-label-form");
    const label = node("label", "filter-field");
    const field = node("input");
    field.value = source.label ?? "";
    field.maxLength = LABEL_LIMIT;
    label.append(node("span", "", "Label for " + source.observed_ip + " · " + source.transport.toUpperCase()), field);
    const saved = node("p", "panel-description");
    saved.setAttribute("role", "status");
    const save = node("button", "button button-primary", "Save label");
    save.type = "submit";
    const actions = node("div", "collection-label-actions");
    const cancel = button("Cancel", () => {
      labelEditor.hidden = true;
      active?.focus();
    });
    actions.append(save, cancel);
    form.append(label, actions, saved);
    labelEditor.replaceChildren(form);
    labelEditor.hidden = false;
    field.focus();
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = cancel.disabled = field.disabled = true;
      try {
        const { token } = await api("/imports/csrf", { signal });
        const route = "/api/v1/sources/" + encodeURIComponent(source.transport) + "/" + encodeURIComponent(source.observed_ip);
        const response = await fetch(route, {
          method: "PATCH",
          credentials: "same-origin",
          cache: "no-store",
          signal,
          headers: { "Content-Type": "application/json", "X-LogBridge-CSRF": token },
          body: JSON.stringify({ label: field.value.trim() || null }),
        });
        if (!response.ok) {
          const body = await response.json().catch(() => null);
          throw new Error(body?.error?.message || "Unable to save the label.");
        }
        if (signal.aborted) return;
        labelEditor.hidden = true;
        active?.focus();
        void poll();
      } catch (error) {
        if (!signal.aborted) saved.textContent = error.message;
      } finally {
        save.disabled = cancel.disabled = field.disabled = false;
      }
    });
  }

  signal.addEventListener("abort", () => {
    clearPollTimer();
    cycle?.abort();
  }, { once: true });
  await poll();
}
