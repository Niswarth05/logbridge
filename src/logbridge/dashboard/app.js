import { eventTable, renderExplorer } from "./events.js";
import { renderImport } from "./imports.js";
import { renderInspector, renderIntegrity, renderParsers } from "./investigate.js";
import { renderSources } from "./sources.js";
import { renderStudio } from "./studio.js";
import { api, node, pageHeading, stateNote, unknown } from "./ui.js";

const pages = {
  overview: "Overview", events: "Events", sources: "Sources", import: "Import", parsers: "Parsers", studio: "Parser Studio", integrity: "Integrity",
};
const shell = document.querySelector("#shell");
const sidebar = document.querySelector("#sidebar");
const main = document.querySelector("#main-content");
const inspector = document.querySelector("#inspector");
const inspectorBackdrop = document.querySelector("#inspector-backdrop");
const navToggle = document.querySelector("#nav-toggle");
const navBackdrop = document.querySelector("#nav-backdrop");
const mobile = matchMedia("(max-width: 760px)");
let pageRequest;
let inspectorRequest;
let healthRequest;
let pageKey = "";
let inspectorId = null;
let returnFocus;

function route() {
  const [name, ...query] = location.hash.slice(1).split("?");
  const page = Object.hasOwn(pages, name) ? name : "overview";
  return { page, params: new URLSearchParams(query.join("?")) };
}

function navigate(page, params = new URLSearchParams()) {
  const query = params.toString();
  const destination = "#" + page + (query ? "?" + query : "");
  if (location.hash !== destination) location.hash = destination;
}

function openEvent(id) {
  const { page, params } = route();
  returnFocus = document.activeElement;
  params.set("event", id);
  navigate(page, params);
}

function closeInspector() {
  const { page, params } = route();
  params.delete("event");
  navigate(page, params);
}

const actions = { navigate, openEvent };

function closeNavigation(restoreFocus = false) {
  shell.classList.remove("nav-open");
  navBackdrop.hidden = true;
  if (mobile.matches) {
    sidebar.inert = true;
    navToggle.setAttribute("aria-expanded", "false");
    if (restoreFocus) navToggle.focus();
  }
}

function updateNavigation() {
  closeNavigation();
  sidebar.inert = mobile.matches;
  navToggle.setAttribute(
    "aria-expanded",
    String(!mobile.matches && !shell.classList.contains("sidebar-collapsed")),
  );
}

navToggle.addEventListener("click", () => {
  if (mobile.matches) {
    if (shell.classList.contains("nav-open")) {
      closeNavigation(true);
    } else {
      shell.classList.add("nav-open");
      sidebar.inert = false;
      navBackdrop.hidden = false;
      navToggle.setAttribute("aria-expanded", "true");
      sidebar.querySelector("[aria-current='page']").focus();
    }
  } else {
    shell.classList.toggle("sidebar-collapsed");
    updateNavigation();
  }
});
navBackdrop.addEventListener("click", () => closeNavigation(true));
mobile.addEventListener("change", updateNavigation);

function updateHealth() {
  healthRequest?.abort();
  const controller = new AbortController();
  healthRequest = controller;
  const connection = document.querySelector("#connection");
  const label = document.querySelector("#connection-label");
  const version = document.querySelector("#version");
  return api("/health", { signal: controller.signal }).then((health) => {
    if (controller.signal.aborted) return;
    const connected = health.status === "ok";
    connection.dataset.state = connected ? "online" : "offline";
    label.textContent = connected ? "API connected" : "API unavailable";
    version.textContent = health.version ? "v" + health.version : "Version unknown";
  }).catch(() => {
    if (controller.signal.aborted) return;
    connection.dataset.state = "offline";
    label.textContent = "API unavailable";
    version.textContent = "Version unknown";
  });
}

function panel(title) {
  const section = node("section", "panel");
  const header = node("header", "panel-heading");
  header.append(node("h2", "panel-title", title));
  section.append(header);
  return { section, header };
}

function eventsLink(filters) {
  const query = new URLSearchParams(filters).toString();
  return query ? "#events?" + query : "#events";
}

function distribution(title, data, emptyMessage, filter) {
  const { section } = panel(title);
  const entries = Object.entries(data);
  if (!entries.length) {
    section.append(stateNote(emptyMessage));
    return section;
  }
  const chart = node("div", "chart");
  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  for (const [label, count] of entries) {
    const row = node("a", "chart-row");
    row.href = eventsLink({ [filter]: label });
    const progress = node("progress", "chart-progress");
    progress.max = Math.max(total, 1);
    progress.value = count;
    progress.setAttribute("aria-label", label + ": " + count + " of " + total);
    row.append(node("span", "chart-label mono", label), progress, node("span", "chart-count mono", count));
    chart.append(row);
  }
  section.append(chart);
  return section;
}

async function renderOverview(container, signal) {
  const heading = pageHeading("Overview", "Review activity across your stored security events.");
  const summary = node("div", "overview-summary");
  summary.append(stateNote("Loading event statistics…"));
  const { section: recent, header } = panel("Recent events");
  const link = node("a", "button", "View all events");
  link.href = "#events";
  header.append(link);
  const records = node("div", "recent-records");
  records.append(stateNote("Loading recent events…"));
  recent.append(records);
  container.append(heading, summary, recent);

  const number = new Intl.NumberFormat();
  await Promise.all([
    api("/stats", { signal }).then((stats) => {
      if (signal.aborted) return;
      const metrics = node("div", "metrics-grid");
      for (const [label, count, filters] of [
        ["Total events", stats.total_events, {}],
        ["Authentication failures", stats.authentication.failure, { category: "authentication", outcome: "failure" }],
        ["Blocked firewall events", stats.blocked_firewall_events, { event_type: "firewall", action: "block" }],
        ["Events with warnings", stats.events_with_validation_warnings, { has_warnings: "true" }],
      ]) {
        const card = node("a", "metric");
        card.href = eventsLink(filters);
        const value = typeof count === "number" ? number.format(count) : unknown(count);
        card.append(node("span", "metric-label", label), node("strong", "metric-value mono", value));
        metrics.append(card);
      }
      const charts = node("div", "overview-grid");
      charts.append(
        distribution("Events by parser", stats.by_parser, "No parser activity in this database.", "parser"),
        distribution("HTTP status distribution", stats.http_status_distribution, "No HTTP responses in this database.", "http_status"),
      );
      summary.replaceChildren(metrics, charts);
    }).catch((error) => {
      if (!signal.aborted) summary.replaceChildren(stateNote(error.message, "error"));
    }),
    api("/events?limit=6", { signal }).then(({ events }) => {
      if (signal.aborted) return;
      records.replaceChildren(events.length
        ? eventTable(events, openEvent)
        : stateNote("No stored events yet."));
    }).catch((error) => {
      if (!signal.aborted) records.replaceChildren(stateNote(error.message, "error"));
    }),
  ]);
}

function updateInspector(id, refresh) {
  if (!refresh && id === inspectorId) return;
  inspectorRequest?.abort();
  const wasOpen = !inspector.hidden;
  inspectorId = id;
  inspector.hidden = id === null;
  inspectorBackdrop.hidden = id === null;
  shell.inert = id !== null;
  document.body.classList.toggle("inspector-open", id !== null);

  if (id === null) {
    inspector.replaceChildren();
    if (wasOpen) {
      if (returnFocus?.isConnected) returnFocus.focus();
      else main.focus();
      returnFocus = null;
    }
    return;
  }
  const controller = new AbortController();
  inspectorRequest = controller;
  inspector.replaceChildren();
  inspector.focus();
  return renderInspector(inspector, id, closeInspector, controller.signal).catch((error) => {
    if (!controller.signal.aborted) {
      const close = node("button", "button", "Close event inspector");
      close.type = "button";
      close.addEventListener("click", closeInspector);
      inspector.replaceChildren(close, stateNote(error.message, "error"));
    }
  }).then(() => {
    if (!controller.signal.aborted && document.activeElement === inspector) {
      inspector.querySelector("button")?.focus();
    }
  });
}

function updateView(refresh = false) {
  const { page, params } = route();
  const hasInspector = page === "overview" || page === "events";
  const eventId = hasInspector ? params.get("event") : null;
  if (hasInspector) params.delete("event");
  const key = page + "?" + params.toString();
  if ((key !== pageKey || refresh) && !main.dispatchEvent(new Event("beforeviewchange", { cancelable: true }))) {
    if (key !== pageKey) history.replaceState(null, "", "#" + pageKey);
    return Promise.resolve();
  }
  const refreshing = [];

  document.title = pages[page] + " | LogBridge";
  document.querySelector("#current-page").textContent = pages[page];
  for (const link of sidebar.querySelectorAll("[data-page]")) {
    if (link.dataset.page === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (key !== pageKey || refresh) {
    closeNavigation();
    const previousPage = pageKey.split("?")[0];
    pageRequest?.abort();
    const controller = new AbortController();
    pageRequest = controller;
    pageKey = key;
    main.replaceChildren();
    const render = {
      overview: () => renderOverview(main, controller.signal),
      events: () => renderExplorer(main, params, actions, controller.signal),
      sources: () => renderSources(main, controller.signal),
      import: () => renderImport(main, controller.signal),
      parsers: () => renderParsers(main, controller.signal),
      studio: () => renderStudio(main, params, controller.signal),
      integrity: () => renderIntegrity(main, params, actions, controller.signal),
    };
    refreshing.push(render[page]().catch((error) => {
      if (!controller.signal.aborted) {
        main.replaceChildren(pageHeading(pages[page]), stateNote(error.message, "error"));
      }
    }));
    if (previousPage && previousPage !== page && !eventId) main.focus();
  }
  refreshing.push(updateInspector(eventId, refresh));
  return Promise.all(refreshing);
}

inspectorBackdrop.addEventListener("click", closeInspector);
document.addEventListener("keydown", (event) => {
  if (inspectorId === null) {
    if (event.key === "Escape" && shell.classList.contains("nav-open")) closeNavigation(true);
    return;
  }
  if (event.key === "Escape") {
    event.preventDefault();
    closeInspector();
  }
  if (event.key !== "Tab") return;
  const focusable = [...inspector.querySelectorAll(
    "a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex='0']",
  )].filter((element) => element.getClientRects().length > 0);
  const first = focusable[0];
  const last = focusable.at(-1);
  if (!first) {
    event.preventDefault();
  } else if (event.shiftKey && [first, inspector].includes(document.activeElement)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});

document.querySelector(".skip-link").addEventListener("click", (event) => {
  event.preventDefault();
  main.focus();
});
const refresh = document.querySelector("#refresh");
refresh.addEventListener("click", async () => {
  refresh.setAttribute("aria-busy", "true");
  await Promise.all([updateHealth(), updateView(true)]);
  refresh.removeAttribute("aria-busy");
});
sidebar.addEventListener("click", (event) => {
  if (mobile.matches && event.target.closest("a")) closeNavigation(true);
});
window.addEventListener("hashchange", () => updateView());
updateNavigation();
updateHealth();
updateView();
