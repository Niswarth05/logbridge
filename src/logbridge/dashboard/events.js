import { api, node, pageHeading, stateNote, unknown } from "./ui.js";

const FILTERS = [
    { name: "parser", label: "Parser", options: ["ufw", "ssh", "nginx"], basic: true },
    { name: "source_ip", label: "Source IP", placeholder: "192.0.2.10", basic: true },
    { name: "outcome", label: "Authentication outcome", options: ["success", "failure"], basic: true },
    { name: "event_type", label: "Event type", options: ["firewall", "login", "http_activity"] },
    { name: "category", label: "Category", options: ["authentication", "network"] },
    { name: "destination_ip", label: "Destination IP", placeholder: "2001:db8::1" },
    { name: "source_port", label: "Source port", min: 0, max: 65535 },
    { name: "destination_port", label: "Destination port", min: 0, max: 65535 },
    { name: "protocol", label: "Protocol", placeholder: "TCP" },
    { name: "action", label: "Action", options: ["block", "allow"] },
    { name: "http_status", label: "HTTP status", min: 100, max: 599 },
    { name: "has_warnings", label: "Has warnings", options: ["true", "false"] },
    { name: "reprocessing_batch", label: "Reprocessing batch" },
    { name: "import_id", label: "Import ID" },
    { name: "observed_ip", label: "Observed peer IP" },
    { name: "transport", label: "Collection transport", options: ["udp", "tcp"] },
    { name: "collection_session", label: "Collection session" },
    { name: "since", label: "From (local time)", date: true },
    { name: "until", label: "To (local time)", date: true },
];
const PAGE_SIZES = [10, 25, 50, 100];
const TABLE_COLUMNS = ["Timestamp (UTC)", "Parser", "Event type", "Source IP",
    "Destination IP", "Action / outcome / HTTP", "Warnings"];
const numberFormat = new Intl.NumberFormat();

function option(select, value, label) {
    const item = node("option", "", label);
    item.value = value;
    select.append(item);
}

function button(label, className, action) {
    const element = node("button", className, label);
    element.type = "button";
    element.addEventListener("click", action);
    return element;
}

function timestamp(value) {
    if (typeof value !== "string" || !value) return "Unknown";
    return value.replace("T", " ").replace(/(?:Z|\+00:00)$/, "");
}

function statusBadge(event) {
    const hasHttpStatus = event.event_type === "http_activity" && Number.isInteger(event.http_status);
    const value = hasHttpStatus ? event.http_status : event.action ?? event.outcome;
    let style = "badge";
    if (value === "block" || value === "failure") style += " badge-danger";
    if (value === "allow" || value === "success") style += " badge-success";
    if (hasHttpStatus && value >= 400) style += " badge-danger";
    if (hasHttpStatus && value >= 200 && value < 300) style += " badge-success";
    return node("span", style, unknown(value));
}

/** Build the table shared by the event explorer and recent events. */
export function eventTable(events, openEvent) {
    const wrapper = node("div", "table-wrap");
    wrapper.tabIndex = 0;
    wrapper.setAttribute("role", "region");
    wrapper.setAttribute("aria-label", "Event table, horizontally scrollable");
    const table = node("table", "event-table");
    const headings = node("tr");
    for (const name of TABLE_COLUMNS) {
        const heading = node("th", "", name);
        heading.scope = "col";
        headings.append(heading);
    }
    const header = node("thead");
    header.append(headings);
    table.append(header);

    const body = node("tbody");
    for (const event of events) {
        const row = node("tr");
        const timeCell = node("td", "mono");
        const time = timestamp(event.normalized_timestamp);
        if (typeof event.event_id === "string" && event.event_id) {
            row.dataset.eventId = event.event_id;
            const link = button(time, "event-link mono", () => openEvent(event.event_id));
            link.setAttribute("aria-label", "Inspect " + unknown(event.parser_id) + " event at " + time);
            timeCell.append(link);
            row.addEventListener("click", (click) => {
                if (!click.target.closest("button")) openEvent(event.event_id);
            });
        } else {
            timeCell.textContent = time;
        }
        row.append(
            timeCell,
            node("td", "mono", unknown(event.parser_id)),
            node("td", "", unknown(event.event_type)),
            node("td", "mono", unknown(event.source_ip)),
            node("td", "mono", unknown(event.destination_ip)),
        );
        const status = node("td");
        status.append(statusBadge(event));
        row.append(status);

        const count = Array.isArray(event.validation_warnings) ? event.validation_warnings.length : null;
        const warning = node("td");
        if (count > 0) {
            const indicator = node("span", "badge badge-warning",
                count + (count === 1 ? " warning" : " warnings"));
            warning.append(indicator);
        } else {
            warning.textContent = count === 0 ? "None" : "Unknown";
        }
        row.append(warning);
        body.append(row);
    }
    table.append(body);
    wrapper.append(table);
    return wrapper;
}

function localDateInput(iso) {
    const date = new Date(iso);
    if (!Number.isFinite(date.getTime())) return "";
    const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
    return Number.isFinite(local.getTime()) ? local.toISOString().slice(0, -1) : "";
}

function filterField(field, value) {
    const label = node("label", "filter-field");
    let control;
    if (field.options) {
        control = node("select");
        option(control, "", "Any");
        for (const item of field.options) option(control, item, item);
        if (value && !field.options.includes(value)) option(control, value, value);
    } else {
        control = node("input");
        if (field.date) {
            control.type = "datetime-local";
            control.step = "0.001";
        } else if (field.min !== undefined) {
            control.type = "number";
            control.min = String(field.min);
            control.max = String(field.max);
            control.step = "1";
        } else {
            control.type = "text";
            control.placeholder = field.placeholder ?? "";
            control.spellcheck = false;
        }
    }
    control.name = field.name;
    control.value = field.date && value ? localDateInput(value) : value;
    if (field.date) control.dataset.initialValue = control.value;
    label.append(node("span", "", field.label), control);
    return label;
}

function filterForm(params, actions, limit) {
    const form = node("form", "panel filters");
    form.setAttribute("aria-label", "Event filters");
    const disclosure = node("details", "advanced-filters");
    const heading = node("summary", "filter-summary", "Advanced filters");
    const fields = node("div", "filters-grid");
    const advancedFields = node("div", "filters-grid");
    for (const field of FILTERS) {
        const group = field.basic ? fields : advancedFields;
        group.append(filterField(field, params.get(field.name) ?? ""));
    }
    const apply = node("button", "button button-primary", "Apply filters");
    apply.type = "submit";
    const clear = button("Clear filters", "button", () => {
        form.reset();
        actions.navigate("events", new URLSearchParams({ limit: String(limit) }));
    });
    const controls = node("div", "filter-actions");
    controls.append(apply, clear);
    const feedback = node("div");
    feedback.setAttribute("aria-live", "polite");
    disclosure.append(heading, advancedFields);
    form.append(fields, disclosure, controls, feedback);
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        const data = new FormData(form);
        const filters = new URLSearchParams({ limit: String(limit) });
        for (const field of FILTERS) {
            const input = String(data.get(field.name) ?? "").trim();
            if (!input) continue;
            if (field.date) {
                const original = params.get(field.name);
                const date = new Date(input);
                if (!Number.isFinite(date.getTime())) {
                    feedback.replaceChildren(stateNote("Enter a valid local date and time.", "error"));
                    return;
                }
                const originalInput = form.elements.namedItem(field.name).dataset.initialValue;
                filters.set(field.name, original && originalInput === input
                    ? original : date.toISOString());
            } else {
                filters.set(field.name, input);
            }
        }
        feedback.replaceChildren();
        actions.navigate("events", filters);
    });
    return form;
}

function filterChips(params, actions, limit) {
    const region = node("div", "filter-chips");
    region.setAttribute("aria-label", "Active filters");
    for (const field of FILTERS) {
        const value = params.get(field.name);
        if (!value) continue;
        const display = field.date ? localDateInput(value).replace("T", " ") || value : value;
        const chip = button(field.label + ": " + display + " ×", "filter-chip", () => {
            const next = new URLSearchParams(params);
            next.delete(field.name);
            next.delete("offset");
            next.set("limit", String(limit));
            actions.navigate("events", next);
        });
        chip.setAttribute("aria-label", "Remove " + field.label + " filter");
        region.append(chip);
    }
    return region;
}

function resultsPanel(result, params, actions) {
    const { events, total, limit, offset } = result;
    const panel = node("section", "panel");
    const toolbar = node("div", "table-toolbar");
    const title = node("h2", "panel-title", "Results");
    const summary = node("p", "panel-description", numberFormat.format(total) +
        (total === 1 ? " matching event" : " matching events"));
    summary.setAttribute("role", "status");
    const description = node("div");
    description.append(title, summary);
    const size = node("label", "filter-field");
    const dropdown = node("select");
    dropdown.name = "limit";
    for (const value of [...new Set([...PAGE_SIZES, limit])].sort((a, b) => a - b)) {
        option(dropdown, String(value), String(value));
    }
    dropdown.value = String(limit);
    dropdown.addEventListener("change", () => {
        const next = new URLSearchParams(params);
        next.set("limit", dropdown.value);
        next.delete("offset");
        actions.navigate("events", next);
    });
    size.append(node("span", "", "Rows per page"), dropdown);
    toolbar.append(description, size);
    panel.append(toolbar);
    if (events.length) {
        panel.append(eventTable(events, actions.openEvent));
    } else {
        panel.append(stateNote(total ? "This page has no events." : "No events match these filters."));
    }
    const pagination = node("div", "pagination");
    const range = events.length
        ? numberFormat.format(offset + 1) + "–" + numberFormat.format(offset + events.length)
        : "0";
    const navigation = node("div", "pagination-buttons");
    function goTo(position) {
        const next = new URLSearchParams(params);
        next.set("limit", String(limit));
        next.set("offset", String(position));
        actions.navigate("events", next);
    }
    const previous = button("Previous", "button", () => goTo(Math.max(0, offset - limit)));
    previous.disabled = offset === 0;
    const next = button("Next", "button", () => goTo(offset + limit));
    next.disabled = offset + limit >= total;
    navigation.append(previous, next);
    pagination.append(node("span", "mono", range + " of " + numberFormat.format(total)), navigation);
    panel.append(pagination);
    return panel;
}

/** Render one event explorer route from its URL-backed filter and pagination state. */
export async function renderExplorer(container, params, actions, signal) {
    const requestedLimit = Number(params.get("limit") ?? "25");
    const limit = Number.isInteger(requestedLimit) && requestedLimit >= 1 && requestedLimit <= 100
        ? requestedLimit : 25;
    const requestedOffset = Number(params.get("offset") ?? "0");
    const offset = Number.isSafeInteger(requestedOffset) && requestedOffset >= 0
        ? requestedOffset : 0;
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    for (const field of FILTERS) {
        const value = params.get(field.name);
        if (value) query.set(field.name, value);
    }
    const results = node("div");
    results.setAttribute("aria-busy", "true");
    results.append(stateNote("Loading events…"));
    container.replaceChildren(
        pageHeading("Events", "Filter and inspect normalized security events."),
        filterForm(query, actions, limit),
        filterChips(query, actions, limit),
        results,
    );
    try {
        const data = await api("/events?" + query.toString(), { signal });
        if (!signal?.aborted) results.replaceChildren(resultsPanel(data, query, actions));
    } catch (error) {
        if (!signal?.aborted && error.name !== "AbortError") {
            results.replaceChildren(stateNote(error.message || "Unable to load events.", "error"));
        }
    } finally {
        results.removeAttribute("aria-busy");
    }
}
