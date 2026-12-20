import { renderRegistry } from "./registry.js";
import {api, node, pageHeading, stateNote, unknown, visibleText} from "./ui.js";

const formats = {
    nginx: {
        name: "Nginx",
        format: "Combined access log",
        description: "Extracts the HTTP request, response status, body size, referer, and user agent from Nginx combined access logs.",
        example: '192.0.2.25 - - [05/Dec/2026:16:04:56 +0530] "GET /login HTTP/1.1" 403 0 "-" "Synthetic Client"',
    },
    ssh: {
        name: "OpenSSH",
        format: "sshd authentication log",
        description: "Parses accepted and failed SSH2 password and public-key attempts tagged sshd or sshd-session, including invalid-user attempts.",
        example: "Dec  5 10:34:56 example sshd[124]: Failed password for demo from 198.51.100.20 port 51320 ssh2",
    },
    ufw: {
        name: "Linux UFW",
        format: "Firewall kernel log",
        description: "Parses BLOCK and ALLOW records for IPv4 and IPv6 traffic, including TCP, UDP, ICMP, and ICMPv6.",
        example: "2026-02-10T02:42:31Z example kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.10 DST=198.51.100.12 PROTO=TCP SPT=52742 DPT=22",
    },
};

const integrityStates = {
    verified: ["Verified", "The saved JSON matches its recorded SHA-256 digest.", "badge-success"],
    mismatch: ["Digest mismatch", "The saved JSON and recorded digest differ.", "badge-danger"],
    missing_digest: ["No recorded digest", "There is no saved digest to compare with this event.", "badge-warning"],
    unavailable: ["Event unavailable", "This event was not found in the configured database.", "badge-warning"],
    error: ["Verification error", "The integrity check could not be completed. Try again.", "badge-danger"],
};

function eventPath(id) {
    return "/events/" + encodeURIComponent(id);
}

function button(label, primary = false) {
    const control = node("button", primary ? "button button-primary" : "button", label);
    control.type = "button";
    return control;
}

function verificationControls(id, signal) {
    const check = button("Verify integrity", true);
    const result = node("div", "verification-result");
    result.setAttribute("role", "status");
    return {check, result, run: () => verify(id, check, result, signal)};
}

async function verify(id, control, result, signal, showId = false) {
    if (signal?.aborted) return;
    control.disabled = true;
    result.dataset.state = "checking";
    result.textContent = "Checking digest…";
    let status;
    try {
        const response = await api(eventPath(id) + "/verify", {signal});
        status = response.event_id === id && Object.hasOwn(integrityStates, response.status)
            ? response.status
            : "error";
    } catch (error) {
        if (signal?.aborted) return;
        status = error.status === 404 ? "unavailable" : "error";
    }
    if (signal?.aborted) return;
    const [title, description, tone] = integrityStates[status];
    result.dataset.state = status;
    result.replaceChildren(
        node("span", "badge " + tone, title),
        node("p", "", description),
    );
    if (showId) result.append(node("p", "mono event-id", id));
    control.disabled = false;
}

function codeBlock(value) {
    const pre = node("pre", "code-block");
    pre.tabIndex = 0;
    pre.append(node("code", "", value));
    return pre;
}

export async function renderParsers(container, signal) {
    const grid = node("div", "parser-grid");
    grid.append(stateNote("Loading parsers…"));
    const registry = node("section", "panel registry");
    container.replaceChildren(pageHeading("Parsers", "Review approved definitions and built-in formats."), registry,
        node("h2", "panel-title builtin-heading", "Built-in parsers"), grid);
    renderRegistry(registry, signal);
    try {
        const data = await api("/parsers", {signal});
        if (signal?.aborted) return;
        const cards = data.parsers.map((parser) => {
            const format = Object.hasOwn(formats, parser.parser_id) ? formats[parser.parser_id] : null;
            const card = node("article", "panel parser-card");
            const heading = node("div", "panel-heading");
            heading.append(
                node("h2", "panel-title", format?.name ?? unknown(parser.parser_id)),
                node("span", "badge mono", "Version " + unknown(parser.version)),
            );
            card.append(heading);
            if (format) {
                card.append(
                    node("h3", "parser-format", format.format),
                    node("p", "panel-description", format.description),
                    node("p", "sample-label", "Synthetic example"),
                    codeBlock(format.example),
                );
            }
            return card;
        });
        grid.replaceChildren(...(cards.length ? cards : [stateNote("No parsers are registered.")]));
    } catch {
        if (!signal?.aborted) grid.replaceChildren(stateNote("Unable to load registered parsers.", "error"));
    }
}

function labeledControl(label, control) {
    const field = node("label", "filter-field");
    field.append(node("span", "", label), control);
    return field;
}

export async function renderIntegrity(container, params, _actions, signal) {
    const grid = node("div", "integrity-grid");
    const form = node("form", "panel integrity-form");
    const picker = node("select");
    picker.disabled = true;

    function pickerPrompt(message) {
        const prompt = node("option", "", message);
        prompt.value = "";
        prompt.disabled = true;
        prompt.selected = true;
        return prompt;
    }
    picker.append(pickerPrompt("Loading recent events…"));

    const input = node("input", "mono");
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.required = true;
    input.maxLength = 128;
    input.value = params.get("event") ?? "";
    input.placeholder = "Enter a stored event ID";
    picker.addEventListener("change", () => {
        input.value = picker.value;
    });

    const check = button("Verify integrity", true);
    check.type = "submit";
    const result = node("div", "verification-result");
    result.setAttribute("role", "status");
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        const id = input.value.trim();
        if (id) void verify(id, check, result, signal, true);
        else result.textContent = "Enter a stored event ID.";
    });
    form.append(
        node("h2", "panel-title", "Verify an event"),
        labeledControl("Recent stored events", picker),
        labeledControl("Event ID", input),
        check,
        result,
    );

    const explanation = node("section", "panel integrity-explanation");
    explanation.append(
        node("h2", "panel-title", "What verification checks"),
        node("p", "panel-description", "LogBridge compares the exact saved JSON bytes with the SHA-256 digest recorded at ingestion. The output line ending is outside that digest."),
        node("p", "panel-description", "Someone who can rewrite both the JSON and its digest can create a matching pair. Authenticating the original source requires separate evidence."),
    );
    grid.append(form, explanation);
    container.replaceChildren(pageHeading("Integrity", "Check stored events against their recorded digests."), grid);

    try {
        const data = await api("/events?limit=25", {signal});
        if (signal?.aborted) return;
        picker.replaceChildren(pickerPrompt(data.events.length ? "Choose a recent event" : "No stored events"));
        for (const event of data.events) {
            const option = node("option", "", [
                unknown(event.parser_id), unknown(event.normalized_timestamp), event.event_id,
            ].join(" · "));
            option.value = event.event_id;
            picker.append(option);
        }
        picker.disabled = data.events.length === 0;
    } catch {
        if (!signal?.aborted) picker.replaceChildren(pickerPrompt("Recent events unavailable"));
    }
}

function copyActions(label, value, enabled = true) {
    const actions = node("div", "copy-actions");
    const control = button(label);
    const feedback = node("span", "copy-feedback");
    feedback.setAttribute("role", "status");
    control.disabled = !enabled;
    if (visibleText(value) !== value) {
        feedback.textContent = "Hidden controls are escaped on screen. Copy includes the original characters.";
    }
    control.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(value);
            feedback.textContent = "Copied to clipboard.";
        } catch {
            feedback.textContent = "Clipboard access is unavailable. Select the text to copy it.";
        }
    });
    actions.append(control, feedback);
    return actions;
}

function section(title, ...children) {
    const element = node("section", "inspector-section");
    element.append(node("h3", "", title), ...children);
    return element;
}

function details(fields, style = "") {
    const list = node("dl", style ? "detail-grid " + style : "detail-grid");
    for (const [key, value] of fields) {
        const item = node("div");
        item.append(
            node("dt", "", key),
            node("dd", "mono", typeof value === "object" && value !== null ? JSON.stringify(value) : unknown(value)),
        );
        list.append(item);
    }
    return list;
}

function drawEvent(body, id, event, signal) {
    const eventId = String(event.event_id ?? id);
    const rawLog = typeof event.raw_log === "string" ? event.raw_log : "";
    const { import_provenance: provenance, transport_provenance: transport,
        reprocessing_provenance: historical, ...storedEvent } = event;
    const json = JSON.stringify(storedEvent, null, 2);
    const {
        event_id, raw_log, parser_id, parser_version, definition_sha256, registry_revision, original_timestamp, normalized_timestamp,
        processed_at, unmapped_fields, unmapped_tokens, validation_warnings, ...normalized
    } = storedEvent;

    const verification = verificationControls(id, signal);
    verification.check.addEventListener("click", () => void verification.run());

    const warnings = node("ul", "warning-list");
    for (const warning of Array.isArray(validation_warnings) ? validation_warnings : []) {
        warnings.append(node("li", "", unknown(warning)));
    }

    body.replaceChildren(
        section("Event ID", node("p", "mono event-id", eventId), copyActions("Copy event ID", eventId)),
        section("Integrity", verification.check, verification.result),
        section("Original raw log", codeBlock(typeof raw_log === "string" ? rawLog : "Unknown"),
            copyActions("Copy raw log", rawLog, typeof raw_log === "string")),
        section("Event metadata", details([
            ["Parser", parser_id], ["Parser version", parser_version],
            ...(definition_sha256 ? [["Definition SHA-256", definition_sha256], ["Registry revision", registry_revision]] : []),
            ["Original timestamp", original_timestamp], ["Normalized timestamp", normalized_timestamp],
            ["Processing timestamp", processed_at],
        ])),
        ...(historical ? [section("Reprocessing provenance", details([
            ["Batch ID", historical.batch_id], ["Reprocessed at (UTC)", historical.reprocessed_at],
            ["Observed at (UTC)", historical.received_at], ["Original source", historical.source_type],
            ...(historical.source_type === "file" ? [
                ["Filename", historical.filename], ["Line", historical.line_number],
            ] : [
                ["Observed peer IP", historical.sender_ip], ["Peer port", historical.sender_port],
                ["Transport", historical.transport], ["Collection session", historical.session_id],
            ]),
            ["Sample ID", historical.sample_id], ["Group ID", historical.group_id],
            ["Original SHA-256", historical.original_sha256],
            ...(historical.previous_event_id ? [["Previous event", historical.previous_event_id]] : []),
        ], "batch-source"), node("p", "panel-description", "Event verification covers the saved JSON. Observation details are separate."))] : []),
        ...(provenance ? [section("Import provenance", details([
            ["Import ID", provenance.import_id],
            ["Original filename", provenance.filename],
            ["Original line number", provenance.line_number],
            ["File SHA-256", provenance.file_sha256],
            ["Imported at", provenance.imported_at],
            ["Selected parser", provenance.parser_mode],
            ["Successful records", provenance.successful],
            ["Rejected records", provenance.rejected],
        ]))] : []),
        ...(transport ? [section("Transport provenance", details([
            ["Observed peer IP", transport.observed_ip],
            ["Observed peer port", transport.peer_port],
            ["Transport", transport.transport],
            ["Received at (UTC)", transport.received_at],
            ["Collection session", transport.session_id],
            ["Original payload bytes", transport.payload_bytes],
            ["Payload SHA-256", transport.payload_sha256],
        ]), node("p", "panel-description", "Peer details come from the local socket. The event digest covers the saved event JSON."))] : []),
        section("Normalized fields", details(Object.entries(normalized).map(([key, value]) => [key.replaceAll("_", " "), value]))),
        section("Unmapped fields", codeBlock(JSON.stringify(unmapped_fields ?? {}, null, 2)),
            ...(unmapped_tokens?.length ? [codeBlock(JSON.stringify(unmapped_tokens, null, 2))] : [])),
        section("Validation warnings", warnings.childElementCount ? warnings : node("p", "panel-description", "No warnings recorded.")),
        section("Formatted JSON", codeBlock(json), copyActions("Copy JSON", json)),
    );
}

export async function renderInspector(container, id, onClose, signal) {
    const header = node("header", "inspector-header");
    const heading = node("h2", "", "Event inspector");
    heading.id = "inspector-title";
    const close = button("Close");
    close.setAttribute("aria-label", "Close event inspector");
    close.addEventListener("click", onClose);
    header.append(heading, close);
    const body = node("div", "inspector-body");
    body.append(stateNote("Loading event…"));
    container.replaceChildren(header, body);
    container.setAttribute("aria-labelledby", heading.id);

    try {
        const event = await api(eventPath(id), {signal});
        if (!signal?.aborted) drawEvent(body, id, event, signal);
    } catch (error) {
        if (!signal?.aborted) {
            body.replaceChildren(stateNote(error.status === 404 ? "Event unavailable." : "Unable to load the event.", "error"));
        }
    }
}
