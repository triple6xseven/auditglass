// Defensive and deliberately lossy local evidence: only the typed allowlist
// below may survive an onRequestFinished callback. Never keep a HAR entry.
export const MAX_ENTRIES = 32;
const MAX_HEADERS = 256;
const MAX_KEPT_FIELDS = 32;
const MAX_FIELD_CHARS = 512;
const MAX_TEXT = 8192;
const MAX_DURATION = 600_000;

const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"]);
const TYPES = new Set([
  "text/html", "application/xhtml+xml", "text/plain", "text/css",
  "text/javascript", "application/javascript", "application/json",
  "application/problem+json", "application/ld+json", "application/xml",
  "text/xml", "application/pdf", "application/wasm", "application/octet-stream",
  "application/x-www-form-urlencoded", "multipart/form-data",
  "image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml",
  "image/avif", "image/x-icon", "font/woff", "font/woff2",
]);
const REFERRER = new Set([
  "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
  "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
]);
const CANONICAL = new Map([
  ["content-type", "Content-Type"],
  ["strict-transport-security", "Strict-Transport-Security"],
  ["x-content-type-options", "X-Content-Type-Options"],
  ["x-frame-options", "X-Frame-Options"],
  ["referrer-policy", "Referrer-Policy"],
]);

function headerName(value) {
  return typeof value === "string" && value.length <= 64
    ? value.toLowerCase() : "";
}

function normalizedValue(name, raw) {
  // Reject, never pass through, control characters or arbitrary extensions.
  if (typeof raw !== "string" || raw.length > MAX_FIELD_CHARS || /[^\x20-\x7e]/u.test(raw)) {
    return null;
  }
  const value = raw.trim().toLowerCase();
  switch (name) {
    case "content-type": {
      const media = value.split(";", 1)[0].trim();
      return TYPES.has(media) ? media : null;
    }
    case "strict-transport-security": {
      const parts = value.split(";").map((part) => part.trim());
      const keep = [];
      let age = false;
      for (const part of parts) {
        if (!part) continue;
        const match = /^max-age\s*=\s*(?:"([0-9]{1,16})"|([0-9]{1,16}))$/.exec(part);
        if (match) {
          keep.push("max-age=" + (match[1] ?? match[2]));
          age = true;
        } else if (part === "includesubdomains") {
          keep.push("includeSubDomains");
        } else if (part === "preload") {
          keep.push("preload");
        } else {
          return null;
        }
      }
      return age ? keep.join("; ") : null;
    }
    case "x-content-type-options":
      return value === "nosniff" ? "nosniff" : null;
    case "x-frame-options":
      return value === "deny" ? "DENY" : value === "sameorigin" ? "SAMEORIGIN" : null;
    case "referrer-policy": {
      const parts = value.split(",").map((part) => part.trim());
      return parts.every((part) => REFERRER.has(part)) ? parts.join(", ") : null;
    }
    default:
      return null;
  }
}

/** Copy one redacted, bounded observation; response objects are never retained.
 * Unknown response header VALUES (including CSP, cookies, Authorization) are
 * not accessed at all. No request info except the method enum is accessed.
 */
export function summarizeFinished(entry) {
  const response = entry?.response;
  const status = response?.status;
  // Only final response status codes accepted by the offline analyzer.
  if (!Number.isInteger(status) || status < 200 || status > 599) return null;
  const rawMethod = entry?.request?.method;
  const method = typeof rawMethod === "string" && rawMethod.length <= 8 && METHODS.has(rawMethod)
    ? rawMethod : "OTHER";
  const elapsed = entry?.time;
  const duration = typeof elapsed === "number" && Number.isFinite(elapsed) && elapsed >= 0
    ? Math.round(Math.min(MAX_DURATION, elapsed)) : null;
  const rawHeaders = response.headers;
  const fields = [];
  let snippetChars = 14; // formatter status line plus two LF bytes
  let limited = !Array.isArray(rawHeaders) || rawHeaders.length > MAX_HEADERS;
  if (Array.isArray(rawHeaders)) {
    for (let i = 0; i < Math.min(rawHeaders.length, MAX_HEADERS); i += 1) {
      const header = rawHeaders[i];
      const name = headerName(header?.name);
      const canonical = CANONICAL.get(name);
      // Do not touch .value for any field outside the strict allowlist.
      if (!canonical) continue;
      if (fields.length === MAX_KEPT_FIELDS) {
        limited = true;
        continue;
      }
      const value = normalizedValue(name, header.value);
      const lineChars = value === null ? 0 : canonical.length + 2 + value.length + 1;
      if (value === null || value.length > MAX_FIELD_CHARS || snippetChars + lineChars > MAX_TEXT) {
        limited = true;
      } else {
        snippetChars += lineChars;
        fields.push(Object.freeze({ name: canonical, value }));
      }
    }
  }
  return Object.freeze({ status, method, duration, limited, fields: Object.freeze(fields) });
}

export function headerSnippet(record) {
  // Protocol is a formatting envelope, not drawn from inspected traffic.
  return [
    "HTTP/1.1 " + record.status,
    ...record.fields.map((field) => field.name + ": " + field.value),
    "", "",
  ].join("\n");
}

/** Normalize edited text only if each field matches the same export allowlist.
 * Invalid or unapproved data is rejected, not echoed through diagnostics.
 */
export function exportHeaderText(input) {
  if (typeof input !== "string" || input.length > MAX_TEXT) return null;
  const text = input.replace(/\r\n/g, "\n");
  if (text.includes("\r")) return null;
  const lines = text.split("\n");
  while (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length > MAX_KEPT_FIELDS + 1 || !/^HTTP\/1\.1 [2-5][0-9]{2}$/.test(lines[0])) {
    return null;
  }
  const out = [lines[0]];
  for (const line of lines.slice(1)) {
    const split = line.indexOf(":");
    if (split <= 0) return null;
    const name = headerName(line.slice(0, split));
    const canonical = CANONICAL.get(name);
    if (!canonical) return null;
    const value = normalizedValue(name, line.slice(split + 1).replace(/^ +/, ""));
    if (value === null || value.length > MAX_FIELD_CHARS) return null;
    out.push(canonical + ": " + value);
  }
  const output = out.join("\n") + "\n\n";
  return output.length <= MAX_TEXT ? output : null;
}

// A selected ledger record contains only plain, canonical data fields. Refuse
// a foreign object instead of invoking a getter or re-reading a HAR record.
function dataValue(object, key) {
  if (object === null || typeof object !== "object") return undefined;
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

/**
 * Make a typed, deliberately incomplete header projection. The original
 * capture limits are preserved, and comparison is against normalized editor
 * text (including status and field order), not superficial formatting.
 * The JSON contains no HAR entry, request metadata, URLs or omitted values.
 */
export function headerProjection(record, input) {
  const editedText = exportHeaderText(input);
  if (editedText === null) return null;
  try {
    const status = dataValue(record, "status");
    const limited = dataValue(record, "limited");
    const originalFields = dataValue(record, "fields");
    const originalCount = dataValue(originalFields, "length");
    if (
      !Number.isInteger(status) || status < 200 || status > 599 ||
      typeof limited !== "boolean" ||
      !Array.isArray(originalFields) || !Number.isInteger(originalCount) ||
      originalCount < 0 || originalCount > MAX_KEPT_FIELDS
    ) return null;

    const originalLines = ["HTTP/1.1 " + status];
    for (let i = 0; i < originalCount; i += 1) {
      const field = dataValue(originalFields, String(i));
      const fieldName = dataValue(field, "name");
      const name = headerName(fieldName);
      const canonical = CANONICAL.get(name);
      // Check the allowlist before accessing even a plain value's descriptor.
      if (!canonical || fieldName !== canonical) return null;
      const value = dataValue(field, "value");
      if (
        typeof value !== "string" ||
        normalizedValue(name, value) !== value
      ) return null;
      originalLines.push(canonical + ": " + value);
    }
    const originalText = originalLines.join("\n") + "\n\n";
    if (originalText.length > MAX_TEXT) return null;

    // exportHeaderText produced canonical ASCII header names and values;
    // split only that validated representation, never the source editor text.
    const lines = editedText.slice(0, -2).split("\n");
    const fields = lines.slice(1).map((line) => {
      const separator = line.indexOf(": ");
      return { name: line.slice(0, separator), value: line.slice(separator + 2) };
    });
    return JSON.stringify({
      schema: 1,
      kind: "auditglass-header-projection",
      status: Number(lines[0].slice("HTTP/1.1 ".length)),
      limited,
      edited: editedText !== originalText,
      fields,
    });
  } catch {
    return null;
  }
}

export function filteredLedger(entries, statusFilter, methodFilter, durationFilter) {
  return entries.filter((record) =>
    (statusFilter === "all" || Math.floor(record.status / 100) === Number(statusFilter)) &&
    (methodFilter === "all" || record.method === methodFilter) &&
    (durationFilter === "all" || (record.duration !== null && record.duration >= Number(durationFilter)))
  );
}

function initialize() {
  const element = (id) => document.getElementById(id);
  const start = element("start");
  const stop = element("stop");
  const clear = element("clear");
  const badge = element("session-badge");
  const status = element("status");
  const ledger = element("ledger");
  const count = element("ledger-count");
  const empty = element("empty");
  const editor = element("editor");
  const selection = element("selection");
  const coverage = element("coverage");
  const restore = element("restore");
  const download = element("export");
  const editorStatus = element("editor-status");
  const statusFilter = element("status-filter");
  const methodFilter = element("method-filter");
  const durationFilter = element("duration-filter");
  const networkEvent = globalThis.chrome?.devtools?.network?.onRequestFinished;
  const entries = [];
  let running = false;
  let attached = false;
  let nextId = 1;
  let selected = null;
  let renderFrame = 0;

  function message(node, text, state = "") {
    node.textContent = text;
    node.dataset.state = state;
  }

  function controls() {
    start.disabled = running || attached || !networkEvent;
    stop.disabled = !running;
    badge.textContent = running ? "OBSERVING" : "STOPPED";
    badge.classList.toggle("running", running);
  }

  function editorState() {
    const chosen = selected !== null && entries.some((record) => record.id === selected);
    editor.disabled = !chosen;
    restore.disabled = !chosen;
    download.disabled = !chosen || exportHeaderText(editor.value) === null;
  }

  function clearSelection(note = "") {
    selected = null;
    editor.value = "";
    selection.textContent = "No selection";
    coverage.textContent = "CSP and cookie fields are never collected; omitted fields are unknown.";
    message(editorStatus, note);
    editorState();
  }

  function selectRecord(id) {
    const record = entries.find((candidate) => candidate.id === id);
    if (!record) return;
    selected = id;
    editor.value = headerSnippet(record);
    selection.textContent = "#" + id + " · " + record.method + " " + record.status;
    coverage.textContent = (record.limited ? "Some allowed fields were omitted by size or syntax limits. " : "") +
      "CSP and cookie fields are never collected; omitted fields are unknown.";
    message(editorStatus, "Review this filtered snippet before exporting.");
    editorState();
    for (const button of ledger.querySelectorAll("button[data-entry-id]")) {
      button.setAttribute("aria-pressed", String(Number(button.dataset.entryId) === selected));
    }
  }

  function renderLedger() {
    renderFrame = 0;
    const visible = filteredLedger(entries, statusFilter.value, methodFilter.value, durationFilter.value);
    const fragment = document.createDocumentFragment();
    for (const record of visible) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "entry";
      button.dataset.entryId = String(record.id);
      button.dataset.group = String(Math.floor(record.status / 100));
      button.setAttribute("aria-pressed", String(selected === record.id));
      for (const [label, className] of [
        [String(record.id), "sequence"], [record.method, "method"],
        [String(record.status), "status-code"],
        [record.duration === null ? "—" : (record.duration === MAX_DURATION ? "600k cap" : record.duration + " ms"), "duration"],
      ]) {
        const span = document.createElement("span");
        span.className = className;
        span.textContent = label;
        button.append(span);
      }
      const rowId = record.id;
      button.addEventListener("click", (event) => {
        if (event.isTrusted) selectRecord(rowId);
      });
      item.append(button);
      fragment.append(item);
    }
    ledger.replaceChildren(fragment);
    count.textContent = visible.length + " shown / " + entries.length + " retained";
    empty.hidden = visible.length !== 0;
    empty.textContent = entries.length ? "No responses match these display filters." : "No retained responses.";
  }

  function queueRender() {
    if (renderFrame === 0) renderFrame = requestAnimationFrame(renderLedger);
  }

  function observe(entry) {
    if (!running) return;
    try {
      const record = summarizeFinished(entry);
      if (record === null) return;
      entries.unshift(Object.freeze({ ...record, id: nextId++ }));
      if (entries.length > MAX_ENTRIES) {
        const evicted = entries.pop();
        if (selected === evicted.id) clearSelection("Selected response expired from the bounded ledger.");
      }
      queueRender();
    } catch {
      // Never retain an exception derived from inspected traffic.
      message(status, "A response could not be represented in the bounded subset.", "error");
    }
  }

  function stopObserving() {
    running = false;
    try {
      if (attached) networkEvent.removeListener(observe);
      attached = false;
      controls();
      return true;
    } catch {
      // The callback ignores events while stopped. Do not allow restarting
      // if listener removal failed; closing the panel releases the listener.
      controls();
      message(status, "Listener removal failed. Observation is disabled; close the panel.", "error");
      return false;
    }
  }

  start.addEventListener("click", (event) => {
    if (!event.isTrusted || running || attached || !networkEvent) return;
    try {
      networkEvent.addListener(observe);
      attached = true;
      running = true;
      controls();
      message(status, "Observing completed responses. Stop before leaving your authorized scope.", "ready");
    } catch {
      // Fail closed; do not retry an uncertain registration.
      attached = true;
      if (stopObserving()) message(status, "Could not start observation.", "error");
    }
  });
  stop.addEventListener("click", (event) => {
    if (event.isTrusted && stopObserving()) message(status, "Stopped. Retained subset available for review.");
  });
  clear.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    const stopped = stopObserving();
    entries.length = 0;
    nextId = 1;
    clearSelection();
    if (stopped) message(status, "Stopped and cleared.");
    queueRender();
  });
  restore.addEventListener("click", (event) => {
    if (event.isTrusted && selected !== null) selectRecord(selected);
  });
  editor.addEventListener("input", () => {
    editorState();
    message(editorStatus, download.disabled
      ? "Only approved header fields and recognized values may be exported."
      : "Edited locally. Nothing has been sent.", download.disabled ? "error" : "");
  });
  download.addEventListener("click", (event) => {
    if (!event.isTrusted || selected === null) return;
    const record = entries.find((candidate) => candidate.id === selected);
    const projection = record ? headerProjection(record, editor.value) : null;
    if (projection === null) {
      message(editorStatus, "Only approved header fields and recognized values may be exported.", "error");
      return;
    }
    let url = null;
    try {
      url = URL.createObjectURL(new Blob([projection], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "auditglass-filtered-headers.json";
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      message(editorStatus, "Local projection download requested. Omitted fields remain unknown.", "ready");
    } catch {
      message(editorStatus, "Could not export the local projection.", "error");
    } finally {
      if (url !== null) setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  });
  for (const filter of [statusFilter, methodFilter, durationFilter]) {
    filter.addEventListener("change", queueRender);
  }
  window.addEventListener("pagehide", () => {
    stopObserving();
    entries.length = 0;
    clearSelection();
    if (renderFrame) cancelAnimationFrame(renderFrame);
    renderLedger(); // also clear any document retained across a page transition
  });
  controls();
  editorState();
  renderLedger();
  if (!networkEvent) message(status, "Open this panel from Chrome DevTools.", "error");
}

if (typeof document !== "undefined") initialize();
