import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  summarizeFinished, headerSnippet, exportHeaderText, headerProjection, filteredLedger, MAX_ENTRIES,
} from "../panel.js";

test("DevTools manifest entry is a local panel registration", async () => {
  const manifest = JSON.parse(await readFile(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.devtools_page, "devtools.html");
  assert.deepEqual([...manifest.permissions].sort(), ["activeTab", "scripting"]);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.background, undefined);
});

test("completed-response projection never reads forbidden getters or retains their values", () => {
  let forbiddenReads = 0;
  const forbidden = () => {
    forbiddenReads++;
    throw new Error("forbidden getter");
  };
  const skipped = name => ({ name, get value() { return forbidden(); } });
  const entry = {
    time: 12.7,
    get getContent() { return forbidden(); },
    request: {
      method: "GET",
      get url() { return forbidden(); },
      get headers() { return forbidden(); },
      get postData() { return forbidden(); },
    },
    response: {
      status: 200,
      get content() { return forbidden(); },
      headers: [
        skipped("Set-Cookie"), skipped("Authorization"), skipped("Proxy-Authorization"),
        skipped("Content-Security-Policy"), skipped("Location"), skipped("X-Unknown"),
        { name: "Content-Type", value: "Text/HTML; boundary=CANARY_SECRET" },
        { name: "Strict-Transport-Security", value: 'MAX-AGE="43200"; includeSubDomains' },
        { name: "X-Content-Type-Options", value: "NOSNIFF" },
        { name: "X-Frame-Options", value: "sameorigin" },
        { name: "Referrer-Policy", value: "origin, strict-origin-when-cross-origin" },
        { name: "X-Frame-Options", value: "ALLOW-FROM https://example.invalid/path?secret=CANARY_SECRET" },
        { name: "X-Content-Type-Options", value: "nosniff\r\nAuthorization: CANARY_SECRET" },
      ],
    },
  };
  const record = summarizeFinished(entry);
  assert.equal(forbiddenReads, 0);
  assert.deepEqual(
    [record.status, record.method, record.duration, record.limited],
    [200, "GET", 13, true],
  );
  const snippet = headerSnippet(record);
  assert.equal(snippet, [
    "HTTP/1.1 200", "Content-Type: text/html",
    "Strict-Transport-Security: max-age=43200; includeSubDomains",
    "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
    "Referrer-Policy: origin, strict-origin-when-cross-origin", "", "",
  ].join("\n"));
  assert.equal(exportHeaderText(snippet), snippet);
  assert.equal(exportHeaderText(snippet.replaceAll("\n", "\r\n")), snippet);
  assert(!JSON.stringify(record).includes("CANARY_SECRET"));
  assert(!snippet.includes("example.invalid"));
  const projected = headerProjection(record, snippet);
  assert.deepEqual(JSON.parse(projected), {
    schema: 1, kind: "auditglass-header-projection", status: 200,
    limited: true, edited: false,
    fields: [
      { name: "Content-Type", value: "text/html" },
      { name: "Strict-Transport-Security", value: "max-age=43200; includeSubDomains" },
      { name: "X-Content-Type-Options", value: "nosniff" },
      { name: "X-Frame-Options", value: "SAMEORIGIN" },
      { name: "Referrer-Policy", value: "origin, strict-origin-when-cross-origin" },
    ],
  });
  assert(!projected.includes("CANARY_SECRET"));
  assert.equal(forbiddenReads, 0);
});

test("projection bounds response status, method, duration, inspected fields and exported size", () => {
  for (const status of [0, 100, 199, 600, 200.5, "200", NaN]) {
    assert.equal(summarizeFinished({ response: { status } }), null);
  }
  const unknown = summarizeFinished({
    request: { method: "NAMED_SECRET" }, time: 1e10,
    response: { status: 503, headers: [] },
  });
  assert.equal(unknown.method, "OTHER");
  assert.equal(unknown.duration, 600000);
  assert.equal(summarizeFinished({ request: { method: "HEAD" }, time: NaN, response: {
    status: 204, headers: [],
  } }).duration, null);

  let forbiddenReads = 0;
  const forbidden = () => { forbiddenReads++; throw new Error("out-of-bound read"); };
  const headers = Array.from({ length: 257 }, () => ({
    name: "Set-Cookie", get value() { return forbidden(); },
  }));
  Object.defineProperty(headers, 256, { get: forbidden });
  assert.equal(summarizeFinished({ response: { status: 200, headers } }).fields.length, 0);
  assert.equal(forbiddenReads, 0);

  const tight = summarizeFinished({
    response: { status: 200, headers: Array.from({ length: 256 }, () => ({
      name: "Strict-Transport-Security", value: "max-age=1234567890123456; ".repeat(19),
    })) },
  });
  assert(tight.fields.length > 0 && tight.fields.length < 32);
  assert(tight.limited);
  assert(headerSnippet(tight).length <= 8192);
  assert.equal(exportHeaderText(headerSnippet(tight)), headerSnippet(tight));

  const crowded = summarizeFinished({
    response: { status: 200, headers: Array.from({ length: 256 }, () => ({
      name: "X-Frame-Options", value: "DENY",
    })) },
  });
  assert.equal(crowded.fields.length, 32);
  assert(crowded.limited);
  assert.equal(JSON.parse(headerProjection(crowded, headerSnippet(crowded))).limited, true);
  assert.equal(JSON.parse(headerProjection(crowded, headerSnippet(crowded))).fields.length, 32);
});

test("edited export refuses unapproved fields, framing, controls or overflow", () => {
  for (const malformed of [
    "HTTP/1.1 200\nSet-Cookie: x=CANARY_SECRET\n\n",
    "HTTP/1.1 200\nContent-Security-Policy: default-src 'self'\n\n",
    "HTTP/1.1 200\nAuthorization: CANARY_SECRET\n",
    "HTTP/1.1 200\nX-Frame-Options: DENY\n\nbody",
    "HTTP/1.1 200\nX-Frame-Options: DENY\u2028",
    "HTTP/1.1 200\nX-Frame-Options: DENY\rBad",
    "HTTP/1.1 200\nX-Frame-Options: DENY\nX-Unknown: CANARY_SECRET",
    "HTTP/1.1 200 OK\n\n",
    "x".repeat(8193),
    "HTTP/1.1 200\nStrict-Transport-Security: " + "max-age=1;".repeat(50) + "\n\n",
  ]) {
    assert.equal(exportHeaderText(malformed), null);
    const record = summarizeFinished({ response: { status: 200, headers: [] } });
    assert.equal(headerProjection(record, malformed), null);
  }
  assert.equal(
    exportHeaderText("HTTP/1.1 302\nContent-Type: text/html; boundary=CANARY_SECRET"),
    "HTTP/1.1 302\nContent-Type: text/html\n\n",
  );
});

test("typed export preserves semantic edits, duplicate rows and original limits", () => {
  const record = summarizeFinished({ request: { method: "HEAD" }, response: {
    status: 200, headers: [
      { name: "Content-Type", value: "text/html" },
      { name: "Content-Type", value: "application/json" },
      { name: "Strict-Transport-Security", value: "max-age=0" },
      { name: "Strict-Transport-Security", value: "max-age=3600" },
    ],
  } });
  const snippet = headerSnippet(record);
  const original = JSON.parse(headerProjection(record, snippet));
  assert.deepEqual(Object.keys(original).sort(), ["edited", "fields", "kind", "limited", "schema", "status"]);
  assert.deepEqual(original.fields, record.fields);
  assert.equal(original.edited, false);
  assert.equal(original.limited, false);
  // Canonicalization removes only presentation differences, not content.
  assert.deepEqual(JSON.parse(headerProjection(record, snippet.replaceAll("\n", "\r\n").replace("Content-Type: text/html", "CONTENT-TYPE:    TEXT/HTML"))), original);
  const changedStatus = snippet.replace("HTTP/1.1 200", "HTTP/1.1 302");
  assert.equal(JSON.parse(headerProjection(record, changedStatus)).edited, true);
  const removed = snippet.replace("Content-Type: application/json\n", "");
  assert.equal(JSON.parse(headerProjection(record, removed)).edited, true);
  const reordered = snippet.replace("Content-Type: text/html\nContent-Type: application/json", "Content-Type: application/json\nContent-Type: text/html");
  const swapped = JSON.parse(headerProjection(record, reordered));
  assert.equal(swapped.edited, true);
  assert.deepEqual(swapped.fields.slice(0, 2), [record.fields[1], record.fields[0]]);
  const appended = snippet.replace("\n\n", "\nX-Frame-Options: DENY\n\n");
  assert.equal(JSON.parse(headerProjection(record, appended)).edited, true);
  assert.deepEqual(JSON.parse(headerProjection(record, snippet)), original);
});

test("typed export refuses foreign records without invoking accessor values", () => {
  let accessed = 0;
  const forbidden = () => { accessed++; throw new Error("forbidden getter"); };
  const snippet = "HTTP/1.1 200\n\n";
  const foreign = [
    null, { status: "200", limited: false, fields: [] },
    { status: 200, get limited() { return forbidden(); }, fields: [] },
    { get status() { return forbidden(); }, limited: false, fields: [] },
    { status: 200, limited: false, get fields() { return forbidden(); } },
    { status: 200, limited: false, fields: [{ name: "Set-Cookie", get value() { return forbidden(); } }] },
    { status: 200, limited: false, fields: [{ name: "Content-Type", get value() { return forbidden(); } }] },
    { status: 200, limited: false, fields: [{ get name() { return forbidden(); }, value: "CANARY_SECRET" }] },
    { status: 200, limited: false, fields: [{ name: "content-type", value: "text/html" }] },
    { status: 200, limited: false, fields: [{ name: "X-Frame-Options", value: "CANARY_SECRET" }] },
  ];
  for (const record of foreign) assert.equal(headerProjection(record, snippet), null);
  assert.equal(accessed, 0);
});

test("display-only filters never mutate the original ledger", () => {
  const first = summarizeFinished({ request: { method: "GET" }, time: 12, response: {
    status: 200, headers: [],
  } });
  const second = summarizeFinished({ request: { method: "unrecognized" }, time: 1000, response: {
    status: 503, headers: [],
  } });
  const unknownDuration = summarizeFinished({ response: { status: 200, headers: [] } });
  const entries = Object.freeze([first, second, unknownDuration]);
  assert.deepEqual(filteredLedger(entries, "2", "GET", "all"), [first]);
  assert.deepEqual(filteredLedger(entries, "5", "OTHER", "1000"), [second]);
  assert.deepEqual(filteredLedger(entries, "2", "all", "100"), []);
  assert.equal(entries.length, 3);
  assert.equal(MAX_ENTRIES, 32);
});

// Small DOM/event stub exercises application event wiring without launching
// Chrome or contacting an inspected target. isTrusted is an explicit test
// input here; browser trust enforcement is provided by Chrome, not this stub.
test("mock DevTools lifecycle gates collection/export and clears bounded session", async (t) => {
  let downloadCount = 0, downloadedName = "", blobText, blobType;
  class Element {
    constructor(tag = "div") {
      this.tag = tag;
      this.listeners = {};
      this.children = [];
      this.dataset = {};
      this.attrs = {};
      this.value = "";
      this.textContent = "";
      this.disabled = false;
      this.hidden = false;
      this.classList = { toggle() {} };
    }
    addEventListener(type, cb) { this.listeners[type] = cb; }
    emit(type, trusted = true) { this.listeners[type]?.({ isTrusted: trusted }); }
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) {
      this.children = nodes.flatMap(node => node.tag === "fragment" ? node.children : [node]);
    }
    setAttribute(name, value) { this.attrs[name] = value; }
    querySelectorAll() {
      return this.children.flatMap(node => [
        ...(node.tag === "button" && node.dataset.entryId ? [node] : []),
        ...node.querySelectorAll(),
      ]);
    }
    remove() {}
    click() {
      if (this.tag === "a") {
        downloadCount++;
        downloadedName = this.download;
      }
    }
  }

  const ids = [
    "start", "stop", "clear", "session-badge", "status", "ledger", "ledger-count",
    "empty", "editor", "selection", "coverage", "restore", "export", "editor-status",
    "status-filter", "method-filter", "duration-filter",
  ];
  const nodes = Object.fromEntries(ids.map(id => [id, new Element()]));
  for (const id of ["status-filter", "method-filter", "duration-filter"]) nodes[id].value = "all";
  const setGlobal = (name, value) => {
    const prior = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    t.after(() => prior
      ? Object.defineProperty(globalThis, name, prior)
      : delete globalThis[name]);
  };
  setGlobal("document", {
    getElementById: id => nodes[id],
    createElement: tag => new Element(tag),
    createDocumentFragment: () => new Element("fragment"),
    body: new Element("body"),
  });
  setGlobal("window", new Element());
  let listener = null, adds = 0, removes = 0;
  setGlobal("chrome", {
    devtools: { network: { onRequestFinished: {
      addListener(cb) { adds++; listener = cb; },
      removeListener(cb) { assert.equal(listener, cb); removes++; listener = null; },
    } } },
  });
  let frame = 0;
  const frames = new Map();
  setGlobal("requestAnimationFrame", cb => { frames.set(++frame, cb); return frame; });
  setGlobal("cancelAnimationFrame", id => frames.delete(id));
  const flush = () => {
    for (const [id, cb] of [...frames]) {
      frames.delete(id);
      cb();
    }
  };
  // No actual download, network request, or user filesystem selection occurs.
  const originalCreate = URL.createObjectURL, originalRevoke = URL.revokeObjectURL;
  URL.createObjectURL = blob => { blobText = blob.text(); blobType = blob.type; return "blob:test-local"; };
  URL.revokeObjectURL = () => {};
  t.after(() => {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
  });

  // Distinct module URL to initialize the DOM path after pure imports above.
  await import("../panel.js?mock-lifecycle");
  assert.equal(adds, 0);
  assert(nodes.stop.disabled);
  nodes.start.emit("click", false);
  assert.equal(adds, 0);
  nodes.start.emit("click", true);
  assert.equal(adds, 1);
  nodes.start.emit("click", true);
  assert.equal(adds, 1);

  const old = listener;
  for (let i = 1; i <= 35; i++) {
    listener({ request: { method: i % 2 ? "GET" : "POST" }, time: i * 50,
      response: { status: i % 2 ? 200 : 404, headers: [
        { name: "X-Frame-Options", value: "DENY" },
        // Force one limited record. Source coverage must survive edit/restore.
        ...(i === 34 ? [{ name: "X-Frame-Options", value: "CANARY_SECRET" }] : []),
      ] } });
  }
  flush();
  assert.equal(nodes["ledger-count"].textContent, "32 shown / 32 retained");
  const rows = nodes.ledger.querySelectorAll();
  assert.equal(rows[0].dataset.entryId, "35");
  assert.equal(rows.at(-1).dataset.entryId, "4");
  rows[0].emit("click", false);
  assert(nodes.editor.disabled);
  rows[0].emit("click", true);
  assert(!nodes.editor.disabled);
  const snippet = nodes.editor.value;
  assert.equal(snippet, "HTTP/1.1 200\nX-Frame-Options: DENY\n\n");

  nodes.editor.value = "HTTP/1.1 200\nSet-Cookie: x=CANARY_SECRET\n\n";
  nodes.editor.emit("input", true);
  assert(nodes.export.disabled);
  nodes.export.emit("click", true);
  assert.equal(downloadCount, 0);
  nodes.restore.emit("click", true);
  assert.equal(nodes.editor.value, snippet);
  nodes.export.emit("click", false);
  assert.equal(downloadCount, 0);
  nodes.export.emit("click", true);
  assert.equal(downloadCount, 1);
  assert.equal(downloadedName, "auditglass-filtered-headers.json");
  assert.equal(blobType, "application/json");
  assert.deepEqual(JSON.parse(await blobText), {
    schema: 1, kind: "auditglass-header-projection", status: 200,
    limited: false, edited: false,
    fields: [{ name: "X-Frame-Options", value: "DENY" }],
  });
  // User's valid edit must stay explicit, even if it omits every control.
  nodes.editor.value = "HTTP/1.1 302\n\n";
  nodes.editor.emit("input", true);
  assert(!nodes.export.disabled);
  nodes.export.emit("click", true);
  assert.equal(downloadCount, 2);
  assert.deepEqual(JSON.parse(await blobText), {
    schema: 1, kind: "auditglass-header-projection", status: 302,
    limited: false, edited: true, fields: [],
  });
  // A bounded collection cannot become complete through editing or restoring.
  rows[1].emit("click", true);
  assert.equal(rows[1].dataset.entryId, "34");
  assert.equal(nodes.editor.value, "HTTP/1.1 404\nX-Frame-Options: DENY\n\n");
  nodes.editor.value = "HTTP/1.1 404\n\n";
  nodes.editor.emit("input", true);
  nodes.export.emit("click", true);
  assert.equal(downloadCount, 3);
  assert.deepEqual(JSON.parse(await blobText), {
    schema: 1, kind: "auditglass-header-projection", status: 404,
    limited: true, edited: true, fields: [],
  });
  nodes.restore.emit("click", true);
  nodes.export.emit("click", true);
  assert.equal(downloadCount, 4);
  assert.deepEqual(JSON.parse(await blobText), {
    schema: 1, kind: "auditglass-header-projection", status: 404,
    limited: true, edited: false,
    fields: [{ name: "X-Frame-Options", value: "DENY" }],
  });

  nodes["status-filter"].value = "4";
  nodes["status-filter"].emit("change", true);
  flush();
  assert.equal(nodes["ledger-count"].textContent, "16 shown / 32 retained");
  const oldest = nodes.ledger.querySelectorAll().at(-1);
  assert.equal(oldest.dataset.entryId, "4");
  oldest.emit("click", true);
  assert(!nodes.editor.disabled);
  listener({ request: { method: "GET" }, response: { status: 200, headers: [] } });
  flush();
  assert(nodes.editor.disabled);
  assert.equal(nodes.editor.value, "");
  assert.equal(nodes["ledger-count"].textContent, "15 shown / 32 retained");

  nodes.stop.emit("click", false);
  assert.equal(removes, 0);
  nodes.stop.emit("click", true);
  assert.equal(removes, 1);
  assert.equal(listener, null);
  old({ response: { status: 500, headers: [] } });
  flush();
  assert.equal(nodes["ledger-count"].textContent, "15 shown / 32 retained");
  nodes.clear.emit("click", true);
  flush();
  assert.equal(nodes["ledger-count"].textContent, "0 shown / 0 retained");
  assert.equal(nodes.editor.value, "");

  nodes.start.emit("click", true);
  assert.equal(adds, 2);
  globalThis.window.emit("pagehide", true);
  assert.equal(removes, 2);
  assert.equal(nodes["ledger-count"].textContent, "0 shown / 0 retained");
});
