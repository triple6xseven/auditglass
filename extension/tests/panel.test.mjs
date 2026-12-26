import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  summarizeFinished, headerSnippet, exportHeaderText, filteredLedger, MAX_ENTRIES,
} from "../panel.js";

test("DevTools manifest entry is a local panel registration", async () => {
  const manifest = JSON.parse(await readFile(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.devtools_page, "devtools.html");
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
  ]) {
    assert.equal(exportHeaderText(malformed), null);
  }
  assert.equal(
    exportHeaderText("HTTP/1.1 302\nContent-Type: text/html; boundary=CANARY_SECRET"),
    "HTTP/1.1 302\nContent-Type: text/html\n\n",
  );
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
  let downloadCount = 0, downloadedName = "", blobText;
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
  URL.createObjectURL = blob => { blobText = blob.text(); return "blob:test-local"; };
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
      response: { status: i % 2 ? 200 : 404, headers: [{ name: "X-Frame-Options", value: "DENY" }] } });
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
  assert.equal(downloadedName, "auditglass-filtered-headers.txt");
  assert.equal(await blobText, snippet);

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
