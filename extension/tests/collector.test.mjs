// Synthetic DOM unit tests only: no browser sessions, network, or external sites.
import assert from "node:assert/strict";
import test from "node:test";
import { collectInventory } from "../collector.js";

const HTML = "http://www.w3.org/1999/xhtml";
const SVG = "http://www.w3.org/2000/svg";
const PAGE = "https://first.example.test/private/PATH_CANARY?key=QUERY_CANARY";
const RAW = [
  "PATH_CANARY", "QUERY_CANARY", "FORM_CANARY", "SCRIPT_CANARY",
  "IMAGE_CANARY", "SVG_CANARY", "COOKIE_CANARY", "INPUT_CANARY",
  "first.example.test", "vendor.example.test", "leak.example.test"
];
const expected = overrides => ({
  secure_context: true,
  mixed_content_count: 0,
  third_party_script_count: 0,
  insecure_form_count: 0,
  password_form_count: 0,
  uses_third_party_cookies: null,
  ...overrides
});

function forbidden(name) {
  throw new Error(`fixture forbids reading ${name}`);
}
function guard(object, names, context) {
  for (const name of names) {
    Object.defineProperty(object, name, {
      configurable: false,
      get() { return forbidden(`${context}.${name}`); }
    });
  }
}
function element(localName, attributes = {}, { namespaceURI = HTML, form = null } = {}) {
  const node = {
    localName,
    namespaceURI,
    // Preserve raw URL strings in the synthetic DOM only.
    getAttribute(name) {
      assert(!["value", "name", "id", "autocomplete"].includes(name),
             `collector inspected a nonrequired field: ${name}`);
      return Object.hasOwn(attributes, name) ? attributes[name] : null;
    }
  };
  if (localName === "input") node.form = form;
  guard(node, ["value", "defaultValue", "innerHTML", "outerHTML", "innerText",
               "textContent", "dataset", "attributes"], localName);
  if (localName === "form") guard(node, ["elements", "name", "id"], localName);
  return node;
}

function withGlobals(bindings, run) {
  const old = new Map();
  try {
    for (const [key, value] of Object.entries(bindings)) {
      old.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, {
        configurable: true, writable: true, value
      });
    }
    return run();
  } finally {
    for (const [key, descriptor] of old) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

function collect(nodes, {
  page = PAGE, secure = true, base = page, subframe = false,
  forbidDocument = false
} = {}) {
  let index = 0;
  let walkerCount = 0;
  const parsed = new URL(page);
  const location = {
    protocol: parsed.protocol,
    origin: parsed.origin,
    href: parsed.href
  };
  guard(location, ["pathname", "search", "hash", "username", "password"], "location");
  const document = {
    baseURI: base,
    createTreeWalker(root, flags) {
      if (forbidDocument) forbidden("document.createTreeWalker for unsupported page");
      assert.equal(root, document);
      assert.equal(flags, 1, "only element nodes may be traversed");
      assert.equal(++walkerCount, 1, "inventory must use one bounded traversal");
      return { nextNode() { return index < nodes.length ? nodes[index++] : null; } };
    }
  };
  guard(document, ["cookie", "body", "documentElement", "forms", "scripts",
                   "referrer", "title", "URL", "location", "history"], "document");
  const window = { location, isSecureContext: secure, document };
  window.top = subframe ? {} : window;
  guard(window, ["history", "localStorage", "sessionStorage", "navigator", "name"], "window");
  const noNetwork = () => forbidden("network request");
  return withGlobals({
    document, window, location, NodeFilter: { SHOW_ELEMENT: 1 },
    fetch: noNetwork, XMLHttpRequest: noNetwork, WebSocket: noNetwork,
    EventSource: noNetwork, localStorage: {}, sessionStorage: {}, history: {},
    navigator: { sendBeacon: noNetwork }
  }, () => {
    const result = collectInventory();
    assert.equal(walkerCount, 1);
    return result;
  });
}

function clean(result, want) {
  assert.deepEqual(result, want);
  const serialized = JSON.stringify(result);
  for (const marker of RAW) assert(!serialized.includes(marker), "raw evidence escaped");
  assert.equal(Object.keys(result).length, 6);
}

test("empty HTTPS page: exactly the six aggregate fields; cookie use unknown", () => {
  clean(collect([]), expected());
  // Protocol and secure-context status are distinct signals.
  clean(collect([], { secure: false }), expected({ secure_context: false }));
});

test("HTTPS resource references, origins, and password form ownership are counted independently", () => {
  const insecure = element("form", { action: "http://leak.example.test/FORM_CANARY?x=QUERY_CANARY" });
  const implicit = element("form");
  const nodes = [
    element("script", { src: "/own.js" }),
    element("script", { src: "https://first.example.test:8443/SCRIPT_CANARY" }),
    element("script", { src: "http://vendor.example.test/SCRIPT_CANARY" }),
    element("script", { src: "//vendor.example.test/another.js" }),
    element("script", { src: "data:text/javascript,VOID_CANARY" }),
    element("script"), // inline code is not inspected
    element("script", { src: "http://[SCRIPT_CANARY" }), // malformed URL
    element("img", { src: "http://vendor.example.test/IMAGE_CANARY" }),
    element("iframe", { src: "http://vendor.example.test/frame" }),
    element("object", { data: "http://vendor.example.test/object" }),
    element("link", { rel: "stylesheet", href: "http://vendor.example.test/style" }),
    element("image", { href: "http://vendor.example.test/SVG_CANARY" }, { namespaceURI: SVG }),
    element("video", {
      src: "http://vendor.example.test/media",
      poster: "http://vendor.example.test/poster"
    }),
    element("a", { href: "http://leak.example.test/navigation" }),
    element("link", { rel: "canonical", href: "http://leak.example.test/canonical" }),
    element("script", { src: "http://leak.example.test/no-namespace" }, { namespaceURI: "urn:fixture" }),
    insecure,
    element("input", { type: "password" }, { form: insecure }),
    element("input", { type: "password" }, { form: insecure }), // same owner, not double counted
    implicit,
    element("input", { type: "PASSWORD" }, { form: implicit }),
    element("input", { type: "password" }), // no form owner
    element("input", { type: "text" }, { form: implicit })
  ];
  clean(collect(nodes), expected({
    // Resource URL references only, not form action, navigation links, or invalid URLs.
    mixed_content_count: 8,
    third_party_script_count: 3,
    insecure_form_count: 1,
    password_form_count: 2
  }));
});

test("HTTP page: no mixed-content findings; implicit form action uses document scheme not base", () => {
  const empty = element("form", { action: "" });
  const absent = element("form");
  const secure = element("form", { action: "https://vendor.example.test/post" });
  const relative = element("form", { action: "submit" });
  const nodes = [
    empty, absent, secure, relative,
    element("input", { type: "password" }, { form: empty }),
    element("script", { src: "http://vendor.example.test/SCRIPT_CANARY" }),
    element("script", { src: "https://first.example.test/other-scheme.js" }),
    element("img", { src: "http://vendor.example.test/IMAGE_CANARY" })
  ];
  clean(collect(nodes, {
    page: "http://first.example.test/PATH_CANARY?secret=QUERY_CANARY",
    secure: false,
    base: "https://vendor.example.test/base/"
  }), expected({
    secure_context: false,
    third_party_script_count: 2,
    // The relative form resolves against HTTPS baseURI, but missing/empty
    // action submits to the current (HTTP) document.
    insecure_form_count: 2,
    password_form_count: 1
  }));
});

test("non-network protocols and subframes are rejected without traversing DOM", () => {
  for (const opts of [
    { page: "file:///local/PATH_CANARY" },
    { page: "chrome://settings/" },
    { page: "data:text/html,QUERY_CANARY" },
    { subframe: true }
  ]) {
    assert.throws(() => collect([], { ...opts, forbidDocument: true }), error => {
      assert.equal(error.message, "unsupported page or frame");
      return true;
    });
  }
});

test("bounds: exact node and reference ceilings succeed; oversize never returns partial data", () => {
  const irrelevant = element("div");
  // A repeated mock node is sufficient to exercise the exact streaming loop limit.
  clean(collect(Array(100000).fill(irrelevant)), expected());
  assert.throws(() => collect(Array(100001).fill(irrelevant)), { message: "browser inventory limit exceeded" });
  const twoReferences = element("video", {
    src: "http://vendor.example.test/SCRIPT_CANARY",
    poster: "http://vendor.example.test/IMAGE_CANARY"
  });
  clean(collect(Array(50000).fill(twoReferences)), expected({ mixed_content_count: 100000 }));
  assert.throws(() => collect(Array(50001).fill(twoReferences)), { message: "browser inventory limit exceeded" });
  const tooLarge = element("img", {
    src: "http://vendor.example.test/IMAGE_CANARY?" + "x".repeat(16384)
  });
  assert.throws(() => collect([tooLarge]), { message: "browser inventory limit exceeded" });
});

test("aggregate metadata budget bounds repeated maximal-length references", () => {
  const prefix = "http://vendor.example.test/IMAGE_CANARY?";
  const src = prefix + "x".repeat(16384 - prefix.length);
  const node = element("img", { src });
  clean(collect(Array(511).fill(node)), expected({ mixed_content_count: 511 }));
  assert.throws(() => collect(Array(512).fill(node)), { message: "browser inventory limit exceeded" });
});

test("manifest uses activeTab + scripting only, no persistent or broad host access", async () => {
  const { readFile } = await import("node:fs/promises");
  const manifest = JSON.parse(await readFile(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual([...manifest.permissions].sort(), ["activeTab", "scripting"]);
  for (const property of [
    "host_permissions", "optional_host_permissions", "optional_permissions",
    "background", "content_scripts", "externally_connectable", "web_accessible_resources",
    "declarative_net_request", "chrome_url_overrides"
  ]) {
    assert(!Object.hasOwn(manifest, property), `unnecessary manifest field ${property}`);
  }
  assert.equal(manifest.action.default_popup, "popup.html");
  assert.equal(manifest.devtools_page, "devtools.html");
});

async function withAsyncGlobals(bindings, run) {
  const old = new Map();
  try {
    for (const [key, value] of Object.entries(bindings)) {
      old.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, {
        configurable: true, writable: true, value
      });
    }
    return await run();
  } finally {
    for (const [key, descriptor] of old) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

test("popup inspects only on trusted Analyze and exports only on trusted Export; invalid result clears previous inventory", async () => {
  const listenerMap = new Map();
  const ids = [
    "analyze", "export", "status", "secure-context", "mixed-content",
    "third-party-scripts", "insecure-forms", "password-forms", "cookie-observation"
  ];
  const elements = new Map(ids.map(id => [id, {
    id,
    textContent: "",
    dataset: {},
    disabled: id === "export",
    addEventListener(event, callback) {
      assert.equal(event, "click");
      assert(!listenerMap.has(id));
      listenerMap.set(id, callback);
    }
  }]));
  const calls = { query: 0, inject: 0, blob: 0, export: 0, revoked: 0 };
  let injection = [{
    frameId: 0,
    result: expected({ mixed_content_count: 12, password_form_count: 1 })
  }];
  let blob;
  const timers = [];
  class LocalURL extends URL {
    static createObjectURL(value) {
      calls.blob++;
      blob = value;
      return "blob:synthetic-local-export";
    }
    static revokeObjectURL(url) {
      assert.equal(url, "blob:synthetic-local-export");
      calls.revoked++;
    }
  }
  const doc = {
    getElementById(id) { return elements.get(id); },
    createElement(tag) {
      assert.equal(tag, "a");
      return {
        click() {
          assert.equal(this.href, "blob:synthetic-local-export");
          assert.equal(this.download, "auditglass-inventory.json");
          calls.export++;
        },
        remove() {}
      };
    },
    body: { append() {} }
  };
  const chrome = {
    tabs: {
      async query(options) {
        assert.deepEqual(options, { active: true, currentWindow: true });
        calls.query++;
        return [{ id: 7, url: PAGE }];
      }
    },
    scripting: {
      async executeScript(options) {
        calls.inject++;
        assert.deepEqual(options.target, { tabId: 7 }, "main frame only");
        assert.equal(options.func, collectInventory);
        if (injection instanceof Error) throw injection;
        return injection;
      }
    }
  };
  const noNetwork = () => forbidden("popup network request");
  await withAsyncGlobals({
    chrome,
    document: doc,
    URL: LocalURL,
    setTimeout(callback) { timers.push(callback); return timers.length; },
    fetch: noNetwork,
    XMLHttpRequest: noNetwork,
    WebSocket: noNetwork,
    EventSource: noNetwork,
    navigator: { sendBeacon: noNetwork }
  }, async () => {
    const { validateInventory } = await import("../popup.js");
    const trigger = (id, trusted = true) => listenerMap.get(id)({ isTrusted: trusted });
    // Merely importing the popup is not consent to inspect.
    assert.deepEqual(calls, { query: 0, inject: 0, blob: 0, export: 0, revoked: 0 });
    assert(elements.get("export").disabled);
    await trigger("analyze", false);
    await trigger("export");
    assert.equal(calls.query, 0);
    assert.equal(calls.export, 0);

    // Independent validation defends the export boundary; accessor never executes.
    const extra = { ...expected(), raw: "QUERY_CANARY" };
    assert.equal(validateInventory(extra), null);
    assert.equal(validateInventory({ ...expected(), uses_third_party_cookies: false }), null);
    assert.equal(validateInventory({ ...expected(), mixed_content_count: -1 }), null);
    const accessor = expected();
    Object.defineProperty(accessor, "secure_context", {
      enumerable: true, get() { return forbidden("result accessor"); }
    });
    assert.equal(validateInventory(accessor), null);
    assert(Object.isFrozen(validateInventory(expected())));

    await trigger("analyze");
    assert.equal(calls.query, 1);
    assert.equal(calls.inject, 1);
    assert.equal(calls.blob, 0, "analyze must not trigger download/export");
    assert.equal(elements.get("mixed-content").textContent, "12");
    assert.equal(elements.get("cookie-observation").textContent, "Unknown");
    assert(!elements.get("export").disabled);

    await trigger("export", false);
    assert.equal(calls.export, 0);
    await trigger("export");
    assert.equal(calls.export, 1);
    assert.equal(calls.blob, 1);
    const bytes = await blob.text();
    assert.equal(bytes.at(-1), "\n");
    clean(JSON.parse(bytes), injection[0].result);
    for (const callback of timers) callback();
    assert.equal(calls.revoked, 1);

    // Failed or ambiguous results do not leave a previously valid export enabled.
    for (const bad of [
      [{ frameId: 1, result: expected() }],
      [{ frameId: 0, result: extra }],
      [{ frameId: 0, result: expected() }, { frameId: 1, result: expected() }],
      new Error("sensitive exception: QUERY_CANARY")
    ]) {
      injection = bad;
      await trigger("analyze");
      assert(elements.get("export").disabled);
      assert.equal(elements.get("mixed-content").textContent, "—");
      assert(!elements.get("status").textContent.includes("QUERY_CANARY"));
      await trigger("export");
      assert.equal(calls.export, 1);
    }
  });
});
