// This function is serialized into the selected active tab by
// chrome.scripting.executeScript. Keep all helpers inside the function.
// Inventory only: no traffic, form values, cookies, identifiers or page text.
export function collectInventory() {
  const LIMIT = 100_000;
  const MAX_REFERENCE_LENGTH = 16 * 1024;
  const MAX_METADATA_CHARS = 8 * 1024 * 1024;
  const HTML = "http://www.w3.org/1999/xhtml";
  const SVG = "http://www.w3.org/2000/svg";

  const pageProtocol = window.location.protocol;
  const pageOrigin = window.location.origin;
  if (
    window.top !== window ||
    (pageProtocol !== "https:" && pageProtocol !== "http:") ||
    pageOrigin === "null"
  ) {
    throw new Error("unsupported page or frame");
  }

  const inventory = {
    secure_context: window.isSecureContext === true,
    mixed_content_count: 0,
    third_party_script_count: 0,
    insecure_form_count: 0,
    password_form_count: 0,
    uses_third_party_cookies: null,
  };
  const base = document.baseURI;
  let metadataChars = 0;
  function admitMetadata(value) {
    metadataChars += value.length;
    if (value.length > MAX_REFERENCE_LENGTH || metadataChars > MAX_METADATA_CHARS) {
      throw new Error("browser inventory limit exceeded");
    }
  }
  admitMetadata(base);
  let elements = 0;
  let references = 0;
  const passwordForms = new Set();
  const sourceTags = new Set([
    "script", "img", "iframe", "frame", "audio", "video", "source", "track", "embed",
  ]);
  const resourceLinkRelations = new Set([
    "stylesheet", "preload", "prefetch", "modulepreload", "icon", "manifest",
  ]);

  // Discard the URL immediately; only its scheme and origin participate
  // in the aggregate. Never return the input, serialized URL, or parse error.
  function resolveReference(raw, implicitForm) {
    if (raw === null || raw === undefined) {
      if (!implicitForm) return null;
      raw = "";
    }
    if (++references > LIMIT) {
      throw new Error("browser inventory limit exceeded");
    }
    admitMetadata(raw);
    if (raw === "") {
      // HTML forms without an explicit action target the document URL,
      // even if <base> points at another origin.
      return implicitForm ? { protocol: pageProtocol, origin: pageOrigin } : null;
    }
    let url;
    try {
      url = new URL(raw, base);
    } catch {
      return null;
    }
    return { protocol: url.protocol, origin: url.origin };
  }

  function countResource(raw, htmlScript = false) {
    const ref = resolveReference(raw, false);
    if (ref === null) return;
    if (pageProtocol === "https:" && ref.protocol === "http:") {
      inventory.mixed_content_count++;
    }
    if (
      htmlScript &&
      (ref.protocol === "http:" || ref.protocol === "https:") &&
      ref.origin !== pageOrigin
    ) {
      inventory.third_party_script_count++;
    }
  }

  function resourceLink(node) {
    const rel = node.getAttribute("rel");
    if (rel === null) return false;
    admitMetadata(rel);
    // rel is a space-separated, ASCII case-insensitive HTML token list.
    return rel.toLowerCase().split(/[\t\n\f\r ]+/).some(
      (token) => resourceLinkRelations.has(token),
    );
  }

  // Streaming traversal is bounded without constructing an unrestricted
  // node list. Do not descend into other browsing contexts or shadow roots.
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT);
  for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
    if (++elements > LIMIT) throw new Error("browser inventory limit exceeded");
    const tag = node.localName;
    if (node.namespaceURI === HTML) {
      if (sourceTags.has(tag)) {
        countResource(node.getAttribute("src"), tag === "script");
      }
      if (tag === "video") countResource(node.getAttribute("poster"));
      if (tag === "object") countResource(node.getAttribute("data"));
      if (tag === "link" && resourceLink(node)) {
        countResource(node.getAttribute("href"));
      }
      if (tag === "form") {
        // The declared primary form destination, not submission traffic.
        // Submitter-specific overrides are outside this inventory.
        const action = resolveReference(node.getAttribute("action"), true);
        if (action !== null && action.protocol === "http:") {
          inventory.insecure_form_count++;
        }
      }
      if (tag === "input") {
        const type = node.getAttribute("type");
        if (type !== null) admitMetadata(type);
        switch (type?.toLowerCase()) {
          case "password":
            // Read only the DOM form association, never the input's value.
            if (node.form !== null && node.form !== undefined) passwordForms.add(node.form);
            break;
          case "image":
            countResource(node.getAttribute("src"));
            break;
        }
      }
    } else if (node.namespaceURI === SVG && (
      tag === "image" || tag === "use" || tag === "script"
    )) {
      // Modern href overrides the legacy xlink:href reference.
      countResource(node.getAttribute("href") ?? node.getAttribute("xlink:href"));
    }
  }
  inventory.password_form_count = passwordForms.size;
  return inventory;
}
