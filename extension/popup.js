import { collectInventory } from "./collector.js";

const countFields = [
  "mixed_content_count",
  "third_party_script_count",
  "insecure_form_count",
  "password_form_count",
];
const fields = [
  "secure_context",
  ...countFields,
  "uses_third_party_cookies",
];
const maxCount = 1_000_000;

/**
 * Whitelist six scalar fields before updating the UI or retaining a result.
 * Reject any additional fields rather than accidentally exporting them.
 * Cookie use is intentionally unknown; this collector cannot observe it.
 */
export function validateInventory(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== fields.length) {
    return null;
  }
  const copy = {};
  for (const field of fields) {
    // A Chrome injection result is serialized data, never accessors. Keep
    // this check explicit so a non-data property cannot become an export.
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, "value")) {
      return null;
    }
    const datum = descriptor.value;
    if (field === "secure_context") {
      if (typeof datum !== "boolean") {
        return null;
      }
    } else if (field === "uses_third_party_cookies") {
      if (datum !== null) {
        return null;
      }
    } else if (!Number.isInteger(datum) || datum < 0 || datum > maxCount) {
      return null;
    }
    copy[field] = datum;
  }
  return Object.freeze(copy);
}

const analyzeButton = document.getElementById("analyze");
const exportButton = document.getElementById("export");
const status = document.getElementById("status");
const displays = {
  secure_context: document.getElementById("secure-context"),
  mixed_content_count: document.getElementById("mixed-content"),
  third_party_script_count: document.getElementById("third-party-scripts"),
  insecure_form_count: document.getElementById("insecure-forms"),
  password_form_count: document.getElementById("password-forms"),
  uses_third_party_cookies: document.getElementById("cookie-observation"),
};
const numberFormat = new Intl.NumberFormat("en-US");
let inventory = null;
let analyzing = false;

function setStatus(message, state) {
  status.textContent = message;
  status.dataset.state = state;
}

function clearInventory() {
  inventory = null;
  exportButton.disabled = true;
  displays.secure_context.textContent = "—";
  for (const field of countFields) {
    displays[field].textContent = "—";
  }
  displays.uses_third_party_cookies.textContent = "Unknown";
}

function showInventory(result) {
  inventory = result;
  displays.secure_context.textContent = result.secure_context ? "Yes" : "No";
  for (const field of countFields) {
    displays[field].textContent = numberFormat.format(result[field]);
  }
  displays.uses_third_party_cookies.textContent = "Unknown";
  exportButton.disabled = false;
}

// Merely opening the popup cannot inspect a tab. No tab listeners or
// automatic collection, and the original tab URL is never displayed or saved.
analyzeButton.addEventListener("click", async (event) => {
  if (!event.isTrusted || analyzing) {
    return;
  }
  analyzing = true;
  analyzeButton.disabled = true;
  clearInventory();
  setStatus("Collecting the active tab’s aggregate references…", "working");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !Number.isInteger(tab.id) || tab.id < 0) {
      setStatus("No active tab is available.", "error");
      return;
    }
    // With activeTab permission the browser may disclose a URL; if present,
    // use only its scheme to avoid attempting restricted or local-file pages.
    if (tab.url !== undefined && (typeof tab.url !== "string" || !/^https?:\/\//i.test(tab.url))) {
      setStatus("Choose an HTTP or HTTPS webpage.", "error");
      return;
    }
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: collectInventory,
    });
    // Default scripting target is the main frame; reject ambiguous returns.
    const result = Array.isArray(results) && results.length === 1 && results[0]?.frameId === 0
      ? validateInventory(results[0].result)
      : null;
    if (result === null) {
      setStatus("No complete inventory was returned. Nothing can be exported.", "error");
      return;
    }
    showInventory(result);
    setStatus("Inventory ready. Export whenever you choose.", "ready");
  } catch {
    // Browser errors may contain sensitive URLs or page information.
    // Never log, reflect or persist any exception text.
    clearInventory();
    setStatus("Unable to collect this page. It may be restricted or unavailable.", "error");
  } finally {
    analyzing = false;
    analyzeButton.disabled = false;
  }
});

exportButton.addEventListener("click", (event) => {
  if (!event.isTrusted || analyzing || inventory === null) {
    return;
  }
  let objectUrl;
  let anchor;
  try {
    const file = new Blob([JSON.stringify(inventory, null, 2) + "\n"], {
      type: "application/json",
    });
    objectUrl = URL.createObjectURL(file);
    anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = "auditglass-inventory.json";
    anchor.hidden = true;
    document.body.append(anchor);
    anchor.click();
    // Give the browser time to consume the local URL; closing the popup
    // also releases the document's object URLs. No download API/permission.
    const completedUrl = objectUrl;
    setTimeout(() => URL.revokeObjectURL(completedUrl), 10_000);
    objectUrl = undefined;
    setStatus("Local download requested. No data was uploaded.", "ready");
  } catch {
    setStatus("Unable to start the local download.", "error");
  } finally {
    anchor?.remove();
    if (objectUrl !== undefined) {
      URL.revokeObjectURL(objectUrl);
    }
  }
});
