// OID browser for the Custom SNMP monitor extension.
//
// Served as a static file from local/share/check_mk/web/htdocs, i.e. without a login check:
// the page contains no data. Walks are fetched with the logged-in user's session from
// Checkmk's own "Download SNMP walk" pages (fetch_agent_output.py / download_agent_output.py),
// using the host's SNMP settings, or read from a local file. The job progress comes from the
// REST API (background_job). Walk data is only ever inserted as text, never as HTML.
"use strict";

const HOST_LIMIT = 200;
// Package version, from this script's URL (oid_browser.js?v=<version>): for loading the MIB
// data of this version, not one cached by the browser.
const PAGE_VERSION =
  typeof document !== "undefined" && document.currentScript
    ? new URL(document.currentScript.src).searchParams.get("v") || ""
    : "";
const SEARCH_LIMIT = 500;
const POLL_INTERVAL_MS = 2000;

// --------------------------------------------------------------------------------------
// Walk parsing and naming (no DOM access, tested with node)
// --------------------------------------------------------------------------------------

// Checkmk writes non-printable values as "XX XX " - with the classic SNMP backend as \"XX XX \".
const CHECKMK_HEX = /^\\?"((?:[0-9A-F]{2} )*)\\?"$/;
const NETSNMP_LINE = /^(\.?[0-9]+(?:\.[0-9]+)+) = (?:([A-Za-z0-9-]+): )?(.*)$/;
const CHECKMK_LINE = /^(\.?[0-9]+(?:\.[0-9]+)+) ?(.*)$/;

function normalizeOid(oid) {
  return "." + oid.replace(/^\./, "");
}

function hexToBytes(hex) {
  return hex.trim().split(/\s+/).filter(Boolean).map((h) => parseInt(h, 16));
}

function classify(value) {
  return /^-?[0-9]+(\.[0-9]+)?$/.test(value) ? "number" : "text";
}

function hexEntry(oid, bytes) {
  const hex = bytes.map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
  const printable = bytes.length > 0 && bytes.every((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127));
  if (printable) {
    // Multi-line or tab-containing text, which Checkmk exports hex encoded.
    return { oid, value: String.fromCharCode(...bytes), kind: "text" };
  }
  return { oid, value: hex, kind: "hex" };
}

function unquote(value) {
  return value.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}

function parseNetsnmpValue(oid, type, raw) {
  const t = (type || "").toUpperCase();
  if (/^No Such (Object|Instance)|^No more variables/.test(raw)) return null;
  if (t === "HEX-STRING") return { ...hexEntry(oid, hexToBytes(raw)), snmpType: t };
  if (t === "TIMETICKS") {
    const ticks = raw.match(/^\((\d+)\)/);
    return { oid, value: ticks ? ticks[1] : raw, kind: "number", snmpType: t };
  }
  let value = raw;
  if (value.startsWith('"') && !(value.length >= 2 && value.endsWith('"'))) {
    // A multi-line string: the closing quote comes on a later line.
    return { oid, value, kind: "text", openQuote: true, snmpType: t };
  }
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    value = unquote(value);
  }
  if (t === "INTEGER") {
    const enumValue = value.match(/\((-?\d+)\)$/); // e.g. "up(1)"
    if (enumValue) value = enumValue[1];
  }
  return t ? { oid, value, kind: classify(value), snmpType: t } : { oid, value, kind: classify(value) };
}

// Parses Checkmk's walk format ("OID value", non-printable values as "XX XX ") and
// net-snmp output ("OID = TYPE: value", as printed by snmpwalk -On).
function parseWalk(text) {
  const entries = [];
  let last = null;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let match = line.match(NETSNMP_LINE);
    if (match) {
      last = parseNetsnmpValue(normalizeOid(match[1]), match[2], match[3]);
      if (last) entries.push(last);
      continue;
    }
    match = line.match(CHECKMK_LINE);
    if (match) {
      const oid = normalizeOid(match[1]);
      const hex = match[2].match(CHECKMK_HEX);
      last = hex ? hexEntry(oid, hexToBytes(hex[1])) : { oid, value: match[2], kind: classify(match[2]) };
      entries.push(last);
      continue;
    }
    if (last && last.openQuote) {
      last.value += "\n" + line; // continuation of a multi-line net-snmp string
      if (line.endsWith('"')) {
        last.value = unquote(last.value);
        delete last.openQuote;
      }
    }
  }
  entries.sort((a, b) => compareOids(a.oid, b.oid));
  return entries;
}

function compareOids(a, b) {
  const pa = a.slice(1).split(".").map(Number);
  const pb = b.slice(1).split(".").map(Number);
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return pa.length - pb.length;
}

// "1.3.6.1.2.1.2.2.1.10.3" -> "ifInOctets.3": the longest known prefix plus the rest.
function resolveName(oid, names) {
  const arcs = oid.replace(/^\./, "").split(".");
  for (let n = arcs.length; n > 0; n--) {
    const label = names[arcs.slice(0, n).join(".")];
    if (label) {
      const rest = arcs.slice(n);
      return rest.length ? `${label}.${rest.join(".")}` : label;
    }
  }
  return "";
}

// MIB description of an OID: the one of the MIB object its name comes from (the object of a
// table cell, not the table), or "" if the MIB has none.
function describeOid(oid, names, descriptions) {
  const arcs = oid.replace(/^\./, "").split(".");
  for (let n = arcs.length; n > 0; n--) {
    const prefix = arcs.slice(0, n).join(".");
    if (names[prefix]) {
      // Instances of scalars named in the MIB (sysUpTimeInstance) have no description of
      // their own: take the one of the scalar.
      if (!descriptions[prefix] && arcs[n - 1] === "0") return descriptions[arcs.slice(0, n - 1).join(".")] || "";
      return descriptions[prefix] || "";
    }
  }
  return "";
}

// First sentence of a description, cut to about a line or two, for the tooltip.
function descriptionSummary(text, max = 160) {
  const paragraph = text.split("\n\n")[0];
  const sentence = paragraph.match(/^.*?[.!?](?=\s+[A-Z]|$)/);
  const first = sentence ? sentence[0] : paragraph;
  if (first.length <= max) return first.length < text.length ? `${first} …` : first;
  return `${first.slice(0, max).replace(/\s+\S*$/, "")} …`;
}

// --------------------------------------------------------------------------------------
// MIB tables (names, value types, descriptions), from tools/gen_mib_tables.py
// --------------------------------------------------------------------------------------
//
// Split into groups by the first 7 arcs of the OID, one gzipped JSON file each in mibs/, listed
// in mibs/index.json. Only the groups of the OIDs in a walk are downloaded (base always).

// Group of an OID (no leading dot) - keep in sync with group_of() in gen_mib_tables.py.
function mibGroup(oid) {
  const arcs = oid.split(".");
  return arcs.length > 7 ? arcs.slice(0, 7).join(".") : "base";
}

// Keep in sync with group_file() in gen_mib_tables.py.
function mibGroupFile(group) {
  return `${group.replaceAll(".", "_")}.dat`;
}

function emptyMibTables() {
  return { index: null, loaded: {}, names: {}, types: {}, descriptions: {} };
}

// A group file: gzipped JSON, unless the server sent it with Content-Encoding: gzip and the
// browser unpacked it already.
async function readMibFile(response) {
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    return JSON.parse(await new Response(stream).text());
  }
  return JSON.parse(new TextDecoder().decode(bytes));
}

// Add the groups of the OIDs to the tables, unless loaded before. fetchFile(path) -> Response,
// path relative to this page.
async function loadMibGroups(tables, oids, fetchFile) {
  if (!tables.index) {
    const response = await fetchFile(`mibs/index.json?v=${PAGE_VERSION}`);
    if (!response.ok) throw new Error(`the MIB data is not installed (HTTP ${response.status})`);
    tables.index = await response.json();
  }
  const available = new Set(tables.index.groups || []);
  const wanted = new Set(["base", ...oids.map((oid) => mibGroup(oid.replace(/^\./, "")))]);
  const missing = [...wanted].filter((group) => available.has(group) && !tables.loaded[group]);
  await Promise.all(
    missing.map(async (group) => {
      const version = encodeURIComponent(tables.index.version || PAGE_VERSION);
      const response = await fetchFile(`mibs/${mibGroupFile(group)}?v=${version}`);
      if (!response.ok) throw new Error(`could not load ${mibGroupFile(group)} (HTTP ${response.status})`);
      const data = await readMibFile(response);
      Object.assign(tables.names, data.names);
      Object.assign(tables.types, data.types);
      Object.assign(tables.descriptions, data.descriptions);
      tables.loaded[group] = true;
    }),
  );
}

// A trie over the OID arcs; leaves carry the walk entry.
function buildTree(entries, names) {
  const root = { arc: "", oid: "", children: new Map(), entry: null, leafCount: 0 };
  for (const entry of entries) {
    entry.name = resolveName(entry.oid, names);
    let node = root;
    node.leafCount++;
    for (const arc of entry.oid.slice(1).split(".")) {
      let child = node.children.get(arc);
      if (!child) {
        const oid = `${node.oid}.${arc}`;
        child = { arc, oid, name: names[oid.slice(1)] || "", children: new Map(), entry: null, leafCount: 0 };
        node.children.set(arc, child);
      }
      child.leafCount++;
      node = child;
    }
    node.entry = entry;
  }
  return root;
}

// SNMP types in net-snmp walk output -> value type of the rule
const SNMP_TYPE_RULE_TYPES = {
  COUNTER32: "counter",
  COUNTER64: "counter",
  GAUGE32: "gauge",
  INTEGER: "gauge",
  UNSIGNED32: "gauge",
  TIMETICKS: "gauge",
  STRING: "text",
  "HEX-STRING": "text",
  OID: "text",
  IPADDRESS: "text",
  "NETWORK ADDRESS": "text",
  BITS: "text",
  OPAQUE: "text",
};

// The value type to use in the rule: from the object's SYNTAX in the MIBs (Checkmk's walks
// contain no SNMP types), else from the type in a net-snmp walk, else from the value itself.
function ruleType(entry, types) {
  const arcs = entry.oid.replace(/^\./, "").split(".");
  for (let n = arcs.length; n > 0; n--) {
    const type = types[arcs.slice(0, n).join(".")];
    if (type) return type;
  }
  if (entry.snmpType && SNMP_TYPE_RULE_TYPES[entry.snmpType]) return SNMP_TYPE_RULE_TYPES[entry.snmpType];
  return entry.kind === "number" ? "gauge" : "text";
}

// "ifHCInOctets.1" -> "ifHCInOctets_1": letters, digits and underscores, not starting with a
// digit (the rule's metric name format); made unique against the names already taken.
function metricNameFor(entry, taken = []) {
  let base = (entry.name || `oid_${entry.oid.slice(1)}`).replace(/[^A-Za-z0-9_]/g, "_");
  if (/^[0-9]/.test(base)) base = `m_${base}`;
  let name = base;
  for (let i = 2; taken.includes(name); i++) name = `${base}_${i}`;
  return name;
}

function matchesQuery(entry, query) {
  const q = query.toLowerCase();
  return (
    entry.oid.includes(q) ||
    entry.name.toLowerCase().includes(q) ||
    entry.value.toLowerCase().includes(q)
  );
}

// --------------------------------------------------------------------------------------
// Talking to Checkmk
// --------------------------------------------------------------------------------------

// "/mysite/check_mk/local/custom_snmp_monitor/oid_browser.html" -> "/mysite/check_mk/"
function checkmkBase(pathname) {
  const marker = "/check_mk/";
  const index = pathname.indexOf(marker);
  return index < 0 ? null : pathname.slice(0, index + marker.length);
}

function stripHtml(html) {
  const doc = new DOMParser().parseFromString(html, "text/html");
  return (doc.body.textContent || "").replace(/\s+/g, " ").trim();
}

class WalkError extends Error {
  constructor(message, link) {
    super(message);
    this.link = link;
  }
}

async function getJson(url) {
  const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (response.status === 401) throw new WalkError("You are not logged in to Checkmk. Log in and try again.");
  let body = null;
  try {
    body = await response.json();
  } catch (e) {
    body = null;
  }
  return { status: response.status, body };
}

async function walkHost(base, hostName, onProgress, isCancelled) {
  const host = encodeURIComponent(hostName);
  const manualUrl = `${base}fetch_agent_output.py?host=${host}&type=walk&_start=1`;

  onProgress("Looking up the host...");
  const hostInfo = await getJson(`${base}api/1.0/objects/host_config/${host}?effective_attributes=true`);
  if (hostInfo.status === 404) throw new WalkError(`Host "${hostName}" does not exist in Setup.`);
  if (hostInfo.status !== 200) {
    throw new WalkError(`Could not look up the host: ${(hostInfo.body && hostInfo.body.title) || hostInfo.status}`);
  }
  const attributes = hostInfo.body.extensions.effective_attributes || {};
  const site = attributes.site;
  const labels = attributes.labels || {};
  if (labels["cmk/relay_monitored"]) {
    throw new WalkError("Checkmk cannot download SNMP walks of hosts monitored via a Checkmk Relay.");
  }
  if (attributes.tag_snmp_ds === "no-snmp") {
    throw new WalkError(`Host "${hostName}" is not monitored via SNMP (see its SNMP setting in Setup).`);
  }

  onProgress("Starting the SNMP walk...");
  const start = await fetch(manualUrl, { credentials: "same-origin" });
  if (!start.ok) throw new WalkError(`Could not start the SNMP walk (HTTP ${start.status}).`, manualUrl);

  const jobUrl = `${base}api/1.0/objects/background_job/${encodeURIComponent(`agent-output-${site}-${hostName}-walk`)}?site_id=${encodeURIComponent(site)}`;
  const startedAt = Date.now();
  for (;;) {
    if (isCancelled()) throw new WalkError("Stopped waiting. The walk may still finish in the background.", manualUrl);
    const job = await getJson(jobUrl);
    if (job.status === 403) {
      throw new WalkError(
        "Your user may not view background jobs, so this page cannot follow the walk. " +
          "Download the walk with Checkmk's own page instead, then open the file here.",
        manualUrl,
      );
    }
    if (job.status === 404) throw new WalkError("The SNMP walk did not start.", manualUrl);
    if (job.status !== 200) throw new WalkError(`Could not read the job status (HTTP ${job.status}).`, manualUrl);

    const ext = job.body.extensions;
    const log = ext.status.log_info || {};
    const progress = (log.JobProgressUpdate || []).slice(-1)[0] || "";
    const seconds = Math.round((Date.now() - startedAt) / 1000);
    if (!ext.active) {
      if (ext.status.state !== "finished") {
        // The job reports the SNMP error as its last progress message ("Failed: ...").
        const details = progress.startsWith("Failed")
          ? stripHtml(progress).replace(/^Failed:\s*/, "")
          : [...(log.JobException || []), ...(log.JobResult || [])].map(stripHtml).filter(Boolean).join(" ");
        throw new WalkError(`The SNMP walk failed: ${details || ext.status.state}`, manualUrl);
      }
      break;
    }
    onProgress(`Walking ${hostName}... ${seconds} s${progress ? ` - ${stripHtml(progress)}` : ""}\nLarge devices can take several minutes.`);
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }

  onProgress("Downloading the walk...");
  const download = await fetch(`${base}download_agent_output.py?host=${host}&type=walk`, { credentials: "same-origin" });
  const type = download.headers.get("Content-Type") || "";
  const text = await download.text();
  if (!download.ok || !type.startsWith("text/plain")) {
    throw new WalkError(`Could not download the walk: ${stripHtml(text).slice(0, 300)}`, manualUrl);
  }
  return text;
}

// --------------------------------------------------------------------------------------
// Metric bridge: the OID browser of one metric in the "Custom SNMP monitor" rule form
// --------------------------------------------------------------------------------------
//
// With ?picker=1 the page is the "Select from the OID browser" choice of a metric's OID
// (lib/oid_browser_embed.py): it sits in a frame right after the read-only input that holds the
// selected OID. The frame has the same origin as the rule form, so "Select" can write the OID
// into that input and set the metric's value type and name. This relies on how Checkmk 2.5's
// Vue form renders the rule (form-dictionary groups labelled with the element titles,
// CmkDropdown) - internal markup that may change with Checkmk updates. Every step checks what
// it finds and reports a clear error instead of guessing.

// Element titles of the rule (rulesets/custom_snmp_monitor.py) - keep in sync.
const FORM_TITLES = {
  metric: "SNMP metric",
  metrics: "Metrics",
  metricName: "Metric name",
  valueType: "Value type",
};
// Order of the value type choices in the rule.
const VALUE_TYPE_INDEX = { gauge: 0, counter: 1, text: 2 };
// CSS class of the input holding the selected OID (VALUE_INPUT_CLASS in oid_browser_embed.py).
const VALUE_INPUT_CLASS = "csm-oid-picker__value";
const METRIC_SELECTOR = `table.form-dictionary[aria-label="${FORM_TITLES.metric}"]`;

const nextFrame = (win) => new Promise((resolve) => win.requestAnimationFrame(() => resolve()));

// The element of a metric with the given title - not one of a nested dictionary.
function metricField(metric, title) {
  return [...metric.querySelectorAll(".form-dictionary__group_elem")].find(
    (el) => el.getAttribute("aria-label") === title && el.closest("table.form-dictionary") === metric,
  );
}

function metricInput(metric, title) {
  const field = metricField(metric, title);
  return field ? field.querySelector("input") : null;
}

// Set an input like a user would, so that the form (Vue v-model, the legacy wrapper's
// input listener) picks it up.
function setInput(input, value) {
  const win = input.ownerDocument.defaultView;
  Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value").set.call(input, value);
  input.dispatchEvent(new win.Event("input", { bubbles: true }));
  input.dispatchEvent(new win.Event("change", { bubbles: true }));
}

async function selectValueType(metric, type) {
  const win = metric.ownerDocument.defaultView;
  const field = metricField(metric, FORM_TITLES.valueType);
  const button = field && field.querySelector(".cmk-dropdown button");
  if (!button) throw new Error(`the "${FORM_TITLES.valueType}" choice was not found`);
  if (button.getAttribute("aria-expanded") !== "true") button.click();
  await nextFrame(win);
  await nextFrame(win);
  const option = field.querySelectorAll('ul[role="listbox"] li.selectable')[VALUE_TYPE_INDEX[type]];
  if (!option) throw new Error(`the "${FORM_TITLES.valueType}" options were not found`);
  option.click();
}

class MetricBridge {
  static connect() {
    try {
      const frame = window.frameElement;
      const input = frame && frame.parentElement.querySelector(`input.${VALUE_INPUT_CLASS}`);
      return input ? new MetricBridge(frame, input) : null;
    } catch (e) {
      return null; // not same origin
    }
  }

  constructor(frame, input) {
    this.frame = frame;
    this.input = input;
  }

  get selectedOid() {
    return this.input.value.trim();
  }

  // Store the OID in the metric; set its value type and, if still empty, its name.
  // Returns what was done; the OID is set even if the rest fails.
  async select(entry, type) {
    setInput(this.input, entry.oid);
    const result = { name: null, type: null, problem: null };
    const metric = this.frame.closest(METRIC_SELECTOR);
    if (!metric) {
      result.problem = "the metric around the OID browser was not found";
      return result;
    }
    try {
      const nameInput = metricInput(metric, FORM_TITLES.metricName);
      if (nameInput && !nameInput.value.trim()) {
        const list = metric.closest(`[role="group"][aria-label="${FORM_TITLES.metrics}"]`);
        const taken = list
          ? [...list.querySelectorAll(METRIC_SELECTOR)]
              .filter((m) => m !== metric)
              .map((m) => (metricInput(m, FORM_TITLES.metricName) || { value: "" }).value.trim())
          : [];
        result.name = metricNameFor(entry, taken);
        setInput(nameInput, result.name);
      }
      await selectValueType(metric, type);
      result.type = type;
    } catch (error) {
      result.problem = error.message;
    }
    return result;
  }
}

// Walks, the host list and the MIB tables loaded so far, shared by all OID browsers of the rule page (each metric has one),
// so that adding several metrics needs only one walk. Lives in the rule page's window.
function sharedState() {
  const fresh = { walks: {}, hosts: null, lastHost: "", mibs: null };
  try {
    if (window.parent !== window) {
      window.parent.__customSnmpMonitorOidBrowser ||= fresh;
      return window.parent.__customSnmpMonitorOidBrowser;
    }
  } catch (e) {
    // not same origin
  }
  return fresh;
}

// All hosts from Setup, for the host picker: [{name, alias, site, snmp, relay}]
async function fetchHosts(base) {
  // No "fields" filter: Checkmk applies it to the collection, not to each host, and it
  // overrides effective_attributes=true, so no filter keeps the hosts' effective attributes.
  const response = await getJson(
    `${base}api/1.0/domain-types/host_config/collections/all?effective_attributes=true&include_links=false`,
  );
  if (response.status !== 200 || !response.body || !Array.isArray(response.body.value)) {
    throw new WalkError(`Could not list the hosts (HTTP ${response.status}).`);
  }
  return response.body.value
    .map((host) => {
      const attrs = (host.extensions || {}).effective_attributes || {};
      return {
        name: host.id,
        alias: attrs.alias || "",
        site: attrs.site || "",
        snmp: Boolean(attrs.tag_snmp_ds) && attrs.tag_snmp_ds !== "no-snmp",
        relay: Boolean((attrs.labels || {})["cmk/relay_monitored"]),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

// Hosts of the picker matching what is typed (name or alias, any case); SNMP hosts first.
function filterHosts(hosts, query) {
  const needle = query.trim().toLowerCase();
  const hits = needle
    ? hosts.filter((host) => host.name.toLowerCase().includes(needle) || host.alias.toLowerCase().includes(needle))
    : hosts.slice();
  const rank = (host) => (host.snmp && !host.relay ? 0 : 1);
  return hits.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

// --------------------------------------------------------------------------------------
// User interface
// --------------------------------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child); // strings become text nodes
  }
  return node;
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch (e) {
      // Refused (e.g. permissions): fall back below.
    }
  }
  // Plain http sites have no Clipboard API.
  const area = el("textarea", { style: "position:fixed;opacity:0" });
  area.value = text;
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) throw new Error("copy refused");
}

function copyButton(oid) {
  const button = el("button", { type: "button", class: "secondary", title: `Copy ${oid}` }, "Copy OID");
  button.addEventListener("click", async (event) => {
    event.stopPropagation();
    try {
      await copyText(oid);
      button.textContent = "Copied";
    } catch (e) {
      button.textContent = "Copy failed";
    }
    setTimeout(() => (button.textContent = "Copy OID"), 1500);
  });
  return button;
}

const ui = { types: {}, names: {}, descriptions: {}, onSelect: null, showDescription: null };

// "i" button after a name: the start of the MIB description on hover, all of it on click.
function infoButton(oid, name) {
  const text = describeOid(oid, ui.names, ui.descriptions);
  if (!text) return null;
  const button = el(
    "button",
    { type: "button", class: "info", title: descriptionSummary(text), "aria-label": `Description of ${name || oid}` },
    "i",
  );
  button.addEventListener("click", (event) => {
    event.stopPropagation(); // don't open or close the tree node
    ui.showDescription(name || oid, oid, text);
  });
  button.addEventListener("keydown", (event) => event.stopPropagation());
  return button;
}

function selectButton(entry, type) {
  const button = el("button", { type: "button", title: `Use ${entry.oid} for this metric` }, "Select");
  button.addEventListener("click", (event) => {
    event.stopPropagation();
    ui.onSelect(entry, type);
  });
  return button;
}

function leafRow(entry) {
  const type = ruleType(entry, ui.types);
  return el(
    "div",
    { class: "row" },
    el(
      "div",
      { class: "main" },
      entry.name ? el("span", { class: "name" }, entry.name, " ") : null,
      infoButton(entry.oid, entry.name),
      el("span", { class: "oid" }, entry.oid),
      el("span", { class: `badge ${type}`, title: "Value type to use in the rule" }, type),
      entry.kind === "hex" ? el("span", { class: "badge hex" }, "hex") : null,
      el("span", { class: "value" }, entry.value === "" ? "(empty)" : entry.value),
    ),
    el("div", { class: "actions" }, ui.onSelect ? selectButton(entry, type) : null, copyButton(entry.oid)),
  );
}

// Collapse chains of single-child nodes (".1.3.6.1") into one row.
function collapse(node) {
  let current = node;
  while (!current.entry && current.children.size === 1) {
    current = current.children.values().next().value;
  }
  return current;
}

function nodeRow(start) {
  const node = collapse(start);
  if (node.entry && node.children.size === 0) return leafRow(node.entry);

  const children = el("div", { class: "children", hidden: "" });
  const twisty = el("span", { class: "twisty" }, "▸");
  const header = el(
    "div",
    { class: "row node", role: "button", tabindex: "0", "aria-expanded": "false" },
    el(
      "div",
      { class: "main" },
      twisty,
      node.name ? el("span", { class: "name" }, node.name, " ") : null,
      node.name ? infoButton(node.oid, node.name) : null,
      el("span", { class: "oid" }, node.oid),
      el("span", { class: "count" }, ` (${node.leafCount})`),
    ),
    el("span"),
  );
  let rendered = false;
  const toggle = () => {
    if (!rendered) {
      if (node.entry) children.append(leafRow(node.entry));
      for (const child of node.children.values()) children.append(nodeRow(child));
      rendered = true;
    }
    const open = children.hidden;
    children.hidden = !open;
    twisty.textContent = open ? "▾" : "▸";
    header.setAttribute("aria-expanded", String(open));
  };
  header.addEventListener("click", toggle);
  header.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggle();
    }
  });
  return el("div", {}, header, children);
}

// When embedded in the rule form, follow the Checkmk GUI theme of the surrounding page
// (<body data-theme="modern-dark">) instead of the OS setting. Same origin, so readable.
function setupEmbedding() {
  if (new URLSearchParams(location.search).get("embedded") !== "1") return false;
  document.documentElement.classList.add("embedded");
  try {
    const theme = window.parent.document.body.dataset.theme || "";
    document.documentElement.dataset.theme = theme.includes("dark") ? "dark" : "light";
  } catch (e) {
    // Not embedded in a Checkmk page after all: keep the OS setting.
  }
  return true;
}

function setupUi() {
  const embedded = setupEmbedding();
  const dialog = document.getElementById("description-dialog");
  ui.showDescription = (title, oid, text) => {
    document.getElementById("description-title").textContent = title;
    document.getElementById("description-oid").textContent = oid;
    document.getElementById("description-text").textContent = text;
    dialog.showModal();
  };
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close(); // click on the backdrop
  });
  const params = new URLSearchParams(location.search);
  const bridge = embedded && params.get("picker") === "1" ? MetricBridge.connect() : null;
  const shared = sharedState();
  shared.mibs ||= emptyMibTables();
  const mibs = shared.mibs;
  ui.names = mibs.names;
  ui.types = mibs.types;
  ui.descriptions = mibs.descriptions;
  const mibSource = document.getElementById("mib-source");
  const showMibSource = () => {
    const index = mibs.index;
    if (!index) return;
    const counts = index.counts || {};
    mibSource.textContent =
      `MIB data: ${index.source} ${index.release} (${index.date}), ${(counts.names || 0).toLocaleString()} OIDs, ` +
      `${(counts.descriptions || 0).toLocaleString()} descriptions`;
  };
  const hostList = document.getElementById("host-list");
  const base = checkmkBase(location.pathname);
  const status = document.getElementById("status");
  const hostInput = document.getElementById("host");
  const hostToggle = document.getElementById("host-toggle");
  const walkButton = document.getElementById("walk-button");
  const cancelButton = document.getElementById("cancel-button");
  const browser = document.getElementById("browser");
  const search = document.getElementById("search");
  const summary = document.getElementById("summary");
  const rows = document.getElementById("rows");
  let entries = [];
  let tree = null;
  let cancelled = false;

  const setStatus = (message, { error = false, link = null, action = null } = {}) => {
    status.className = error ? "error" : "";
    status.replaceChildren(message);
    if (link) {
      status.append(" ", el("a", { href: link, target: "_blank", rel: "noopener" }, "Open Checkmk's Download SNMP walk page"));
    }
    if (action) {
      status.append(" ", el("button", { type: "button", class: "secondary", onclick: action.run }, action.label));
    }
  };

  const render = () => {
    const query = search.value.trim();
    rows.replaceChildren();
    if (!query) {
      summary.textContent = `${entries.length} OIDs`;
      for (const child of tree.children.values()) rows.append(nodeRow(child));
      rows.querySelector(".node")?.click(); // open the first level
      return;
    }
    const hits = entries.filter((entry) => matchesQuery(entry, query));
    summary.textContent = hits.length > SEARCH_LIMIT
      ? `${hits.length} matches, showing the first ${SEARCH_LIMIT}`
      : `${hits.length} ${hits.length === 1 ? "match" : "matches"}`;
    for (const entry of hits.slice(0, SEARCH_LIMIT)) rows.append(leafRow(entry));
  };

  const load = async (text, source, { focus = true, statusOptions = {} } = {}) => {
    entries = parseWalk(text);
    if (!entries.length) {
      setStatus(`${source} contains no SNMP data.`, { error: true });
      browser.hidden = true;
      return;
    }
    setStatus(`Loading the MIB data for ${entries.length} OIDs...`);
    let mibProblem = "";
    try {
      await loadMibGroups(mibs, entries.map((entry) => entry.oid), (path) => fetch(path, { credentials: "same-origin" }));
    } catch (error) {
      mibProblem = ` Names, value types and descriptions from MIBs may be missing: ${error.message}.`;
    }
    showMibSource();
    tree = buildTree(entries, mibs.names);
    setStatus(`Loaded ${entries.length} OIDs from ${source}.${mibProblem}`, { ...statusOptions, error: Boolean(mibProblem) });
    browser.hidden = false;
    // Show the OID selected before, if any.
    search.value = bridge && bridge.selectedOid ? bridge.selectedOid : "";
    render();
    if (focus) search.focus();
  };

  if (bridge) {
    ui.onSelect = async (entry, type) => {
      const { name, type: typeSet, problem } = await bridge.select(entry, type);
      const done = [`Selected ${entry.name ? `${entry.name} (${entry.oid})` : entry.oid}`];
      if (typeSet) done.push(`value type ${typeSet}`);
      if (name) done.push(`metric name ${name}`);
      setStatus(
        problem ? `${done.join(", ")}. Could not set the rest: ${problem}. Set it in the form.` : `${done.join(", ")}.`,
        { error: Boolean(problem) },
      );
    };
  }

  // Host picker: a combo box of the site's hosts that also takes any typed name. Hosts that
  // cannot be walked (no SNMP, via a Checkmk Relay) are listed last, marked; walking one says why.
  const openHostList = () => {
    const hosts = filterHosts(shared.hosts || [], hostInput.value);
    const shown = hosts.slice(0, HOST_LIMIT);
    hostList.replaceChildren(
      ...shown.map((host, index) =>
        el(
          "li",
          { id: `host-option-${index}`, role: "option", "aria-selected": "false", "data-host": host.name },
          el("span", { class: "host-name" }, host.name),
          host.relay ? el("span", { class: "badge" }, "via Relay") : !host.snmp ? el("span", { class: "badge" }, "no SNMP") : null,
          host.alias && host.alias !== host.name ? el("span", { class: "host-detail" }, host.alias) : null,
        ),
      ),
    );
    if (hosts.length > shown.length) {
      hostList.append(el("li", { class: "more", role: "presentation" }, `${hosts.length - shown.length} more - type to narrow down`));
    }
    activeHost = -1;
    hostInput.removeAttribute("aria-activedescendant");
    const open = shown.length > 0;
    hostList.hidden = !open;
    hostInput.setAttribute("aria-expanded", String(open));
  };
  const closeHostList = () => {
    hostList.hidden = true;
    hostInput.setAttribute("aria-expanded", "false");
    hostInput.removeAttribute("aria-activedescendant");
    activeHost = -1;
  };
  const hostOptions = () => [...hostList.querySelectorAll("[role=option]")];
  const highlightHost = (index) => {
    const options = hostOptions();
    if (!options.length) return;
    activeHost = (index + options.length) % options.length;
    options.forEach((option, i) => option.setAttribute("aria-selected", String(i === activeHost)));
    options[activeHost].scrollIntoView({ block: "nearest" });
    hostInput.setAttribute("aria-activedescendant", options[activeHost].id);
  };
  const pickHost = (name) => {
    hostInput.value = name;
    closeHostList();
    hostInput.focus();
  };
  let activeHost = -1;
  hostInput.addEventListener("input", openHostList);
  hostInput.addEventListener("focus", () => shared.hosts && !hostInput.value && openHostList());
  hostInput.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (hostList.hidden) openHostList();
      highlightHost(activeHost + (event.key === "ArrowDown" ? 1 : -1));
    } else if (event.key === "Enter" && !hostList.hidden && activeHost >= 0) {
      event.preventDefault(); // pick, don't walk yet
      pickHost(hostOptions()[activeHost].dataset.host);
    } else if (event.key === "Escape" && !hostList.hidden) {
      event.preventDefault();
      closeHostList();
    }
  });
  hostList.addEventListener("mousedown", (event) => event.preventDefault()); // keep the focus
  hostList.addEventListener("click", (event) => {
    const option = event.target.closest("[role=option]");
    if (option) pickHost(option.dataset.host);
  });
  hostToggle.addEventListener("click", () => {
    if (hostList.hidden) {
      openHostList();
      if (hostList.hidden) setStatus(shared.hosts ? "No host matches. You can still walk the typed name." : "The host list is not available. Type the host name.");
    } else {
      closeHostList();
    }
    hostInput.focus();
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest(".combo")) closeHostList();
  });
  const hostsLoaded = () => {
    hostInput.placeholder = shared.hosts ? `${shared.hosts.length} hosts - type or pick` : "Host name";
  };
  if (base && !shared.hosts) {
    fetchHosts(base)
      .then((hosts) => {
        shared.hosts = hosts;
        hostsLoaded();
      })
      .catch((error) => {
        hostsLoaded();
        setStatus(`${error.message} Type the host name instead.`, { error: true });
      });
  } else {
    hostsLoaded();
  }

  const loadWalk = async (hostName, { force = false, focus = true } = {}) => {
    const cached = shared.walks[hostName];
    if (cached && !force) {
      const time = new Date(cached.time).toLocaleTimeString();
      await load(cached.text, `the walk of ${hostName} from ${time}`, {
        focus,
        statusOptions: { action: { label: "Walk again", run: () => loadWalk(hostName, { force: true }) } },
      });
      return;
    }
    cancelled = false;
    walkButton.disabled = true;
    cancelButton.hidden = false;
    try {
      const text = await walkHost(base, hostName, (message) => setStatus(message), () => cancelled);
      shared.walks[hostName] = { text, time: Date.now() };
      await load(text, `the walk of ${hostName}`, { focus });
    } catch (error) {
      setStatus(error.message, { error: true, link: error.link || null });
    } finally {
      walkButton.disabled = false;
      cancelButton.hidden = true;
    }
  };

  let timer = null;
  search.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(render, 200);
  });

  document.getElementById("file").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (file) await load(await file.text(), file.name);
    event.target.value = "";
  });

  document.getElementById("walk-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const hostName = hostInput.value.trim();
    if (!hostName) return;
    if (!base) {
      setStatus("Walking a host only works when this page is opened from a Checkmk site.", { error: true });
      return;
    }
    closeHostList();
    shared.lastHost = hostName;
    await loadWalk(hostName);
  });
  cancelButton.addEventListener("click", () => (cancelled = true));

  // Start where the user left off: the host of the last walk on this rule page.
  hostInput.value = params.get("host") || shared.lastHost || "";
  if (embedded && shared.lastHost && shared.walks[shared.lastHost]) {
    loadWalk(shared.lastHost, { focus: false });
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", setupUi);
}
if (typeof module !== "undefined") {
  module.exports = {
    parseWalk,
    resolveName,
    buildTree,
    matchesQuery,
    checkmkBase,
    compareOids,
    ruleType,
    metricNameFor,
    MetricBridge,
    filterHosts,
    describeOid,
    descriptionSummary,
    mibGroup,
    mibGroupFile,
    emptyMibTables,
    loadMibGroups,
  };
}
