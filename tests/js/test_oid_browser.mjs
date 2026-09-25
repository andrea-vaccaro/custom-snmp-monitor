// Run with: node --test "tests/js/*.mjs"
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const browser = require("../../web/htdocs/custom_snmp_monitor/oid_browser.js");

// Excerpts of the MIB tables (tools/gen_mib_tables.py)
const NAMES = {
  "1.3": "org",
  "1.3.6": "dod",
  "1.3.6.1": "internet",
  "1.3.6.1.2": "mgmt",
  "1.3.6.1.2.1": "mib-2",
  "1.3.6.1.2.1.1": "system",
  "1.3.6.1.2.1.1.1": "sysDescr",
  "1.3.6.1.2.1.1.3": "sysUpTime",
  "1.3.6.1.2.1.2.2.1.10": "ifInOctets",
  "1.3.6.1.4": "private",
  "1.3.6.1.4.1": "enterprises",
  "1.3.6.1.4.1.12356": "fortinet",
};
const TYPES = {
  "1.3.6.1.2.1.1.1": "text",
  "1.3.6.1.2.1.1.3": "gauge",
  "1.3.6.1.2.1.2.2.1.5": "gauge",
  "1.3.6.1.2.1.2.2.1.10": "counter",
  "1.3.6.1.2.1.31.1.1.1.6": "counter",
};

// Synthetic walk in Checkmk's export format, covering both hex styles.
const CHECKMK_WALK = [
  ".1.3.6.1.2.1.1.1.0 Example switch firmware 1.2",
  ".1.3.6.1.2.1.1.3.0 1578867301",
  ".1.3.6.1.2.1.2.2.1.10.1 612190594",
  '.1.3.6.1.2.1.2.2.1.6.1 "00 1A 2B 3C 4D 5E "',
  '.1.3.6.1.4.1.12356.101.4.1.3.0 \\"00 00 00 00 \\"',
  '.1.3.6.1.2.1.1.4.0 "4C 69 6E 65 20 31 0A 4C 69 6E 65 20 32 "',
  ".1.3.6.1.2.1.1.5.0 ",
  ".1.3.6.1.2.1.1.10.0 -5",
].join("\n");

test("parses Checkmk walk files", () => {
  const entries = browser.parseWalk(CHECKMK_WALK);
  const byOid = Object.fromEntries(entries.map((e) => [e.oid, e]));
  assert.deepEqual(byOid[".1.3.6.1.2.1.1.1.0"], {
    oid: ".1.3.6.1.2.1.1.1.0",
    value: "Example switch firmware 1.2",
    kind: "text",
  });
  assert.equal(byOid[".1.3.6.1.2.1.1.3.0"].kind, "number");
  assert.equal(byOid[".1.3.6.1.2.1.1.10.0"].kind, "number");
  assert.deepEqual(byOid[".1.3.6.1.2.1.2.2.1.6.1"], {
    oid: ".1.3.6.1.2.1.2.2.1.6.1",
    value: "00 1A 2B 3C 4D 5E",
    kind: "hex",
  });
  assert.equal(byOid[".1.3.6.1.4.1.12356.101.4.1.3.0"].value, "00 00 00 00");
  // Multi-line text is exported hex encoded; it is shown as text again.
  assert.deepEqual(byOid[".1.3.6.1.2.1.1.4.0"], {
    oid: ".1.3.6.1.2.1.1.4.0",
    value: "Line 1\nLine 2",
    kind: "text",
  });
  assert.equal(byOid[".1.3.6.1.2.1.1.5.0"].value, "");
});

test("sorts entries numerically, not as strings", () => {
  const entries = browser.parseWalk(".1.3.6.1.2.1.10.0 1\n.1.3.6.1.2.1.9.0 1\n.1.3.6.1.2.1.1.0 1");
  assert.deepEqual(entries.map((e) => e.oid), [".1.3.6.1.2.1.1.0", ".1.3.6.1.2.1.9.0", ".1.3.6.1.2.1.10.0"]);
});

test("parses net-snmp snmpwalk -On output", () => {
  const walk = [
    '.1.3.6.1.2.1.1.1.0 = STRING: "Linux host 6.8"',
    '.1.3.6.1.2.1.1.9.1.3.1 = STRING: "multi',
    'line"',
    ".1.3.6.1.2.1.1.3.0 = Timeticks: (12345) 0:02:03.45",
    ".1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)",
    ".1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 1A 2B ",
    ".1.3.6.1.2.1.2.2.1.10.1 = Counter32: 42",
    ".1.3.6.1.2.1.99.0 = No Such Object available on this agent at this OID",
  ].join("\n");
  const byOid = Object.fromEntries(browser.parseWalk(walk).map((e) => [e.oid, e]));
  assert.equal(byOid[".1.3.6.1.2.1.1.1.0"].value, "Linux host 6.8");
  assert.equal(byOid[".1.3.6.1.2.1.1.9.1.3.1"].value, "multi\nline");
  assert.equal(byOid[".1.3.6.1.2.1.1.3.0"].value, "12345");
  assert.equal(byOid[".1.3.6.1.2.1.2.2.1.8.1"].value, "1");
  assert.equal(byOid[".1.3.6.1.2.1.2.2.1.6.1"].kind, "hex");
  assert.equal(byOid[".1.3.6.1.2.1.2.2.1.10.1"].kind, "number");
  assert.equal(byOid[".1.3.6.1.2.1.99.0"], undefined);
});

test("resolves names from the longest known prefix", () => {
  assert.equal(browser.resolveName(".1.3.6.1.2.1.1.1.0", NAMES), "sysDescr.0");
  assert.equal(browser.resolveName(".1.3.6.1.2.1.2.2.1.10.3", NAMES), "ifInOctets.3");
  assert.equal(browser.resolveName(".1.3.6.1.4.1.12356.101.4.1.3.0", NAMES), "fortinet.101.4.1.3.0");
  assert.equal(browser.resolveName(".7.1", NAMES), "");
});

test("builds a tree with leaf counts", () => {
  const entries = browser.parseWalk(CHECKMK_WALK);
  const tree = browser.buildTree(entries, NAMES);
  assert.equal(tree.leafCount, entries.length);
  const internet = tree.children.get("1").children.get("3").children.get("6").children.get("1");
  assert.equal(internet.name, "internet");
  assert.equal(internet.children.get("4").children.get("1").children.get("12356").name, "fortinet");
  const sysDescr = internet.children.get("2").children.get("1").children.get("1").children.get("1");
  assert.equal(sysDescr.children.get("0").entry.name, "sysDescr.0");
});

test("search matches OID, name and value", () => {
  const entries = browser.parseWalk(CHECKMK_WALK);
  browser.buildTree(entries, NAMES); // assigns names
  const find = (q) => entries.filter((e) => browser.matchesQuery(e, q)).map((e) => e.oid);
  assert.deepEqual(find("ifinoctets"), [".1.3.6.1.2.1.2.2.1.10.1"]);
  assert.deepEqual(find("1.3.6.1.2.1.1.3.0"), [".1.3.6.1.2.1.1.3.0"]);
  assert.deepEqual(find("FIRMWARE"), [".1.3.6.1.2.1.1.1.0"]);
});

test("finds the Checkmk base URL of the site", () => {
  assert.equal(
    browser.checkmkBase("/v250/check_mk/local/custom_snmp_monitor/oid_browser.html"),
    "/v250/check_mk/",
  );
  assert.equal(browser.checkmkBase("/some/file.html"), null);
});

test("value type comes from the MIB syntax, then the walk type, then the value", () => {
  const type = (line) => browser.ruleType(browser.parseWalk(line)[0], TYPES);
  // Checkmk walks carry no SNMP types: the MIBs decide
  assert.equal(type(".1.3.6.1.2.1.2.2.1.10.3 612190594"), "counter"); // ifInOctets (Counter32)
  assert.equal(type(".1.3.6.1.2.1.31.1.1.1.6.1 4907179048"), "counter"); // ifHCInOctets (Counter64)
  assert.equal(type(".1.3.6.1.2.1.2.2.1.5.1 1000000000"), "gauge"); // ifSpeed (Gauge32)
  assert.equal(type(".1.3.6.1.2.1.1.3.0 1578867301"), "gauge"); // sysUpTime (TimeTicks)
  assert.equal(type(".1.3.6.1.2.1.1.1.0 Linux"), "text"); // sysDescr
  // unknown vendor OIDs: net-snmp walk type, else the value
  assert.equal(type(".1.3.6.1.4.1.99999.1.0 = Counter64: 5"), "counter");
  assert.equal(type(".1.3.6.1.4.1.99999.2.0 = Gauge32: 5"), "gauge");
  assert.equal(type(".1.3.6.1.4.1.99999.3.0 42"), "gauge");
  assert.equal(type(".1.3.6.1.4.1.99999.4.0 up"), "text");
});

test("metric names follow the rule's format and stay unique", () => {
  const entry = { oid: ".1.3.6.1.2.1.31.1.1.1.6.1", name: "ifHCInOctets.1" };
  assert.equal(browser.metricNameFor(entry), "ifHCInOctets_1");
  assert.equal(browser.metricNameFor(entry, ["ifHCInOctets_1"]), "ifHCInOctets_1_2");
  assert.equal(browser.metricNameFor({ oid: ".1.3.6.1.4.1.99999.1.0", name: "" }), "oid_1_3_6_1_4_1_99999_1_0");
  assert.equal(browser.metricNameFor({ oid: ".1.3", name: "3com.1" }), "m_3com_1");
});

test("filters the host picker by name or alias, walkable hosts first", () => {
  const hosts = [
    { name: "core-sw", alias: "Core switch", site: "a", snmp: true, relay: false },
    { name: "app01", alias: "", site: "a", snmp: false, relay: false },
    { name: "edge-sw", alias: "Edge", site: "a", snmp: true, relay: true },
    { name: "access-sw", alias: "", site: "a", snmp: true, relay: false },
  ];
  const names = (list) => list.map((host) => host.name);
  assert.deepEqual(names(browser.filterHosts(hosts, "")), ["access-sw", "core-sw", "app01", "edge-sw"]);
  assert.deepEqual(names(browser.filterHosts(hosts, " SW ")), ["access-sw", "core-sw", "edge-sw"]);
  assert.deepEqual(names(browser.filterHosts(hosts, "switch")), ["core-sw"]);
  assert.deepEqual(names(browser.filterHosts(hosts, "nope")), []);
  assert.equal(hosts[0].name, "core-sw", "the input list is not reordered");
});

test("describes an OID with the MIB description of its object", () => {
  const names = { "1.3.6.1.2.1.2.2": "ifTable", "1.3.6.1.2.1.2.2.1.10": "ifInOctets", "1.3.6.1.2.1.2.2.1.99": "noDoc" };
  const descriptions = { "1.3.6.1.2.1.2.2": "A list of interface entries.", "1.3.6.1.2.1.2.2.1.10": "Octets in." };
  assert.equal(browser.describeOid(".1.3.6.1.2.1.2.2.1.10.3", names, descriptions), "Octets in.");
  assert.equal(browser.describeOid(".1.3.6.1.2.1.2.2", names, descriptions), "A list of interface entries.");
  // the object has no description: not the one of the table around it
  assert.equal(browser.describeOid(".1.3.6.1.2.1.2.2.1.99.1", names, descriptions), "");
  assert.equal(browser.describeOid(".1.2.3", names, descriptions), "");
  // an instance of a scalar named in the MIB: the description of the scalar
  const scalar = { "1.3.6.1.2.1.1.3": "sysUpTime", "1.3.6.1.2.1.1.3.0": "sysUpTimeInstance" };
  assert.equal(browser.describeOid(".1.3.6.1.2.1.1.3.0", scalar, { "1.3.6.1.2.1.1.3": "Uptime." }), "Uptime.");
});

test("summarises a description to its first sentence", () => {
  assert.equal(browser.descriptionSummary("Short."), "Short.");
  assert.equal(browser.descriptionSummary("One. Two."), "One. …");
  assert.equal(browser.descriptionSummary("First para\n\nSecond."), "First para …");
  assert.equal(browser.descriptionSummary("Uses down(2), e.g. here. More."), "Uses down(2), e.g. here. …");
  const long = browser.descriptionSummary(`${"word ".repeat(60)}end.`);
  assert.ok(long.length <= 162 && long.endsWith(" …"));
});

test("groups OIDs like the MIB table generator", () => {
  assert.equal(browser.mibGroup("1.3.6.1.4.1.9.9.13.1.3.1.3.1"), "1.3.6.1.4.1.9");
  assert.equal(browser.mibGroup("1.3.6.1.2.1.2.2.1.10.1"), "1.3.6.1.2.1.2");
  assert.equal(browser.mibGroup("1.3.6.1.4.1.9"), "base");
  assert.equal(browser.mibGroup("1.3.6.1"), "base");
  assert.equal(browser.mibGroupFile("1.3.6.1.4.1.9"), "1_3_6_1_4_1_9.dat");
  assert.equal(browser.mibGroupFile("base"), "base.dat");
});

test("loads the MIB groups of a walk once, gzipped or not", async () => {
  const { gzipSync } = await import("node:zlib");
  const files = {
    "mibs/index.json": JSON.stringify({ groups: ["base", "1.3.6.1.2.1.1", "1.3.6.1.4.1.9"] }),
    "mibs/base.dat": gzipSync(JSON.stringify({ names: { "1.3.6.1.4.1.9": "cisco" }, types: {}, descriptions: {} })),
    // served already unpacked (Content-Encoding: gzip)
    "mibs/1_3_6_1_2_1_1.dat": JSON.stringify({
      names: { "1.3.6.1.2.1.1.3": "sysUpTime" },
      types: { "1.3.6.1.2.1.1.3": "gauge" },
      descriptions: { "1.3.6.1.2.1.1.3": "Uptime." },
    }),
    "mibs/1_3_6_1_4_1_9.dat": gzipSync(JSON.stringify({ names: { "1.3.6.1.4.1.9.2.1": "lcpu" }, types: {}, descriptions: {} })),
  };
  const fetched = [];
  const fetchFile = async (path) => {
    fetched.push(path);
    const body = files[path.split("?")[0]];
    return body === undefined ? new Response("", { status: 404 }) : new Response(body);
  };
  const tables = browser.emptyMibTables();
  const walk = [".1.3.6.1.2.1.1.3.0", ".1.3.6.1.4.1.9.2.1.58.0", ".1.3.6.1.4.1.99999.1.0"];
  await browser.loadMibGroups(tables, walk, fetchFile);
  assert.equal(tables.names["1.3.6.1.4.1.9"], "cisco");
  assert.equal(tables.names["1.3.6.1.4.1.9.2.1"], "lcpu");
  assert.equal(tables.types["1.3.6.1.2.1.1.3"], "gauge");
  assert.equal(tables.descriptions["1.3.6.1.2.1.1.3"], "Uptime.");
  // no file for groups without MIB data
  assert.deepEqual(fetched.map((p) => p.split("?")[0]).sort(), [
    "mibs/1_3_6_1_2_1_1.dat", "mibs/1_3_6_1_4_1_9.dat", "mibs/base.dat", "mibs/index.json",
  ]);
  fetched.length = 0;
  await browser.loadMibGroups(tables, walk, fetchFile);
  assert.deepEqual(fetched, [], "loaded groups are not fetched again");
});
