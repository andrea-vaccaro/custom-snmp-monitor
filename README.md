# Custom SNMP monitor

A Checkmk extension that lets users define their own SNMP services in the GUI, with the
**Custom SNMP monitor** rule. It's a special agent rule in the *Networking* topic; search for it
in Setup.

Each rule contains

* **SNMP connection** – version (v1, v2c, v3 with noAuthNoPriv / authNoPriv / authPriv),
  credentials (stored in or referenced from the password store), optional address override,
  port, timeout and retries.
* **Services** – any number of services, each with a service name and
  * **Metrics** – any number of metrics, each read from one numeric OID, with a metric name,
    display name and the state to use if the OID is missing. Each metric has a value type:
    * **Gauge** – the value as it is, with scale factor, unit and upper/lower levels.
    * **Counter** – the rate per second of an ever-increasing value, with the same options.
    * **Text** – a string value, optionally checked against a regular expression, with the
      state to use if it does not match. Text metrics create no graph.

    Optionally, a **value mapping** replaces certain SNMP values (compared as text, exactly)
    with a text or a number of your own, e.g. `1` → `up`, `2` → `down`. The mapped value
    need not have the metric's type: a text replacing a gauge or counter value is shown as
    it is (no levels, no graph, no rate), a number is evaluated by the value type as if the
    device had returned it. Values without a mapping are used as they are. A mapping can
    also set a state (e.g. `down` → CRIT); the metric gets the worse of that state and the
    one from its levels or expected text.

To find OIDs, the rule links to an **OID browser** page: it walks a host with the host's own
Checkmk SNMP settings, or opens a walk file, and lets you search the result and copy OIDs.

## How it works

```
Custom SNMP monitor rule
      │  server_side_calls: one command per host, service/metric definitions on stdin
      ▼
agent_custom_snmp_monitor   (special agent, every check cycle)
      │  one snmpget run for all OIDs of the host (split into requests of 32 OIDs)
      ▼
<<<custom_snmp_monitor:sep(0)>>>   one JSON line per service: definitions + raw values
      │
      ▼
check plugin custom_snmp_monitor   one discovered service per configured service
```

The service state is the worst state of its metrics. Each gauge or counter shows up as
performance data, so you get graphs automatically.

## Layout

```
cmk_addons/plugins/custom_snmp_monitor/   -> ~/local/lib/python3/cmk_addons/plugins/custom_snmp_monitor/
├── rulesets/custom_snmp_monitor.py       rule "Custom SNMP monitor" (cmk.rulesets.v1, SpecialAgent)
├── server_side_calls/custom_snmp_monitor.py   rule -> special agent command (cmk.server_side_calls.v1)
├── libexec/agent_custom_snmp_monitor     the special agent: fetches the OIDs
└── agent_based/custom_snmp_monitor.py    agent section + check plugin (cmk.agent_based.v2)
web/htdocs/custom_snmp_monitor/           -> ~/local/share/check_mk/web/htdocs/custom_snmp_monitor/
├── oid_browser.html, oid_browser.js      the OID browser page
└── mibs/                                 MIB tables, per OID group (generated, not in git)
tools/gen_mib_tables.py                   generates mibs/ from the MIBs of Checkmk and pysnmp/mibs
tools/mibs.lock                           the pysnmp/mibs release the MIB tables are generated from
manifest.json                             MKP metadata (name, version, author, ...)
build_mkp.py                              builds the .mkp (stdlib only, no site needed)
deploy.sh                                 test, build and install on a local site
tests/                                    unit tests (Python), tests/js: OID browser tests (node)
```

## Requirements

* Checkmk 2.5 or later. The special agent uses `cmk.password_store.v1_unstable` on 2.5 and
  `cmk.password_store.v1` on later versions.
* net-snmp `snmpget`, which ships with Checkmk.

## Building and installing the MKP

Deploy to a local site in one step, from a terminal (sudo has to ask for your password):

```sh
./deploy.sh [site]          # site defaults to v300; --no-tests skips the unit tests
```

The script generates the MIB tables of the OID browser if they are missing or out of date (see
[MIB data](#mib-data)), runs the unit tests with the site's Python, bumps the patch version in
`manifest.json`, builds `custom-snmp-monitor-<version>.mkp`, and then, as the site user via
`sudo su -`, runs `mkp add`, enables the new version, disables the previous one and restarts
the site. The version is bumped on every run because the site's package manager ignores a
version that is already installed. If the install fails, the version in `manifest.json` is
restored.

To build a package without installing it:

```sh
tools/gen_mib_tables.py     # if needed: the build refuses missing or outdated MIB tables
./build_mkp.py --manifest manifest.json --output custom-snmp-monitor-1.0.0.mkp
```

Install it by hand as the site user with `mkp add <file>` and `mkp enable custom-snmp-monitor
<version>`, or upload it in **Setup > Maintenance > Extension packages**.

## Using it

1. In the host's properties, set **Checkmk agent / API integrations** to one that runs API
   integrations, e.g. *API integrations if configured, else Checkmk agent*. The host's own SNMP
   settings don't matter to this plugin; they can stay as they are.
2. Create a **Custom SNMP monitor** rule for the host. If several rules match a host, only the
   first one applies, as for every special agent.
3. Run a service discovery on the host, accept the new services, and activate changes.

Changing metrics, OIDs or thresholds of an existing service takes effect in the next check
cycle, after activating changes. Only new or renamed services need another discovery; removed
ones show up as vanished.

## OID browser

Each metric's **OID** is a choice: **Enter the OID**, or **Select from the OID browser**. The
latter shows a read-only field with the selected OID and the OID browser right below it:

1. Pick the **host**: a combo box listing all hosts in Setup (from the REST API), filtered by
   name or alias as you type; ▾ or the arrow keys open the list. SNMP hosts come first; hosts
   without SNMP or monitored via a Checkmk Relay (which Checkmk cannot walk) are marked. Any
   typed name can be walked too, and if the host list cannot be loaded, e.g. for lack of
   permissions, the field is plain text.
2. **Walk host**: runs Checkmk's own *Download SNMP walk* for the host, so the walk uses the
   host's SNMP settings and credentials, not the rule's. Or **Open walk file**.
3. Search the walk and click **Select** next to an OID. It becomes the metric's OID, and the
   metric's **value type** and, if still empty, its **metric name** (from the MIB name, e.g.
   `ifHCInOctets_1`, unique within the service) are set too. The **i** after a name shows the
   start of the object's MIB description on hover and all of it on click.

All OID browsers on the rule page share the walks loaded so far: when you add the next metric
and choose the OID browser, it opens with the same host and walk right away (**Walk again**
refreshes it). The page is also linked from the rule's help text and can be opened on its own at
`/<site>/check_mk/local/custom_snmp_monitor/oid_browser.html` (there: **Copy OID** only).

The **value type** is taken from the object's SYNTAX in the MIBs shipped with Checkmk
(`Counter32`/`Counter64` -> counter, other numbers -> gauge, strings, OIDs, addresses -> text),
because Checkmk's walk files contain raw values only. For OIDs not in these MIBs it uses the SNMP
type of a net-snmp walk file if there is one, otherwise the value (number -> gauge, else text).
The badge next to each OID shows the type that **Select** will set.

How it is built, and what it relies on:

* The choice (`lib/oid_browser_embed.py`) uses Checkmk internals that the plug-in API does not
  cover: the `LegacyValueSpec` form spec from `cmk.gui.form_specs.unstable`, whose HTML the rule
  form inserts as is and whose input values it sends back, wrapping an old-style ValueSpec that
  renders the OID field and an `<iframe>` of the page. Checked against Checkmk 2.5; if a later
  version lacks these internals, *Select from the OID browser* becomes a plain text field (saved
  rules keep working) and the page stays reachable through the help-text link.
* **Select** reaches from the frame into the surrounding rule form (same origin): it writes the
  OID into the field above the frame and finds the metric's *Metric name* and *Value type* by
  their titles in the markup of Checkmk 2.5's form components. That markup is internal and may
  change with Checkmk updates: if something is not found, the OID is still selected and the page
  says what to set by hand. `tests/test_rulesets.py` guards the titles on the plugin side.
* The OID used to be a plain text field (in pre-release versions); such rules are migrated to
  *Enter the OID*. The rule-level OID browser element of pre-release versions is gone; rules saved with
  it keep working.

Requirements and limits:

* You need to be logged in to Checkmk, with the permissions to download agent output / SNMP walks
  (`wato.download_agent_output`) and to see background jobs (`background_jobs.manage_jobs`).
  Without the latter the page links to Checkmk's download page instead: download the walk there
  and open the file.
* Checkmk cannot walk hosts monitored through a Checkmk Relay.
* The page itself is a static file, served without a login check like everything below
  `local/share/check_mk/web/htdocs`. It contains no data; walks are only fetched with the
  user's own session and are never stored by the page.
* It relies on two pages behind Checkmk's *Download SNMP walk* feature
  (`fetch_agent_output.py`, `download_agent_output.py`), which are not a public API and may
  change in future Checkmk versions. *Open walk file* keeps working regardless.

### MIB data

The OID browser labels OIDs with their MIB names, picks the value type from the MIB syntax
(counters vs. gauges) and shows MIB descriptions. The data comes from the MIBs shipped with
Checkmk's net-snmp plus the [pysnmp MIB distribution](https://github.com/pysnmp/mibs): the
`mibs-asn1.zip` archive of one of its releases, ~7500 standard (IETF/IANA) and vendor modules of
~330 vendors, compiled with Checkmk's `snmptranslate` by `tools/gen_mib_tables.py`.

* The tables are split by the first 7 arcs of the OID (one group per vendor enterprise number,
  e.g. `1.3.6.1.4.1.9` for Cisco, and per MIB-2 subtree), one gzipped JSON file per group in
  `web/htdocs/custom_snmp_monitor/mibs/` (~27 MB in all). The browser downloads and unpacks only
  the groups of the OIDs in a walk, once per rule page; the page shows the version it uses.
* They are not in git. `tools/mibs.lock` pins the release and the SHA-256 of its archive; the
  tables are generated from it, and `deploy.sh` does that when they are missing or outdated. The downloaded release is
  cached in `~/.cache/custom-snmp-monitor/`. Generating takes about 10 minutes.
* MIBs that don't compile (missing imports, syntax errors) are skipped;
  `~/.cache/custom-snmp-monitor/mib-errors.txt` lists what `snmptranslate` reported.

To update to the latest pysnmp/mibs release, then deploy as usual:

```sh
tools/gen_mib_tables.py --update   # pins the latest release in tools/mibs.lock, regenerates,
                                   # and reports the changes; commit tools/mibs.lock
./deploy.sh
```

## Behaviour details

* **Credentials** are passed to the special agent as password store references
  (`--community-id`, `--auth-password-id`, `--priv-password-id`) and handed to `snmpget` in a
  temporary `snmp.conf` (mode 0600), so they appear neither on a command line nor in the process
  list.
* **Counters** use Checkmk's value store (`get_rate`). The first check, a counter reset and a
  wrap produce no result for that cycle, so the service keeps its previous state.
* **Scalar OIDs**: an OID that does not exist is retried once with `.0` appended, so both
  `.1.3.6.1.2.1.1.3` and `.1.3.6.1.2.1.1.3.0` (sysUpTime) work. Table columns still need the
  row index.
* **SNMP failures** (timeout, authentication error) make the special agent fail. The host's
  *Check_MK* service goes CRIT with the error, and the custom services go stale. A missing or
  non-numeric OID uses the metric's configured state, UNKNOWN by default.
* Upper levels are included in the performance data. Lower levels only affect the state.
* **Text values** are matched as they are, including line breaks, with Python's `re.search`
  (case sensitive; use `(?i)` to ignore case). In the service output they are shown on one line,
  with `|` replaced by `/`.

## Running the special agent by hand

```sh
echo '{"services": [{"service_name": "System", "metrics":
       [{"name": "uptime", "oid": ".1.3.6.1.2.1.1.3", "value_type": "gauge"}]}]}' |
~/local/lib/python3/cmk_addons/plugins/custom_snmp_monitor/libexec/agent_custom_snmp_monitor \
  --address 192.0.2.10 --snmp-version 2c --community public
```

## Tests

```sh
V=/omd/versions/<2.5 version>
LD_LIBRARY_PATH=$V/lib $V/bin/python3 -m pytest tests
```

Some Checkmk builds ship without pytest; `deploy.sh` then installs it into `.test-deps/`, which
you can use the same way: `PYTHONPATH=.test-deps/py3.13 LD_LIBRARY_PATH=...`.

```sh
node --test "tests/js/*.mjs"
```

## License

Copyright (C) 2026 Andrea Vaccaro

This program is free software; you can redistribute it and/or modify it under the terms of the
GNU General Public License version 2, as published by the Free Software Foundation. See
[LICENSE](LICENSE) for the full text.
