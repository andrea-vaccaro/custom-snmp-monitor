#!/usr/bin/env python3
"""Generate the MIB tables of the OID browser from the pysnmp MIB collection.

The tables map OIDs to what the MIBs say about them:

* ``names``: OID -> name (``snmptranslate -Tz``), plus a hand-picked list of vendor enterprise
  numbers so that the browser can label vendor subtrees without a MIB.
* ``types``: OID of a MIB object -> the value type to use in the rule ("gauge", "counter" or
  "text"), from the object's SYNTAX (``snmptranslate -Tp``). Checkmk's walk files contain raw
  values only, so this is the only way to tell counters (Counter32/Counter64) from gauges.
* ``descriptions``: OID of a MIB object -> its DESCRIPTION clause, whitespace normalised
  (paragraphs separated by a blank line), from ``snmptranslate -Td``.

The MIBs are the ones shipped with Checkmk's net-snmp plus the pysnmp MIB distribution
(https://github.com/pysnmp/mibs): the ``mibs-asn1.zip`` asset of one of its releases, ~7500
standard (IETF/IANA) and vendor modules of ~330 vendors, pinned in ``tools/mibs.lock`` (release
and SHA-256), compiled with the ``snmptranslate`` of an OMD version.

The tables are split into groups by the first 7 arcs of the OID (e.g. ``1.3.6.1.4.1.9``, Cisco,
or ``1.3.6.1.2.1.2``, interfaces); OIDs with 7 arcs or less form the ``base`` group. Each group
is a gzipped JSON file in ``web/htdocs/custom_snmp_monitor/mibs/`` that the browser downloads
and unpacks only when a walk contains OIDs of the group (``base`` always). ``index.json`` lists
the groups and the source. The files are not in git: they are generated from the lock file.

The downloaded release is cached in ``~/.cache/custom-snmp-monitor/``. Generating takes a few minutes;
nothing is done if the tables already match the lock file, the OMD version and this script.

Usage:
    tools/gen_mib_tables.py [--update] [--force] [/omd/versions/<version>]

    --update  pin the latest pysnmp/mibs release in tools/mibs.lock first, then generate
    --force   generate even if the tables are up to date
    The OMD version defaults to the newest 2.5 one in /omd/versions.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCK_FILE = REPO / "tools/mibs.lock"
OUTPUT = REPO / "web/htdocs/custom_snmp_monitor/mibs"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "custom-snmp-monitor"

SOURCE = "pysnmp/mibs"
RELEASES = "https://api.github.com/repos/pysnmp/mibs/releases"
# All MIB modules of the distribution (standard and vendor), as one folder "asn1".
ASSET = "mibs-asn1.zip"
# Bump when the output changes for the same MIBs, so that existing tables are regenerated.
GENERATOR_VERSION = 4
BATCH_SIZE = 20000  # OIDs per snmptranslate -Td call: loading all MIBs takes ~25 s per call

# IANA private enterprise numbers (https://www.iana.org/assignments/enterprise-numbers)
ENTERPRISES = {
    9: "cisco",
    11: "hp",
    43: "3com",
    171: "dlink",
    232: "compaq",
    311: "microsoft",
    318: "apc",
    534: "eaton",
    674: "dell",
    789: "netapp",
    890: "zyxel",
    1588: "brocade",
    1718: "servertech",
    1916: "extremeNetworks",
    1991: "foundry",
    2011: "huawei",
    2021: "ucdavis",
    2604: "sophos",
    2620: "checkpoint",
    2636: "juniper",
    3375: "f5",
    4526: "netgear",
    5528: "netbotz",
    5624: "enterasys",
    5951: "netscaler",
    6027: "force10",
    6486: "alcatel",
    6527: "timetra",
    6574: "synology",
    6876: "vmware",
    8072: "netSnmp",
    8741: "sonicwall",
    11863: "tplink",
    12356: "fortinet",
    13742: "raritan",
    14179: "airespace",
    14823: "aruba",
    14988: "mikrotik",
    24681: "qnap",
    25461: "paloalto",
    25506: "h3c",
    30065: "arista",
    41112: "ubiquiti",
}

# SYNTAX as printed by snmptranslate -Tp -> value type of the rule
RULE_TYPES = {
    "Counter": "counter",
    "Counter64": "counter",
    "Gauge": "gauge",
    "Integer32": "gauge",
    "INTEGER": "gauge",
    "Unsigned": "gauge",
    "TimeTicks": "gauge",
    "EnumVal": "gauge",
    "String": "text",
    "ObjID": "text",
    "IpAddr": "text",
    "NetAddr": "text",
    "BitString": "text",
    "Opaque": "text",
}
_TREE_NODE = re.compile(r"\+--(?: -[-RWCN]+-- (\w+)\s+)?[\w-]+\((\d+)\)")
_DESCRIPTION = re.compile(r'^  DESCRIPTION\t"(.*?)"$', re.MULTILINE | re.DOTALL)
_BLOCK_HEADER = re.compile(r"^\.([0-9.]+)$", re.MULTILINE)


def parse_types(tree: str) -> dict[str, str]:
    """OID -> rule value type, from the indented tree of snmptranslate -Tp."""
    types: dict[str, str] = {}
    path: list[str] = []
    for line in tree.splitlines():
        if not (match := _TREE_NODE.search(line)):
            continue
        depth = match.start() // 3
        del path[depth:]
        path.append(match.group(2))
        if (syntax := match.group(1)) and (rule_type := RULE_TYPES.get(syntax)):
            types[".".join(path)] = rule_type
    return types


def parse_names(listing: str) -> dict[str, str]:
    """OID -> name, from snmptranslate -Tz ("name"<tabs>"oid" lines)."""
    names: dict[str, str] = {}
    for line in listing.splitlines():
        fields = [field.strip('"') for field in line.split("\t") if field]
        if len(fields) == 2:
            names[fields[1]] = fields[0]
    return names


def normalize_description(text: str) -> str:
    """MIB DESCRIPTION text -> paragraphs of single-spaced lines, separated by a blank line."""
    paragraphs = re.split(r"\n\s*\n", text.strip())
    return "\n\n".join(" ".join(p.split()) for p in paragraphs if p.strip())


def parse_descriptions(output: str) -> dict[str, str]:
    """OID -> description, from the output of snmptranslate -On -Td for several OIDs."""
    descriptions: dict[str, str] = {}
    headers = list(_BLOCK_HEADER.finditer(output))
    for header, following in zip(headers, [*headers[1:], None]):
        block = output[header.end() : following.start() if following else len(output)]
        if (match := _DESCRIPTION.search(block)) and (text := normalize_description(match.group(1))):
            descriptions[header.group(1)] = text
    return descriptions


def group_of(oid: str) -> str:
    """Group of an OID (no leading dot) - keep in sync with mibGroup() in oid_browser.js."""
    arcs = oid.split(".")
    return ".".join(arcs[:7]) if len(arcs) > 7 else "base"


def group_file(group: str) -> str:
    """File of a group - keep in sync with mibGroupFile() in oid_browser.js. No ".gz": Apache
    would serve such files with Content-Encoding: gzip."""
    return f"{group.replace('.', '_')}.dat"


def decode(output: bytes) -> str:
    """snmptranslate output: MIBs are UTF-8 or (older vendor MIBs) Windows-1252, line by line."""
    lines = []
    for line in output.split(b"\n"):
        try:
            lines.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(line.decode("cp1252", errors="replace"))
    return "\n".join(lines)


def _ordered(table: dict[str, str]) -> dict[str, str]:
    return dict(sorted(table.items(), key=lambda kv: [int(a) for a in kv[0].split(".")]))


# ------------------------------------------------------------------------------------------
# Source: the MIB archive of the pinned pysnmp/mibs release
# ------------------------------------------------------------------------------------------


Lock = dict[str, str]  # {"source", "release", "date", "url", "sha256"}


def read_lock() -> Lock:
    return json.loads(LOCK_FILE.read_text())


def write_lock(lock: Lock) -> None:
    LOCK_FILE.write_text(json.dumps(lock, indent=2) + "\n")


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "custom-snmp-monitor"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return response.read()


def latest_release() -> Lock:
    """The lock of the latest release (without its SHA-256, known after the download)."""
    release = json.loads(_get(f"{RELEASES}/latest"))
    asset = next((a for a in release["assets"] if a["name"] == ASSET), None)
    if asset is None:
        sys.exit(f"Release {release['tag_name']} of {SOURCE} has no {ASSET}.")
    return {
        "source": SOURCE,
        "release": release["tag_name"],
        "date": release["published_at"][:10],
        "url": asset["browser_download_url"],
        "sha256": "",
    }


def fetch(lock: Lock) -> Path:
    """The MIB archive of the release, downloaded once into the cache. Checks it against the
    SHA-256 of the lock, or records it there if the lock has none yet."""
    downloads = CACHE / "releases"
    archive = downloads / lock["release"] / ASSET
    if archive.exists():
        data = archive.read_bytes()
    else:
        print(f"Downloading {ASSET} of {SOURCE} {lock['release']}...", flush=True)
        data = _get(lock["url"])
    digest = hashlib.sha256(data).hexdigest()
    if lock["sha256"] and digest != lock["sha256"]:
        sys.exit(f"{ASSET} of {lock['release']} has SHA-256 {digest}, tools/mibs.lock expects {lock['sha256']}.")
    lock["sha256"] = digest
    if not archive.exists():
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(data)
    # Only the pinned release is needed: drop older downloads.
    for other in downloads.iterdir():
        if other != archive.parent:
            shutil.rmtree(other, ignore_errors=True)
    return archive


def unpack(archive: Path, destination: Path) -> Path:
    """The MIB folder of the archive, unpacked into the destination (~400 MB of text)."""
    with zipfile.ZipFile(archive) as zipped:
        zipped.extractall(destination)
    return destination / "asn1"


# ------------------------------------------------------------------------------------------
# Compilation
# ------------------------------------------------------------------------------------------


def newest_omd_version() -> Path:
    versions = sorted(Path("/omd/versions").glob("2.5.*"))
    if not versions:
        sys.exit("No Checkmk 2.5 version found in /omd/versions: pass one.")
    return versions[-1]


class Compiler:
    def __init__(self, version_dir: Path, mib_dirs: list[Path]) -> None:
        self.version_dir = version_dir
        self.mib_path = ":".join(str(d) for d in mib_dirs)

    def run(self, *args: str) -> tuple[str, str]:
        result = subprocess.run(
            [str(self.version_dir / "bin/snmptranslate"), "-m", "ALL", "-M", self.mib_path, *args],
            capture_output=True,
            env={**os.environ, "LD_LIBRARY_PATH": str(self.version_dir / "lib")},
        )
        return decode(result.stdout), decode(result.stderr)


def mib_dirs(version_dir: Path, release: Path) -> list[Path]:
    # Checkmk's own MIBs first: they win over other copies of the same module.
    return [version_dir / "share/snmp/mibs", release]


def compile_tables(compiler: Compiler) -> tuple[dict[str, str], dict[str, str], dict[str, str], str]:
    listing, errors = compiler.run("-Tz")
    names = parse_names(listing)
    for number, label in ENTERPRISES.items():
        names.setdefault(f"1.3.6.1.4.1.{number}", label)
    print(f"{len(names)} named OIDs", flush=True)

    types = parse_types(compiler.run("-Tp", "-OS")[0])
    print(f"{len(types)} value types", flush=True)

    oids = [f".{oid}" for oid in names]
    batches = [oids[i : i + BATCH_SIZE] for i in range(0, len(oids), BATCH_SIZE)]
    descriptions: dict[str, str] = {}
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) - 2)) as pool:
        results = pool.map(lambda batch: parse_descriptions(compiler.run("-On", "-Td", *batch)[0]), batches)
        for done, result in enumerate(results, 1):
            descriptions.update(result)
            print(f"\rdescriptions: batch {done}/{len(batches)}", end="", flush=True)
    print(f"\n{len(descriptions)} descriptions", flush=True)
    return names, types, descriptions, errors


def write_tables(
    names: dict[str, str], types: dict[str, str], descriptions: dict[str, str], index: dict[str, object]
) -> dict[str, int]:
    groups: dict[str, dict[str, dict[str, str]]] = {}
    for table, values in (("names", names), ("types", types), ("descriptions", descriptions)):
        for oid, value in values.items():
            groups.setdefault(group_of(oid), {"names": {}, "types": {}, "descriptions": {}})[table][oid] = value

    shutil.rmtree(OUTPUT, ignore_errors=True)
    OUTPUT.mkdir(parents=True)
    sizes: dict[str, int] = {}
    for group, tables in groups.items():
        content = json.dumps({t: _ordered(v) for t, v in tables.items()}, separators=(",", ":"))
        data = gzip.compress(content.encode(), compresslevel=9, mtime=0)
        (OUTPUT / group_file(group)).write_bytes(data)
        sizes[group] = len(data)
    index["groups"] = sorted(groups)
    (OUTPUT / "index.json").write_text(json.dumps(index, separators=(",", ":")) + "\n")
    return sizes


def failed_mibs(errors: str) -> list[str]:
    """MIB files snmptranslate complained about (objects of them may be missing)."""
    return sorted(set(re.findall(r"(?:of|\() ?(/\S+?)\)?$", errors, re.MULTILINE)))


def _vendors(index: dict[str, object]) -> set[str]:
    return {g for g in index.get("groups", []) if str(g).startswith("1.3.6.1.4.1.")}  # type: ignore[union-attr]


def report_changes(old: dict[str, object], new: dict[str, object]) -> None:
    if not old:
        return
    print(f"Changes since the previous tables ({old.get('version') or old.get('release') or str(old.get('commit', '?'))[:10]}):")
    for key in ("names", "types", "descriptions"):
        before = old.get("counts", {}).get(key, 0)  # type: ignore[union-attr]
        after = new["counts"][key]  # type: ignore[index]
        print(f"  {key}: {before} -> {after} ({after - before:+d})")
    added, removed = _vendors(new) - _vendors(old), _vendors(old) - _vendors(new)
    print(f"  vendor groups added: {', '.join(sorted(added)) or 'none'}")
    print(f"  vendor groups removed: {', '.join(sorted(removed)) or 'none'}")


def version_label(lock: Lock) -> str:
    return f"{lock['source']}@{lock['release']}"


def current_index() -> dict[str, object]:
    try:
        return json.loads((OUTPUT / "index.json").read_text())
    except (OSError, ValueError):
        return {}


def is_up_to_date(index: dict[str, object], lock: Lock, version_dir: Path) -> bool:
    return (
        index.get("source") == lock["source"]
        and index.get("release") == lock["release"]
        and index.get("checkmk") == version_dir.name
        and index.get("generator") == GENERATOR_VERSION
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version_dir", nargs="?", type=Path, help="OMD version (default: newest 2.5)")
    parser.add_argument("--update", action="store_true", help="pin the latest pysnmp/mibs release first")
    parser.add_argument("--force", action="store_true", help="generate even if up to date")
    args = parser.parse_args()
    version_dir = (args.version_dir or newest_omd_version()).resolve()

    lock = read_lock()
    if args.update:
        latest = latest_release()
        if latest["release"] == lock.get("release"):
            print(f"{SOURCE} has no newer release than {latest['release']}.")
        else:
            lock = latest
    if lock.get("source") != SOURCE or not lock.get("release"):
        sys.exit(f"tools/mibs.lock pins no {SOURCE} release: run with --update.")

    old = current_index()
    if not args.force and is_up_to_date(old, lock, version_dir):
        print(f"MIB tables are up to date ({version_label(lock)}, {version_dir.name}).")
        return 0

    started = time.monotonic()
    archive = fetch(lock)
    write_lock(lock)

    print(f"Compiling the MIBs with {version_dir.name}...", flush=True)
    with tempfile.TemporaryDirectory(prefix="custom-snmp-monitor-mibs-") as tmp:
        release = unpack(archive, Path(tmp))
        names, types, descriptions, errors = compile_tables(Compiler(version_dir, mib_dirs(version_dir, release)))
    index: dict[str, object] = {
        "source": lock["source"],
        "release": lock["release"],
        "date": lock["date"],
        # for the browser: part of the URLs of the group files, so that it loads new ones
        "version": version_label(lock),
        "checkmk": version_dir.name,
        "generator": GENERATOR_VERSION,
        "counts": {"names": len(names), "types": len(types), "descriptions": len(descriptions)},
    }
    sizes = write_tables(names, types, descriptions, index)

    report = CACHE / "mib-errors.txt"
    report.write_text(errors)
    failed = failed_mibs(errors)
    print(
        f"Wrote {len(sizes)} groups, {sum(sizes.values()) / 1e6:.1f} MB, to {OUTPUT.relative_to(REPO)} "
        f"in {time.monotonic() - started:.0f} s."
    )
    print(f"{len(failed)} MIB files had errors (some of their objects are missing): see {report}")
    report_changes(old, index)
    return 0


if __name__ == "__main__":
    sys.exit(main())
