import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import gen_mib_tables  # noqa: E402

import build_mkp  # noqa: E402

TD_OUTPUT = """.1.3.6.1.2.1.2.2.1.10
ifInOctets OBJECT-TYPE
  -- FROM\tIF-MIB, RFC1213-MIB
  SYNTAX\tCounter32
  DESCRIPTION\t"The total number of octets received on the interface,
            including framing characters.

            Discontinuities in the value of this counter can occur."
::= { iso(1) org(3) dod(6) internet(1) mgmt(2) mib-2(1) interfaces(2) ifTable(2) ifEntry(1) 10 }

.1.3.6.1.2.1.1.3.0
sysUpTimeInstance OBJECT-TYPE
::= { iso(1) org(3) dod(6) internet(1) mgmt(2) mib-2(1) system(1) sysUpTime(3) 0 }

.1.3.6.1.2.1.1.3
sysUpTime OBJECT-TYPE
  DESCRIPTION\t"The time since the last re-initialization."
::= { iso(1) org(3) dod(6) internet(1) mgmt(2) mib-2(1) system(1) 3 }
"""


def test_parses_descriptions() -> None:
    assert gen_mib_tables.parse_descriptions(TD_OUTPUT) == {
        "1.3.6.1.2.1.2.2.1.10": "The total number of octets received on the interface, including "
        "framing characters.\n\nDiscontinuities in the value of this counter can occur.",
        "1.3.6.1.2.1.1.3": "The time since the last re-initialization.",
    }


def test_parses_names() -> None:
    listing = '"org"\t\t\t"1.3"\n"sysUpTime"\t\t\t"1.3.6.1.2.1.1.3"\n\n'
    assert gen_mib_tables.parse_names(listing) == {"1.3": "org", "1.3.6.1.2.1.1.3": "sysUpTime"}


def test_parses_types() -> None:
    tree = (
        "+--interfaces(2)\n"
        "   |\n"
        "   +--ifTable(2)\n"
        "      |\n"
        "      +--ifEntry(1)\n"
        "         |\n"
        "         +-- -R-- Counter   ifInOctets(10)\n"
        "         +-- -R-- String    ifDescr(2)\n"
    )
    assert gen_mib_tables.parse_types(tree) == {"2.2.1.10": "counter", "2.2.1.2": "text"}


def test_decodes_utf8_and_windows_1252_lines() -> None:
    assert gen_mib_tables.decode("café\n".encode() + b"it\x92s") == "café\nit’s"


@pytest.mark.parametrize(
    "oid, group, file",
    [
        ("1.3.6.1.4.1.9.9.13.1.3.1.3.1", "1.3.6.1.4.1.9", "1_3_6_1_4_1_9.dat"),
        ("1.3.6.1.2.1.2.2.1.10", "1.3.6.1.2.1.2", "1_3_6_1_2_1_2.dat"),
        ("1.3.6.1.4.1.9", "base", "base.dat"),
    ],
)
def test_groups_like_the_browser(oid: str, group: str, file: str) -> None:
    # same cases as "groups OIDs like the MIB table generator" in tests/js
    assert gen_mib_tables.group_of(oid) == group
    assert gen_mib_tables.group_file(group) == file


def test_writes_gzipped_groups_and_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gen_mib_tables, "OUTPUT", tmp_path / "mibs")
    index: dict[str, object] = {"commit": "abc"}
    gen_mib_tables.write_tables(
        {"1.3.6.1.4.1.9": "cisco", "1.3.6.1.4.1.9.2.1": "lcpu", "1.3.6.1.4.1.9.2.1.58": "avgBusy5"},
        {"1.3.6.1.4.1.9.2.1.58": "gauge"},
        {"1.3.6.1.4.1.9.2.1.58": "CPU busy."},
        index,
    )
    assert json.loads((tmp_path / "mibs/index.json").read_text()) == {
        "commit": "abc",
        "groups": ["1.3.6.1.4.1.9", "base"],
    }
    group = json.loads(gzip.decompress((tmp_path / "mibs/1_3_6_1_4_1_9.dat").read_bytes()))
    assert group == {
        "names": {"1.3.6.1.4.1.9.2.1": "lcpu", "1.3.6.1.4.1.9.2.1.58": "avgBusy5"},
        "types": {"1.3.6.1.4.1.9.2.1.58": "gauge"},
        "descriptions": {"1.3.6.1.4.1.9.2.1.58": "CPU busy."},
    }


def test_up_to_date_only_for_the_same_release_checkmk_and_generator() -> None:
    lock = {"source": "pysnmp/mibs", "release": "v2.15.0", "date": "d", "url": "u", "sha256": "x"}
    index = {
        "source": "pysnmp/mibs",
        "release": "v2.15.0",
        "checkmk": "2.5.0p1.pro",
        "generator": gen_mib_tables.GENERATOR_VERSION,
    }
    version = Path("/omd/versions/2.5.0p1.pro")
    assert gen_mib_tables.is_up_to_date(index, lock, version)
    assert not gen_mib_tables.is_up_to_date({**index, "release": "v2.14.0"}, lock, version)
    assert not gen_mib_tables.is_up_to_date(index, lock, Path("/omd/versions/2.5.0p2.pro"))
    assert not gen_mib_tables.is_up_to_date({**index, "generator": 0}, lock, version)
    assert gen_mib_tables.version_label(lock) == "pysnmp/mibs@v2.15.0"


def _zip(modules: dict[str, str]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zipped:
        for name, text in modules.items():
            zipped.writestr(f"asn1/{name}", text)
    return buffer.getvalue()


def test_fetches_the_release_once_and_checks_its_sha256(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    archive = _zip({"IF-MIB": "IF-MIB DEFINITIONS ::= BEGIN END"})
    downloads: list[str] = []
    monkeypatch.setattr(gen_mib_tables, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(gen_mib_tables, "_get", lambda url: downloads.append(url) or archive)
    lock = {"source": "pysnmp/mibs", "release": "v1", "date": "d", "url": "https://x/mibs-asn1.zip", "sha256": ""}

    cached = gen_mib_tables.fetch(lock)
    assert lock["sha256"] == hashlib.sha256(archive).hexdigest()  # recorded for the lock file
    assert gen_mib_tables.fetch(dict(lock)) == cached
    assert downloads == ["https://x/mibs-asn1.zip"], "cached"
    folder = gen_mib_tables.unpack(cached, tmp_path / "unpacked")
    assert (folder / "IF-MIB").read_text().startswith("IF-MIB")

    with pytest.raises(SystemExit, match="expects"):  # cached archive is not the pinned one
        gen_mib_tables.fetch({**lock, "sha256": "other"})
    with pytest.raises(SystemExit, match="expects"):  # a new download of another archive
        gen_mib_tables.fetch({**lock, "release": "v2", "sha256": "other"})
    assert not (tmp_path / "cache/releases/v2").exists(), "a wrong archive is not cached"


def test_searches_checkmk_mibs_first_then_the_release(tmp_path: Path) -> None:
    version = tmp_path / "omd"
    assert gen_mib_tables.mib_dirs(version, tmp_path / "asn1") == [version / "share/snmp/mibs", tmp_path / "asn1"]


def test_build_refuses_missing_or_stale_tables(tmp_path: Path) -> None:
    lock = tmp_path / "mibs.lock"
    lock.write_text(json.dumps({"source": "pysnmp/mibs", "release": "v2"}))
    index = tmp_path / "index.json"
    with pytest.raises(SystemExit, match="missing"):
        build_mkp.check_mib_tables(index, lock)
    index.write_text(json.dumps({"source": "pysnmp/mibs", "release": "v1"}))
    with pytest.raises(SystemExit, match="run tools/gen_mib_tables.py"):
        build_mkp.check_mib_tables(index, lock)
    index.write_text(json.dumps({"sources": {"pysmi": {"commit": "a"}}}))  # tables of an older generator
    with pytest.raises(SystemExit, match="run tools/gen_mib_tables.py"):
        build_mkp.check_mib_tables(index, lock)
    index.write_text(json.dumps({"source": "pysnmp/mibs", "release": "v2"}))
    build_mkp.check_mib_tables(index, lock)
