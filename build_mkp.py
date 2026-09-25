#!/usr/bin/env python3
"""Assemble a Checkmk MKP for the Custom SNMP monitor plugin.

Replicates the on-disk layout produced by cmk/mkp_tool (a gzip tar containing
``info``, ``info.json`` and a per-part ``<part>.tar``) using only the standard
library, so no running site or extra dependency is required.

Package parts (directory in this repo -> installed below the site's ``local/``):

* ``cmk_addons_plugins``: ``cmk_addons/plugins/`` -> ``lib/python3/cmk_addons/plugins/``
  (rule, server-side call, special agent, check plugin)
* ``web``: ``web/`` -> ``share/check_mk/web/`` (the static OID browser page, served at
  ``/<site>/check_mk/local/custom_snmp_monitor/oid_browser.html``)

In ``.html`` files of the ``web`` part and ``.py`` files of the ``cmk_addons_plugins`` part,
``@CSM_VERSION@`` is replaced by the package version: Checkmk serves ``.js`` files with
``Cache-Control: immutable`` and the page itself without any caching header, so the rule form
frames the page as ``oid_browser.html?v=<version>`` and the page references its scripts as
``oid_browser.js?v=<version>`` to have browsers load new ones after an update.

The MIB tables of the OID browser (``web/htdocs/custom_snmp_monitor/mibs/``) are not in git:
``tools/gen_mib_tables.py`` generates them from ``tools/mibs.lock``. The build refuses to
package missing tables or tables of another release than the locked one.

Per-file permissions mirror ``cmk.mkp_tool._parts.permissions()``: files directly inside a
``libexec/`` directory of ``cmk_addons_plugins`` are executable (the special agent), all
others read/write only.

Usage:
    python build_mkp.py --manifest manifest.json --output custom-snmp-monitor-1.0.0.mkp
"""

from __future__ import annotations

import argparse
import io
import json
import pprint
import sys
import tarfile
import time
from pathlib import Path

_ALIASES = {
    "version_packaged": "version.packaged",
    "version_min_required": "version.min_required",
    "version_usable_until": "version.usable_until",
}
_REQUIRED = (
    "title",
    "name",
    "description",
    "version",
    "version.packaged",
    "version.min_required",
    "author",
)
_ROOT = Path(__file__).parent
# package part ident -> directory with its files
_PARTS = {
    "cmk_addons_plugins": _ROOT / "cmk_addons" / "plugins",
    "web": _ROOT / "web",
}


def _normalise_manifest(raw: dict) -> dict:
    out: dict = {}
    for key, value in raw.items():
        out[_ALIASES.get(key, key)] = value
    out.setdefault("version.usable_until", None)
    out.setdefault("download_url", "")
    return out


def _permission(part: str, rel_path: Path) -> int:
    # Mirrors cmk.mkp_tool._parts.permissions() for the parts used here.
    executable = part == "cmk_addons_plugins" and len(rel_path.parts) > 1 and rel_path.parts[-2] == "libexec"
    return 0o700 if executable else 0o600


def _tar_member(name: str, content: bytes, mtime: int, mode: int) -> tuple[tarfile.TarInfo, io.BytesIO]:
    info = tarfile.TarInfo(name=name)
    info.size = len(content)
    info.mtime = mtime
    info.mode = mode
    info.uid = info.gid = 0
    info.type = tarfile.REGTYPE
    return info, io.BytesIO(content)


_VERSION_PLACEHOLDER = b"@CSM_VERSION@"
_VERSIONED = {("web", ".html"), ("cmk_addons_plugins", ".py")}


def _file_content(part: str, path: Path, version: str) -> bytes:
    content = path.read_bytes()
    if (part, path.suffix) in _VERSIONED:
        content = content.replace(_VERSION_PLACEHOLDER, version.encode())
    return content


def _build_part_tar(
    part: str, part_root: Path, mtime: int, version: str
) -> tuple[bytes, list[Path]]:
    files = sorted(
        p
        for p in part_root.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    )
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for path in files:
            rel_path = path.relative_to(part_root)
            tinfo, fobj = _tar_member(
                str(rel_path), _file_content(part, path, version), mtime, _permission(part, rel_path)
            )
            tar.addfile(tinfo, fobj)
    return buffer.getvalue(), [p.relative_to(part_root) for p in files]


_MIB_INDEX = Path(__file__).resolve().parent / "web/htdocs/custom_snmp_monitor/mibs/index.json"
_MIB_LOCK = Path(__file__).resolve().parent / "tools/mibs.lock"


def check_mib_tables(index_path: Path = _MIB_INDEX, lock_path: Path = _MIB_LOCK) -> None:
    lock = json.loads(lock_path.read_text())
    try:
        index = json.loads(index_path.read_text())
    except (OSError, ValueError):
        raise SystemExit("The MIB tables are missing: run tools/gen_mib_tables.py first.")
    if (index.get("source"), index.get("release")) != (lock.get("source"), lock.get("release")):
        raise SystemExit(
            f"The MIB tables are of {index.get('source')} {index.get('release')}, tools/mibs.lock pins "
            f"{lock.get('source')} {lock.get('release')}: run tools/gen_mib_tables.py first."
        )


def build_mkp(manifest: dict, output: Path, mtime: int) -> None:
    manifest = _normalise_manifest(manifest)
    check_mib_tables()

    files = {part: list(items) for part, items in manifest.get("files", {}).items()}
    part_tars = {}
    for part, part_root in _PARTS.items():
        part_tar, part_files = _build_part_tar(part, part_root, mtime, str(manifest["version"]))
        if not part_files:
            raise SystemExit(f"no files found under {part_root}")
        part_tars[part] = part_tar
        files[part] = [str(f) for f in part_files]
    manifest["files"] = files

    missing = [key for key in _REQUIRED if not manifest.get(key)]
    if missing:
        raise SystemExit(f"manifest is missing required fields: {', '.join(missing)}")

    members = [
        ("info", pprint.pformat(manifest).encode() + b"\n"),
        ("info.json", json.dumps(manifest).encode()),
        *((f"{part}.tar", part_tar) for part, part_tar in part_tars.items()),
    ]
    with tarfile.open(name=str(output), mode="w:gz") as tar:
        for name, content in members:
            tinfo, fobj = _tar_member(name, content, mtime, 0o644)
            tar.addfile(tinfo, fobj)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path, help="JSON manifest spec")
    parser.add_argument("--output", required=True, type=Path, help="output .mkp path")
    parser.add_argument(
        "--mtime",
        type=int,
        default=int(time.time()),
        help="archive mtime (default: now; pass 0 for reproducible builds)",
    )
    args = parser.parse_args(argv)

    if not args.manifest.is_file():
        parser.error(f"manifest not found: {args.manifest}")

    build_mkp(json.loads(args.manifest.read_text()), args.output, args.mtime)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
