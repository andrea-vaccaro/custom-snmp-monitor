#!/usr/bin/env bash
# Builds a fresh custom-snmp-monitor MKP and installs it on a local OMD site.
#
# Bumps manifest.json's patch version before building: the site's package
# manager keys installed packages by (name, version), so re-adding/enabling an
# already-installed version number is a no-op and silently keeps the old
# content. Bumping every run guarantees each deploy is actually picked up.
#
# The site-side steps (mkp add/enable/disable, restart) need to run as the
# site user, which requires root - this script shells out via `sudo su -
# <site>`, so it will prompt for your sudo password once. Run it from a real
# terminal: sudo cannot prompt when there is none (e.g. Claude Code's `!`).
# sudo is checked before anything is built, and a failed install restores the
# previous version in manifest.json, so no version number is used up.
#
# Restarts the whole site (`omd restart`): apache must reload to show the new
# rule in Setup, and the core and its helpers must load the new plugins.
#
# Usage: ./deploy.sh [site] [--no-tests]
#   site        defaults to v300
#   --no-tests  skip running the unit tests before building
set -euo pipefail
cd "$(dirname "$0")"

NAME="custom-snmp-monitor"
SITE="v300"
RUN_TESTS=1
for arg in "$@"; do
  case "$arg" in
    --no-tests) RUN_TESTS=0 ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) SITE="$arg" ;;
  esac
done

if [[ ! -e "/omd/sites/$SITE" ]]; then
  echo "Site '$SITE' does not exist (see 'omd sites')." >&2
  exit 1
fi

VERSION_DIR=$(readlink -f "/omd/versions/$(omd version -b "$SITE")")

# The MIB tables of the OID browser, for the MIB source commit in tools/mibs.lock. Does nothing
# if they are up to date; after an update of the lock file it takes about 10 minutes.
# Before sudo: its authentication would expire meanwhile.
python3 tools/gen_mib_tables.py "$VERSION_DIR"

# The tests run with the site's own Python, so they use its Checkmk plugin APIs. Some Checkmk
# builds ship without pytest: then it is installed once into .test-deps/ (not in git), per
# Python version, and only put on the path of the test run. Before sudo, like the MIB tables.
SITE_PYTHON=(env LD_LIBRARY_PATH="$VERSION_DIR/lib" "$VERSION_DIR/bin/python3")
TEST_PYTHONPATH=""
if (( RUN_TESTS )) && ! "${SITE_PYTHON[@]}" -c "import pytest" 2>/dev/null; then
  TEST_PYTHONPATH="$PWD/.test-deps/$("${SITE_PYTHON[@]}" -c 'import sys; print(f"py{sys.version_info[0]}.{sys.version_info[1]}")')"
  if ! PYTHONPATH="$TEST_PYTHONPATH" "${SITE_PYTHON[@]}" -c "import pytest" 2>/dev/null; then
    echo "$VERSION_DIR has no pytest, installing it into ${TEST_PYTHONPATH#"$PWD/"}..."
    rm -rf "$TEST_PYTHONPATH"
    # pip's output only on failure: it also complains about unrelated packages of the site.
    if ! pip_output=$("${SITE_PYTHON[@]}" -m pip install --quiet --disable-pip-version-check \
        --target "$TEST_PYTHONPATH" pytest 2>&1); then
      echo "$pip_output" >&2
      echo "Could not install pytest. Use --no-tests to deploy without running the tests." >&2
      exit 1
    fi
  fi
fi

# Authenticate first, so a missing terminal or a wrong password fails before the
# version is bumped.
if ! sudo -v; then
  echo "sudo authentication failed. Run ./deploy.sh from your own terminal:" >&2
  echo "sudo needs one to ask for your password (and security key touch)." >&2
  exit 1
fi

if (( RUN_TESTS )); then
  echo "Running unit tests with $VERSION_DIR/bin/python3..."
  PYTHONPATH="$TEST_PYTHONPATH" "${SITE_PYTHON[@]}" -m pytest -q -p no:cacheprovider tests
  if command -v node >/dev/null; then
    echo "Running OID browser tests with node..."
    node --test "tests/js/*.mjs"
  else
    echo "node not found, skipping the OID browser tests."
  fi
fi

OLD_VERSION=$(python3 -c "import json; print(json.load(open('manifest.json'))['version'])")
NEW_VERSION=$(python3 - <<'PY'
import json

path = "manifest.json"
with open(path) as f:
    manifest = json.load(f)
major, minor, patch = manifest["version"].split(".")
manifest["version"] = f"{major}.{minor}.{int(patch) + 1}"
with open(path, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
print(manifest["version"])
PY
)

restore_version() {
  echo "Deploy failed, restoring version $OLD_VERSION in manifest.json." >&2
  python3 - "$OLD_VERSION" <<'PY'
import json
import sys

with open("manifest.json") as f:
    manifest = json.load(f)
manifest["version"] = sys.argv[1]
with open("manifest.json", "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY
  rm -f "$MKP_FILE"
}

echo "Building $NAME $NEW_VERSION (was $OLD_VERSION)..."
MKP_FILE="${NAME}-${NEW_VERSION}.mkp"
trap restore_version ERR
python3 build_mkp.py --manifest manifest.json --output "$MKP_FILE"

# The site user can't read anything under our home directory (mode 750), so
# stage the package somewhere world-readable first.
TMP_MKP="/tmp/${MKP_FILE}"
cp "$MKP_FILE" "$TMP_MKP"
chmod 644 "$TMP_MKP"
trap 'rm -f "$TMP_MKP"' EXIT

echo "Installing on site '$SITE' (sudo password may be required)..."
sudo su - "$SITE" -c "
  set -e
  mkp add '$TMP_MKP'
  mkp enable $NAME $NEW_VERSION
  mkp disable $NAME $OLD_VERSION 2>/dev/null || true
  omd restart
"

trap - ERR
echo "Deployed $NAME $NEW_VERSION to site $SITE."
echo "Create or edit a 'Custom SNMP monitor' rule, run a service discovery on the host and activate changes."
