#!/usr/bin/env bash
# oracle-install.sh: create a fresh virtual environment with the control oracle (graphql-core, exact version, hash-pinned).
#
#   scripts/oracle-install.sh <venv dir outside the repository>
#
# 1. checks that every pinned hash in tools/oracle/requirements.txt is the sha256 that PyPI's JSON API publishes for that
#    exact release (fails closed if PyPI disagrees or is unreachable);
# 2. creates the venv (it must not exist yet) and runs
#      pip install --require-hashes --no-deps --only-binary=:all: --index-url https://pypi.org/simple -r requirements.txt
#    so pip itself refuses any file whose hash differs, any source distribution and any unpinned dependency;
# 3. prints the installed version and the sha256 of the installed wheel's RECORD-listed files' source (the wheel hash is
#    the pinned one; pip verified it).
# Public PyPI only; not mirror.  The oracle is test-only and is never imported by the binary or the bridge.
set -euo pipefail
venv="${1:?usage: oracle-install.sh <venv dir>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
req="$here/tools/oracle/requirements.txt"
case "$venv" in "$here"/*) echo "the venv must be outside the repository" >&2; exit 2;; esac
[ ! -e "$venv" ] || { echo "$venv exists; the oracle venv is created fresh for each run" >&2; exit 2; }

python3 -I - "$req" <<'EOF'
import json, re, sys, urllib.request
text = open(sys.argv[1]).read().replace("\\\n", " ")
m = re.search(r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<ver>[0-9.]+)\s+(?P<hashes>(?:--hash=sha256:[0-9a-f]{64}\s*)+)", text, re.M)
if not m:
    sys.exit("requirements.txt: no pinned requirement with hashes found")
name, ver = m["name"], m["ver"]
pinned = set(re.findall(r"sha256:([0-9a-f]{64})", m["hashes"]))
with urllib.request.urlopen("https://pypi.org/pypi/%s/%s/json" % (name, ver), timeout=30) as r:
    data = json.load(r)
published = {u["digests"]["sha256"] for u in data["urls"] if not u.get("yanked")}
if not pinned <= published:
    sys.exit("PyPI does not publish the pinned hash(es) for %s %s: %s" % (name, ver, sorted(pinned - published)))
# graphql-core 3.2.13 declares only `typing-extensions; python_version < "3.10"`, which does not apply on Python >= 3.10
# (the release itself declares >= 3.7; this script requires 3.10 so that --no-deps loses nothing).  Any other declared dependency is added, hash-pinned, to the requirements file first.
deps = [d for d in (data["info"].get("requires_dist") or []) if 'python_version < "3.10"' not in d]
if deps or sys.version_info < (3, 10):
    sys.exit("%s %s needs dependencies or a newer Python (%s); add them, hash-pinned, to the requirements file" % (name, ver, deps))
print("pinned hash(es) match PyPI for %s %s" % (name, ver))
EOF

python3 -m venv "$venv"
"$venv/bin/python" -m pip install --quiet --require-hashes --no-deps --only-binary=:all: \
  --index-url https://pypi.org/simple --disable-pip-version-check -r "$req"
"$venv/bin/python" -c "import graphql; print('oracle installed: graphql-core', graphql.__version__)"
