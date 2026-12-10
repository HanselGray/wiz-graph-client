#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# oracle-install.sh: create a fresh virtual environment with the differential oracle (graphql-core, exact version, hash-pinned).
#
#   scripts/oracle-install.sh <venv dir outside the repository>
#
# 1. checks that every pinned hash in tools/oracle/requirements.txt is the sha256 that PyPI's JSON API publishes for that
#    exact release (fails closed if PyPI disagrees or is unreachable);
# 2. creates the venv with uv (it must not exist yet; no pip is seeded into it) and runs
#      uv pip install --no-config --require-hashes --no-deps --only-binary :all: --index-url https://pypi.org/simple -r requirements.txt
#    so uv itself refuses any file whose hash differs, any source distribution and any unpinned dependency.  uv ignores every
#    config file (--no-config), uses no cache (--no-cache), is given the interpreter explicitly (--python) and may not
#    download one; the script refuses to run at all while any UV_* or PIP_* variable is set, because those can add an
#    index, redirect the cache, or relax hash checking;
# 3. prints the installed version (the wheel hash is the pinned one; uv verified it before installing).
# Needs uv on PATH.  Public PyPI only.  The oracle is test-only and the binary never imports it.
set -euo pipefail
venv="${1:?usage: oracle-install.sh <venv dir>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
req="$here/tools/oracle/requirements.txt"
parent="$(cd "$(dirname "$venv")" 2>/dev/null && pwd)" || { echo "the parent of the venv directory must exist" >&2; exit 2; }
venv="$parent/$(basename "$venv")"
case "$venv" in "$here"/*) echo "the venv must be outside the repository" >&2; exit 2;; esac
[ ! -e "$venv" ] || { echo "$venv exists; the oracle venv is created fresh for each run" >&2; exit 2; }

# Refuse, do not merely ignore: UV_INDEX_URL, UV_EXTRA_INDEX_URL, UV_INDEX, UV_DEFAULT_INDEX, UV_CONFIG_FILE, UV_CACHE_DIR,
# UV_INSECURE_HOST and the rest of the UV_* family, and the PIP_* family, would each change what is installed or how it is checked.
bad="$(compgen -e | grep -E '^(UV_|PIP_)' | sort | tr '\n' ' ' || true)"
[ -z "$bad" ] || { echo "refusing to run with these variables set (names only): $bad" >&2; exit 2; }
uv="$(command -v uv)" && [ "${uv#/}" != "$uv" ] || { echo "uv is not on PATH as an absolute path" >&2; exit 2; }
py="$(command -v python3)" && [ "${py#/}" != "$py" ] || { echo "python3 is not on PATH as an absolute path" >&2; exit 2; }
cd /   # no project file, uv.toml or .python-version can be discovered from the working directory

"$py" -I - "$req" <<'EOF'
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

"$uv" venv --quiet --no-config --no-project --no-python-downloads --python-preference only-system --python "$py" "$venv"
"$uv" pip install --quiet --no-config --no-cache --no-python-downloads --python "$venv/bin/python" --link-mode copy \
  --require-hashes --no-deps --only-binary :all: --index-url https://pypi.org/simple -r "$req"
"$venv/bin/python" -c "import graphql; print('oracle installed: graphql-core', graphql.__version__)"
