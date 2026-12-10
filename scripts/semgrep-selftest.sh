#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# semgrep-selftest.sh: prove that every repo rule in semgrep/wiz-graph-client-rules.yaml fires on deliberately bad code
# (semgrep/testdata/), so a rule that silently stopped matching is noticed.  Read-only; writes nothing in the repository.
# Exit 0 when every rule id produced at least one finding.
# Usage: scripts/semgrep-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
semgrep scan --metrics=off --config semgrep/wiz-graph-client-rules.yaml --no-git-ignore --json -o "$out" semgrep/testdata >/dev/null 2>&1 || true
python3 -I - "$out" <<'EOF'
import json, re, sys
found = {r["check_id"].split(".")[-1] for r in json.load(open(sys.argv[1]))["results"]}
rules = re.findall(r"^  - id: (\S+)", open("semgrep/wiz-graph-client-rules.yaml").read(), re.M)
missing = [r for r in rules if r not in found]
print("rules: %d, firing on the bad fixtures: %d" % (len(rules), len(rules) - len(missing)))
if missing:
    print("NOT FIRING:", ", ".join(missing))
    sys.exit(1)
EOF
