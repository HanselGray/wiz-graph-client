#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""differential-gate.py: compare the Go gate with graphql-core over a corpus.

Input: the JSONL written by the Go test TestDumpDifferentialCorpus (WIZ_DIFF_OUT=...). It holds one record per document
with the Go verdict. The script parses each document with graphql-core and compares the verdicts:

  both accept, or both refuse                    agreement
  Go refuses, graphql-core accepts               safe direction, counted
  Go accepts, graphql-core refuses               blocker: counted, reasons listed, exit 1
  Go accepts, graphql-core finds a non-query     unsafe: counted, exit 1

graphql-core must be importable. Install it with scripts/oracle-install.sh into a virtual environment outside the repository.

Exit status: 0 when there is no unsafe disagreement, 1 when there is at least one, 2 on a usage or input error.
The JSON summary goes to --out. The script creates that file exclusively and never overwrites it. It writes nothing else.

Usage: python3 scripts/differential-gate.py --corpus corpus.jsonl --out summary.json
"""
import argparse
import base64
import collections
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sample", type=int, default=8)
    a = ap.parse_args()
    try:
        import graphql
        from graphql import parse
        from graphql.language import ast as gast
    except ImportError:
        print("graphql-core is not installed; run scripts/oracle-install.sh and use that environment", file=sys.stderr)
        return 2
    stats = collections.Counter()
    by_src = collections.defaultdict(collections.Counter)
    unsafe = []
    blockers = []
    reasons = collections.Counter()
    safe_samples = []
    n = 0
    with open(a.corpus, encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            raw = base64.b64decode(rec["doc_b64"])
            go = rec["go"]
            try:
                doc = raw.decode("utf-8")
            except UnicodeDecodeError:
                doc = raw.decode("utf-8", "surrogateescape")
            try:
                tree = parse(doc)
                ops = [d for d in tree.definitions if isinstance(d, gast.OperationDefinitionNode)]
                gc = "accept" if (len(ops) == 1 and ops[0].operation.value == "query") else "nonquery"
                why = ""
            except Exception as e:  # a syntax error, or a parser limit: graphql-core refuses
                gc = "refuse"
                why = (type(e).__name__ + ": " + str(getattr(e, "message", "") or "")).split("\n")[0][:90]
            n += 1
            key = go + "/" + gc
            stats[key] += 1
            by_src[rec["src"]][key] += 1
            if go == "accept" and gc == "nonquery":
                unsafe.append({"why": "parses as not exactly one query operation", "doc": doc[:300]})
            elif go == "accept" and gc == "refuse":
                blockers.append({"why": why, "doc": doc[:300]})
                reasons[why[:70]] += 1
            elif go == "refuse" and gc == "accept" and len(safe_samples) < a.sample:
                safe_samples.append(doc[:120])
    summary = {
        "documents": n,
        "graphql_core_version": graphql.__version__,
        "verdicts_go_over_graphql_core": dict(stats),
        "by_source": {k: dict(v) for k, v in by_src.items()},
        "go_accepts_graphql_core_refuses": len(blockers),
        "go_accepts_graphql_core_refuses_by_reason": reasons.most_common(25),
        "go_refuses_graphql_core_accepts_samples": safe_samples,
        "unsafe_disagreements": len(unsafe),
        "blockers": len(unsafe) + len(blockers),
        "examples": blockers[:a.sample],
        "unsafe_examples": unsafe[:20],
    }
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=True)
        f.write("\n")
    print(json.dumps({k: summary[k] for k in ("documents", "verdicts_go_over_graphql_core", "unsafe_disagreements", "blockers")}, indent=1))
    return 1 if (unsafe or blockers) else 0


if __name__ == "__main__":
    sys.exit(main())
