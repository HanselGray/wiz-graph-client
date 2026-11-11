#!/usr/bin/env python3
"""differential-gate.py: compare the Go gate with the the baseline gate (and graphql-core when installed) over a corpus.

Input: the JSONL written by the Go test TestDumpDifferentialCorpus (WIZ_DIFF_OUT=...): one record per document with the Go
verdict.  Each document is run through the the baseline gate (wizgql.gate.check_document, loaded read-only from
--python-src) and, if the module is importable, through graphql-core's parser.  Verdicts are compared:

  both accept / both refuse                      agreement
  Go refuses, Python accepts                     safe direction: logged and counted
  Go accepts, Python refuses                     counted by Python's reason; a refusal that says the document has a non-query
                                                 top-level definition or not exactly one operation is UNSAFE (release blocker)
  Go accepts, graphql-core finds a non-query     UNSAFE (release blocker)  [graphql-core oracle: SKIPPED when not installed]

Exit status: 0 no unsafe disagreement, 1 at least one unsafe disagreement, 2 usage or input error.  Output: a JSON summary
to --out (create-exclusive: it never overwrites).  Nothing is written to the repository.

Usage: python3 scripts/differential-gate.py --corpus corpus.jsonl --python-src <a sibling directory> --out summary.json
"""
import argparse
import base64
import collections
import json
import sys


def load_python_gate(src):
    sys.dont_write_bytecode = True
    sys.path.insert(0, src)
    from wizgql.gate import check_document          # noqa: E402  (stdlib-only module of the the baseline package)
    from wizgql.errors import WizGateRefused         # noqa: E402
    return check_document, WizGateRefused


def load_graphql_core():
    try:
        import graphql                                # noqa: F401
        from graphql import parse
        from graphql.language import ast as gast
        return parse, gast
    except ImportError:
        return None, None


UNSAFE_PY_REASONS = ("top-level definition 'mutation'", "top-level definition 'subscription'", "exactly one operation is required")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--python-src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sample", type=int, default=8)
    a = ap.parse_args()
    check, Refused = load_python_gate(a.python_src)
    gparse, gast = load_graphql_core()
    stats = collections.Counter()
    by_src = collections.defaultdict(collections.Counter)
    py_refusal_reasons = collections.Counter()
    samples = collections.defaultdict(list)
    unsafe = []
    gc_stats = collections.Counter()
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
                check(doc)
                py, why = "accept", ""
            except Refused as e:
                py, why = "refuse", str(e)
            except Exception as e:                       # a crash of the oracle is itself a finding
                py, why = "crash", type(e).__name__
            n += 1
            key = go + "/" + py
            stats[key] += 1
            by_src[rec["src"]][key] += 1
            if go == "accept" and py != "accept":
                reason = why.split(": ", 1)[-1][:70]
                py_refusal_reasons[reason] += 1
                if len(samples[reason]) < a.sample:
                    samples[reason].append(doc[:120])
                if py == "crash" or any(u in why for u in UNSAFE_PY_REASONS):
                    unsafe.append({"oracle": "python-gate", "why": why, "doc": doc[:300]})
            elif go == "refuse" and py == "accept" and len(samples["go-refuses-py-accepts"]) < a.sample:
                samples["go-refuses-py-accepts"].append(doc[:120])
            if gparse is not None and go == "accept":
                try:
                    tree = gparse(doc)
                    ops = [d for d in tree.definitions if isinstance(d, gast.OperationDefinitionNode)]
                    bad = [d for d in ops if d.operation.value != "query"]
                    if len(ops) != 1 or bad:
                        unsafe.append({"oracle": "graphql-core", "why": "not exactly one query operation", "doc": doc[:300]})
                        gc_stats["unsafe"] += 1
                    else:
                        gc_stats["agree"] += 1
                except Exception:
                    gc_stats["graphql-core refuses a document Go accepts (not a non-query: logged)"] += 1
    summary = {
        "documents": n,
        "python_gate": dict(stats),
        "by_source": {k: dict(v) for k, v in by_src.items()},
        "go_accepts_python_refuses_by_reason": py_refusal_reasons.most_common(25),
        "samples": {k: v for k, v in samples.items()},
        "graphql_core": ("SKIPPED: graphql-core is not installed in this environment" if gparse is None else dict(gc_stats)),
        "unsafe_disagreements": len(unsafe),
        "unsafe_examples": unsafe[:20],
    }
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=True)
        f.write("\n")
    print(json.dumps({k: summary[k] for k in ("documents", "python_gate", "graphql_core", "unsafe_disagreements")}, indent=1))
    return 1 if unsafe else 0


if __name__ == "__main__":
    sys.exit(main())
