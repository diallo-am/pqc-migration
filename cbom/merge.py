#!/usr/bin/env python3
"""cbom/merge.py : fusionne plusieurs CBOM CycloneDX (clé : bom-ref) en un seul.
Usage : python cbom/merge.py a.json b.json c.json -o reports/cbom_avant.json"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

RANK = {"low": 1, "medium": 2, "high": 3}


def props(c):
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def merge_into(a, b):
    pa, pb = props(a), props(b)
    out = dict(pa)
    for k, v in pb.items():
        out.setdefault(k, v)
    for key in ("scanner:methods", "scanner:role"):
        vals = {v for v in (pa.get(key, "") + "," + pb.get(key, "")).split(",") if v}
        if len(vals) > 1:
            vals.discard("unknown")
        if vals:
            out[key] = ",".join(sorted(vals))
    out["scanner:confidence"] = max(pa.get("scanner:confidence", "low"), pb.get("scanner:confidence", "low"),
                                    key=lambda x: RANK.get(x, 0))
    a["properties"] = [{"name": k, "value": v} for k, v in out.items()]
    seen = {o["location"] for o in a.get("evidence", {}).get("occurrences", [])}
    for o in b.get("evidence", {}).get("occurrences", []):
        if o["location"] not in seen:
            a.setdefault("evidence", {}).setdefault("occurrences", []).append(o)
            seen.add(o["location"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("-o", "--output", required=True)
    args = ap.parse_args()
    merged = {}
    for path in args.inputs:
        for c in json.loads(Path(path).read_text(encoding="utf-8")).get("components", []):
            ref = c["bom-ref"]
            if ref in merged:
                merge_into(merged[ref], c)
            else:
                merged[ref] = json.loads(json.dumps(c))
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "cbom_merge", "version": "0.1"}]},
            "properties": [{"name": "merge:source", "value": p} for p in args.inputs],
        },
        "components": [merged[k] for k in sorted(merged)],
    }
    Path(args.output).write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(args.inputs)} CBOM fusionnés -> {len(merged)} actifs -> {args.output}")


if __name__ == "__main__":
    main()
