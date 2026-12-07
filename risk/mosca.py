#!/usr/bin/env python3
"""risk/mosca.py : croise un CBOM et context.yaml (inégalité de Mosca) -> tableau de priorisation.
Usage : python risk/mosca.py reports/cbom.json risk/context.yaml -o reports/priorisation.md [--z-year 2040]"""
import argparse
import json
from pathlib import Path

import yaml

TIERS = ["P3 surveiller", "P2 à planifier", "P1 critique"]


def cbom_families(path):
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    fams = {}
    for c in bom.get("components", []):
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if "pqc:quantum-vulnerable" in props:
            fams[c["name"]] = props["pqc:quantum-vulnerable"] == "true"
    return fams


def assess(asset, fams, horizon):
    gap = asset["shelf_life_years"] + asset["migration_years"] - horizon   # X + Y - Z
    present = [f for f in asset["uses"] if f in fams]
    vulnerable = [f for f in present if fams[f]]
    missing = [f for f in asset["uses"] if f not in fams]
    if not vulnerable:
        return None, gap, vulnerable, missing
    tier = 2 if gap > 5 else 1 if gap > 0 else 0
    # confidentialité exposée au réseau : "harvest now, decrypt later" -> un niveau de plus
    if asset["function"] == "confidentiality" and asset.get("exposure") == "network":
        tier = min(2, tier + 1)
    return TIERS[tier], gap, vulnerable, missing


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cbom")
    ap.add_argument("context")
    ap.add_argument("-o", "--output", default="reports/priorisation.md")
    ap.add_argument("--z-year", type=int, default=None, help="surcharge l'horizon du scénario")
    args = ap.parse_args()

    ctx = yaml.safe_load(Path(args.context).read_text(encoding="utf-8"))
    z = args.z_year or ctx["scenario"]["z_year"]
    horizon = z - ctx["scenario"]["now"]
    fams = cbom_families(args.cbom)

    rows = []
    for a in ctx["assets"]:
        tier, gap, vuln, missing = assess(a, fams, horizon)
        notes = []
        if a.get("rt_constrained"):
            notes.append("contrainte RT : mesurer l'impact avant migration")
        if missing:
            notes.append("non détecté dans le CBOM : " + ", ".join(missing))
        rows.append((tier or "hors périmètre (aucune primitive vulnérable)", gap, a, vuln, notes))

    order = {t: i for i, t in enumerate(reversed(TIERS))}
    rows.sort(key=lambda r: (order.get(r[0], 9), -r[1]))

    lines = [f"# Priorisation (Mosca) : horizon Z = {z} ({horizon} ans)", "",
             f"CBOM : `{args.cbom}`", "",
             "| Actif | Fonction | X (ans) | Y (ans) | X+Y−Z | Primitives vulnérables | Priorité | Notes |",
             "|---|---|---|---|---|---|---|---|"]
    for tier, gap, a, vuln, notes in rows:
        lines.append(f"| {a['name']} | {a['function']} | {a['shelf_life_years']} | {a['migration_years']} | "
                     f"{gap:+d} | {', '.join(vuln) or '-'} | {tier} | {'; '.join(notes) or '-'} |")
    Path(args.output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
