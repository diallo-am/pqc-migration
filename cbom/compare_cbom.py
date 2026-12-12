#!/usr/bin/env python3
"""cbom/compare_cbom.py : compare plusieurs CBOM CycloneDX (états de la migration) en tableau Markdown.
Usage : python cbom/compare_cbom.py etat0=reports/cbom_esp32_etat0.json etat1=reports/cbom_esp32_etat1.json \
            etat2=reports/cbom_esp32_etat2.json -o docs/preuves/16_comparaison_cbom.md
Les états sont comparés dans l'ordre donné. Seuls les actifs de type « algorithm » sont pris en compte."""
import argparse
import json
from pathlib import Path


def load(path: str):
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    tool = bom.get("metadata", {}).get("tools", {}).get("components", [{}])[0]
    assets = {}
    for c in bom.get("components", []):
        cp = c.get("cryptoProperties", {})
        if cp.get("assetType") != "algorithm":
            continue
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        ap = cp.get("algorithmProperties", {})
        assets[c["name"]] = {
            "vuln": props.get("pqc:quantum-vulnerable") == "true",
            "level": ap.get("nistQuantumSecurityLevel"),
            "funcs": "/".join(ap.get("cryptoFunctions", [])) or "?",
            "role": props.get("scanner:role", "?"),
            "conf": props.get("scanner:confidence", "?"),
            "param": props.get("scanner:parameter-source", ""),
        }
    return assets, f"{tool.get('name', '?')} {tool.get('version', '?')}"


def cell(a):
    if a is None:
        return "—"
    kind = "vulnérable" if a["vuln"] else "résistant"
    lvl = "?" if a["level"] is None else a["level"]
    extra = f", paramètre {a['param']}" if a["param"] else ""
    return f"{kind} · niv. {lvl} · {a['funcs']} · {a['role']} ({a['conf']}{extra})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("states", nargs="+", metavar="NOM=FICHIER")
    ap.add_argument("-o", "--output")
    args = ap.parse_args()

    names, data, tools = [], [], []
    for spec in args.states:
        name, sep, path = spec.partition("=")
        if not sep:
            raise SystemExit(f"argument attendu sous la forme NOM=FICHIER (reçu : {spec!r})")
        assets, tool = load(path)
        names.append(name)
        data.append(assets)
        tools.append(tool)

    algos = sorted({a for d in data for a in d}, key=lambda a: (not any(d.get(a, {}).get("vuln") for d in data), a))
    lines = ["| Algorithme | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for a in algos:
        lines.append(f"| {a} | " + " | ".join(cell(d.get(a)) for d in data) + " |")
    lines.append("| **Actifs détectés** | " + " | ".join(f"**{len(d)}**" for d in data) + " |")
    lines.append("| dont vulnérables au quantique | " + " | ".join(str(sum(a["vuln"] for a in d.values())) for d in data) + " |")
    lines.append("| dont résistants | " + " | ".join(str(sum(not a["vuln"] for a in d.values())) for d in data) + " |")

    out = ["\n".join(lines), "", "Changements entre états consécutifs :"]
    for i in range(1, len(data)):
        prev, cur = data[i - 1], data[i]
        added, removed = sorted(set(cur) - set(prev)), sorted(set(prev) - set(cur))
        changed = sorted(a for a in set(cur) & set(prev) if cell(cur[a]) != cell(prev[a]))
        out.append(f"- {names[i - 1]} → {names[i]} : "
                   f"ajoutés {added or 'aucun'} ; retirés {removed or 'aucun'} ; modifiés {changed or 'aucun'}")
    if len(set(tools)) > 1:
        out += ["", "Attention : versions de scanner différentes (" + ", ".join(sorted(set(tools))) +
                "). Rescanner tous les états avec la même version avant de comparer."]
    else:
        out += ["", f"Scanner : {tools[0]} (identique pour tous les états)."]
    text = "\n".join(out) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
