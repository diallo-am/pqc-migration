#!/usr/bin/env python3
"""cbom_scan.py : détecteur crypto statique -> CycloneDX 1.6 CBOM.
Usage : python cbom_scan.py <fichier|dossier> -o cbom.json """
import argparse, json, re
from datetime import datetime, timezone
from pathlib import Path

# famille: (primitive, fonctions, vulnérable_quantique)
ALGOS = {
    "RSA":      ("pke",       ["encrypt", "sign"],             True),
    "ECDSA":    ("signature", ["sign", "verify"],              True),
    "ECDH":     ("key-agree", ["keygen"],                      True),
    "Ed25519":  ("signature", ["sign", "verify"],              True),
    "X25519":   ("key-agree", ["keygen"],                      True),
    "ML-KEM":   ("kem",       ["encapsulate", "decapsulate"],  False),
    "ML-DSA":   ("signature", ["sign", "verify"],              False),
    "SLH-DSA":  ("signature", ["sign", "verify"],              False),
    "LMS":      ("signature", ["sign", "verify"],              False),
    "XMSS":     ("signature", ["sign", "verify"],              False),
}

I = re.I
PATTERNS = [
    (re.compile(rb"mbedtls_rsa_\w+|\bRSA_\w+|EVP_PKEY_RSA|wc_Rsa\w+", I), "RSA"),
    (re.compile(rb"mbedtls_ecdsa_\w+|ECDSA_\w+|wc_ecc_sign\w*", I), "ECDSA"),
    (re.compile(rb"mbedtls_ecdh_\w+|ECDH_\w+|wc_ecc_shared_secret", I), "ECDH"),
    (re.compile(rb"ed25519\w*", I), "Ed25519"),
    (re.compile(rb"x25519\w*|curve25519\w*", I), "X25519"),
    (re.compile(rb"ml[-_]?kem\w*|kyber\w*|OQS_KEM_\w+|wc_MlKem\w*", I), "ML-KEM"),
    (re.compile(rb"ml[-_]?dsa\w*|dilithium\w*|OQS_SIG_ml\w*|wc_dilithium\w*", I), "ML-DSA"),
    (re.compile(rb"slh[-_]?dsa\w*|sphincs\w*", I), "SLH-DSA"),
    (re.compile(rb"\blms_\w+|wc_Lms\w*|\bhss_\w+", I), "LMS"),
    (re.compile(rb"xmss\w*", I), "XMSS"),
]

# OID DER complets (tag 06 + longueur + valeur) -> (famille, paramètre)
H = bytes.fromhex
OIDS = {
    H("06092a864886f70d010101"): ("RSA", None),
    H("06072a8648ce3d0201"):     ("ECDSA", None),   # id-ecPublicKey (ECDSA/ECDH)
    H("06032b6570"):             ("Ed25519", None),
    H("06032b656e"):             ("X25519", None),
    H("0609608648016503040401"): ("ML-KEM", "512"),
    H("0609608648016503040402"): ("ML-KEM", "768"),
    H("0609608648016503040403"): ("ML-KEM", "1024"),
    H("0609608648016503040311"): ("ML-DSA", "44"),
    H("0609608648016503040312"): ("ML-DSA", "65"),
    H("0609608648016503040313"): ("ML-DSA", "87"),
}
PEM_PRIV = re.compile(rb"-----BEGIN (RSA |EC |ENCRYPTED |)PRIVATE KEY-----")
MAX_SIZE = 64 * 1024 * 1024


def scan_file(path: Path, found: dict, pems: dict):
    try:
        if path.stat().st_size > MAX_SIZE:
            return
        data = path.read_bytes()
    except OSError:
        return
    for rx, algo in PATTERNS:
        if rx.search(data):
            found.setdefault((algo, None), {})["symbole/chaîne"] = found.get((algo, None), {}).get("symbole/chaîne", set()) | {str(path)}
    for oid, key in OIDS.items():
        if oid in data:
            found.setdefault(key, {})["oid-der"] = found.get(key, {}).get("oid-der", set()) | {str(path)}
    if PEM_PRIV.search(data):
        pems.setdefault("private-key", set()).add(str(path))


def component(key, methods):
    algo, param = key
    prim, funcs, vuln = ALGOS[algo]
    name = f"{algo}-{param}" if param else algo
    ap = {"primitive": prim, "cryptoFunctions": funcs}
    if param:
        ap["parameterSetIdentifier"] = param
    if vuln:
        ap["nistQuantumSecurityLevel"] = 0
    locs = sorted({p for s in methods.values() for p in s})[:20]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{name.lower()}",
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
        "properties": [
            {"name": "pqc:quantum-vulnerable", "value": str(vuln).lower()},
            {"name": "scanner:methods", "value": ",".join(sorted(methods))},
        ],
        "evidence": {"occurrences": [{"location": p} for p in locs]},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-o", "--output", default="cbom.json")
    args = ap.parse_args()

    root = Path(args.target)
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
    found, pems = {}, {}
    for f in files:
        scan_file(f, found, pems)

    comps = [component(k, m) for k, m in sorted(found.items(), key=lambda kv: str(kv[0]))]
    for kind, paths in pems.items():
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/material/{kind}",
            "name": "clé privée PEM embarquée",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": "private-key"}},
            "properties": [{"name": "scanner:severity", "value": "high"}],
            "evidence": {"occurrences": [{"location": p} for p in sorted(paths)[:20]]},
        })

    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "cbom_scan", "version": "0.1"}]},
        },
        "components": comps,
    }
    Path(args.output).write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(files)} fichiers analysés, {len(comps)} actifs crypto -> {args.output}")


if __name__ == "__main__":
    main()
