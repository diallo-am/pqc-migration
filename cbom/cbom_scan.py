#!/usr/bin/env python3
"""cbom_scan.py v0.5 : détecteur crypto statique, ELF-aware, avec niveaux de confiance -> CycloneDX 1.6 CBOM.
Usage : python cbom/cbom_scan.py <fichier|dossier> -o cbom.json [--min-confidence low|medium|high]
Règles de confiance :
  high   = source structurée (table de symboles ELF, OID dans un fichier DER, clé PEM)
  medium = chaîne libre dans un binaire (peut être une simple constante)
  low    = fichier texte, ou OID court dans un binaire non DER """
import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

LOW, MED, HIGH = 1, 2, 3
LEVELS = {"low": LOW, "medium": MED, "high": HIGH}
LABELS = {v: k for k, v in LEVELS.items()}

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
DER_SUFFIXES = {".der", ".crt", ".cer", ".p7b", ".p12"}
PEM_PRIV = re.compile(
    rb"-----BEGIN (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----\s+[A-Za-z0-9+/=:,\- \r\n]{60,}?"
    rb"-----END (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----")
MAX_SIZE = 64 * 1024 * 1024

OPENSSL_QUERIES = {
    "-signature-algorithms": {
        "RSA": r"\brsa\b|rsaencryption|rsa-pss",
        "ECDSA": r"ecdsa",
        "Ed25519": r"ed25519",
        "ML-DSA": r"ml-?dsa|dilithium",
        "SLH-DSA": r"slh-?dsa|sphincs",
    },
    "-key-exchange-algorithms": {
        "ECDH": r"\becdh\b",
        "X25519": r"x25519",
        "ML-KEM": r"ml-?kem|kyber",
    },
    "-kem-algorithms": {
        "ML-KEM": r"ml-?kem|kyber",
    },
}

def elf_symbols(path: Path):
    """Retourne (définis, importés) : ensembles de noms de symboles (bytes), .symtab et .dynsym."""
    defined, undefined = set(), set()
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                target = undefined if sym["st_shndx"] == "SHN_UNDEF" else defined
                target.add(sym.name.encode("utf-8", "replace"))
    return defined, undefined


def _oid_conf(path: Path, oid: bytes, text: bool) -> int:
    if path.suffix.lower() in DER_SUFFIXES:
        return HIGH
    if text:
        return LOW
    return LOW if len(oid) <= 5 else MED


def _record(found: dict, key, method: str, path: Path, conf: int):
    entry = found.setdefault(key, {"methods": {}, "conf": 0})
    entry["methods"].setdefault(method, set()).add(str(path))
    entry["conf"] = max(entry["conf"], conf)


def introspect_openssl(found: dict, binary: str = "openssl") -> int:
    """Interroge un binaire openssl 3.x : capacités réellement disponibles (providers inclus).
    Retourne le nombre de familles trouvées."""
    hits = 0
    for flag, families in OPENSSL_QUERIES.items():
        try:
            r = subprocess.run([binary, "list", flag], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            continue
        for algo, rx in families.items():
            if re.search(rx, r.stdout, re.I):
                _record(found, (algo, None), "openssl-introspection", f"{binary} list {flag}", HIGH)
                hits += 1
    return hits

def _family_from_pkey(name: str):
    n = name.lower()
    if "rsa" in n:
        return "RSA"
    if "ed25519" in n:
        return "Ed25519"
    if "ml-dsa" in n or "mldsa" in n:
        return "ML-DSA"
    if "ec" in n:
        return "ECDSA"
    return None


def probe_tls(found: dict, target: str, openssl_bin: str = "openssl",
              cafile: str = None, groups: str = None, cert: str = None, key: str = None) -> dict:
    """Sonde active HOTE:PORT via 'openssl s_client'. Enregistre ce qui est négocié (rôle usage)."""
    cmd = [openssl_bin, "s_client", "-connect", target]
    if cafile:
        cmd += ["-CAfile", cafile]
    if groups:
        cmd += ["-groups", groups]
    if cert and key:
        cmd += ["-cert", cert, "-key", key]
    try:
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"target": target, "ok": False, "error": str(e)}
    out = r.stdout + r.stderr
    pk = re.search(r"a:PKEY:\s*([\w.-]+),\s*(\d+)\s*\(bit\)", out)
    if not pk:
        why = re.search(r"(alert [a-z ]+|no shared \w+|handshake failure|connect:errno=\d+|Connection refused)",
                        out, re.I)
        return {"target": target, "ok": False,
                "error": why.group(1).strip() if why else "handshake sans certificat exploitable"}
    where = f"tls://{target}"
    info = {"target": target, "ok": True, "cert_key": f"{pk.group(1)} {pk.group(2)} bits"}
    proto = re.search(r"Protocol\s*:\s*(TLSv[\d.]+)", out) or re.search(r"New,\s*(TLSv[\d.]+)", out)
    cipher = re.search(r"Cipher\s*:\s*(\S+)", out) or re.search(r"Cipher is\s+(\S+)", out)
    info["protocol"] = proto.group(1) if proto else "?"
    info["cipher"] = cipher.group(1) if cipher else "?"

    fam = _family_from_pkey(pk.group(1))
    if fam:
        _record(found, (fam, None), "tls-probe", where, HIGH)
    grp = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key)\s*:\s*([^,\s]+)", out, re.I)
    if grp:
        g = grp.group(1)
        gl = g.lower()
        info["group"] = g
        if "x25519" in gl:
            _record(found, ("X25519", None), "tls-probe", where, HIGH)
        m = re.search(r"mlkem[-_]?(\d+)", g, re.I)
        if m:
            _record(found, ("ML-KEM", m.group(1)), "tls-probe", where, HIGH)
        elif re.search(r"secp|prime256|p-?\d{3}", gl):
            _record(found, ("ECDH", None), "tls-probe", where, HIGH)
    return info

def scan_file(path: Path, found: dict, pems: dict):
    try:
        if path.stat().st_size > MAX_SIZE:
            return
        data = path.read_bytes()
    except OSError:
        return
    text = b"\x00" not in data[:4096]

    # 1) Tables de symboles ELF : source structurée -> high
    if data[:4] == b"\x7fELF":
        try:
            defined, undefined = elf_symbols(path)
        except (ELFError, OSError, ValueError, KeyError):
            defined, undefined = set(), set()
        for names, method in ((defined, "elf-symbole-défini"), (undefined, "elf-symbole-importé")):
            blob = b"\x00".join(sorted(names))
            for rx, algo in PATTERNS:
                if rx.search(blob):
                    _record(found, (algo, None), method, path, HIGH)

    # 2) Chaînes libres : jamais plus que medium (peut être une simple constante)
    str_conf = LOW if text else MED
    for rx, algo in PATTERNS:
        if rx.search(data):
            _record(found, (algo, None), "symbole/chaîne", path, str_conf)

    # 3) OID DER et clés privées PEM
    for oid, key in OIDS.items():
        if oid in data:
            _record(found, key, "oid-der", path, _oid_conf(path, oid, text))
    if PEM_PRIV.search(data):
        pems.setdefault("private-key", set()).add(str(path))


def component(key, entry):
    algo, param = key
    prim, funcs, vuln = ALGOS[algo]
    name = f"{algo}-{param}" if param else algo
    ap = {"primitive": prim, "cryptoFunctions": funcs}
    if param:
        ap["parameterSetIdentifier"] = param
    if vuln:
        ap["nistQuantumSecurityLevel"] = 0
    methods = entry["methods"]
    role = []
    if "elf-symbole-défini" in methods or "openssl-introspection" in methods:
        role.append("capability")
    if "elf-symbole-importé" in methods or "tls-probe" in methods:
        role.append("usage")
    locs = sorted({p for s in methods.values() for p in s})[:20]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{name.lower()}",
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
        "properties": [
            {"name": "pqc:quantum-vulnerable", "value": str(vuln).lower()},
            {"name": "scanner:methods", "value": ",".join(sorted(methods))},
            {"name": "scanner:confidence", "value": LABELS[entry["conf"]]},
            {"name": "scanner:role", "value": ",".join(role) or "unknown"},
        ],
        "evidence": {"occurrences": [{"location": p} for p in locs]},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?")
    ap.add_argument("--probe", action="append", default=[], metavar="HOTE:PORT",
                    help="sonde TLS active (répétable)")
    ap.add_argument("--probe-ca", default=None, help="CA pour vérifier le certificat")
    ap.add_argument("--probe-groups", default=None, help="force -groups (ex. X25519MLKEM768)")
    ap.add_argument("-o", "--output", default="cbom.json")
    ap.add_argument("--min-confidence", choices=list(LEVELS), default="low",
                    help="ne garde que les détections de ce niveau ou plus (défaut : low = tout)")
    ap.add_argument("--introspect-openssl", action="store_true",
                    help="interroge aussi 'openssl list' (capacités des providers)")
    ap.add_argument("--openssl-bin", default="openssl", help="binaire openssl à interroger")
    ap.add_argument("--probe-cert")
    ap.add_argument("--probe-key")
    args = ap.parse_args()

    root = Path(args.target) if args.target else None
    if root is None:
        files = []
    else:
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
    found, pems = {}, {}
    for f in files:
        scan_file(f, found, pems)

    for tgt in args.probe:
        print("sonde TLS :", probe_tls(found, tgt, args.openssl_bin, args.probe_ca, args.probe_groups, args.probe_cert, args.probe_key))
    if args.introspect_openssl:
        n = introspect_openssl(found, args.openssl_bin)
        print(f"introspection OpenSSL : {n} familles trouvées")
    threshold = LEVELS[args.min_confidence]

    kept = {k: e for k, e in found.items() if e["conf"] >= threshold}
    comps = [component(k, e) for k, e in sorted(kept.items(), key=lambda kv: str(kv[0]))]
    for kind, paths in pems.items():
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/material/{kind}",
            "name": "clé privée PEM embarquée",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": "private-key"}},
            "properties": [{"name": "scanner:severity", "value": "high"},
                           {"name": "scanner:confidence", "value": "high"}],
            "evidence": {"occurrences": [{"location": p} for p in sorted(paths)[:20]]},
        })

    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "cbom_scan", "version": "0.5"}]},
        },
        "components": comps,
    }
    Path(args.output).write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    dropped = len(found) - len(kept)
    print(f"{len(files)} fichiers analysés, {len(comps)} actifs crypto -> {args.output}"
          + (f" ({dropped} écartés sous le seuil {args.min_confidence})" if dropped else ""))


if __name__ == "__main__":
    main()
