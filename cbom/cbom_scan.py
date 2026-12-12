#!/usr/bin/env python3
"""cbom_scan.py v0.6 : détecteur crypto statique, ELF-aware, avec niveaux de confiance -> CycloneDX 1.6 CBOM.
Usage : python cbom/cbom_scan.py <fichier|dossier> -o cbom.json [--min-confidence low|medium|high]
                                 [--param ML-DSA=65] [--infer-all-functions]
Règles de confiance :
  high   = source structurée (table de symboles ELF, OID dans un fichier DER, clé PEM)
  medium = chaîne libre dans un binaire (peut être une simple constante)
  low    = fichier texte, ou OID court dans un binaire non DER
Nouveautés v0.6 (cryptographie post-quantique) :
  - jeu de paramètres détecté (ML-DSA-65, ML-KEM-768, SLH-DSA-SHA2-128s...) dans les symboles, les chaînes,
    les OID, 'openssl list' et la sonde TLS ;
  - nistQuantumSecurityLevel renseigné pour les algorithmes PQ (ML-DSA 2/3/5, ML-KEM 1/3/5, ...) ;
  - --param ALGO=JEU déclare le jeu quand le binaire ne l'indique pas (tracé dans scanner:methods) ;
  - cryptoFunctions déduit des symboles pour les familles PQ : une vérification seule n'annonce plus « sign » ;
  - sonde TLS : certificats PQ sans taille en bits, groupes hybrides (X25519MLKEM768, SecP256r1MLKEM768)
    comptés pour chacune de leurs composantes ;
  - familles ajoutées : FN-DSA, HQC ; propriété pqc:standard. """
import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

VERSION = "0.6"
LOW, MED, HIGH = 1, 2, 3
LEVELS = {"low": LOW, "medium": MED, "high": HIGH}
LABELS = {v: k for k, v in LEVELS.items()}

# famille: (primitive, fonctions par défaut, vulnérable_quantique)
ALGOS = {
    "RSA":      ("pke",       ["encrypt", "sign"],             True),
    "ECDSA":    ("signature", ["sign", "verify"],              True),
    "ECDH":     ("key-agree", ["keygen"],                      True),
    "Ed25519":  ("signature", ["sign", "verify"],              True),
    "X25519":   ("key-agree", ["keygen"],                      True),
    "ML-KEM":   ("kem",       ["encapsulate", "decapsulate"],  False),
    "ML-DSA":   ("signature", ["sign", "verify"],              False),
    "SLH-DSA":  ("signature", ["sign", "verify"],              False),
    "FN-DSA":   ("signature", ["sign", "verify"],              False),
    "HQC":      ("kem",       ["encapsulate", "decapsulate"],  False),
    "LMS":      ("signature", ["sign", "verify"],              False),
    "XMSS":     ("signature", ["sign", "verify"],              False),
}

# normes NIST publiées pour les familles PQ
STANDARD = {"ML-KEM": "FIPS 203", "ML-DSA": "FIPS 204", "SLH-DSA": "FIPS 205",
            "LMS": "NIST SP 800-208", "XMSS": "NIST SP 800-208"}

# catégories de sécurité NIST (CycloneDX : nistQuantumSecurityLevel)
NIST_LEVEL = {
    ("ML-KEM", "512"): 1, ("ML-KEM", "768"): 3, ("ML-KEM", "1024"): 5,
    ("ML-DSA", "44"): 2, ("ML-DSA", "65"): 3, ("ML-DSA", "87"): 5,
    ("FN-DSA", "512"): 1, ("FN-DSA", "1024"): 5,
}
LEVEL_BY_BITS = {"128": 1, "192": 3, "256": 5}   # SLH-DSA et HQC : le niveau suit la taille de sécurité
NO_LEVEL = {"LMS", "XMSS"}                       # à base de hachage : pas de niveau NIST à annoncer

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
    (re.compile(rb"fn[-_]?dsa\w*|falcon[-_]?(?:512|1024)\w*|OQS_SIG_falcon\w*", I), "FN-DSA"),
    (re.compile(rb"\bhqc[-_]\w+|OQS_KEM_hqc\w*", I), "HQC"),
    (re.compile(rb"\blms_\w+|wc_Lms\w*|\bhss_\w+", I), "LMS"),
    (re.compile(rb"xmss\w*", I), "XMSS"),
]

# jeu de paramètres explicite dans un nom ou une chaîne (« kyber512 » n'est pas ML-KEM-512 : volontairement absent)
PARAM_RX = {
    "ML-DSA":  re.compile(rb"ml[-_]?dsa[-_]?(44|65|87)", I),
    "ML-KEM":  re.compile(rb"ml[-_]?kem[-_]?(512|768|1024)", I),
    "SLH-DSA": re.compile(rb"slh[-_]?dsa[-_]?((?:sha2|shake)[-_]?\d{3}[sf])", I),
    "FN-DSA":  re.compile(rb"fn[-_]?dsa[-_]?(512|1024)|falcon[-_]?(512|1024)", I),
    "HQC":     re.compile(rb"hqc[-_]?(128|192|256)", I),
}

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
# SLH-DSA : 2.16.840.1.101.3.4.3.20 à .31 (table NIST CSOR des algorithmes de signature)
for _i, _p in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    OIDS[H("06096086480165030403" + f"{0x14 + _i:02x}")] = ("SLH-DSA", _p)

DER_SUFFIXES = {".der", ".crt", ".cer", ".p7b", ".p12"}
PEM_PRIV = re.compile(
    rb"-----BEGIN (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----\s+[A-Za-z0-9+/=:,\- \r\n]{60,}?"
    rb"-----END (?:RSA |EC |ENCRYPTED |)PRIVATE KEY-----")
MAX_SIZE = 64 * 1024 * 1024
MAX_NAMES = 500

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
OPENSSL_PARAMS = {
    "ML-DSA": r"ML-DSA-(44|65|87)",
    "ML-KEM": r"ML-KEM-(512|768|1024)",
    "SLH-DSA": r"SLH-DSA-((?:SHA2|SHAKE)-\d{3}[sf])",
}

# fonctions déduites des noms de symboles (jetons séparés par « _ »)
FUNC_RX = [
    ("keygen", re.compile(r"(?:^|_)(?:keypair|keygen|gen_?key|generate_?key)(?:_|$)")),
    ("encapsulate", re.compile(r"(?:^|_)enc(?:aps(?:ulate)?)?(?:_|$)")),
    ("decapsulate", re.compile(r"(?:^|_)dec(?:aps(?:ulate)?)?(?:_|$)")),
    ("encrypt", re.compile(r"(?:^|_)encrypt(?:_|$)")),
    ("decrypt", re.compile(r"(?:^|_)decrypt(?:_|$)")),
    ("sign", re.compile(r"(?:^|_)sign(?:ature)?(?:_|$)")),
]
VERIFY_RX = re.compile(r"(?:^|_)verify(?:_|$)")
FUNC_EXCLUDE = re.compile(r"pack|open|bytes|len")   # unpack_signature, taille, ... ne sont pas des API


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


def norm_param(algo: str, p) -> str:
    if isinstance(p, bytes):
        p = p.decode("ascii", "replace")
    p = p.replace("_", "-")
    if algo == "SLH-DSA":
        m = re.match(r"(?i)(sha2|shake)-?(\d{3})([sf])", p)
        if m:
            return f"{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}"
    return p


def find_params(algo: str, data: bytes) -> set:
    rx = PARAM_RX.get(algo)
    if not rx:
        return set()
    out = set()
    for m in rx.finditer(data):
        g = next((x for x in m.groups() if x), None)
        if g:
            out.add(norm_param(algo, g))
    return out


def nist_level(algo: str, param):
    """0 pour le classique, la catégorie NIST pour un jeu PQ connu, None si on ne sait pas."""
    if ALGOS[algo][2]:
        return 0
    if algo in NO_LEVEL or not param:
        return None
    if (algo, param) in NIST_LEVEL:
        return NIST_LEVEL[(algo, param)]
    if algo in ("SLH-DSA", "HQC"):
        m = re.search(r"(128|192|256)", param)
        return LEVEL_BY_BITS[m.group(1)] if m else None
    return None


def infer_functions(names) -> list:
    found = set()
    for n in names:
        low = n.lower()
        if FUNC_EXCLUDE.search(low):
            continue
        if VERIFY_RX.search(low):          # « signature_verify » : vérification, pas signature
            found.add("verify")
            continue
        for fn, rx in FUNC_RX:
            if rx.search(low):
                found.add(fn)
    return sorted(found)


def _oid_conf(path: Path, oid: bytes, text: bool) -> int:
    if path.suffix.lower() in DER_SUFFIXES:
        return HIGH
    if text:
        return LOW
    return LOW if len(oid) <= 5 else MED


def _record(found: dict, key, method: str, path, conf: int, names=None):
    entry = found.setdefault(key, {"methods": {}, "conf": 0, "names": set()})
    entry["methods"].setdefault(method, set()).add(str(path))
    entry["conf"] = max(entry["conf"], conf)
    if names and len(entry["names"]) < MAX_NAMES:
        entry["names"].update(sorted(names)[:MAX_NAMES])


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
                params = set()
                if algo in OPENSSL_PARAMS:
                    params = {norm_param(algo, p) for p in re.findall(OPENSSL_PARAMS[algo], r.stdout, re.I)}
                for p in (params or {None}):
                    _record(found, (algo, p), "openssl-introspection", f"{binary} list {flag}", HIGH)
                hits += 1
    return hits


def _family_from_pkey(name: str):
    """Nom de clé publique affiché par s_client -> (famille, jeu de paramètres ou None)."""
    n = name.lower()
    m = re.search(r"ml-?dsa-?(44|65|87)", n)
    if m:
        return "ML-DSA", m.group(1)
    if "ml-dsa" in n or "mldsa" in n:
        return "ML-DSA", None
    m = re.search(r"slh-?dsa-?((?:sha2|shake)-?\d{3}[sf])", n)
    if m:
        return "SLH-DSA", norm_param("SLH-DSA", m.group(1))
    if "slh" in n or "sphincs" in n:
        return "SLH-DSA", None
    if "rsa" in n:
        return "RSA", None
    if "ed25519" in n:
        return "Ed25519", None
    if "ec" in n:
        return "ECDSA", None
    return None, None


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
    # RSA/EC : « a:PKEY: rsaEncryption, 3072 (bit); sigalg: ... » ; PQ : « a:PKEY: ML-DSA-65; sigalg: ... » (sans taille)
    pk = re.search(r"a:PKEY:\s*([\w.-]+)(?:,\s*(\d+)\s*\(bit\))?", out)
    if not pk:
        why = re.search(r"(alert [a-z ]+|no shared \w+|handshake failure|connect:errno=\d+|Connection refused)",
                        out, re.I)
        return {"target": target, "ok": False,
                "error": why.group(1).strip() if why else "handshake sans certificat exploitable"}
    where = f"tls://{target}"
    info = {"target": target, "ok": True,
            "cert_key": f"{pk.group(1)} {pk.group(2)} bits" if pk.group(2) else pk.group(1)}
    proto = re.search(r"Protocol\s*:\s*(TLSv[\d.]+)", out) or re.search(r"New,\s*(TLSv[\d.]+)", out)
    cipher = re.search(r"Cipher\s*:\s*(\S+)", out) or re.search(r"Cipher is\s+(\S+)", out)
    info["protocol"] = proto.group(1) if proto else "?"
    info["cipher"] = cipher.group(1) if cipher else "?"

    fam, par = _family_from_pkey(pk.group(1))
    if fam:
        _record(found, (fam, par), "tls-probe", where, HIGH)
    grp = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key)\s*:\s*([^,\s]+)", out, re.I)
    if grp:
        g = grp.group(1)
        gl = g.lower()
        info["group"] = g
        # groupe hybride : chaque composante est un actif distinct (X25519MLKEM768 = X25519 + ML-KEM-768)
        if "x25519" in gl:
            _record(found, ("X25519", None), "tls-probe", where, HIGH)
        if re.search(r"secp|prime256|(?<![a-z])p-?\d{3}", gl):
            _record(found, ("ECDH", None), "tls-probe", where, HIGH)
        m = re.search(r"mlkem[-_]?(\d+)", g, re.I)
        if m:
            _record(found, ("ML-KEM", m.group(1)), "tls-probe", where, HIGH)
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
                matches = rx.findall(blob)
                if matches:
                    sym = {m.decode("ascii", "replace") for m in matches}
                    _record(found, (algo, None), method, path, HIGH, sym)
                    for p in find_params(algo, blob):
                        _record(found, (algo, p), method, path, HIGH, sym)

    # 2) Chaînes libres : jamais plus que medium (peut être une simple constante)
    str_conf = LOW if text else MED
    for rx, algo in PATTERNS:
        if rx.search(data):
            _record(found, (algo, None), "symbole/chaîne", path, str_conf)
            for p in find_params(algo, data):
                _record(found, (algo, p), "symbole/chaîne", path, str_conf)

    # 3) OID DER et clés privées PEM
    for oid, key in OIDS.items():
        if oid in data:
            _record(found, key, "oid-der", path, _oid_conf(path, oid, text))
    if PEM_PRIV.search(data):
        pems.setdefault("private-key", set()).add(str(path))


def consolidate(found: dict, declared: dict):
    """Fusionne les détections génériques et celles qui portent un jeu de paramètres, applique --param."""
    for algo, param in declared.items():
        detected = {k[1] for k in found if k[0] == algo and k[1]}
        if detected and param not in detected:
            print(f"AVERTISSEMENT : --param {algo}={param} contredit le jeu détecté "
                  f"({', '.join(sorted(detected))}) ; détection conservée")
    for algo, param in declared.items():
        base = (algo, None)
        if base in found and not any(k[0] == algo and k[1] for k in found):
            entry = found.pop(base)
            entry["methods"].setdefault("paramètre-déclaré", set()).add("--param")
            found[(algo, param)] = entry
    for algo in {k[0] for k in found}:
        base = (algo, None)
        specific = [k for k in found if k[0] == algo and k[1]]
        if base in found and len(specific) == 1:   # un seul jeu détecté : la détection générique lui appartient
            b = found.pop(base)
            e = found[specific[0]]
            e.setdefault("param_methods", set(e["methods"]))
            for m, locs in b["methods"].items():
                e["methods"].setdefault(m, set()).update(locs)
            e["conf"] = max(e["conf"], b["conf"])
            e["names"].update(b["names"])


def component(key, entry, infer_all: bool = False):
    algo, param = key
    prim, funcs, vuln = ALGOS[algo]
    methods = entry["methods"]
    props = [{"name": "pqc:quantum-vulnerable", "value": str(vuln).lower()}]

    inferred = infer_functions(entry.get("names", ())) if (not vuln or infer_all) else []
    if inferred:
        funcs = inferred
        props.append({"name": "scanner:functions-source", "value": "symboles ELF"})
    elif not vuln:
        props.append({"name": "scanner:functions-source", "value": "table par défaut (aucun symbole exploitable)"})

    ap = {"primitive": prim, "cryptoFunctions": funcs}
    if param:
        ap["parameterSetIdentifier"] = param
        pm = entry.get("param_methods", set(methods))
        if "paramètre-déclaré" in methods:
            src = "déclaré (--param)"
        elif pm <= {"symbole/chaîne"}:
            src = "chaînes du binaire (indicatif, non structuré)"
        else:
            src = "détecté (source structurée)"
        props.append({"name": "scanner:parameter-source", "value": src})
    level = nist_level(algo, param)
    if level is not None:
        ap["nistQuantumSecurityLevel"] = level
    elif not vuln and algo not in NO_LEVEL:
        props.append({"name": "scanner:note",
                      "value": "jeu de paramètres non identifié : niveau NIST non renseigné (voir --param)"})
    if algo in STANDARD:
        props.append({"name": "pqc:standard", "value": STANDARD[algo]})

    role = []
    if "elf-symbole-défini" in methods or "openssl-introspection" in methods:
        role.append("capability")
    if "elf-symbole-importé" in methods or "tls-probe" in methods:
        role.append("usage")
    locs = sorted({p for s in methods.values() for p in s})[:20]
    props += [
        {"name": "scanner:methods", "value": ",".join(sorted(methods))},
        {"name": "scanner:confidence", "value": LABELS[entry["conf"]]},
        {"name": "scanner:role", "value": ",".join(role) or "unknown"},
    ]
    name = f"{algo}-{param}" if param else algo
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{name.lower()}",
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
        "properties": props,
        "evidence": {"occurrences": [{"location": p} for p in locs]},
    }


def parse_declared(items):
    declared = {}
    for it in items:
        algo, sep, param = it.partition("=")
        algo = algo.strip().upper()
        if not sep or algo not in ALGOS or not param.strip():
            raise SystemExit(f"--param attend ALGO=JEU avec ALGO parmi {', '.join(ALGOS)} (reçu : {it!r})")
        declared[algo] = norm_param(algo, param.strip())
    return declared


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
    ap.add_argument("--param", action="append", default=[], metavar="ALGO=JEU",
                    help="déclare le jeu de paramètres d'une famille quand le binaire ne l'indique pas "
                         "(ex. ML-DSA=65) ; tracé dans scanner:methods")
    ap.add_argument("--infer-all-functions", action="store_true",
                    help="déduit aussi les fonctions des familles classiques à partir des symboles")
    args = ap.parse_args()
    declared = parse_declared(args.param)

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
    consolidate(found, declared)
    threshold = LEVELS[args.min_confidence]

    kept = {k: e for k, e in found.items() if e["conf"] >= threshold}
    comps = [component(k, e, args.infer_all_functions)
             for k, e in sorted(kept.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))]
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
            "tools": {"components": [{"type": "application", "name": "cbom_scan", "version": VERSION}]},
        },
        "components": comps,
    }
    Path(args.output).write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    dropped = len(found) - len(kept)
    print(f"{len(files)} fichiers analysés, {len(comps)} actifs crypto -> {args.output}"
          + (f" ({dropped} écartés sous le seuil {args.min_confidence})" if dropped else ""))


if __name__ == "__main__":
    main()
