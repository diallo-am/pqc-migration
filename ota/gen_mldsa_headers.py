#!/usr/bin/env python3
"""ota/gen_mldsa_headers.py : génère mldsa_pub.h (clé publique brute) et, avec --manifest, mldsa_kat.h.
Usage : python gen_mldsa_headers.py fw_mldsa65.pub --openssl ~/openssl35/bin/openssl --manifest m1.json -o sortie/"""
import argparse
import base64
import json
import subprocess
from pathlib import Path

RAW_PK = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}


def c_array(name, data):
    rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
    return f"static const uint8_t {name}[{len(data)}] = {{\n  " + ",\n  ".join(rows) + "\n};\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pub")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--alg", default="ML-DSA-65", choices=list(RAW_PK))
    ap.add_argument("--manifest")
    ap.add_argument("-o", "--outdir", default=".")
    args = ap.parse_args()
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)

    der = subprocess.run([args.openssl, "pkey", "-pubin", "-in", args.pub, "-outform", "DER"],
                         capture_output=True, check=True).stdout
    pk = der[-RAW_PK[args.alg]:]   # l'en-tête SPKI (environ 22 octets) précède la clé brute
    (out / "mldsa_pub.h").write_text("#pragma once\n#include <stdint.h>\n" + c_array("MLDSA_FW_PK", pk),
                                     encoding="utf-8")
    print(f"mldsa_pub.h : clé brute de {len(pk)} octets")

    if args.manifest:
        man = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        tbs = f"pqc-ota-v1|{man['version']}|{man['size']}|{man['sha256']}".encode()
        sig = base64.b64decode(next(s["sig"] for s in man["sigs"] if s["alg"] == args.alg))
        (out / "mldsa_kat.h").write_text(
            "#pragma once\n#include <stdint.h>\n" + c_array("KAT_MSG", tbs) + c_array("KAT_SIG", sig),
            encoding="utf-8")
        print(f"mldsa_kat.h : message {len(tbs)} octets, signature {len(sig)} octets")


if __name__ == "__main__":
    main()
