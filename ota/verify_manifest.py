#!/usr/bin/env python3
"""ota/verify_manifest.py : vérifie un manifeste multi-signatures (référence côté Linux).
Usage :
  python verify_manifest.py manifest.json --firmware fw.bin \
      --key RSA-3072:fw_rsa3072.pub \
      --key ML-DSA-65:fw_mldsa65.pub:/home/ubuntu/openssl35/bin/openssl
Politique : toutes les clés fournies doivent valider (état 1) ; une seule clé pour l'état 0 ou 2.
Code retour : 0 si tout est valide, 1 sinon."""
import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def verify_sig(alg, pub, openssl, tbs, sig):
    with tempfile.TemporaryDirectory() as d:
        m, s = Path(d) / "tbs.bin", Path(d) / "sig.bin"
        m.write_bytes(tbs)
        s.write_bytes(sig)
        if alg.startswith("RSA"):
            cmd = [openssl, "dgst", "-sha256", "-verify", pub, "-signature", str(s), str(m)]
        elif alg.startswith("ML-DSA"):
            cmd = [openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                   "-in", str(m), "-sigfile", str(s)]
        else:
            return False
        return subprocess.run(cmd, capture_output=True).returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--firmware")
    ap.add_argument("--key", action="append", required=True, metavar="ALG:PUB[:OPENSSL]")
    args = ap.parse_args()

    man = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    ok = True
    if args.firmware:
        fw = Path(args.firmware).read_bytes()
        good = len(fw) == man["size"] and hashlib.sha256(fw).hexdigest() == man["sha256"]
        print(f"firmware : taille et SHA-256 {'conformes' if good else 'NON CONFORMES'}")
        ok = ok and good
    tbs = f"pqc-ota-v1|{man['version']}|{man['size']}|{man['sha256']}".encode()
    for spec in args.key:
        parts = spec.split(":")
        alg, pub = parts[0], parts[1]
        openssl = parts[2] if len(parts) > 2 else "openssl"
        sigs = [s for s in man["sigs"] if s["alg"] == alg]
        if not sigs:
            print(f"{alg} : AUCUNE signature dans le manifeste")
            ok = False
            continue
        good = verify_sig(alg, pub, openssl, tbs, base64.b64decode(sigs[0]["sig"]))
        print(f"{alg} : signature {'VALIDE' if good else 'INVALIDE'}")
        ok = ok and good
    print("RÉSULTAT :", "ACCEPTÉ" if ok else "REJETÉ")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
