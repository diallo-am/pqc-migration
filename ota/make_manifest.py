#!/usr/bin/env python3
"""ota/make_manifest.py : manifeste OTA multi-signatures (états 0, 1, 2 de la migration).
Octets signés (TBS) : ASCII "pqc-ota-v1|<version>|<taille>|<sha256 hex>" (aucune canonicalisation JSON).
Exemples :
  état 0 : python make_manifest.py fw.bin --version 2 --url https://IP:8443/fw.bin \
             --sign RSA-3072:fw_rsa3072.key -o manifest.json
  état 1 : ... --sign RSA-3072:fw_rsa3072.key \
             --sign ML-DSA-65:fw_mldsa65.key:/home/ubuntu/openssl35/bin/openssl
"""
import argparse
import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


def sign(alg: str, key: str, openssl: str, tbs: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        msg, sig = Path(d) / "tbs.bin", Path(d) / "sig.bin"
        msg.write_bytes(tbs)
        if alg.startswith("RSA"):      # PKCS#1 v1.5 + SHA-256
            cmd = [openssl, "dgst", "-sha256", "-sign", key, "-out", str(sig), str(msg)]
        elif alg.startswith("ML-DSA"):  # ML-DSA pur (FIPS 204), message brut
            cmd = [openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", str(msg), "-out", str(sig)]
        else:
            raise SystemExit(f"algorithme non géré : {alg}")
        subprocess.run(cmd, check=True)
        return sig.read_bytes()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("firmware")
    ap.add_argument("--version", type=int, required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--sign", action="append", required=True, metavar="ALG:CLE[:OPENSSL]")
    ap.add_argument("-o", "--output", default="manifest.json")
    args = ap.parse_args()

    fw = Path(args.firmware).read_bytes()
    sha = hashlib.sha256(fw).hexdigest()
    tbs = f"pqc-ota-v1|{args.version}|{len(fw)}|{sha}".encode()

    sigs = []
    for spec in args.sign:
        parts = spec.split(":")
        alg, key = parts[0], parts[1]
        openssl = parts[2] if len(parts) > 2 else "openssl"
        sigs.append({"alg": alg, "kid": Path(key).stem,
                     "sig": base64.b64encode(sign(alg, key, openssl, tbs)).decode()})

    manifest = {"fmt": 1, "version": args.version, "size": len(fw), "sha256": sha,
                "url": args.url, "sigs": sigs}
    Path(args.output).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{args.output} : version {args.version}, {len(fw)} octets, {len(sigs)} signature(s)")


if __name__ == "__main__":
    main()
