import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cbom"))
from cbom_scan import scan_file, LOW, MED, HIGH  # noqa: E402

needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc absent")


def scan(path):
    found, pems = {}, {}
    scan_file(path, found, pems)
    return found, pems


def write(tmp_path, name, content: bytes):
    p = tmp_path / name
    p.write_bytes(content)
    return p


def build(tmp_path, src, *flags):
    c = tmp_path / "t.c"
    c.write_text(src)
    out = tmp_path / "t.out"
    subprocess.run(["gcc", *flags, "-o", str(out), str(c)], check=True)
    return out


def test_string_in_raw_binary_is_medium(tmp_path):
    f = write(tmp_path, "fw.bin", b"\x00\x00RSA_sign\x00\x00")
    found, _ = scan(f)
    assert found[("RSA", None)]["conf"] == MED


def test_symbol_in_text_is_low(tmp_path):
    f = write(tmp_path, "notes.txt", b"Documentation : ne jamais appeler RSA_sign ici.")
    found, _ = scan(f)
    assert found[("RSA", None)]["conf"] == LOW


def test_bare_name_in_binary_is_medium(tmp_path):
    f = write(tmp_path, "lib.so", b"\x00\x00ed25519\x00\x00")
    found, _ = scan(f)
    assert found[("Ed25519", None)]["conf"] == MED


def test_short_oid_in_non_der_binary_is_low(tmp_path):
    f = write(tmp_path, "lib.so", b"\x00\x01" + bytes.fromhex("06032b6570") + b"\x00\x02")
    found, _ = scan(f)
    assert found[("Ed25519", None)]["conf"] == LOW


def test_oid_in_der_file_is_high(tmp_path):
    f = write(tmp_path, "cert.der", b"\x30\x00" + bytes.fromhex("06032b6570"))
    found, _ = scan(f)
    assert found[("Ed25519", None)]["conf"] == HIGH


@needs_gcc
def test_defined_symbol_in_shared_lib_is_high_capability(tmp_path):
    out = build(tmp_path, "int RSA_sign(void){return 0;}", "-shared", "-fPIC")
    found, _ = scan(out)
    e = found[("RSA", None)]
    assert e["conf"] == HIGH and "elf-symbole-défini" in e["methods"]


@needs_gcc
def test_imported_symbol_is_high_usage(tmp_path):
    out = build(tmp_path, "extern int RSA_sign(void); int f(void){return RSA_sign();}", "-c")
    found, _ = scan(out)
    e = found[("RSA", None)]
    assert e["conf"] == HIGH and "elf-symbole-importé" in e["methods"]
    assert "elf-symbole-défini" not in e["methods"]


@needs_gcc
def test_string_constant_in_elf_is_capped_at_medium(tmp_path):
    out = build(tmp_path, 'const char *s = "RSA_sign";', "-c")
    found, _ = scan(out)
    e = found[("RSA", None)]
    assert e["conf"] == MED
    assert not {"elf-symbole-défini", "elf-symbole-importé"} & set(e["methods"])
