import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cbom"))
from cbom_scan import scan_file  # noqa: E402


def scan(path):
    found, pems = {}, {}
    scan_file(path, found, pems)
    return found, pems


def write(tmp_path, name, content: bytes):
    p = tmp_path / name
    p.write_bytes(content)
    return p


def test_rsa_symbol_detected(tmp_path):
    f = write(tmp_path, "fw.elf", b"\x00\x00mbedtls_rsa_pkcs1_sign\x00\x00")
    found, _ = scan(f)
    assert ("RSA", None) in found


def test_pqc_symbol_detected(tmp_path):
    f = write(tmp_path, "fw.elf", b"\x00OQS_KEM_ml_kem_768_keypair\x00")
    found, _ = scan(f)
    assert ("ML-KEM", None) in found


def test_no_crypto_gives_nothing(tmp_path):
    f = write(tmp_path, "blink.elf", b"\x00gpio_set_level\x00vTaskDelay\x00")
    found, pems = scan(f)
    assert not found and not pems


def test_private_key_pem_detected(tmp_path):
    body = "A" * 64
    f = write(tmp_path, "k.pem",
              ("-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\n").encode())
    _, pems = scan(f)
    assert "private-key" in pems


def test_pem_header_literal_in_binary_is_not_a_key(tmp_path):
    f = write(tmp_path, "dropbear",
              b"\x7fELF\x00\x00-----BEGIN RSA PRIVATE KEY-----\x00ssh-rsa\x00-----END RSA PRIVATE KEY-----\x00")
    _, pems = scan(f)
    assert not pems

def test_mldsa65_oid_detected(tmp_path):
    f = write(tmp_path, "cert.der", b"\x30\x00" + bytes.fromhex("0609608648016503040312"))
    found, _ = scan(f)
    assert ("ML-DSA", "65") in found


@pytest.mark.xfail(strict=True, reason="faux positif connu : symbole cité dans un texte")
def test_symbol_in_text_is_not_usage(tmp_path):
    f = write(tmp_path, "notes.txt", b"Documentation : ne jamais appeler RSA_sign dans ce module.")
    found, _ = scan(f)
    assert ("RSA", None) not in found


@pytest.mark.xfail(strict=True, reason="faux positif connu : mot nu 'ed25519' dans un texte")
def test_bare_word_is_not_usage(tmp_path):
    f = write(tmp_path, "notes.txt", b"Ed25519 n'est pas supporte sur cette cible.")
    found, _ = scan(f)
    assert ("Ed25519", None) not in found
