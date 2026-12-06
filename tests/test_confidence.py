import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cbom"))
from cbom_scan import scan_file, LOW, MED, HIGH  # noqa: E402


def scan(path):
    found, pems = {}, {}
    scan_file(path, found, pems)
    return found, pems


def write(tmp_path, name, content: bytes):
    p = tmp_path / name
    p.write_bytes(content)
    return p


def test_delimited_symbol_in_binary_is_high(tmp_path):
    f = write(tmp_path, "fw.elf", b"\x00\x00RSA_sign\x00\x00")
    found, _ = scan(f)
    assert found[("RSA", None)]["conf"] == HIGH


def test_symbol_in_text_is_low(tmp_path):
    f = write(tmp_path, "notes.txt", b"Documentation : ne jamais appeler RSA_sign ici.")
    found, _ = scan(f)
    assert found[("RSA", None)]["conf"] == LOW


def test_bare_name_in_binary_is_capped_at_medium(tmp_path):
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
