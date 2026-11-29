import os

import pytest

from vaultkeeper import cli


@pytest.fixture(autouse=True)
def passphrase(monkeypatch):
    monkeypatch.setenv("VAULT_PASSPHRASE", "pw")
    monkeypatch.setenv("VAULT_KDF_N", "4096")


def run(capsys, *argv):
    code = cli.main(list(argv))
    return code, capsys.readouterr().out


def test_init_add_get_list(home, capsys):
    code, out = run(capsys, "init", "--home", home)
    assert code == 0 and "仓库建好了" in out
    code, out = run(capsys, "add", "--home", home, "github", "--username", "ayano", "--password", "hunter2", "--tags", "dev")
    assert code == 0 and "存好了" in out
    code, out = run(capsys, "get", "--home", home, "github")
    assert out.strip() == "hunter2"
    code, out = run(capsys, "get", "--home", home, "github", "--field", "username")
    assert out.strip() == "ayano"
    code, out = run(capsys, "list", "--home", home)
    assert "github" in out and "dev" in out


def test_totp_command(home, capsys):
    run(capsys, "init", "--home", home)
    run(capsys, "add", "--home", home, "bank", "--password", "p", "--totp", "JBSWY3DPEHPK3PXP")
    code, out = run(capsys, "totp", "--home", home, "bank")
    assert code == 0
    assert any(ch.isdigit() for ch in out)
    code, out = run(capsys, "totp", "--home", home, "bank", "--url")
    assert "otpauth://totp/" in out


def test_encrypt_decrypt_files(home, tmp_path, capsys):
    run(capsys, "init", "--home", home)
    run(capsys, "keygen", "--home", home, "laptop")
    source = tmp_path / "note.txt"
    source.write_text("secret note", encoding="utf-8")
    code, out = run(capsys, "encrypt", "--home", home, str(source), "--to", "laptop")
    assert code == 0 and source.with_suffix(".txt.vault").exists()
    target = tmp_path / "back.txt"
    code, out = run(capsys, "decrypt", "--home", home, str(source) + ".vault", "--key", "laptop", "-o", str(target))
    assert code == 0 and target.read_text() == "secret note"


def test_audit_and_verify(home, capsys):
    run(capsys, "init", "--home", home)
    run(capsys, "add", "--home", home, "x", "--password", "1")
    code, out = run(capsys, "audit", "--home", home)
    assert code == 0 and "哈希链完好" in out
    code, out = run(capsys, "verify", "--home", home)
    assert code == 0 and "检查通过" in out


def test_unknown_entry_exits_two(home, capsys):
    run(capsys, "init", "--home", home)
    code, out = run(capsys, "get", "--home", home, "nope")
    assert code == 2


def test_version():
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
