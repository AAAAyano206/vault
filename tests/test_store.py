import os

import pytest

from vaultkeeper import crypto, totp
from vaultkeeper.store import Vault, VaultError


def make(home):
    return Vault(home).create("pw")


def test_create_and_unlock(home):
    vault = make(home)
    vault.add("github", "hunter2", username="ayano", totp_secret="JBSWY3DPEHPK3PXP")
    vault.save("pw")
    assert os.path.exists(vault.path)
    seen = Vault(home).unlock("pw")
    assert seen.find("github")["password"] == "hunter2"


def test_wrong_passphrase(home):
    make(home)
    with pytest.raises(VaultError):
        Vault(home).unlock("nope")


def test_prefix_lookup_and_search(home):
    vault = make(home)
    vault.add("github.com", "a", tags=["dev"])
    vault.add("mail", "b", username="me@example.com")
    assert vault.find("git")["name"] == "github.com"
    assert [item["name"] for item in vault.search("dev")] == ["github.com"]
    assert [item["name"] for item in vault.search("example.com")] == ["mail"]
    with pytest.raises(VaultError):
        vault.find("nothing")


def test_update_remove_duplicate(home):
    vault = make(home)
    vault.add("x", "1")
    vault.update("x", password="2", tags=["t"])
    assert vault.find("x")["password"] == "2"
    with pytest.raises(VaultError):
        vault.add("x", "3")
    vault.remove("x")
    assert vault.entries() == []


def test_change_passphrase(home):
    vault = make(home)
    vault.add("x", "1")
    vault.save("pw")
    vault.change_passphrase("pw", "new")
    assert Vault(home).unlock("new").find("x")["password"] == "1"
    with pytest.raises(VaultError):
        Vault(home).unlock("pw")


def test_keys_and_file_roundtrip(home):
    vault = make(home)
    item = vault.add_key("laptop")
    private = crypto.unb64(item["private"])
    public = crypto.unb64(item["public"])
    blob = crypto.encrypt_file(public, b"top secret")
    assert crypto.decrypt_file(private, blob) == b"top secret"
    assert vault.key("lap")["name"] == "laptop"


def test_totp_secret_stored(home):
    vault = make(home)
    vault.add("bank", "p", totp_secret="JBSWY3DPEHPK3PXP")
    assert len(totp.code(str(vault.find("bank")["totp"]))) == 6
