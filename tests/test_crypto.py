import os

os.environ.setdefault("VAULT_KDF_N", "4096")

import pytest

from vaultkeeper import crypto


def test_vault_roundtrip():
    key = crypto.new_key()
    envelope = crypto.pack_vault(key, "correct horse", b'{"hello": 1}')
    assert envelope["version"] == 1
    master, payload = crypto.unpack_vault(envelope, "correct horse")
    assert master == key
    assert payload == b'{"hello": 1}'


def test_wrong_passphrase():
    envelope = crypto.pack_vault(crypto.new_key(), "right", b"data")
    with pytest.raises(crypto.CryptoError):
        crypto.unpack_vault(envelope, "wrong")


def test_rewrap_keeps_data():
    envelope = crypto.pack_vault(crypto.new_key(), "old", b"payload")
    second = crypto.rewrap(envelope, "old", "new")
    assert crypto.unpack_vault(second, "new")[1] == b"payload"


def test_file_encryption_roundtrip():
    private, public = crypto.new_identity()
    data = os.urandom(5000)
    blob = crypto.encrypt_file(public, data)
    assert blob.startswith(crypto.FILE_MAGIC)
    assert data not in blob
    assert crypto.decrypt_file(private, blob) == data


def test_file_wrong_key():
    private, public = crypto.new_identity()
    other_private, _ = crypto.new_identity()
    blob = crypto.encrypt_file(public, b"secret")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_file(other_private, blob)


def test_tampered_file_detected():
    private, public = crypto.new_identity()
    blob = crypto.encrypt_file(public, b"secret")
    broken = blob[:-4] + b"AAAA"
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_file(private, broken)


def test_fingerprint_is_short_and_stable():
    private, public = crypto.new_identity()
    first = crypto.fingerprint(public)
    assert first == crypto.fingerprint(public)
    assert len(first.split(":")) == 4
