"""加密原语：口令派生、仓库封装，以及 age 风格的文件加密。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

KDF_N = 1 << 15
KDF_R = 8
KDF_P = 1
KEY_BYTES = 32
NONCE_BYTES = 12
FILE_MAGIC = b"VAULT1\n"

VAULT_AAD = b"vaultkeeper-vault-v1"
WRAP_AAD = b"vaultkeeper-key-v1"
FILE_INFO = b"vaultkeeper-file-v1"


class CryptoError(RuntimeError):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def derive_key(passphrase: str, salt: bytes, n: int = KDF_N, r: int = KDF_R, p: int = KDF_P) -> bytes:
    if not passphrase:
        raise CryptoError("口令不能为空")
    kdf = Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    nonce = secrets.token_bytes(NONCE_BYTES)
    return nonce, ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:  # InvalidTag 等
        raise CryptoError("解锁失败：口令不对，或者文件被改过") from exc


def default_kdf_n() -> int:
    try:
        return int(os.environ.get("VAULT_KDF_N") or KDF_N)
    except ValueError:
        return KDF_N


def pack_vault(
    master_key: bytes, passphrase: str, payload: bytes, n: Optional[int] = None
) -> Dict[str, object]:
    n = n or default_kdf_n()
    salt = secrets.token_bytes(16)
    kek = derive_key(passphrase, salt, n=n)
    wrap_nonce, wrapped = seal(kek, master_key, WRAP_AAD)
    data_nonce, data_ct = seal(master_key, payload, VAULT_AAD)
    return {
        "version": 1,
        "kdf": {"name": "scrypt", "salt": b64(salt), "n": n, "r": KDF_R, "p": KDF_P},
        "wrap": {"nonce": b64(wrap_nonce), "ct": b64(wrapped)},
        "data": {"nonce": b64(data_nonce), "ct": b64(data_ct)},
    }


def unpack_vault(envelope: Dict[str, object], passphrase: str) -> Tuple[bytes, bytes]:
    kdf = envelope.get("kdf") or {}
    salt = unb64(str(kdf.get("salt")))
    kek = derive_key(
        passphrase,
        salt,
        n=int(kdf.get("n") or KDF_N),
        r=int(kdf.get("r") or KDF_R),
        p=int(kdf.get("p") or KDF_P),
    )
    wrap = envelope.get("wrap") or {}
    master_key = unseal(kek, unb64(str(wrap.get("nonce"))), unb64(str(wrap.get("ct"))), WRAP_AAD)
    data = envelope.get("data") or {}
    payload = unseal(
        master_key, unb64(str(data.get("nonce"))), unb64(str(data.get("ct"))), VAULT_AAD
    )
    return master_key, payload


def rewrap(envelope: Dict[str, object], old: str, new: str) -> Dict[str, object]:
    master_key, payload = unpack_vault(envelope, old)
    return pack_vault(master_key, new, payload)


# ---- age 风格的文件加密：X25519 + HKDF + ChaCha20-Poly1305 ----


def new_identity() -> Tuple[bytes, bytes]:
    private = X25519PrivateKey.generate()
    private_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private_bytes, public_bytes


def public_from_private(private_bytes: bytes) -> bytes:
    private = X25519PrivateKey.from_private_bytes(private_bytes)
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def _hkdf(shared: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=FILE_INFO).derive(shared)


def encrypt_file(recipient_public: bytes, data: bytes) -> bytes:
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    shared = ephemeral_private.exchange(X25519PublicKey.from_public_bytes(recipient_public))
    salt = hashlib.sha256(ephemeral_public + recipient_public).digest()[:16]
    key = _hkdf(shared, salt)
    nonce = secrets.token_bytes(NONCE_BYTES)
    header = json.dumps(
        {
            "version": 1,
            "recipient": b64(recipient_public),
            "ephemeral": b64(ephemeral_public),
            "salt": b64(salt),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, data, header)
    return FILE_MAGIC + header + b"\n" + base64.b64encode(nonce + ciphertext) + b"\n"


def decrypt_file(private_bytes: bytes, blob: bytes) -> bytes:
    if not blob.startswith(FILE_MAGIC):
        raise CryptoError("不是 vault 加密文件")
    rest = blob[len(FILE_MAGIC) :]
    header_bytes, _, body = rest.partition(b"\n")
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except ValueError as exc:
        raise CryptoError("文件头坏了") from exc
    ephemeral_public = unb64(str(header.get("ephemeral")))
    salt = unb64(str(header.get("salt")))
    private = X25519PrivateKey.from_private_bytes(private_bytes)
    shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
    key = _hkdf(shared, salt)
    try:
        raw = base64.b64decode(body.strip())
    except Exception as exc:
        raise CryptoError("文件内容坏了") from exc
    nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, header_bytes)
    except Exception as exc:
        raise CryptoError("解密失败：不是写给这把钥匙的，或者文件坏了") from exc


def fingerprint(public: bytes) -> str:
    digest = hashlib.sha256(public).hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))
