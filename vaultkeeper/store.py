"""加密仓库：条目、密钥、口令轮换。"""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Dict, List, Optional

from . import crypto
from .crypto import CryptoError

DEFAULT_HOME = os.path.join(os.path.expanduser("~"), ".vault")
VAULT_FILE = "vault.json"


class VaultError(RuntimeError):
    pass


def default_home() -> str:
    return os.environ.get("VAULT_HOME") or DEFAULT_HOME


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _atomic_write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class Vault:
    def __init__(self, home: Optional[str] = None) -> None:
        self.home = os.path.abspath(os.path.expanduser(home or default_home()))
        self.path = os.path.join(self.home, VAULT_FILE)
        self.master_key: Optional[bytes] = None
        self.payload: Dict[str, object] = {}

    # -- 生命周期 --

    def exists(self) -> bool:
        return os.path.exists(self.path)

    def create(self, passphrase: str) -> "Vault":
        if self.exists():
            raise VaultError("仓库已经存在了：%s" % self.path)
        self.master_key = crypto.new_key()
        self.payload = {"version": 1, "entries": [], "keys": []}
        self.save(passphrase)
        return self

    def unlock(self, passphrase: str) -> "Vault":
        if not self.exists():
            raise VaultError("还没有仓库，先跑 `vault init`")
        with open(self.path, "rb") as handle:
            envelope = json.loads(handle.read().decode("utf-8"))
        try:
            self.master_key, raw = crypto.unpack_vault(envelope, passphrase)
        except CryptoError as exc:
            raise VaultError(str(exc)) from exc
        self.payload = json.loads(raw.decode("utf-8"))
        return self

    def save(self, passphrase: Optional[str] = None) -> None:
        if self.master_key is None:
            raise VaultError("仓库还没解锁")
        passphrase = passphrase or os.environ.get("VAULT_PASSPHRASE")
        if not passphrase:
            raise VaultError("保存需要口令：设置 VAULT_PASSPHRASE 或走交互")
        raw = json.dumps(self.payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        envelope = crypto.pack_vault(self.master_key, passphrase, raw)
        _atomic_write(self.path, json.dumps(envelope, sort_keys=True).encode("utf-8"))

    def change_passphrase(self, old: str, new: str) -> None:
        self.unlock(old)
        self.save(new)

    # -- 条目 --

    def entries(self) -> List[Dict[str, object]]:
        return list(self.payload.get("entries") or [])

    def find(self, name: str) -> Dict[str, object]:
        for entry in self.entries():
            if entry.get("name") == name:
                return entry
        for entry in self.entries():
            if str(entry.get("name", "")).startswith(name):
                return entry
        raise VaultError("没有这个条目：%s" % name)

    def add(
        self,
        name: str,
        password: str,
        username: str = "",
        url: str = "",
        notes: str = "",
        totp_secret: str = "",
        tags: Optional[List[str]] = None,
    ) -> Dict[str, object]:
        if any(entry.get("name") == name for entry in self.entries()):
            raise VaultError("条目已存在：%s" % name)
        entry = {
            "name": name,
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "totp": totp_secret,
            "tags": tags or [],
            "created": now(),
            "updated": now(),
        }
        self.payload.setdefault("entries", []).append(entry)
        return entry

    def update(self, name: str, **fields: object) -> Dict[str, object]:
        entry = self.find(name)
        for key, value in fields.items():
            if key in ("name", "created"):
                continue
            if value is not None:
                entry[key] = value
        entry["updated"] = now()
        return entry

    def remove(self, name: str) -> None:
        entry = self.find(name)
        self.payload["entries"] = [item for item in self.entries() if item is not entry]

    def search(self, query: str) -> List[Dict[str, object]]:
        needle = query.lower()
        return [
            entry
            for entry in self.entries()
            if needle in str(entry.get("name", "")).lower()
            or needle in str(entry.get("username", "")).lower()
            or needle in str(entry.get("url", "")).lower()
            or any(needle in str(tag).lower() for tag in entry.get("tags") or [])
        ]

    # -- 文件加密用的密钥对 --

    def keys(self) -> List[Dict[str, object]]:
        return list(self.payload.get("keys") or [])

    def add_key(self, name: str) -> Dict[str, object]:
        if any(item.get("name") == name for item in self.keys()):
            raise VaultError("密钥已存在：%s" % name)
        private, public = crypto.new_identity()
        item = {
            "name": name,
            "private": crypto.b64(private),
            "public": crypto.b64(public),
            "created": now(),
        }
        self.payload.setdefault("keys", []).append(item)
        return item

    def key(self, name: str) -> Dict[str, object]:
        for item in self.keys():
            if item.get("name") == name:
                return item
        for item in self.keys():
            if str(item.get("name", "")).startswith(name):
                return item
        raise VaultError("没有这把密钥：%s" % name)
