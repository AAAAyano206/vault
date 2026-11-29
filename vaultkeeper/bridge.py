"""给浏览器扩展用的本地小桥：只在 127.0.0.1，靠口令串鉴权。"""

from __future__ import annotations

import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional

from . import audit, totp
from .store import Vault, VaultError

TOKEN_FILE = "bridge-token"


class BridgeError(RuntimeError):
    pass


def token_path(home: str) -> str:
    return os.path.join(home, TOKEN_FILE)


def ensure_token(home: str) -> str:
    path = token_path(home)
    if os.path.exists(path):
        return open(path, "r", encoding="utf-8").read().strip()
    token = secrets.token_urlsafe(24)
    os.makedirs(home, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(token)
    os.chmod(path, 0o600)
    return token


def _mask(entry: Dict[str, object]) -> Dict[str, object]:
    return {
        "name": entry.get("name"),
        "username": entry.get("username"),
        "url": entry.get("url"),
        "tags": entry.get("tags") or [],
        "has_totp": bool(entry.get("totp")),
        "updated": entry.get("updated"),
    }


def make_handler(vault: Vault, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "vaultkeeper-bridge"

        def log_message(self, *args) -> None:  # 安静
            pass

        def _json(self, status: int, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "X-Vault-Token, Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.end_headers()
            self.wfile.write(body)

        def _authed(self) -> bool:
            header = self.headers.get("X-Vault-Token") or ""
            if not header:
                from urllib.parse import parse_qs, urlparse

                query = parse_qs(urlparse(self.path).query)
                header = (query.get("token") or [""])[0]
            return bool(token) and secrets.compare_digest(header, token)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._json(204, {})

        def do_GET(self) -> None:  # noqa: N802
            if not self._authed():
                self._json(401, {"error": "token"})
                return
            from urllib.parse import urlparse

            path = urlparse(self.path).path
            parts = [piece for piece in path.split("/") if piece]
            try:
                if parts == ["api", "entries"]:
                    self._json(200, {"entries": [_mask(item) for item in vault.entries()]})
                    return
                if len(parts) == 4 and parts[:2] == ["api", "entry"]:
                    entry = vault.find(parts[2])
                    field = parts[3]
                    if field == "totp":
                        value = totp.code(str(entry.get("totp")))
                        audit.log(vault.home, "bridge-totp", str(entry.get("name")), source="extension")
                    elif field in ("password", "username", "url"):
                        value = entry.get(field) or ""
                        audit.log(vault.home, "bridge-" + field, str(entry.get("name")), source="extension")
                    else:
                        self._json(400, {"error": "field"})
                        return
                    self._json(200, {"value": value})
                    return
                self._json(404, {"error": "not found"})
            except VaultError as exc:
                self._json(404, {"error": str(exc)})

    return Handler


def serve(vault: Vault, host: str = "127.0.0.1", port: int = 8787) -> int:
    token = ensure_token(vault.home)
    httpd = ThreadingHTTPServer((host, port), make_handler(vault, token))
    print("桥已启动：http://%s:%d  口令：%s" % (host, port, token))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
