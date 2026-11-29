"""把加密仓库同步到 WebDAV（Nextcloud / 坚果云的 WebDAV 都行）。"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Optional, Tuple


class DavError(RuntimeError):
    pass


def _auth_header(user: str, password: str) -> Dict[str, str]:
    if not user and not password:
        return {}
    token = base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")
    return {"Authorization": "Basic " + token}


def _request(
    method: str,
    url: str,
    data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 20.0,
) -> Tuple[int, Dict[str, str], bytes]:
    request = urllib.request.Request(url, data=data, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()
    except urllib.error.URLError as exc:
        raise DavError("连不上 WebDAV：%s" % exc.reason) from exc


def etag(url: str, user: str = "", password: str = "", timeout: float = 20.0) -> Optional[str]:
    status, headers, _ = _request(
        "HEAD", url, headers=_auth_header(user, password), timeout=timeout
    )
    if status == 404:
        return None
    if status >= 400:
        raise DavError("WebDAV 拒绝访问（HTTP %d）" % status)
    return headers.get("ETag") or headers.get("Etag")


def push(
    local_path: str,
    url: str,
    user: str = "",
    password: str = "",
    if_match: Optional[str] = None,
    timeout: float = 20.0,
) -> Optional[str]:
    with open(local_path, "rb") as handle:
        data = handle.read()
    headers = {"Content-Type": "application/octet-stream"}
    headers.update(_auth_header(user, password))
    if if_match:
        headers["If-Match"] = if_match
    status, response_headers, body = _request("PUT", url, data=data, headers=headers, timeout=timeout)
    if status in (401, 403):
        raise DavError("WebDAV 登录失败（HTTP %d）" % status)
    if status == 412:
        raise DavError("远端有更新的版本，先 pull 再 push")
    if status >= 400:
        raise DavError("上传失败（HTTP %d）：%s" % (status, body[:200]))
    return response_headers.get("ETag") or response_headers.get("Etag")


def pull(
    local_path: str,
    url: str,
    user: str = "",
    password: str = "",
    timeout: float = 20.0,
) -> Optional[str]:
    status, headers, body = _request(
        "GET", url, headers=_auth_header(user, password), timeout=timeout
    )
    if status == 404:
        raise DavError("远端还没有 vault.json，先 push 一次")
    if status >= 400:
        raise DavError("下载失败（HTTP %d）" % status)
    os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
    tmp = local_path + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(body)
    os.replace(tmp, local_path)
    return headers.get("ETag") or headers.get("Etag")


def join_url(base: str, name: str = "vault.json") -> str:
    return urllib.parse.urljoin(base.rstrip("/") + "/", name)
