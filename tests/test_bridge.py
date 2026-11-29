import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from vaultkeeper import audit, bridge
from vaultkeeper.store import Vault


@pytest.fixture()
def server(home):
    vault = Vault(home).create("pw")
    vault.add("github", "hunter2", username="ayano", totp_secret="JBSWY3DPEHPK3PXP")
    vault.save("pw")
    token = bridge.ensure_token(home)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(vault, token))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1], token, home
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def get(port, path, token="", headers=None):
    request = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path))
    if token:
        request.add_header("X-Vault-Token", token)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def test_requires_token(server):
    port, _, _ = server
    status, _ = get(port, "/api/entries")
    assert status == 401


def test_lists_and_reads(server):
    port, token, home = server
    status, payload = get(port, "/api/entries", token)
    assert status == 200
    entry = payload["entries"][0]
    assert entry["name"] == "github"
    assert "password" not in entry
    status, payload = get(port, "/api/entry/github/password", token)
    assert payload["value"] == "hunter2"
    status, payload = get(port, "/api/entry/github/totp", token)
    assert len(payload["value"]) == 6
    actions = [item["action"] for item in audit.read_all(home)]
    assert "bridge-password" in actions and "bridge-totp" in actions


def test_cors_header(server):
    port, token, _ = server
    request = urllib.request.Request("http://127.0.0.1:%d/api/entries" % port)
    request.add_header("X-Vault-Token", token)
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.headers["Access-Control-Allow-Origin"] == "*"
