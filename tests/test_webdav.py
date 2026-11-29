import hashlib
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vaultkeeper import webdav


class DavHandler(BaseHTTPRequestHandler):
    store = {}
    etags = {}

    def log_message(self, *args):
        pass

    def _etag(self, body):
        return '"%s"' % hashlib.sha256(body).hexdigest()[:16]

    def do_HEAD(self):  # noqa: N802
        if self.path not in self.store:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", self.etags[self.path])
        self.end_headers()

    def do_GET(self):  # noqa: N802
        if self.path not in self.store:
            self.send_response(404)
            self.end_headers()
            return
        body = self.store[self.path]
        self.send_response(200)
        self.send_header("ETag", self.etags[self.path])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        if_match = self.headers.get("If-Match")
        if if_match and self.path in self.etags and if_match != self.etags[self.path]:
            self.send_response(412)
            self.end_headers()
            return
        self.store[self.path] = body
        self.etags[self.path] = self._etag(body)
        self.send_response(201)
        self.send_header("ETag", self.etags[self.path])
        self.end_headers()


@pytest.fixture()
def dav():
    DavHandler.store = {}
    DavHandler.etags = {}
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), DavHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d/dav" % httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_push_then_pull(dav, tmp_path):
    local = tmp_path / "vault.json"
    local.write_text("encrypted-bytes", encoding="utf-8")
    url = webdav.join_url(dav)
    assert webdav.etag(url) is None
    etag = webdav.push(str(local), url)
    assert etag == webdav.etag(url)

    other = tmp_path / "copy.json"
    webdav.pull(str(other), url)
    assert other.read_text() == "encrypted-bytes"


def test_conflict_detected(dav, tmp_path):
    local = tmp_path / "vault.json"
    local.write_text("v1", encoding="utf-8")
    url = webdav.join_url(dav)
    webdav.push(str(local), url)
    stale = '"deadbeef"'
    with pytest.raises(webdav.DavError):
        webdav.push(str(local), url, if_match=stale)


def test_pull_missing(dav, tmp_path):
    with pytest.raises(webdav.DavError):
        webdav.pull(str(tmp_path / "x.json"), webdav.join_url(dav))
