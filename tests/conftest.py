import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ctfswarm.blackboard import Blackboard


@pytest.fixture
def bb():
    d = tempfile.mkdtemp()
    return Blackboard(os.path.join(d, "t.db"))


@pytest.fixture
def data_dir():
    return tempfile.mkdtemp()


class _MockCTFHandler(BaseHTTPRequestHandler):
    """同时模拟 CTFd / GZCTF / 自定义 三种平台形状。"""
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200, raw=False):
        b = obj.encode() if raw else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path
        if p == "/":
            return self._send("<script>window.init={'csrfNonce':\"abc123\"}</script>", raw=True)
        if p == "/api/v1/challenges":
            return self._send({"data": [{"id": 1, "name": "c1", "category": "Web", "solved_by_me": False}]})
        if p.startswith("/api/v1/challenges/1"):
            return self._send({"data": {"id": 1, "name": "c1", "category": "Web", "description": "d",
                                        "files": ["/files/f.bin?t=x"], "connection_info": "nc h 1"}})
        if p.startswith("/files/"):
            return self._send("BINDATA", raw=True)
        if p == "/g/list":
            return self._send({"items": [{"cid": 10, "title": "gg", "cat": "pwn"}]})
        if p == "/api/game/1/challenges":
            return self._send({"data": {"Web": [{"id": 5, "title": "gz", "category": "Web", "solved": False}]}})
        if p.startswith("/api/game/1/challenges/5/status/"):
            return self._send({"data": "Accepted"})
        if p.startswith("/api/game/1/challenges/5"):
            return self._send({"data": {"title": "gz", "content": "c",
                                        "context": {"instanceEntry": "h:1", "url": "/assets/a.zip"}}})
        self._send({}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        p = self.path
        if p == "/api/v1/challenges/attempt":
            assert self.headers.get("CSRF-Token") == "abc123"
            ok = json.loads(body).get("submission") == "flag{ok}"
            return self._send({"data": {"status": "correct" if ok else "incorrect"}})
        if p == "/g/submit":
            ok = json.loads(body).get("flag") == "flag{gen}"
            return self._send({"result": "ok" if ok else "nope"})
        if p == "/api/game/1/challenges/5":
            return self._send({"data": 7})
        self._send({}, 404)


@pytest.fixture
def mock_ctf():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockCTFHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base
    srv.shutdown()
