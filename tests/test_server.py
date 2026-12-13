"""The web scan server: link parsing, routing and the static-file guard."""

import importlib
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    os.environ["DB"] = str(tmp_path_factory.mktemp("db") / "scans.db")
    sys.path.insert(0, str(ROOT))
    mod = importlib.import_module("server.app")
    return importlib.reload(mod)


@pytest.mark.parametrize("raw,canon,ref,sub", [
    ("github.com/a/b", "github.com/a/b", None, None),
    ("https://github.com/a/b.git", "github.com/a/b", None, None),
    ("https://www.github.com/a/b/", "github.com/a/b", None, None),
    ("https://github.com/a/b?tab=readme-ov-file", "github.com/a/b", None, None),
    ("github.com/a/b#readme", "github.com/a/b", None, None),
    ("github.com/a/b/tree/main/src/fetch", "github.com/a/b/tree/main/src/fetch", "main", "src/fetch"),
    ("github.com/a/b/blob/main/src/x/server.py", "github.com/a/b/tree/main/src/x", "main", "src/x"),
])
def test_parse_target_accepts(app, raw, canon, ref, sub):
    t = app.parse_target(raw)
    assert (t["canonical"], t["ref"], t["sub"]) == (canon, ref, sub)
    assert t["url"].startswith("https://github.com/")


@pytest.mark.parametrize("raw", [
    "", "not a link", "github.com/a", "github.com/-a/b", "github.com.evil.com/a/b",
    "https://user:pass@github.com/a/b", "ssh://git@github.com/a/b", "file:///etc/passwd",
    "https://gitlab.com/a/b", "github.com/a/../b", "github.com/a/b/tree/main/../x",
    "github.com/a/b/tree/-uupload-pack=x/y", "github.com/a/b/tree/main//x",
])
def test_parse_target_rejects(app, raw):
    with pytest.raises(app.BadInput):
        app.parse_target(raw)


@pytest.fixture(scope="module")
def base(app):
    srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _get(url):
    try:
        with urllib.request.urlopen(url) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read()


def test_routes(base):
    assert _get(base + "/api/health")[0] == 200
    code, ctype, body = _get(base + "/api/nope")
    assert code == 404 and "json" in ctype and json.loads(body)["error"]
    assert _get(base + "/api/scan/0123456789abcdef")[0] == 404
    assert _get(base + "/r/0123456789abcdef")[0] == 200
    assert _get(base + "/")[0] == 200


@pytest.mark.parametrize("path", ["/../server/app.py", "/%2e%2e/server/app.py", "/..%2fserver%2fapp.py", "/web/../../LICENSE"])
def test_static_files_stay_in_web(base, path):
    req = urllib.request.Request(base + path)
    code, _, body = _get(req.full_url)
    assert code == 404 and b"def parse_target" not in body


def test_bad_posts(base):
    def post(data):
        req = urllib.request.Request(base + "/api/scan", data=data, headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
    assert post(b'{"url": "github.com.evil.com/a/b"}') == 400
    assert post(b"not json") == 400
    assert post(b'{"url": "' + b"a" * 5000 + b'"}') == 400
