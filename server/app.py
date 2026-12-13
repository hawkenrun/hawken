"""Web scan server: paste a GitHub link, get a report page.

Standard library only (http.server + sqlite3), so it runs anywhere the CLI
runs. One scan at a time per worker slot, a per-IP hourly limit, and a size,
time and file-count cap on every clone.

    python -m server.app            # http://127.0.0.1:8500
    PORT=8500 DB=/var/lib/x/scans.db python -m server.app
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hawken import __version__  # noqa: E402
from hawken.attest import attest  # noqa: E402
from hawken.cli import _result_to_dict  # noqa: E402
from hawken.pack import PackError, _rmtree, load_pack  # noqa: E402
from hawken.verify import verify_pack  # noqa: E402

PORT = int(os.environ.get("PORT", "8500"))
HOST = os.environ.get("HOST", "127.0.0.1")
DB_PATH = os.environ.get("DB", str(ROOT / "data" / "scans.db"))
WEB = ROOT / "web"
WORKERS = int(os.environ.get("WORKERS", "2"))
PER_IP_HOUR = int(os.environ.get("PER_IP_HOUR", "12"))
CLONE_TIMEOUT = int(os.environ.get("CLONE_TIMEOUT", "60"))
MAX_REPO_MB = int(os.environ.get("MAX_REPO_MB", "80"))
MAX_FILES = int(os.environ.get("MAX_FILES", "6000"))
CACHE_SECONDS = int(os.environ.get("CACHE_SECONDS", "900"))
TRUST_PROXY = os.environ.get("TRUST_PROXY", "1") == "1"

# github.com/owner/repo[.git][/tree|blob/<ref>[/<sub/path>]]
_GH = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?"
    r"(?:/(tree|blob)/([A-Za-z0-9._/-]{1,200}))?/?$"
)
_REF = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,99}$")


class BadInput(Exception):
    pass


def parse_target(raw: str) -> dict:
    text = (raw or "").strip()
    # links copied from the browser often carry ?tab=... or #readme
    text = re.split(r"[?#]", text, maxsplit=1)[0]
    m = _GH.match(text)
    if not m:
        raise BadInput("Paste a public GitHub link, like github.com/owner/repo")
    owner, repo, mode, tail = m.group(1), m.group(2), m.group(3), m.group(4)
    if repo in (".", "..") or (tail and any(p in ("", ".", "..") for p in tail.strip("/").split("/"))):
        raise BadInput("That link does not look like a repository")
    ref, sub = None, None
    if tail:
        # A branch name may contain slashes; the first segment is taken as the
        # ref and the clone reports it when it does not exist.
        parts = tail.strip("/").split("/")
        ref, rest = parts[0], parts[1:]
        if not _REF.match(ref):
            raise BadInput("That branch name does not look right")
        if mode == "blob":
            rest = rest[:-1]  # a link to a file scans the folder it sits in
        sub = "/".join(rest) or None
    canon = f"github.com/{owner}/{repo}" + (f"/tree/{ref}" + (f"/{sub}" if sub else "") if ref else "")
    return {"owner": owner, "repo": repo, "ref": ref, "sub": sub, "canonical": canon,
            "url": f"https://github.com/{owner}/{repo}.git"}


# ---------------------------------------------------------------- storage
_db_lock = threading.Lock()


def db() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


DB = db()
with _db_lock:
    DB.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
          id TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL,
          created REAL NOT NULL, finished REAL, error TEXT, result TEXT,
          ip_hash TEXT, commit_sha TEXT
        );
        CREATE INDEX IF NOT EXISTS scans_target ON scans(target, created);
        CREATE INDEX IF NOT EXISTS scans_ip ON scans(ip_hash, created);
        """
    )
    # a restart leaves running scans orphaned: mark them failed
    DB.execute("UPDATE scans SET status='error', error='the server restarted during the scan' "
               "WHERE status IN ('queued','running')")
    DB.commit()


def q(sql: str, args: tuple = (), one: bool = False):
    with _db_lock:
        cur = DB.execute(sql, args)
        rows = cur.fetchall()
        DB.commit()
    return (rows[0] if rows else None) if one else rows


# ---------------------------------------------------------------- scanning
JOBS: "queue.Queue[str]" = queue.Queue()


def _git(args: list[str], cwd: str | None = None, timeout: int = CLONE_TIMEOUT) -> subprocess.CompletedProcess:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_ASKPASS": "echo"}
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", *args],
                          cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env, check=False)


def _dir_size(path: Path) -> tuple[int, int]:
    total, count = 0, 0
    for p in path.rglob("*"):
        if ".git" in p.parts:
            continue
        if p.is_file():
            count += 1
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total, count


def run_scan(scan_id: str) -> None:
    row = q("SELECT target FROM scans WHERE id=?", (scan_id,), one=True)
    if not row:
        return
    t = parse_target(row["target"])
    q("UPDATE scans SET status='running' WHERE id=?", (scan_id,))
    tmp = tempfile.mkdtemp(prefix="scan-")
    dest = Path(tmp) / t["repo"]
    try:
        args = ["clone", "--depth", "1", "--single-branch", "--no-tags", "--filter=blob:limit=1m", "--quiet"]
        if t["ref"]:
            args += ["--branch", t["ref"]]
        proc = _git([*args, "--", t["url"], str(dest)])
        if proc.returncode != 0:
            msg = (proc.stderr or "").strip().splitlines()
            why = msg[-1] if msg else "git failed"
            if "not found" in why.lower() or "could not read" in why.lower() or "authentication" in why.lower():
                why = "Repository not found or not public"
            raise PackError(why)
        size, count = _dir_size(dest)
        if size > MAX_REPO_MB * 1024 * 1024 or count > MAX_FILES:
            raise PackError(f"The repository is too large to scan here ({size / (1024 * 1024):.1f} MB, {count} files; "
                            f"the limit is {MAX_REPO_MB} MB and {MAX_FILES} files)")
        sha = _git(["rev-parse", "HEAD"], cwd=str(dest), timeout=10).stdout.strip()[:40]
        target = dest
        if t["sub"]:
            target = (dest / t["sub"]).resolve()
            if dest.resolve() not in target.parents or not target.is_dir():
                raise PackError(f"The folder {t['sub']} is not in this repository")
        pack = load_pack(target, any_repo=True)
        if not t["sub"]:
            pack.name = f"{t['owner']}/{t['repo']}"
        result = verify_pack(pack)
        att = attest(pack, result)
        payload = {
            "target": t["canonical"], "commit": sha, "name": result.name, "version": __version__,
            "summary": {
                "units": len(result.skills),
                "mismatches": sum(1 for s in result.skills if s.undeclared),
                "egress": sum(1 for s in result.skills if s.egress),
                "ok": result.ok,
            },
            "skills": [_result_to_dict(s, pack.root) for s in result.skills],
            "attestation": att.to_dict(),
        }
        q("UPDATE scans SET status='done', finished=?, result=?, commit_sha=? WHERE id=?",
          (time.time(), json.dumps(payload), sha, scan_id))
    except subprocess.TimeoutExpired:
        q("UPDATE scans SET status='error', finished=?, error=? WHERE id=?",
          (time.time(), f"Cloning took longer than {CLONE_TIMEOUT}s", scan_id))
    except (PackError, BadInput) as exc:
        msg = str(exc).replace(str(dest), t["repo"]).replace(tmp, "")
        q("UPDATE scans SET status='error', finished=?, error=? WHERE id=?", (time.time(), msg[:300], scan_id))
    except Exception as exc:  # noqa: BLE001 - a scan must never take the server down
        q("UPDATE scans SET status='error', finished=?, error=? WHERE id=?",
          (time.time(), f"Scan failed: {type(exc).__name__}", scan_id))
    finally:
        _rmtree(tmp)


def worker() -> None:
    while True:
        scan_id = JOBS.get()
        try:
            run_scan(scan_id)
        finally:
            JOBS.task_done()


# ---------------------------------------------------------------- http
def ip_hash(ip: str) -> str:
    return hashlib.sha256(("scan-salt:" + ip).encode()).hexdigest()[:16]


def summary_row(r: sqlite3.Row) -> dict:
    res = json.loads(r["result"]) if r["result"] else None
    return {"id": r["id"], "target": r["target"], "status": r["status"], "created": r["created"],
            "finished": r["finished"], "error": r["error"],
            "summary": res and res["summary"], "name": res and res["name"]}


CT = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
      ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json",
      ".webp": "image/webp", ".txt": "text/plain; charset=utf-8", ".md": "text/markdown; charset=utf-8"}


class Handler(BaseHTTPRequestHandler):
    server_version = "scan"
    sys_version = ""

    def log_message(self, fmt, *args):  # quieter logs, no IPs
        sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0]))

    def _ip(self) -> str:
        if TRUST_PROXY:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                return fwd.split(",")[0].strip()
        return self.client_address[0]

    def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            return self._json({"ok": True, "version": __version__, "queue": JOBS.qsize()})
        if path == "/api/recent":
            rows = q("SELECT * FROM scans WHERE status='done' ORDER BY finished DESC LIMIT 30")
            seen, out = set(), []
            for r in rows:
                if r["target"] in seen:
                    continue
                seen.add(r["target"])
                out.append(summary_row(r))
            return self._json({"items": out[:12]})
        if path == "/api/stats":
            r = q("SELECT COUNT(*) n, COUNT(DISTINCT target) t FROM scans WHERE status='done'", one=True)
            return self._json({"scans": r["n"], "repos": r["t"]})
        m = re.match(r"^/api/scan/([a-z0-9]{10,32})$", path)
        if m:
            r = q("SELECT * FROM scans WHERE id=?", (m.group(1),), one=True)
            if not r:
                return self._json({"error": "not found"}, 404)
            out = summary_row(r)
            if r["status"] == "queued":
                ahead = q("SELECT COUNT(*) n FROM scans WHERE status='queued' AND created<?", (r["created"],), one=True)
                out["ahead"] = ahead["n"]
            if r["result"]:
                out["result"] = json.loads(r["result"])
            return self._json(out)
        if path.startswith("/api/"):
            return self._json({"error": "not found"}, 404)
        if re.match(r"^/r/[a-z0-9]{10,32}$", path):
            return self._file(WEB / "report.html")
        return self._file(WEB / (path.lstrip("/") or "index.html"))

    def _file(self, f: Path):
        try:
            f = f.resolve()
            if WEB.resolve() not in f.parents and f != WEB.resolve():
                raise FileNotFoundError
            if f.is_dir():
                f = f / "index.html"
            if not f.is_file() and f.with_suffix(".html").is_file():
                f = f.with_suffix(".html")
            body = f.read_bytes()
        except (FileNotFoundError, OSError):
            nf = WEB / "404.html"
            body = nf.read_bytes() if nf.is_file() else b"Not found"
            return self._send(404, body, "text/html; charset=utf-8")
        cache = "public, max-age=300" if f.suffix in (".css", ".js", ".svg", ".png", ".webp") else "no-cache"
        self._send(200, body, CT.get(f.suffix, "application/octet-stream"), cache)

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/api/scan":
            return self._json({"error": "not found"}, 404)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > 4096:
                raise ValueError
            body = json.loads(self.rfile.read(n) or b"{}")
            t = parse_target(str(body.get("url", "")))
        except BadInput as exc:
            return self._json({"error": str(exc)}, 400)
        except (ValueError, json.JSONDecodeError):
            return self._json({"error": "bad request"}, 400)

        # a fresh result for the same target answers without a new clone
        recent = q("SELECT id FROM scans WHERE target=? AND status IN ('done','queued','running') AND created>? "
                   "ORDER BY created DESC LIMIT 1", (t["canonical"], time.time() - CACHE_SECONDS), one=True)
        if recent and not body.get("fresh"):
            return self._json({"id": recent["id"], "cached": True})

        ih = ip_hash(self._ip())
        used = q("SELECT COUNT(*) n FROM scans WHERE ip_hash=? AND created>?", (ih, time.time() - 3600), one=True)["n"]
        if used >= PER_IP_HOUR:
            return self._json({"error": f"Limit reached: {PER_IP_HOUR} scans an hour. Try again later."}, 429)
        if JOBS.qsize() > 50:
            return self._json({"error": "The scanner is busy. Try again in a minute."}, 503)

        scan_id = secrets.token_hex(8)
        q("INSERT INTO scans(id,target,status,created,ip_hash) VALUES(?,?,?,?,?)",
          (scan_id, t["canonical"], "queued", time.time(), ih))
        JOBS.put(scan_id)
        return self._json({"id": scan_id, "cached": False}, 202)


def main() -> None:
    if shutil.which("git") is None:
        sys.exit("git is required")
    for _ in range(max(1, WORKERS)):
        threading.Thread(target=worker, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"scan server on http://{HOST}:{PORT}  (db {DB_PATH})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
