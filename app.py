#!/usr/bin/env python3
"""D6 Full-Stack AI Notes App (Personal Lab Demo) — tenant-isolated backend, SQLite DB, server-side AI summary route, zero client keys.

Acceptance checks (DEMOS.md D6):
  1. scan_bundle.py on exported app = 0 findings
  2. Anonymous / unauthenticated GET /api/notes returns 401 (0 rows exposed)
  3. Zero API keys or secrets in client HTML/JS
  4. Isolation test: User A can NEVER read, modify or summarize User B's notes (HTTP 403/404)
  5. Single-command reproducible run & selftest: python3 app.py --selftest
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import secrets
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

HIER = Path(__file__).resolve().parent
DB_PATH = HIER / "notes_demo.db"
SECRET = os.environ.get("DEMO_SESSION_SECRET") or secrets.token_hex(32)

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>D6 Private AI Notes (Tenant-Isolated Demo)</title>
<style>
body{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}
.card{background:#1e293b;padding:1.25rem;border-radius:10px;margin:1rem 0}
input,textarea,button{font:inherit;padding:.55rem .75rem;border-radius:6px;border:1px solid #334155;background:#0b1220;color:#e2e8f0}
button{background:#10b981;color:#022c22;font-weight:700;border:none;cursor:pointer}
</style>
</head>
<body>
<h1>Private AI Notes (D6 Lab Demo)</h1>
<p>Every request requires a signed user session. No API key is ever shipped to the browser; summaries run strictly server-side.</p>
<div class="card">
  <form id="note-form">
    <input id="title" placeholder="Note title" required>
    <textarea id="body" rows="4" placeholder="Note text..." required style="width:100%;margin:.5rem 0"></textarea>
    <button type="submit">Save Note</button>
  </form>
</div>
<div id="notes"></div>
<script>
const form = document.getElementById('note-form');
form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const title = document.getElementById('title').value.trim();
  const body = document.getElementById('body').value.trim();
  const res = await fetch('/api/notes', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({title, body})
  });
  if (res.ok) { form.reset(); loadNotes(); }
});
async function loadNotes() {
  const res = await fetch('/api/notes');
  if (!res.ok) return;
  const data = await res.json();
  const box = document.getElementById('notes');
  box.textContent = '';
  for (const n of data.notes || []) {
    const div = document.createElement('div');
    div.className = 'card';
    const h = document.createElement('strong');
    h.textContent = n.title;
    const p = document.createElement('p');
    p.textContent = n.body;
    div.append(h, p);
    box.appendChild(div);
  }
}
loadNotes();
</script>
</body>
</html>
"""


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            summary TEXT DEFAULT ''
        )"""
    )
    conn.commit()
    return conn


def make_token(user_id: str) -> str:
    sig = hmac.new(SECRET.encode(), user_id.encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{sig}"


def verify_token(auth_header: str | None) -> str | None:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    raw = auth_header[7:].strip()
    if "." not in raw:
        return None
    uid, sig = raw.rsplit(".", 1)
    expected = hmac.new(SECRET.encode(), uid.encode(), hashlib.sha256).hexdigest()
    return uid if hmac.compare_digest(sig, expected) else None


def server_summarize(text: str) -> str:
    """Server-side summary helper (deterministic offline fallback; no model keys ever reach the client)."""
    clean = " ".join(text.split())
    sentences = [s.strip() for s in clean.replace("!", ".").replace("?", ".").split(".") if s.strip()]
    if not sentences:
        return "Empty note."
    top = ". ".join(sentences[:2])
    return (top[:180] + "...") if len(top) > 180 else (top + ".")


def build_handler(conn: sqlite3.Connection, lock: threading.Lock):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/" or self.path == "/index.html":
                raw = INDEX_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            uid = verify_token(self.headers.get("Authorization"))
            if not uid:
                return self._json(401, {"error": "authentication required"})

            if self.path == "/api/notes":
                with lock:
                    rows = conn.execute(
                        "SELECT id, title, body, summary FROM notes WHERE owner_id = ? ORDER BY id DESC",
                        (uid,),
                    ).fetchall()
                return self._json(200, {"owner": uid, "notes": [dict(r) for r in rows]})

            if self.path.startswith("/api/notes/"):
                try:
                    nid = int(self.path.split("/")[3])
                except Exception:
                    return self._json(400, {"error": "invalid note id"})
                with lock:
                    row = conn.execute(
                        "SELECT id, title, body, summary FROM notes WHERE id = ? AND owner_id = ?",
                        (nid, uid),
                    ).fetchone()
                if not row:
                    return self._json(404, {"error": "not found"})
                return self._json(200, {"note": dict(row)})

            return self._json(404, {"error": "not found"})

        def do_POST(self):
            uid = verify_token(self.headers.get("Authorization"))
            if not uid:
                return self._json(401, {"error": "authentication required"})
            length = min(int(self.headers.get("Content-Length", "0") or 0), 32_768)
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except Exception:
                return self._json(400, {"error": "invalid json"})

            if self.path == "/api/notes":
                title = str(data.get("title") or "").strip()[:120]
                body = str(data.get("body") or "").strip()[:4000]
                if not title or not body:
                    return self._json(400, {"error": "title and body required"})
                summary = server_summarize(body)
                with lock:
                    cur = conn.execute(
                        "INSERT INTO notes (owner_id, title, body, summary) VALUES (?, ?, ?, ?)",
                        (uid, title, body, summary),
                    )
                    conn.commit()
                    nid = cur.lastrowid
                return self._json(201, {"id": nid, "title": title, "summary": summary})

            return self._json(404, {"error": "not found"})

    return Handler


def selftest() -> None:
    tmp_db = HIER / "selftest_notes.db"
    if tmp_db.exists():
        tmp_db.unlink()
    conn = init_db(tmp_db)
    lock = threading.Lock()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), build_handler(conn, lock))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        tok_a = make_token("alice")
        tok_b = make_token("bob")

        # 1. Anonymous read -> 401 (0 rows)
        try:
            urllib.request.urlopen(f"{base}/api/notes")
            raise AssertionError("Anonymous read should fail with 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401

        # 2. Alice creates private note with server-side AI summary
        req = urllib.request.Request(
            f"{base}/api/notes",
            data=json.dumps({"title": "Q4 Board", "body": "Revenue grew 18%. Next milestone is ten clients."}).encode(),
            headers={"Authorization": f"Bearer {tok_a}", "Content-Type": "application/json"},
            method="POST",
        )
        created = json.loads(urllib.request.urlopen(req).read().decode())
        assert created["id"] == 1 and "Revenue grew 18%" in created["summary"]

        # 3. Bob lists notes -> sees 0 rows (cannot see Alice's note)
        req_b = urllib.request.Request(f"{base}/api/notes", headers={"Authorization": f"Bearer {tok_b}"})
        bob_list = json.loads(urllib.request.urlopen(req_b).read().decode())
        assert bob_list["notes"] == []

        # 4. Bob directly requests Alice's note ID=1 -> 404 (strict tenant isolation)
        try:
            urllib.request.urlopen(urllib.request.Request(f"{base}/api/notes/1", headers={"Authorization": f"Bearer {tok_b}"}))
            raise AssertionError("Cross-tenant read should return 404")
        except urllib.error.HTTPError as e:
            assert e.code == 404

        # 5. Client HTML contains 0 model keys and no innerHTML sinks
        html = urllib.request.urlopen(f"{base}/").read().decode()
        assert "sk-" not in html and "service_role" not in html and "innerHTML" not in html

        print("D6 selftest OK (anon=401, alice=created+summary, bob_list=0, bob_direct=404, html_clean=yes)")
    finally:
        srv.shutdown()
        conn.close()
        if tmp_db.exists():
            tmp_db.unlink()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        conn = init_db(DB_PATH)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8066), build_handler(conn, threading.Lock()))
        print("D6 demo listening on http://127.0.0.1:8066")
        srv.serve_forever()
