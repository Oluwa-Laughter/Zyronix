"""Local read-only HTTP API for indexed Zyronix history, not an authorization oracle."""
import argparse
import json
import re
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

EVENT_ID = r"[0-9]{19}-[0-9]{10}"


def connect_readonly(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    db.execute("PRAGMA query_only=ON")
    return db


def snapshot(db):
    meta = dict(db.execute("SELECT key,value FROM meta"))
    if meta.get("schema") != "1":
        raise RuntimeError("Unsupported index schema")
    return {
        "contract": meta["contract"], "network": meta["network"],
        "first_ledger": int(meta["first"]) if "first" in meta else None,
        "indexed_through": int(meta["last"]) if "last" in meta else None,
        "gap": meta.get("gap"),
        "event_count": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "authoritative": False,
    }


def dispatch(db, target):
    parsed = urlsplit(target)
    if parsed.path not in ("/v1/status", "/v1/events"):
        return 404, {"error": "not_found"}
    query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=5)
    if parsed.path == "/v1/status":
        if query:
            raise ValueError("status accepts no query parameters")
        status = snapshot(db)
        return 200, status
    if set(query) - {"certificate", "after", "limit", "kind"} or any(len(v) != 1 for v in query.values()):
        raise ValueError("unknown or repeated query parameter")
    def param(name, default=None):
        return query.get(name, [default])[0]
    certificate, after, kind = param("certificate"), param("after"), param("kind")
    if certificate is not None and not re.fullmatch(r"[0-9a-f]{64}", certificate):
        raise ValueError("certificate must be 64 lowercase hex characters")
    if after is not None and not re.fullmatch(EVENT_ID, after):
        raise ValueError("invalid event cursor")
    if kind is not None and kind not in ("certified", "revoked"):
        raise ValueError("kind must be certified or revoked")
    limit = int(param("limit", "100"))
    if not 1 <= limit <= 500:
        raise ValueError("limit must be 1..500")
    # Read status and rows from the same snapshot. Limit+1 distinguishes a full final page.
    status = snapshot(db)
    rows = db.execute(
        "SELECT id,kind,certificate,payload FROM events WHERE "
        "(? IS NULL OR certificate=?) AND (? IS NULL OR id>?) AND (? IS NULL OR kind=?) "
        "ORDER BY id LIMIT ?",
        (certificate, certificate, after, after, kind, kind, limit + 1)).fetchall()
    events = [{"id": eid, "kind": event_kind, "certificate": cert, "event": json.loads(payload)}
              for eid, event_kind, cert, payload in rows[:limit]]
    next_cursor = rows[limit - 1][0] if len(rows) > limit else None
    return 200, {"status": status, "events": events, "next_cursor": next_cursor}


def server_for(path, host="127.0.0.1", port=8787):
    # Fail at startup if no usable database exists.
    with closing(connect_readonly(path)) as db:
        snapshot(db)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                if len(self.path) > 2048:
                    raise ValueError("request target too long")
                with closing(connect_readonly(path)) as db:
                    db.execute("BEGIN")
                    status, body = dispatch(db, self.path)
            except ValueError as exc:
                status, body = 400, {"error": "invalid_request", "message": str(exc)}
            except (sqlite3.Error, RuntimeError, KeyError):
                status, body = 503, {"error": "index_unavailable"}
            encoded = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            # Avoid writing certificate identifiers or user query strings to logs.
            pass

    return ThreadingHTTPServer((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    # Deliberately bind loopback only. Public access needs an authenticated/rate-limited reverse proxy.
    with server_for(args.db, port=args.port) as server:
        print(f"Zyronix read-only history API on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
