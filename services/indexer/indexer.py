"""Read-only Stellar certification event ingestion; never an authorization source."""
import argparse
import base64
import json
import re
import sqlite3
import struct
import sys
import urllib.request
from contextlib import closing

TESTNET = "Test SDF Network ; September 2015"


class Gap(RuntimeError):
    """Continuity cannot be established. Use a new database or restore history."""


def symbol(name):
    raw = name.encode("ascii")
    return base64.b64encode(struct.pack(">II", 15, len(raw)) + raw + b"\0" * (-len(raw) % 4)).decode()


TOPICS = {symbol("certified"): "certified", symbol("revoked"): "revoked"}


def rpc_client(url):
    def call(method, params=None):
        request = urllib.request.Request(url, data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}
        }).encode(), headers={"Content-Type": "application/json", "User-Agent": "ZyronixIndexer/0.1"})
        with urllib.request.urlopen(request, timeout=30) as response:
            body = json.load(response)
        if body.get("error") or not isinstance(body.get("result"), dict):
            raise RuntimeError(f"RPC {method}: {body.get('error', 'invalid response')}")
        return body["result"]
    return call


def ledger_hash(rpc, sequence):
    rows = rpc("getLedgers", {"startLedger": sequence, "pagination": {"limit": 1}})["ledgers"]
    if len(rows) != 1 or rows[0]["sequence"] != sequence:
        raise Gap(f"Cannot anchor ledger {sequence}")
    value = rows[0]["hash"]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise RuntimeError("Invalid ledger hash")
    return value.lower()


def decode_id(topic):
    raw = base64.b64decode(topic, validate=True)
    if len(raw) != 40 or raw[:8] != struct.pack(">II", 13, 32):
        raise RuntimeError("Expected 32-byte certificate ScVal")
    return raw[8:].hex()


def event_ledger(event_id):
    """Stellar RPC event cursors carry the ledger in the high 32 bits of the TOID."""
    if not isinstance(event_id, str) or not re.fullmatch(r"[0-9]{19}-[0-9]{10}", event_id):
        raise RuntimeError("Malformed event identity")
    order, position = map(int, event_id.split("-"))
    ledger = order >> 32
    if not 0 < ledger <= 0xFFFFFFFF or position > 0xFFFFFFFF:
        raise RuntimeError("Event identity outside the Stellar ledger range")
    return ledger


class Indexer:
    def __init__(self, db, contract, network=TESTNET):
        if not re.fullmatch(r"C[A-Z2-7]{55}", contract):
            raise ValueError("Expected a Stellar contract StrKey")
        self.db = db
        self.contract = contract
        self.network = network
        db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY, ledger INTEGER NOT NULL, kind TEXT NOT NULL,
                certificate TEXT NOT NULL, tx_hash TEXT NOT NULL, payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_cert ON events(certificate,ledger,id);
        """)
        with db:
            for key, value in (("contract", contract), ("network", network), ("schema", "1")):
                existing = self.get(key)
                if existing is not None and existing != value:
                    raise ValueError(f"Database {key} mismatch; use a separate database")
                self.put(key, value)

    def get(self, key):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def put(self, key, value):
        self.db.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, str(value)))

    def status(self):
        return {"contract": self.contract, "network": self.network,
                "first_ledger": int(self.get("first")) if self.get("first") else None,
                "indexed_through": int(self.get("last")) if self.get("last") else None,
                "gap": self.get("gap"), "event_count": self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "authoritative": False}

    def history(self, certificate=None, after=None, limit=100):
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        if certificate is not None and not re.fullmatch(r"[0-9a-f]{64}", certificate):
            raise ValueError("Expected lowercase certificate hex")
        rows = self.db.execute(
            "SELECT payload FROM events WHERE (? IS NULL OR certificate=?) "
            "AND (? IS NULL OR id>?) ORDER BY id LIMIT ?",
            (certificate, certificate, after, after, limit))
        return [json.loads(row[0]) for row in rows]

    def sync(self, rpc, start=None, window=100, limit=100):
        if not 1 <= window <= 10000 or not 1 <= limit <= 10000:
            raise ValueError("window and limit must be 1..10000")
        # Serialize writers, including checkpoint updates; rollback on any incomplete page.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result = self._sync(rpc, start, window, limit)
            self.db.commit()
            return result
        except Gap as exc:
            self.db.rollback()
            with self.db:
                self.put("gap", str(exc))
            raise
        except BaseException:
            self.db.rollback()
            raise

    def _sync(self, rpc, start, window, limit):
        if self.get("gap"):
            raise Gap(self.get("gap"))
        if rpc("getNetwork")["passphrase"] != self.network:
            raise Gap("RPC network passphrase changed")
        health = rpc("getHealth")
        if health["status"] != "healthy":
            raise RuntimeError("RPC is not healthy")
        oldest, latest = health["oldestLedger"], health["latestLedger"]
        last = self.get("last")
        if last is not None:
            last = int(last)
            if start is not None and start != last + 1:
                raise ValueError("Existing checkpoint controls start ledger")
            if last < oldest or last > latest:
                raise Gap(f"Checkpoint {last} outside RPC retention [{oldest},{latest}]")
            if ledger_hash(rpc, last) != self.get("hash"):
                raise Gap(f"Ledger {last} hash changed; possible reset or wrong RPC")
            first = last + 1
        else:
            if start is None:
                raise ValueError("First sync requires explicit --start-ledger")
            first = start
            if first < oldest:
                raise Gap(f"Requested ledger {first} older than retained {oldest}")
            if first > latest:
                raise ValueError("Start ledger is not yet available")
        if first > latest:
            return self.status()
        # Avoid requesting endLedger beyond the available tip.
        end = min(first + window, latest + 1)
        anchor = ledger_hash(rpc, end - 1)
        filters = [{"type": "contract", "contractIds": [self.contract],
                    "topics": [[symbol("certified"), "*", "*"], [symbol("revoked"), "*"]]}]
        params = {"startLedger": first, "endLedger": end,
                  "filters": filters, "pagination": {"limit": limit}}
        cursor = None
        last_event_id = None
        while True:
            try:
                page = rpc("getEvents", params)
            except (RuntimeError, OSError):
                # Preserve a sticky continuity error when retention changed during an RPC failure.
                current = rpc("getHealth")
                if current["oldestLedger"] > (last if last is not None else first) or current["latestLedger"] < end - 1:
                    raise Gap("RPC history changed during event ingestion")
                raise
            if page["oldestLedger"] > first or page["latestLedger"] < end - 1:
                raise Gap("RPC history changed during event ingestion")
            events = page["events"]
            crossed = False
            for event in events:
                ledger = event["ledger"]
                eid = event["id"]
                if event_ledger(eid) != ledger or (last_event_id is not None and eid < last_event_id):
                    raise RuntimeError("RPC returned an event with inconsistent ledger or order")
                last_event_id = eid
                if ledger < first:
                    raise RuntimeError("RPC returned event before requested window")
                if ledger >= end:
                    crossed = True
                    continue
                if crossed:
                    raise RuntimeError("RPC returned events out of ledger order")
                self._store(event)
            if crossed or len(events) < limit:
                break
            next_cursor = page.get("cursor")
            if not next_cursor or (cursor is not None and next_cursor <= cursor):
                raise RuntimeError("RPC pagination did not advance")
            if event_ledger(next_cursor) > page["latestLedger"] or next_cursor < last_event_id:
                raise RuntimeError("RPC pagination cursor disagrees with its events")
            cursor = next_cursor
            # Stellar forbids combining a cursor with start/endLedger.
            params = {"filters": filters, "pagination": {"limit": limit, "cursor": cursor}}
        if ledger_hash(rpc, end - 1) != anchor:
            raise Gap("Ledger hash changed during event ingestion")
        if last is not None and ledger_hash(rpc, last) != self.get("hash"):
            raise Gap("Previous checkpoint changed during event ingestion")
        if self.get("first") is None:
            self.put("first", first)
        self.put("last", end - 1)
        self.put("hash", anchor)
        return self.status()

    def _store(self, event):
        if event["contractId"] != self.contract or event["type"] != "contract":
            raise RuntimeError("RPC returned an unrelated event")
        if event.get("inSuccessfulContractCall") is False:
            return
        topics = event["topic"]
        kind = TOPICS.get(topics[0]) if topics else None
        if kind is None or len(topics) != (3 if kind == "certified" else 2):
            raise RuntimeError("Unexpected event topics")
        certificate = decode_id(topics[1])
        eid, tx = event["id"], event["txHash"]
        if not re.fullmatch(r"[a-f0-9]{64}", tx):
            raise RuntimeError("Malformed event identity")
        # Keep the original XDR and metadata, not a reconstructed authorization claim.
        payload = json.dumps(event, sort_keys=True, separators=(",", ":"))
        old = self.db.execute("SELECT payload FROM events WHERE id=?", (eid,)).fetchone()
        if old is not None:
            if old[0] != payload:
                raise Gap(f"Conflicting event identity {eid}")
            return
        self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",
                        (eid, event["ledger"], kind, certificate, tx, payload))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--network", default=TESTNET)
    commands = parser.add_subparsers(dest="command", required=True)
    sync = commands.add_parser("sync")
    sync.add_argument("--rpc", default="https://soroban-testnet.stellar.org")
    sync.add_argument("--start-ledger", type=int)
    sync.add_argument("--window", type=int, default=100)
    sync.add_argument("--limit", type=int, default=100)
    commands.add_parser("status")
    history = commands.add_parser("history")
    history.add_argument("--certificate")
    history.add_argument("--after")
    history.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    try:
        with closing(sqlite3.connect(args.db)) as db:
            idx = Indexer(db, args.contract, args.network)
            if args.command == "sync":
                result = idx.sync(rpc_client(args.rpc), args.start_ledger, args.window, args.limit)
            elif args.command == "status":
                result = idx.status()
            else:
                result = {"status": idx.status(), "events": idx.history(args.certificate, args.after, args.limit)}
            print(json.dumps(result, indent=2))
        return 0
    except (Gap, ValueError, RuntimeError, OSError, sqlite3.Error, KeyError) as exc:
        print(f"Indexing failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
