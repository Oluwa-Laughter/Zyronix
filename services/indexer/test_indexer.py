import base64
import json
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from indexer import Gap, Indexer, TESTNET, symbol

CONTRACT = "C" + "A" * 55
CERT = "12" * 32


def event(ledger, number, kind="certified"):
    topics = [symbol(kind), base64.b64encode(struct.pack(">II", 13, 32) + bytes.fromhex(CERT)).decode()]
    if kind == "certified":
        topics.append("subject-xdr")
    return {"id": f"{ledger << 32:019}-{number:010}", "ledger": ledger, "type": "contract",
            "contractId": CONTRACT, "topic": topics, "value": "raw-xdr", "txHash": "ab" * 32,
            "inSuccessfulContractCall": True}


class RPC:
    def __init__(self):
        self.oldest, self.latest = 10, 20
        self.hashes = {}
        self.events = [event(10, 1), event(10, 2, "revoked"), event(11, 1)]
        self.calls = []
        self.network = TESTNET

    def __call__(self, method, params=None):
        self.calls.append((method, params))
        if method == "getNetwork":
            return {"passphrase": self.network}
        if method == "getHealth":
            return {"status": "healthy", "oldestLedger": self.oldest, "latestLedger": self.latest}
        if method == "getLedgers":
            seq = params["startLedger"]
            return {"ledgers": [{"sequence": seq, "hash": self.hashes.get(seq, f"{seq:064x}")}]}
        if method == "getEvents":
            pagination = params["pagination"]
            if "cursor" in pagination:
                assert "startLedger" not in params and "endLedger" not in params
                rows = [e for e in self.events if e["id"] > pagination["cursor"]]
            else:
                rows = [e for e in self.events if params["startLedger"] <= e["ledger"] < params["endLedger"]]
            rows = rows[:pagination["limit"]]
            return {"events": rows, "cursor": rows[-1]["id"] if rows else "",
                    "oldestLedger": self.oldest, "latestLedger": self.latest}
        raise AssertionError(method)


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "events.db"
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT)
        self.rpc = RPC()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_symbol_encoding(self):
        self.assertEqual(symbol("certified"), "AAAADwAAAAljZXJ0aWZpZWQAAAA=")

    def test_start_required(self):
        with self.assertRaises(ValueError):
            self.idx.sync(self.rpc)

    def test_paginate_and_resume(self):
        self.assertEqual(self.idx.sync(self.rpc, 10, window=1, limit=1)["event_count"], 2)
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.idx = Indexer(self.db, CONTRACT)
        result = self.idx.sync(self.rpc, window=1, limit=1)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["indexed_through"], 11)
        self.assertEqual(len(self.idx.history(CERT, limit=1)), 1)
        self.assertEqual(len(self.idx.history(CERT, after=event(10, 1)["id"])), 2)
        self.assertFalse(result["authoritative"])

    def test_duplicate_event(self):
        self.rpc.events.insert(1, self.rpc.events[0].copy())
        self.assertEqual(self.idx.sync(self.rpc, 10)["event_count"], 3)

    def test_empty_window_advances(self):
        self.rpc.events = []
        self.assertEqual(self.idx.sync(self.rpc, 10, window=3)["indexed_through"], 12)

    def test_retention_gap_is_sticky(self):
        self.idx.sync(self.rpc, 10, window=1)
        self.rpc.oldest = 11
        with self.assertRaises(Gap):
            self.idx.sync(self.rpc)
        self.assertIn("retention", self.idx.status()["gap"])
        self.rpc.oldest = 10
        with self.assertRaises(Gap):
            self.idx.sync(self.rpc)

    def test_reset_lower_tip(self):
        self.idx.sync(self.rpc, 10)
        self.rpc.latest = 15
        with self.assertRaises(Gap):
            self.idx.sync(self.rpc)

    def test_reset_reused_ledger_number(self):
        self.idx.sync(self.rpc, 10, window=1)
        self.rpc.hashes[10] = "ff" * 32
        with self.assertRaisesRegex(Gap, "hash changed"):
            self.idx.sync(self.rpc)

    def test_wrong_network(self):
        self.rpc.network = "other"
        with self.assertRaises(Gap):
            self.idx.sync(self.rpc, 10)

    def test_invalid_event_rolls_back(self):
        self.rpc.events[1]["contractId"] = "wrong"
        with self.assertRaises(RuntimeError):
            self.idx.sync(self.rpc, 10)
        self.assertEqual(self.idx.status()["event_count"], 0)
        self.assertIsNone(self.idx.status()["indexed_through"])

    def test_conflicting_duplicate_rolls_back(self):
        changed = self.rpc.events[0].copy()
        changed["txHash"] = "ff" * 32
        self.rpc.events.insert(1, changed)
        with self.assertRaises(Gap):
            self.idx.sync(self.rpc, 10)
        self.assertEqual(self.idx.status()["event_count"], 0)

    def test_rejects_inconsistent_cursor_ledger(self):
        self.rpc.events[1]["id"] = event(11, 2)["id"]
        with self.assertRaisesRegex(RuntimeError, "inconsistent ledger"):
            self.idx.sync(self.rpc, 10)
        self.assertEqual(self.idx.status()["event_count"], 0)
        self.assertIsNone(self.idx.status()["indexed_through"])

    def test_retention_loss_during_request_stays_a_gap(self):
        self.idx.sync(self.rpc, 10, window=1)

        def reset_during_fetch(method, params=None):
            if method == "getEvents":
                self.rpc.oldest = 12
                raise RuntimeError("cursor no longer retained")
            return self.rpc(method, params)

        with self.assertRaisesRegex(Gap, "history changed"):
            self.idx.sync(reset_during_fetch)
        self.assertEqual(self.idx.status()["indexed_through"], 10)
        self.assertEqual(self.idx.status()["event_count"], 2)

    def test_rpc_failure_rolls_back(self):
        def broken(method, params=None):
            if method == "getEvents" and "cursor" in params["pagination"]:
                raise OSError("offline")
            return self.rpc(method, params)
        with self.assertRaises(OSError):
            self.idx.sync(broken, 10, limit=1)
        self.assertEqual(self.idx.status()["event_count"], 0)
        self.assertIsNone(self.idx.status()["indexed_through"])

    def test_real_stellar_event_fixture(self):
        observed = json.loads((Path(__file__).parent / "fixtures/testnet-observation.json").read_text())
        with closing(sqlite3.connect(":memory:")) as db:
            idx = Indexer(db, observed["contract"])
            rpc = RPC()
            rpc.oldest, rpc.latest = 6113850, 6113852
            rpc.events = observed["events"]
            result = idx.sync(rpc, 6113850, window=1)
            self.assertEqual(result["event_count"], 1)
            self.assertEqual(idx.history("98531eee77bfe23463c02674ad9e62712086fd18b0a4e7b53f421ce9c09260af")[0]["txHash"], "74b449435aec836879e3f506ab524a548946fa27ceea97a24420cd6b80230c2f")
            self.assertEqual(idx.sync(rpc, window=2)["event_count"], 1)

    def test_wrong_database_contract(self):
        with self.assertRaises(ValueError):
            Indexer(self.db, "C" + "B" * 55)


if __name__ == "__main__":
    unittest.main()
