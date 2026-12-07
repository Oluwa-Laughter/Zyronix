import base64
import json
import shutil
import struct
import subprocess
import unittest
from pathlib import Path

from storage_maintenance import TESTNET, entries_for, inspect, strkey, storage_key

RECEIPT = json.loads((Path(__file__).resolve().parents[1] / "docs/deployments/testnet.json").read_text())


class Tests(unittest.TestCase):
    def test_expected_seven_distinct_keys(self):
        entries = entries_for(RECEIPT)
        self.assertEqual(len(entries), 7)
        self.assertEqual(len({e["key"] for e in entries}), 7)
        self.assertEqual(base64.b64decode(entries[0]["key"])[:4], struct.pack(">I", 7))
        self.assertEqual(base64.b64decode(entries[1]["key"])[-8:], struct.pack(">II", 20, 1))

    def test_enum_shape(self):
        raw = storage_key("certificate", RECEIPT["certificate"])
        self.assertEqual(raw[:20], struct.pack(">IIIII", 16, 1, 2, 15, 11))
        self.assertEqual(raw[20:32], b"Certificate\0")
        self.assertEqual(raw[-40:-32], struct.pack(">II", 13, 32))
        self.assertEqual(raw[-32:].hex(), RECEIPT["certificate"])

    def test_strkey_validation(self):
        self.assertEqual(len(strkey(RECEIPT["source"], 48)), 32)
        self.assertEqual(len(strkey(RECEIPT["contract"], 16)), 32)
        with self.assertRaises(ValueError):
            strkey(RECEIPT["source"], 16)
        changed = RECEIPT["contract"][:-1] + ("A" if RECEIPT["contract"][-1] != "A" else "B")
        with self.assertRaises(ValueError):
            strkey(changed, 16)

    def test_non_testnet_receipt_rejected(self):
        with self.assertRaises(ValueError):
            entries_for(dict(RECEIPT, network="mainnet"))

    def test_live_archived_missing_and_renewal(self):
        keys = entries_for(RECEIPT)
        def rpc(method, params=None):
            if method == "getNetwork":
                return {"passphrase": TESTNET}
            self.assertEqual(params["keys"], [e["key"] for e in keys])
            return {"latestLedger": 1000, "entries": [
                {"key": keys[0]["key"], "liveUntilLedgerSeq": 120000},
                {"key": keys[1]["key"], "liveUntilLedgerSeq": 1010},
                {"key": keys[-1]["key"], "liveUntilLedgerSeq": 0},
            ]}
        result = inspect(RECEIPT, rpc)
        items = {e["kind"]: e for e in result["entries"]}
        self.assertEqual(items["wasm"]["status"], "live")
        self.assertEqual(items["instance"]["status"], "renewal_due")
        self.assertEqual(items["certificate"]["status"], "not_live")
        self.assertEqual(items["model"]["status"], "unknown")
        self.assertIsNone(items["model"]["unsigned_build_command"])
        for kind in ("instance", "certificate"):
            command = items[kind]["unsigned_build_command"]
            self.assertIn("--build-only", command)
            self.assertIn(RECEIPT["source"], command)
        self.assertIn("restore", items["certificate"]["unsigned_build_command"])
        self.assertEqual(result["transactions_submitted"], 0)

    def test_wrong_network_rejected(self):
        with self.assertRaisesRegex(ValueError, "network"):
            inspect(RECEIPT, lambda *_: {"passphrase": "other"})

    def test_missing_ttl_is_unknown(self):
        key = entries_for(RECEIPT)[0]["key"]
        def rpc(method, params=None):
            if method == "getNetwork": return {"passphrase": TESTNET}
            return {"latestLedger": 100, "entries": [{"key": key}]}
        self.assertEqual(inspect(RECEIPT, rpc)["entries"][0]["status"], "unknown")

    def test_invalid_threshold_rejected(self):
        with self.assertRaises(ValueError):
            inspect(RECEIPT, None, threshold=10, target=5)

    @unittest.skipUnless(shutil.which("stellar"), "optional independent Stellar CLI decoder")
    def test_stellar_cli_round_trip(self):
        for entry in entries_for(RECEIPT):
            decoded = subprocess.check_output(["stellar", "xdr", "decode", "--type", "LedgerKey",
                "--input", "single-base64", entry["key"]], text=True)
            self.assertTrue(json.loads(decoded))
            encoded = subprocess.check_output(["stellar", "xdr", "encode", "--type", "LedgerKey", decoded], text=True)
            self.assertEqual(encoded.strip(), entry["key"])


if __name__ == "__main__":
    unittest.main()
