# Zyronix event indexer

Optional single-contract SQLite indexer for Certified and Revoked Soroban events. Python 3.10+; standard library only. No wallet, signing key or third-party dependency needed.

From repository root:

    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync --start-ledger 6113850
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR status

The example ledger is historical and may be outside RPC retention; select a currently available deployment and explicit starting ledger. Run sync repeatedly or from an external scheduler; each execution processes one bounded window. Override --rpc for a compatible trusted provider. The network passphrase is checked; use --network before the subcommand for another network.

History uses event ID pagination: history --certificate HEX --after EVENT_ID --limit 100. Raw XDR is preserved. Indexed history is not a certificate validity check; use the on-chain policy interface.

The event rows and checkpoint commit atomically. A retained ledger hash anchors continuity even if a Testnet reset reuses sequence numbers. Missing retained checkpoints or conflicting hashes record a sticky gap, including retention changes discovered during a failed page request. Event IDs must encode the ledger reported by RPC; no automatic history deletion or silent fast-forward. Preserve the old database as evidence, then start a separate database at a known retained ledger or use a history-capable provider to investigate. A gap can also result from an RPC lagging behind, not necessarily a reset. The operator must resolve it explicitly. RPC is trusted for returned history; this is not a consensus verifier. Single writer, bounded windows; keep databases outside version control.

Tests: python -m unittest discover -s services/indexer -v

API reference: https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getEvents and https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgers

## Read-only API

After initializing and syncing a database, run `python services/indexer/api.py --db /tmp/zyronix.db`.

- `GET /v1/status`: contract, network, indexed ledger range, continuity gap, event count.
- `GET /v1/events?certificate=HEX&kind=certified&after=EVENT_ID&limit=100`: optional filters, event-ID pagination and raw XDR metadata. `next_cursor: null` means no next page in the current snapshot.

The API opens SQLite in read-only mode and binds to loopback only. It does not expose a signing or transaction endpoint. A deployment that exposes it publicly needs appropriate reverse-proxy rate limits, TLS and operational controls. A stale or incomplete index is never authorization evidence; query Soroban for policy validity.

## Observed Testnet fixture

`fixtures/testnet-observation.json` preserves a public `Certified` event retrieved from the reference deployment and a read-only storage observation. It is historical evidence, not a current status oracle. The regression suite replays the actual RPC event shape without network access. On 2026-12-07 the indexer successfully resumed through ledger 6113852; all seven receipt-derived storage keys were live at ledger 6126689. The independent CLI policy read returned true for the recorded subject. Live revocation and archived-state recovery are not claimed.

## Serve the local developer workspace

After `npm run site:build`, run `python3 services/indexer/api.py --db /path/to/events.db --site dist/site --port 3001` from repository root. The optional site directory is served on loopback with the existing read-only API. No authentication or public hosting is provided. The browser history view reports gaps and never performs authorization from indexed data.
