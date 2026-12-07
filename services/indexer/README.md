# Zyronix event indexer

Optional single-contract SQLite indexer for Certified and Revoked Soroban events. Python 3.10+; standard library only. No wallet, signing key or third-party dependency needed.

From repository root:

    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync --start-ledger 6113850
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR sync
    python services/indexer/indexer.py --db /tmp/zyronix.db --contract CCSZUZGOJ46QNY2IVJJHRG7WFFNTKCBTR7GPBORNL4BJ7ZJP6UM2MDWR status

The example ledger is historical and may be outside RPC retention; select a currently available deployment and explicit starting ledger. Run sync repeatedly or from an external scheduler; each execution processes one bounded window. Override --rpc for a compatible trusted provider. The network passphrase is checked; use --network before the subcommand for another network.

History uses event ID pagination: history --certificate HEX --after EVENT_ID --limit 100. Raw XDR is preserved. Indexed history is not a certificate validity check; use the on-chain policy interface.

The event rows and checkpoint commit atomically. A retained ledger hash anchors continuity even if a Testnet reset reuses sequence numbers. Missing retained checkpoints or conflicting hashes record a sticky gap; no automatic history deletion or silent fast-forward. Preserve the old database as evidence, then start a separate database at a known retained ledger or use a history-capable provider to investigate. A gap can also result from an RPC lagging behind, not necessarily a reset. The operator must resolve it explicitly. RPC is trusted for returned history; this is not a consensus verifier. Single writer, bounded windows; keep databases outside version control.

Tests: python -m unittest discover -s services/indexer -v

API reference: https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getEvents and https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgers
