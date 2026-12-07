# Storage maintenance (Testnet reference)

Soroban persistent entries and contract code/instance have limited ledger lifetimes. Expiry is not certificate revocation and must not be interpreted as a negative trust verdict. The authoritative policy read must fail closed if ledger restoration is required.

## Inspect and plan

From the repository root:

    python scripts/storage_maintenance.py docs/deployments/testnet.json --offline
    python scripts/storage_maintenance.py docs/deployments/testnet.json --threshold 10000 --target 100000

The receipt identifies the WASM, instance and one model, benchmark, profile, policy and certificate. Use an updated receipt for a fresh deployment; a historic Testnet receipt may be unavailable. The command verifies the Testnet passphrase, queries getLedgerEntries and reports remaining TTL in ledger units. It generates separate unsigned Stellar CLI build commands for entries below threshold or explicitly reported non-live. It never executes those commands, reads signing secrets or submits transactions. An absent entry is ambiguous; investigate reset, wrong contract, retention or archival with the provider. Do not recreate certificate state to hide missing history.

## Operator procedure

1. Pin the network and reviewed verifier deployment. Retain the receipt, current registry IDs and pre-operation certificate record (including revocation).
2. Inspect the seven keys. Investigate unknown results. For additional certificates, repeat with their actual identifiers.
3. Review each proposed build-only command. Use a controlled public source account and inspect the generated unsigned transaction and simulated resource fee. The network maximum TTL may constrain target values; adjust against actual simulation and current network parameters.
4. If needed, restore persistent entries first, then re-inspect and extend their lifetimes. Never attempt to restore temporary state with these commands.
5. Authorize and submit maintenance transactions separately through your approved signer. Record actual ledger, transaction hash and cost.
6. Re-read the certificate by its original ID and confirm all original fields and revocation are unchanged. Re-run the policy gate against the exact subject. Restoration must not bypass policy age or revocation.
7. Schedule regular inspections and retain the results; investigate gaps immediately.

## Validation status

Unit tests cover receipt keys, XDR shape, StrKey checksum, network mismatch, live/near-expiry/unknown/archived fixtures and unsigned planning. When the Stellar CLI is present, tests independently decode and re-encode each LedgerKey. The live P25+ archive/restore demonstration and transaction resource estimates remain required before closing issue #2. No live cost estimate is invented.

References: [getLedgerEntries](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgerEntries), [Stellar state archival](https://developers.stellar.org/docs/build/guides/archival).
