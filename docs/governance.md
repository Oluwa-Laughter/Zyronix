# Profile administration and policy versions

A Zyronix deployment has one administrator address. Use a Stellar account with an appropriate signer threshold or a Soroban account contract whose authorization implementation has been reviewed. The profile still requires separate authorization from the registered model and benchmark owners. An administrator can retire a profile permanently, revoke a certificate, publish policy versions and nominate a successor.

## Transfer administration

1. Verify the contract address, its executable hash and the current administrator before preparing a transaction. Check that the intended successor can produce Soroban authorization on the same network.
2. As the current administrator, call `nominate_admin(successor, expires_at)`. Set the expiry to a future ledger and use a short window that accommodates both signers. The contract returns a monotonically increasing nomination ID. Read `pending_admin()` after confirmation and have both parties verify its ID, address and expiry.
3. As the named successor, call `accept_admin(id)` before the expiry ledger. Check `admin()` after confirmation. Acceptance installs the successor and clears the pending record in the same transaction.
4. If plans change before acceptance, the current administrator can call `cancel_admin(id)` or nominate a replacement. Signatures for an acceptance or cancellation name the exact nomination ID. Replacing a nominee creates a new ID even when the successor address stays the same.

```sh
stellar contract invoke --id "$ZYRONIX_CONTRACT" --network testnet --source "$CURRENT_ADMIN" -- \
  nominate_admin --successor "$NEXT_ADMIN_ADDRESS" --expires_at "$EXPIRY_LEDGER"

stellar contract invoke --id "$ZYRONIX_CONTRACT" --network testnet --source "$NEXT_ADMIN" -- \
  accept_admin --id "$NOMINATION_ID"
```

The on-chain nomination expires at the start of `expires_at`. The Soroban authorization used to submit either transaction has its own signature expiry and replay checks. Verify both when using a separate signer. A stale, canceled, replaced or consumed ID yields `StaleNomination`. An expired acceptance, an expiry at or before nomination, or a successor equal to either the administrator or the verifier contract yields `InvalidNomination`. A used-up nomination counter fails with `GovernanceOverflow` without changing the active administrator.

## Choose how to follow policy changes

| Integration choice | Lookup | Authorization call |
| --- | --- | --- |
| Follow current rules for an ID | `policy(id)` and optionally `policy_head(id)` | `satisfies(policy_id, certificate_id, subject)` |
| Keep one published rule version | `policy_version(id, version)` | `satisfies_version(policy_id, version, certificate_id, subject)` |

Each changed `set_policy(id, rules)` call records an immutable version and moves the mutable head atomically. A new policy starts at version 1 and an identical repeat write returns success without adding another version. Versions include the exact profile ID, minimum score, maximum age and active flag used by the policy. Record the verifier address, network, policy ID and version together. A pin remains on those rule values after a head update. Every authorization call still checks the live certificate subject, age, revocation and profile status.

A legacy policy without version metadata continues to work through `policy` and `satisfies`. Its first authenticated `set_policy` captures the old rules as version 1. If the same call changes the rules, the new head becomes version 2. Submit the existing rules unchanged to version a legacy policy without changing its behavior. Read and verify the pinned version after confirmation. Missing versions and lookup errors must cause a denial, including during a ledger archival incident. Restore the relevant persistent entries before retrying.

## Threats and recovery

| Scenario | Behavior and operator response |
| --- | --- |
| An unauthorized account nominates, cancels or accepts | Soroban verifies the action against the required address. The current administrator authorizes nomination and cancellation. Only the chosen successor can authorize acceptance. |
| An acceptance is delayed after replacement, cancellation or expiry | The nomination ID and ledger deadline gate acceptance. Soroban enforces signature expiry and replay prevention separately. |
| A typo or inactive account is nominated | The administrator retains authority until the successor accepts. Cancel or replace the nomination and verify the replacement on-chain. |
| The administrator is compromised | The address can nominate a cooperating successor, modify mutable trust rules, revoke certificates or disable profiles. Immutable versions retain their rule values, subject to live certificate and profile state. Use a signer threshold, monitor events and treat the administrator address as part of the trust boundary. |
| The current signer becomes unavailable | A valid pending successor can accept before the deadline. With an expired or absent nomination, restore access through the administrator account's configured signers. The verifier has no third-party recovery authority. If signer recovery fails, plan a fresh deployment and re-issuance. |
| An operator wants to roll rules back | Publish the prior rules as a new version. Earlier versions remain addressable. Profile disablement and certificate revocation are permanent for those records. |
| Profile provenance is disputed | Disable the profile and verify that both policy modes deny it. If misconduct affects a single certificate, revoke that certificate. Register a new profile ID after the appropriate counterparties authorize it. |

Watch for the `admin_nominated`, `admin_cancelled`, `admin_accepted` and `policy_version_published` event topics and confirm authoritative state from the verifier. Store audit references as a network, contract address, transaction hash and ledger. Indexed events can lag.

## Move from an older deployment

The governance-enabled contract preserves the original artifact, profile, policy, certificate and administrator key encodings and public methods. The new nomination state uses instance storage. Policy heads and immutable versions use additional persistent keys. Include these keys in lifecycle operations for a deployment that uses policy history.

The original Testnet verifier has no code-upgrade entry point. Deploy the governance-enabled contract at a fresh address, re-register intended artifacts, obtain the required authorizations for profiles, and publish and pin reviewed policy versions. Certificates require fresh subject-authorized proofs at the new address because the public context binds the network and verifier address. Keep the old verifier address and receipt available for historical reference. Point external applications at the new address only after they verify the chosen policies and sample certificates.

The governance-enabled contract also omits arbitrary code replacement. A commitment to immutable rules relies on the executable at the configured address and cannot survive arbitrary code replacement by definition.

## References

- [Stellar smart contract authorization](https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization)
- [Stellar state archival](https://developers.stellar.org/docs/learn/smart-contract-internals/state-archival)
