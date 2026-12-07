# Project governance

Zyronix is an experimental open-source repository under the Apache 2.0 licence. This document describes the contribution and review process, not a decentralized on-chain governance system.

## Repository decisions

Maintainers prioritize work against the [roadmap](ROADMAP.md), actual technical evidence and security impact. External contributors propose changes through issues and pull requests. Review comments should explain technical concerns, cite relevant code/specifications and state acceptance criteria. Maintainers may reject proposals that introduce misleading claims, unnecessary tokens, unverifiable metrics, privacy regressions or excessive complexity.

## High-impact changes

Circuit semantics, public inputs, commitments, verification keys, contract authorization, policy interpretation, storage migration and dependency changes require an explicit design rationale, negative tests, compatibility assessment and specialist review where available. A passing CI run alone does not establish cryptographic soundness. Production status requires independent security review.

## Release management

Record changes in [CHANGELOG.md](CHANGELOG.md). A release should identify commit, dependency pins, compatible profiles, contract/WASM identity, tests, deployment evidence and known limitations. Avoid unsupported claims of audit, funding or network adoption. Do not publish a production release using local development setup keys.

## On-chain governance

The v1 contract uses one configured administrative address and authorization of model/benchmark owners for profile admission. The admin can set policy rules, disable profiles and revoke certificates. No administrator rotation function or immutable versioned policy mechanism is currently implemented. Recoverable handover and policy versioning are tracked in [issue #5](https://github.com/Zyronix-protocol/Zyronix/issues/5). This repository process does not grant new on-chain permissions.

## Community and disclosure

Use [CONTRIBUTING.md](CONTRIBUTING.md) for ordinary contributions, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations and [SECURITY.md](SECURITY.md) for private vulnerability reporting. Never publish private witnesses or exploit details in normal issues.
