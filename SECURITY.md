# Security

Use [GitHub private vulnerability reporting](https://github.com/Zyronix-protocol/Zyronix/security/advisories/new) when enabled. If the form is unavailable, use a private channel to contact a Zyronix repository maintainer. Include the affected revision or deployment, conditions needed to observe the issue, expected behavior, and affected trust or privacy guarantees. Keep signing keys, witnesses, salts and private datasets out of the report.

The project currently targets Stellar Testnet. Production deployments require an independently reviewed circuit and verifier, a reproducible setup ceremony, reviewed profiles, and an operating plan for signer changes and archived ledger state. See the [architecture and trust boundaries](docs/architecture.md#trust-boundaries).


## Supported scope

Only the experimental reference implementation and Testnet deployment are documented. No independently audited production release exists. Do not use the development trusted setup for production profile admission.

## Reporting

Include the affected commit, precise threat, public/synthetic reproduction, expected versus observed behavior, and impact on privacy, proof soundness, authorization or availability. Avoid public issue disclosure for exploitable findings. Do not include secrets, private data or details of unauthorized third-party systems. A maintainer should acknowledge and coordinate investigation through a private channel when available; no guaranteed response SLA is established.

## Review boundaries

Read [privacy and threat model](docs/privacy.md), [whitepaper](docs/whitepaper.md) and [protocol reference](docs/protocol-reference.md). The [signed setup record](docs/trusted-setup.md) establishes development provenance. It does not verify multiparty setup contributions. Independent pairing verification checks a supplied key, not circuit provenance. A positive certificate policy does not establish general AI safety or ongoing execution. Any production deployment requires independent review, signer governance, restoration drills, network-specific resource budgets and incident response.

## BN254 demonstrations

The Ethereum Foundation advised treating BN254 as insecure against classical attackers on 6 December 2026. Zyronix retains BN254 for synthetic Testnet and local demonstrations. The updated contract rejects profile registration and certification on Stellar Mainnet, and both policy evaluation methods deny authorization there. Testnet transactions establish what the runtime executed. Production certification requires a separately reviewed proof curve, verifier, circuit and setup. [Ethereum Foundation warning](https://blog.ethereum.org/2026/12/06/bn254-security-warning)
