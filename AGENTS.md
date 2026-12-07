# Zyronix engineering guide

Zyronix is Stellar-native zero-knowledge ML verification infrastructure, not a payment or token project. Private intelligence. Public proof.

- Work from main and preserve existing work. Use scoped commits; integrate verified changes into main when permitted. Never force-push or bypass checks.
- Read PRODUCT.md, ROADMAP.md, docs/architecture.md, docs/whitepaper.md and SECURITY.md before changing protocol semantics.
- Preserve native Soroban BN254 verification and exact public input ordering. New circuits require an explicit relation, range constraints, independent test vectors and adversarial tests. Never substitute mocks for cryptographic verification.
- Bind proof statements to the network, verifier, profile, subject and nonce. Fail closed on authorization and policy errors.
- Treat Testnet, developer-generated setup and the four-row classifier as experimental. No Mainnet or production trust claims without independently reviewed circuits, setup and governance.
- Never commit private witnesses, setup secrets or signing keys.
- Keep the monorepo modular. Prefer working vertical slices to empty scaffolding. Update SDKs and docs alongside public interface changes.
- Run cargo fmt --all --check; cargo test --workspace --locked; cargo build --locked --release --target wasm32v1-none -p zyronix-contract; npm ci; npm test; npm run explorer:build; python -m unittest discover -s sdk/python/tests (after installing sdk/python). Report actual results and blockers.
- Follow docs/brand.md for the website and explorer. Preserve the selected logo when supplied.
- Keep docs/DEVELOPMENT_STATUS.md current. Cite actual commits, CI and deployment receipts; never fabricate test or ledger evidence.
- GitHub changes in ChatGPT must use the connected GitHub integration, not the owner's remote desktop Git credentials.
