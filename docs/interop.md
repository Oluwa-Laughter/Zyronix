# Groth16 interoperability and Soroban resource regression

Zyronix checks a fixture generated with [gnark v0.16.5](https://github.com/Consensys/gnark/tree/v0.16.5/backend/groth16/bn254) and pinned [gnark-crypto BN254 code](https://github.com/Consensys/gnark-crypto/tree/1b28c4e97311/ecc/bn254). The generator, Go module checksums, native gnark verification test, and public proof vector live in [circuits/fixtures/gnark-bn254](../circuits/fixtures/gnark-bn254). The checked-in `vector.json` has SHA-256 `105a605793af0edb293a7eee2e46de758d1909904a76a8c4d6af0d3a4572429a`.

## Fixture provenance

The fixture uses a synthetic checksum circuit over BN254 Fr with five public inputs `p0, p1, p2, p3, p4` and one witness `w`. Its only claim is the circuit relation `p4 = w² + 2·p0 + 3·p1 + 4·p2 + 5·p3` in Fr. The public inputs take the ordinary Zyronix ABI positions for the model commitment, benchmark commitment, context, score, and evidence. The generator sets `w = 7`, `p0 = r−1`, `p1 = 11`, and `p3 = 4` before deriving `p4`. Here `r` is the BN254 scalar field modulus. The fixture includes the verification key and proof, with six IC points and no optional gnark commitment extension. Gnark draws fresh test setup and proof randomness on generation. Its proving key and ceremony secrets stay in the generator process.

The contract-address payload, subject account payload, network ID, profile ID, and nonce are 32 repetitions of `0x11`, `0x22`, `0x33`, `0x44`, and `0x55` respectively. The context `p2` is the SHA-256 hash of the protocol XDR tuple with byte zero cleared. The contract test recomputes the context through the public `context` call before certifying the proof. See the [protocol statement](whitepaper.md#commitments-and-public-inputs).

Points use [CAP-0074](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0074.md) encodings. G1 is `X || Y`. G2 is `X.c1 || X.c0 || Y.c1 || Y.c0`. Every limb is a 32-byte big-endian base-field value. The negative G2 fixture comes from the gnark-crypto map to the twist applied to `1 + u` before cofactor clearing. The Go test checks it is on the twist and outside the prime-order subgroup. Soroban rejects the point in both profile registration and certification. Other cases exercise transposed G2 limbs, malformed and identity encodings, a noncanonical scalar at `r`, changed scores, and cross-network reuse.

With the pinned Go toolchain available, verify the checked-in vector or generate a fresh equivalent fixture with its own random setup.

```sh
(cd circuits/fixtures/gnark-bn254 && go test -mod=readonly ./...)
(cd circuits/fixtures/gnark-bn254 && go run -mod=readonly .) > /tmp/zyronix-gnark-vector.json
```

The vectors exercise demo interoperability. Use the project's [security guidance](../SECURITY.md) and the [BN254 security advisory](https://blog.ethereum.org/2026/12/06/bn254-security-warning) when assessing deployment security.

## Protocol 25 resource measurements

The release WASM regression test runs both real contract entry points in Stellar's metered Soroban host. It explicitly selects protocol 25 and uses the locked Soroban SDK and host. The instance and persistent entries are live and authorization is mocked. The resource measurements cover fixture invocation and WASM execution, including mock authorization nonce entries. Estimate transaction fees and any archival costs separately through the target network's RPC.

| Operation | Modeled CPU instructions | Modeled memory bytes | Ledger write bytes | Instruction ceiling | Memory ceiling |
| --- | ---: | ---: | ---: | ---: | ---: |
| `register_profile` | 24,585,254 | 1,518,851 | 1,608 | 28,000,000 | 2,000,000 |
| `certify` | 37,372,013 | 1,501,572 | 516 | 42,000,000 | 2,000,000 |

These reference measurements used a 36,379-byte WASM. The test prints current measurements and checks that each invocation creates one persistent entry and uses zero disk-read bytes with this fixture. CI executes the test against its compiled release artifact.

```sh
cargo build --locked --release --target wasm32v1-none -p zyronix-contract
ZYRONIX_CONTRACT_WASM="$PWD/target/wasm32v1-none/release/zyronix_contract.wasm" \
  cargo test --locked -p zyronix-contract --test interop wasm_resource_regression -- --ignored --nocapture
```
