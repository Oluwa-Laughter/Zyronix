use soroban_sdk::{BytesN, Env};

use crate::Error;

// SHA-256 of the canonical Stellar Public Network passphrase.
pub(crate) const PUBLIC_NETWORK_ID: [u8; 32] = [
    0x7a, 0xc3, 0x39, 0x97, 0x54, 0x4e, 0x31, 0x75, 0xd2, 0x66, 0xbd, 0x02, 0x24, 0x39, 0xb2, 0x2c,
    0xdb, 0x16, 0x50, 0x8c, 0x01, 0x16, 0x3f, 0x26, 0xe5, 0xcb, 0x2a, 0x3e, 0x10, 0x45, 0xa9, 0x79,
];

// BN254 is retained for interoperability demonstrations after the December 2026 advisory.
pub(crate) fn require_demo_network(env: &Env) -> Result<(), Error> {
    if env.ledger().network_id() == BytesN::from_array(env, &PUBLIC_NETWORK_ID) {
        return Err(Error::UnsupportedNetwork);
    }
    Ok(())
}
