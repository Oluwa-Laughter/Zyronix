use soroban_sdk::{
    crypto::bn254::{Bn254G1Affine, Bn254G2Affine, Fr},
    vec, BytesN, Env, U256,
};

use crate::{Error, Proof, VerifyingKey};

const G1_ZERO: [u8; 64] = [0; 64];
const G2_ZERO: [u8; 128] = [0; 128];
const INPUTS: usize = 5;
const FR_MODULUS: [u64; 4] = [
    0x30644e72e131a029,
    0xb85045b68181585d,
    0x2833e84879b97091,
    0x43e1f593f0000001,
];

fn modulus(env: &Env) -> U256 {
    let [a, b, c, d] = FR_MODULUS;
    U256::from_parts(env, a, b, c, d)
}

pub(crate) fn check_field(env: &Env, value: &U256) -> Result<(), Error> {
    if *value >= modulus(env) {
        return Err(Error::InvalidField);
    }
    Ok(())
}

pub(crate) fn validate_key(env: &Env, key: &VerifyingKey) -> Result<(), Error> {
    let zero = Bn254G1Affine::from_bytes(BytesN::from_array(env, &G1_ZERO));
    let bn = env.crypto().bn254();
    if key.ic.len() != (INPUTS as u32 + 1) {
        return Err(Error::InvalidKey);
    }
    for point in key.ic.iter().chain(core::iter::once(key.alpha.clone())) {
        if point == BytesN::from_array(env, &G1_ZERO) {
            return Err(Error::InvalidKey);
        }
        // The host decodes and checks the point even when adding the identity.
        let _ = bn.g1_add(&Bn254G1Affine::from_bytes(point), &zero);
    }
    let mut points = soroban_sdk::Vec::new(env);
    for point in [&key.beta, &key.gamma, &key.delta] {
        if *point == BytesN::from_array(env, &G2_ZERO) {
            return Err(Error::InvalidKey);
        }
        points.push_back(Bn254G2Affine::from_bytes(point.clone()));
    }
    // CAP-0074 checks the curve and subgroup of every G2 input during decoding.
    if !bn.pairing_check(vec![env, zero.clone(), zero.clone(), zero], points) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

pub(crate) fn verify(
    env: &Env,
    key: &VerifyingKey,
    proof: &Proof,
    inputs: &[U256; INPUTS],
) -> Result<bool, Error> {
    if proof.a == BytesN::from_array(env, &G1_ZERO)
        || proof.b == BytesN::from_array(env, &G2_ZERO)
        || proof.c == BytesN::from_array(env, &G1_ZERO)
    {
        return Err(Error::InvalidProof);
    }
    let bn = env.crypto().bn254();
    let mut vk_x = Bn254G1Affine::from_bytes(key.ic.get_unchecked(0));
    for (index, input) in inputs.iter().enumerate() {
        check_field(env, input)?;
        let point = Bn254G1Affine::from_bytes(key.ic.get_unchecked(index as u32 + 1));
        vk_x = bn.g1_add(&vk_x, &bn.g1_mul(&point, &Fr::from_u256(input.clone())));
    }
    let minus_one = Fr::from_u256(modulus(env).sub(&U256::from_u32(env, 1)));
    let neg_a = bn.g1_mul(&Bn254G1Affine::from_bytes(proof.a.clone()), &minus_one);

    Ok(bn.pairing_check(
        vec![
            env,
            neg_a,
            Bn254G1Affine::from_bytes(key.alpha.clone()),
            vk_x,
            Bn254G1Affine::from_bytes(proof.c.clone()),
        ],
        vec![
            env,
            Bn254G2Affine::from_bytes(proof.b.clone()),
            Bn254G2Affine::from_bytes(key.beta.clone()),
            Bn254G2Affine::from_bytes(key.gamma.clone()),
            Bn254G2Affine::from_bytes(key.delta.clone()),
        ],
    ))
}
