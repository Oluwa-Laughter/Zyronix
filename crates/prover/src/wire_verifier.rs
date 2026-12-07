use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16};

use crate::{parse_field, Evaluation, VerifyingKey, PUBLIC_INPUTS, ROWS};

/// Verify a Zyronix evaluation using the same public-input order and point format as Soroban.
pub fn verify_evaluation(
    key: &VerifyingKey,
    evaluation: &Evaluation,
) -> Result<bool, Box<dyn std::error::Error>> {
    let key = decode_verifying_key(key)?;
    if evaluation.score > ROWS as u32 {
        return Err("score is outside the reference benchmark range".into());
    }
    let inputs = [
        parse_field(&evaluation.model_commitment)?,
        parse_field(&evaluation.benchmark_commitment)?,
        parse_field(&evaluation.context)?,
        Fr::from(evaluation.score),
        parse_field(&evaluation.evidence)?,
    ];
    let proof = ark_groth16::Proof {
        a: decode_g1(&evaluation.proof.a)?,
        b: decode_g2(&evaluation.proof.b)?,
        c: decode_g1(&evaluation.proof.c)?,
    };
    Ok(Groth16::<Bn254>::verify_proof(
        &prepare_verifying_key(&key),
        &proof,
        &inputs,
    )?)
}

fn decode_verifying_key(
    key: &VerifyingKey,
) -> Result<ark_groth16::VerifyingKey<Bn254>, &'static str> {
    if key.ic.len() != PUBLIC_INPUTS + 1 {
        return Err("verification key must contain six G1 IC points");
    }
    Ok(ark_groth16::VerifyingKey {
        alpha_g1: decode_g1(&key.alpha)?,
        beta_g2: decode_g2(&key.beta)?,
        gamma_g2: decode_g2(&key.gamma)?,
        delta_g2: decode_g2(&key.delta)?,
        gamma_abc_g1: key
            .ic
            .iter()
            .map(|point| decode_g1(point))
            .collect::<Result<_, _>>()?,
    })
}

/// Check the arity, canonical coordinates and subgroups of a Stellar-format verification key.
pub fn validate_verifying_key(key: &VerifyingKey) -> Result<(), &'static str> {
    decode_verifying_key(key).map(|_| ())
}

fn decode_base_field(bytes: &[u8]) -> Result<Fq, &'static str> {
    let value = Fq::from_be_bytes_mod_order(bytes);
    if value.into_bigint().to_bytes_be() != bytes {
        return Err("non-canonical BN254 Fq coordinate");
    }
    Ok(value)
}

fn decode_g1(encoded: &str) -> Result<G1Affine, &'static str> {
    let mut point = [0; 64];
    hex::decode_to_slice(encoded, &mut point).map_err(|_| "expected 64-byte hex G1 point")?;
    let point = G1Affine::new_unchecked(
        decode_base_field(&point[..32])?,
        decode_base_field(&point[32..])?,
    );
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("invalid BN254 G1 point");
    }
    Ok(point)
}

fn decode_g2(encoded: &str) -> Result<G2Affine, &'static str> {
    let mut point = [0; 128];
    hex::decode_to_slice(encoded, &mut point).map_err(|_| "expected 128-byte hex G2 point")?;
    let point = G2Affine::new_unchecked(
        Fq2::new(
            decode_base_field(&point[32..64])?,
            decode_base_field(&point[..32])?,
        ),
        Fq2::new(
            decode_base_field(&point[96..])?,
            decode_base_field(&point[64..96])?,
        ),
    );
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("invalid BN254 G2 point");
    }
    Ok(point)
}
