//! Groth16 proving and verification for a four-row, private binary benchmark.

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar,
    poseidon::{
        constraints::PoseidonSpongeVar, find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
    },
    CryptographicSponge,
};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, ProvingKey};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, convert::ToBitsGadget, eq::EqGadget, fields::fp::FpVar,
    uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

pub mod atlas;

pub const ROWS: usize = 4;
const REFERENCE_WITNESS_VARIABLES: usize = 1630;
const MODEL: u64 = 1;
const BENCHMARK: u64 = 2;
const EVIDENCE: u64 = 3;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub features: [u8; 2],
    pub label: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub weights: [u8; 2],
    pub bias: u8,
    pub threshold: u8,
    pub rows: [Row; ROWS],
    pub model_salt: String,
    pub benchmark_salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyingKey {
    pub alpha: String,
    pub beta: String,
    pub gamma: String,
    pub delta: String,
    pub ic: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub a: String,
    pub b: String,
    pub c: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactCommitments {
    pub model_commitment: String,
    pub benchmark_commitment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evaluation {
    pub model_commitment: String,
    pub benchmark_commitment: String,
    pub context: String,
    pub score: u32,
    pub evidence: String,
    pub proof: Proof,
}

fn config() -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(Fr::MODULUS_BIT_SIZE as u64, 2, 8, 57, 0);
    PoseidonConfig::new(8, 57, 5, mds, ark, 2, 1)
}

fn hash(config: &PoseidonConfig<Fr>, domain: u64, values: &[Fr]) -> Fr {
    let mut sponge = PoseidonSponge::new(config);
    sponge.absorb(&Fr::from(domain));
    sponge.absorb(&values.to_vec());
    sponge.squeeze_field_elements(1)[0]
}

fn hash_var(
    cs: ConstraintSystemRef<Fr>,
    config: &PoseidonConfig<Fr>,
    domain: u64,
    values: Vec<FpVar<Fr>>,
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::new(cs, config);
    sponge.absorb(&FpVar::Constant(Fr::from(domain)))?;
    sponge.absorb(&values)?;
    Ok(sponge.squeeze_field_elements(1)?.remove(0))
}

fn field_hex<F: PrimeField>(field: F) -> String {
    hex::encode(field.into_bigint().to_bytes_be())
}

pub fn parse_field(value: &str) -> Result<Fr, &'static str> {
    let bytes = hex::decode(value).map_err(|_| "expected hex-encoded BN254 Fr")?;
    if bytes.len() != 32 {
        return Err("expected a 32-byte BN254 Fr value");
    }
    let field = Fr::from_be_bytes_mod_order(&bytes);
    if field.into_bigint().to_bytes_be() != bytes {
        return Err("non-canonical BN254 Fr value");
    }
    Ok(field)
}

fn g1(p: G1Affine) -> String {
    format!("{}{}", field_hex(p.x), field_hex(p.y))
}

fn g2(p: G2Affine) -> String {
    format!(
        "{}{}{}{}",
        field_hex(p.x.c1),
        field_hex(p.x.c0),
        field_hex(p.y.c1),
        field_hex(p.y.c0)
    )
}

fn u8_witness(cs: ConstraintSystemRef<Fr>, value: u8) -> Result<FpVar<Fr>, SynthesisError> {
    Boolean::le_bits_to_fp(&UInt8::new_witness(cs, || Ok(value))?.to_bits_le()?)
}

fn linear(row: &Row, model: &[u8; 4]) -> u32 {
    u32::from(row.features[0]) * u32::from(model[0])
        + u32::from(row.features[1]) * u32::from(model[1])
        + u32::from(model[2])
}

fn pack(values: impl IntoIterator<Item = u8>) -> Fr {
    let bytes: Vec<u8> = values.into_iter().collect();
    Fr::from_le_bytes_mod_order(&bytes)
}

fn pack_vars(values: impl IntoIterator<Item = FpVar<Fr>>) -> FpVar<Fr> {
    let mut base = Fr::from(1u64);
    let mut result = FpVar::Constant(Fr::from(0u64));
    for value in values {
        result += value * base;
        base *= Fr::from(256u64);
    }
    result
}

#[derive(Clone)]
struct BenchmarkCircuit {
    model: [u8; 4],
    rows: [Row; ROWS],
    model_salt: Fr,
    benchmark_salt: Fr,
    inputs: [Fr; 5],
}

impl BenchmarkCircuit {
    fn from_witness(witness: &Witness, context: Fr) -> Result<Self, &'static str> {
        let model = [
            witness.weights[0],
            witness.weights[1],
            witness.bias,
            witness.threshold,
        ];
        let model_salt = parse_field(&witness.model_salt)?;
        let benchmark_salt = parse_field(&witness.benchmark_salt)?;
        if model_salt == Fr::from(0u64) || benchmark_salt == Fr::from(0u64) {
            return Err("use independently generated nonzero salts");
        }
        Ok(Self::new(
            model,
            witness.rows,
            model_salt,
            benchmark_salt,
            context,
        ))
    }

    fn new(
        model: [u8; 4],
        rows: [Row; ROWS],
        model_salt: Fr,
        benchmark_salt: Fr,
        context: Fr,
    ) -> Self {
        let config = config();
        let packed_rows = pack(
            rows.iter()
                .flat_map(|row| [row.features[0], row.features[1], u8::from(row.label)]),
        );
        let score = rows
            .iter()
            .filter(|row| (linear(row, &model) >= u32::from(model[3])) == row.label)
            .count();
        let inputs = [
            hash(&config, MODEL, &[pack(model), model_salt]),
            hash(&config, BENCHMARK, &[packed_rows, benchmark_salt]),
            context,
            Fr::from(score as u64),
            hash(&config, EVIDENCE, &[context, model_salt, benchmark_salt]),
        ];
        Self {
            model,
            rows,
            model_salt,
            benchmark_salt,
            inputs,
        }
    }
}

impl ConstraintSynthesizer<Fr> for BenchmarkCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let config = config();
        let [model_commitment, benchmark_commitment, context, score, evidence] = self
            .inputs
            .map(|input| FpVar::new_input(cs.clone(), || Ok(input)));
        let model_salt = FpVar::new_witness(cs.clone(), || Ok(self.model_salt))?;
        let benchmark_salt = FpVar::new_witness(cs.clone(), || Ok(self.benchmark_salt))?;
        let model: Vec<_> = self
            .model
            .into_iter()
            .map(|value| u8_witness(cs.clone(), value))
            .collect::<Result<_, _>>()?;
        hash_var(
            cs.clone(),
            &config,
            MODEL,
            vec![pack_vars(model.clone()), model_salt.clone()],
        )?
        .enforce_equal(&model_commitment?)?;

        let mut packed_rows = Vec::with_capacity(ROWS * 3);
        let mut correct = FpVar::Constant(Fr::from(0u64));
        for row in &self.rows {
            let x = u8_witness(cs.clone(), row.features[0])?;
            let y = u8_witness(cs.clone(), row.features[1])?;
            let label = Boolean::new_witness(cs.clone(), || Ok(row.label))?;
            packed_rows.extend([x.clone(), y.clone(), FpVar::from(label.clone())]);

            // Range: 1..=130561. The unsigned comparison is true iff delta >= 256.
            let value = linear(row, &self.model) + 256 - u32::from(self.model[3]);
            let bits: Vec<_> = (0..17)
                .map(|index| Boolean::new_witness(cs.clone(), || Ok((value >> index) & 1 == 1)))
                .collect::<Result<_, _>>()?;
            let delta = &model[0] * x + &model[1] * y + &model[2] + Fr::from(256u64) - &model[3];
            Boolean::le_bits_to_fp(&bits)?.enforce_equal(&delta)?;
            let prediction = Boolean::kary_or(&bits[8..])?;
            correct += FpVar::from(prediction.is_eq(&label)?);
        }
        correct.enforce_equal(&score?)?;
        hash_var(
            cs.clone(),
            &config,
            BENCHMARK,
            vec![pack_vars(packed_rows), benchmark_salt.clone()],
        )?
        .enforce_equal(&benchmark_commitment?)?;
        hash_var(
            cs,
            &config,
            EVIDENCE,
            vec![context?, model_salt, benchmark_salt],
        )?
        .enforce_equal(&evidence?)?;
        Ok(())
    }
}

/// Export the public R1CS shape using the same setup mode and optimization
/// goal as Arkworks Groth16. This contains no witness assignments or setup secrets.
pub fn constraint_description() -> Result<serde_json::Value, SynthesisError> {
    use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};
    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    let example = BenchmarkCircuit::new(
        [0; 4],
        [Row {
            features: [0; 2],
            label: false,
        }; ROWS],
        Fr::from(1u64),
        Fr::from(1u64),
        Fr::from(0u64),
    );
    example.generate_constraints(cs.clone())?;
    cs.finalize();
    let matrices = cs.to_matrices().ok_or(SynthesisError::AssignmentMissing)?;
    let encode = |matrix: Vec<Vec<(Fr, usize)>>| {
        matrix
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|(coefficient, index)| (index, field_hex(coefficient)))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    Ok(serde_json::json!({
        "format": "zyronix-r1cs-v1",
        "field_modulus": hex::encode(Fr::MODULUS.to_bytes_be()),
        "public_inputs": ["model_commitment", "benchmark_commitment", "context", "score", "evidence"],
        "instance_variables": matrices.num_instance_variables,
        "witness_variables": matrices.num_witness_variables,
        "constraints": matrices.num_constraints,
        "a": encode(matrices.a),
        "b": encode(matrices.b),
        "c": encode(matrices.c),
    }))
}

fn check_key_shape(key: &ProvingKey<Bn254>, witnesses: usize) -> Result<(), &'static str> {
    let variables = witnesses + 6;
    if key.vk.gamma_abc_g1.len() != 6
        || key.l_query.len() != witnesses
        || key.a_query.len() != variables
        || key.b_g1_query.len() != variables
        || key.b_g2_query.len() != variables
    {
        return Err("proving key shape differs from selected relation");
    }
    Ok(())
}

/// Generate a circuit-specific setup. Production operators need a reviewed ceremony.
pub fn setup(rng: &mut (impl RngCore + CryptoRng)) -> Result<ProvingKey<Bn254>, SynthesisError> {
    let example = BenchmarkCircuit::new(
        [0; 4],
        [Row {
            features: [0; 2],
            label: false,
        }; ROWS],
        Fr::from(1u64),
        Fr::from(1u64),
        Fr::from(0u64),
    );
    Groth16::<Bn254>::generate_random_parameters_with_reduction(example, rng)
}

pub fn verifying_key(key: &ProvingKey<Bn254>) -> VerifyingKey {
    VerifyingKey {
        alpha: g1(key.vk.alpha_g1),
        beta: g2(key.vk.beta_g2),
        gamma: g2(key.vk.gamma_g2),
        delta: g2(key.vk.delta_g2),
        ic: key.vk.gamma_abc_g1.iter().copied().map(g1).collect(),
    }
}

pub fn commitments(witness: &Witness) -> Result<ArtifactCommitments, &'static str> {
    let circuit = BenchmarkCircuit::from_witness(witness, Fr::from(0u64))?;
    Ok(ArtifactCommitments {
        model_commitment: field_hex(circuit.inputs[0]),
        benchmark_commitment: field_hex(circuit.inputs[1]),
    })
}

pub fn prove(
    key: &ProvingKey<Bn254>,
    witness: &Witness,
    context: Fr,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Evaluation, Box<dyn std::error::Error>> {
    check_key_shape(key, REFERENCE_WITNESS_VARIABLES)?;
    let circuit = BenchmarkCircuit::from_witness(witness, context)?;
    let inputs = circuit.inputs;
    let proof = Groth16::<Bn254>::create_random_proof_with_reduction(circuit, key, rng)?;
    if !Groth16::<Bn254>::verify_proof(&prepare_verifying_key(&key.vk), &proof, &inputs)? {
        return Err("generated proof failed independent native verification".into());
    }
    Ok(Evaluation {
        model_commitment: field_hex(inputs[0]),
        benchmark_commitment: field_hex(inputs[1]),
        context: field_hex(inputs[2]),
        score: inputs[3].into_bigint().as_ref()[0] as u32,
        evidence: field_hex(inputs[4]),
        proof: Proof {
            a: g1(proof.a),
            b: g2(proof.b),
            c: g1(proof.c),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn constrains_every_public_input_and_unsigned_boundaries() {
        let rows = [
            Row {
                features: [0, 0],
                label: false,
            },
            Row {
                features: [0, 1],
                label: true,
            },
            Row {
                features: [255, 255],
                label: true,
            },
            Row {
                features: [1, 0],
                label: false,
            },
        ];
        let circuit = BenchmarkCircuit::new(
            [254, 255, 0, 255],
            rows,
            Fr::from(7u64),
            Fr::from(8u64),
            Fr::from(9u64),
        );
        assert_eq!(circuit.inputs[3], Fr::from(4u64));
        let cs = ConstraintSystem::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
        for index in 0..5 {
            let mut wrong = circuit.clone();
            wrong.inputs[index] += Fr::from(1u64);
            let cs = ConstraintSystem::new_ref();
            wrong.generate_constraints(cs.clone()).unwrap();
            assert!(!cs.is_satisfied().unwrap(), "input {index}");
        }
    }

    #[test]
    fn reference_key_shape_matches_descriptor() {
        let shape = constraint_description().unwrap();
        assert_eq!(
            shape["witness_variables"].as_u64().unwrap() as usize,
            REFERENCE_WITNESS_VARIABLES
        );
        assert_eq!(shape["instance_variables"], 6);
    }

    #[test]
    fn rejects_noncanonical_and_wrong_width_scalars() {
        assert!(parse_field("01").is_err());
        assert!(parse_field(&hex::encode(Fr::MODULUS.to_bytes_be())).is_err());
        assert_eq!(
            parse_field(&field_hex(Fr::from(9u64))).unwrap(),
            Fr::from(9u64)
        );
    }
}
