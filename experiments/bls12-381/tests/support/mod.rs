//! Groth16 proving and verification for a four-row, private binary benchmark.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar,
    poseidon::{
        constraints::PoseidonSpongeVar, find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
    },
    CryptographicSponge,
};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, convert::ToBitsGadget, eq::EqGadget, fields::fp::FpVar,
    uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use rand::rngs::OsRng;
use ark_ff::UniformRand;
use ark_ec::AffineRepr;
use serde::{Deserialize, Serialize};


pub const ROWS: usize = 4;
const PUBLIC_INPUTS: usize = 5;
const MODEL: u64 = 101;
const BENCHMARK: u64 = 102;
const EVIDENCE: u64 = 103;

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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyingKey {
    pub alpha: String,
    pub beta: String,
    pub gamma: String,
    pub delta: String,
    pub ic: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    let bytes = hex::decode(value).map_err(|_| "expected hex-encoded BLS12-381 Fr")?;
    if bytes.len() != 32 {
        return Err("expected a 32-byte BLS12-381 Fr value");
    }
    let field = Fr::from_be_bytes_mod_order(&bytes);
    if field.into_bigint().to_bytes_be() != bytes {
        return Err("non-canonical BLS12-381 Fr value");
    }
    Ok(field)
}

fn g1(p: G1Affine) -> String {
    assert!(!p.is_zero());
    format!("{}{}", field_hex(p.x), field_hex(p.y))
}

fn g2(p: G2Affine) -> String {
    assert!(!p.is_zero());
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
    inputs: [Fr; PUBLIC_INPUTS],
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
        if model_salt == Fr::from(0u64) || benchmark_salt == Fr::from(0u64) || model_salt == benchmark_salt {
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
        model_salt.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        benchmark_salt.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        model_salt.enforce_not_equal(&benchmark_salt)?;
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


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vector {
    pub relation: String,
    pub curve: String,
    pub key: VerifyingKey,
    pub evaluation: Evaluation,
}
pub fn sample() -> Witness {
    let mut rng = OsRng;
    let mut a = Fr::rand(&mut rng);
    while a == Fr::from(0u64) { a = Fr::rand(&mut rng); }
    let mut b = Fr::rand(&mut rng);
    while b == a || b == Fr::from(0u64) { b = Fr::rand(&mut rng); }
    Witness {
        weights: [2,3], bias:1, threshold:10,
        rows: [
            Row { features:[0,0], label:false },
            Row { features:[1,1], label:false },
            Row { features:[3,1], label:true },
            Row { features:[0,4], label:true },
        ],
        model_salt: field_hex(a), benchmark_salt: field_hex(b),
    }
}
pub fn generate(w: &Witness, context: Fr) -> Vector {
    let mut rng = OsRng;
    let c = BenchmarkCircuit::from_witness(w, context).unwrap();
    let inputs = c.inputs;
    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(c.clone(), &mut rng).unwrap();
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(c, &pk, &mut rng).unwrap();
    let pvk = prepare_verifying_key(&pk.vk);
    assert!(Groth16::<Bls12_381>::verify_proof(&pvk, &proof, &inputs).unwrap());
    for i in 0..5 {
        let mut altered = inputs;
        altered[i] += Fr::from(1u64);
        assert!(!Groth16::<Bls12_381>::verify_proof(&pvk,&proof,&altered).unwrap());
    }
    Vector {
        curve: "bls12-381".into(), relation: "bls-reference-exact-v1".into(),
        key: VerifyingKey { alpha:g1(pk.vk.alpha_g1), beta:g2(pk.vk.beta_g2),
            gamma:g2(pk.vk.gamma_g2), delta:g2(pk.vk.delta_g2),
            ic:pk.vk.gamma_abc_g1.iter().copied().map(g1).collect() },
        evaluation: Evaluation {
            model_commitment:field_hex(inputs[0]), benchmark_commitment:field_hex(inputs[1]),
            context:field_hex(inputs[2]), score: inputs[3].into_bigint().as_ref()[0] as u32,
            evidence:field_hex(inputs[4]), proof:Proof{a:g1(proof.a),b:g2(proof.b),c:g1(proof.c)},
        },
    }
}
pub fn counts() -> (usize,usize,usize) {
    use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};
    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    BenchmarkCircuit::from_witness(&sample(),Fr::from(1u64)).unwrap().generate_constraints(cs.clone()).unwrap();
    cs.finalize();
    let m=cs.to_matrices().unwrap();
    (m.num_constraints,m.num_instance_variables,m.num_witness_variables)
}
#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;
    fn satisfied(c: BenchmarkCircuit) -> bool {
        let cs=ConstraintSystem::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }
    #[test]
    fn bound_inputs() {
        let c=BenchmarkCircuit::from_witness(&sample(),Fr::from(1u64)).unwrap();
        assert_eq!(c.inputs[3],Fr::from(4u64));
        assert!(satisfied(c.clone()));
        for i in 0..5 {
            let mut bad=c.clone(); bad.inputs[i]+=Fr::from(1u64);
            assert!(!satisfied(bad));
        }
    }
    #[test]
    fn salts_and_ranges() {
        let mut w=sample();
        w.model_salt=w.benchmark_salt.clone();
        assert!(BenchmarkCircuit::from_witness(&w,Fr::from(1u64)).is_err());
        let c=BenchmarkCircuit::new([255,255,255,255],
            [Row{features:[255,255],label:true};4],Fr::from(1u64),Fr::from(2u64),Fr::from(3u64));
        assert!(satisfied(c.clone()));
        // A zero or repeated salt cannot provide an inverse witness for
        // enforce_not_equal. Synthesis rejection is a valid denial, as is an
        // unsatisfied constraint system; unexpected errors still fail the test.
        for bad_salt in [Fr::from(0u64), c.benchmark_salt] {
            let mut bad = c.clone();
            bad.model_salt = bad_salt;
            let cs = ConstraintSystem::new_ref();
            match bad.generate_constraints(cs.clone()) {
                Err(SynthesisError::AssignmentMissing | SynthesisError::Unsatisfiable) => {},
                Ok(()) => assert!(!cs.is_satisfied().unwrap()),
                Err(other) => panic!("unexpected synthesis error: {other:?}"),
            }
        }
    }
}
