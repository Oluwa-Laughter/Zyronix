use std::collections::BTreeMap;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, Matrix, OptimizationGoal, SynthesisError,
    SynthesisMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::setup_circuit;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintFingerprint {
    pub instances: usize,
    pub witnesses: usize,
    pub constraints: usize,
    pub sha256: String,
}

/// Identify the finalized R1CS used by Arkworks' LibsnarkReduction setup.
pub fn constraint_fingerprint() -> Result<ConstraintFingerprint, SynthesisError> {
    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    setup_circuit().generate_constraints(cs.clone())?;
    cs.finalize();

    let matrices = cs
        .to_matrices()
        .expect("setup constructs constraint matrices");
    let mut hash = Sha256::new();
    hash.update(b"zyronix/r1cs/bn254/libsnark/v1\0");
    for count in [
        matrices.num_instance_variables,
        matrices.num_witness_variables,
        matrices.num_constraints,
    ] {
        hash.update((count as u64).to_be_bytes());
    }
    for matrix in [&matrices.a, &matrices.b, &matrices.c] {
        hash_matrix(matrix, &mut hash);
    }
    Ok(ConstraintFingerprint {
        instances: matrices.num_instance_variables,
        witnesses: matrices.num_witness_variables,
        constraints: matrices.num_constraints,
        sha256: hex::encode(hash.finalize()),
    })
}

fn hash_matrix(matrix: &Matrix<Fr>, hash: &mut Sha256) {
    for row in matrix {
        let mut coefficients = BTreeMap::<usize, Fr>::new();
        for &(coefficient, column) in row {
            *coefficients.entry(column).or_default() += coefficient;
        }
        coefficients.retain(|_, coefficient| !coefficient.is_zero());
        hash.update((coefficients.len() as u64).to_be_bytes());
        for (column, coefficient) in coefficients {
            hash.update((column as u64).to_be_bytes());
            hash.update(coefficient.into_bigint().to_bytes_be());
        }
    }
}
