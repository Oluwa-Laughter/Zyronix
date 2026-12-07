use std::{fs::File, io::Read, path::Path};

use ark_bn254::Bn254;
use ark_groth16::ProvingKey;

use serde::Deserialize;
use zyronix_prover::{atlas, constraint_fingerprint, decode_key_for_shape, ConstraintFingerprint};

pub(crate) type CliResult<T> = Result<T, Box<dyn std::error::Error>>;
pub(crate) const DOCUMENT_LIMIT: usize = 128 * 1024;
pub(crate) const PROVING_KEY_LIMIT: usize = 1024 * 1024;

pub(crate) fn read_bounded(path: impl AsRef<Path>, maximum: usize) -> CliResult<Vec<u8>> {
    let mut contents = Vec::new();
    File::open(path.as_ref())?
        .take(maximum as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents.len() > maximum {
        return Err(format!(
            "{} exceeds the {maximum}-byte limit",
            path.as_ref().display()
        )
        .into());
    }
    Ok(contents)
}

pub(crate) fn load_proving_key(path: &str) -> CliResult<ProvingKey<Bn254>> {
    let shape = constraint_fingerprint()?;
    decode_proving_key(&read_bounded(path, PROVING_KEY_LIMIT)?, &shape)
}

pub(crate) fn decode_proving_key(
    bytes: &[u8],
    shape: &ConstraintFingerprint,
) -> CliResult<ProvingKey<Bn254>> {
    decode_key_for_shape(bytes, shape.instances, shape.witnesses, shape.constraints)
}

#[derive(Deserialize)]
struct AtlasShape {
    instance_variables: usize,
    witness_variables: usize,
    constraints: usize,
}

pub(crate) fn load_atlas_proving_key(path: &str) -> CliResult<ProvingKey<Bn254>> {
    let shape: AtlasShape = serde_json::from_value(atlas::constraint_counts()?)?;
    decode_key_for_shape(
        &read_bounded(path, 4 * PROVING_KEY_LIMIT)?,
        shape.instance_variables,
        shape.witness_variables,
        shape.constraints,
    )
}
