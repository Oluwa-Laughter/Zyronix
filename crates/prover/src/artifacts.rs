use std::{fs::File, io::Read, path::Path};

use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
use ark_serialize::CanonicalDeserialize;

use serde::Deserialize;
use zyronix_prover::{atlas, constraint_fingerprint, ConstraintFingerprint};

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

// Arkworks reserves vector capacity from serialized length prefixes before reading the
// elements. Check the selected circuit's exact layout before passing untrusted bytes to it.
fn decode_key_for_shape(
    mut bytes: &[u8],
    instances: usize,
    witnesses: usize,
    constraints: usize,
) -> CliResult<ProvingKey<Bn254>> {
    const G1: usize = 32;
    const G2: usize = 64;
    let variables = instances + witnesses;
    let domain = (constraints + instances).next_power_of_two();
    let compressed = bytes;
    bytes = bytes
        .get(G1 + 3 * G2..)
        .ok_or("truncated proving-key header")?;
    bytes = check_vector(bytes, instances, G1)?;
    bytes = bytes.get(2 * G1..).ok_or("truncated proving-key points")?;
    for (length, width) in [
        (variables, G1),
        (variables, G1),
        (variables, G2),
        (domain - 1, G1),
        (witnesses, G1),
    ] {
        bytes = check_vector(bytes, length, width)?;
    }
    if !bytes.is_empty() {
        return Err("trailing bytes after proving key".into());
    }
    Ok(ProvingKey::<Bn254>::deserialize_compressed(compressed)?)
}

fn check_vector(bytes: &[u8], length: usize, width: usize) -> CliResult<&[u8]> {
    let (prefix, elements) = bytes.split_at_checked(8).ok_or("truncated key vector")?;
    if prefix != (length as u64).to_le_bytes() {
        return Err("proving key shape differs from selected relation".into());
    }
    Ok(elements
        .get(length * width..)
        .ok_or("truncated proving-key vector")?)
}
