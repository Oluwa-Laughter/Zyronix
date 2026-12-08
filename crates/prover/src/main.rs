use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_serialize::CanonicalSerialize;
use rand::rngs::OsRng;
use std::{
    env,
    error::Error,
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Write},
    os::unix::fs::OpenOptionsExt,
};
use zyronix_prover::{
    commitments, constraint_description, parse_field, prove, setup, verify_evaluation,
    verifying_key, Evaluation, Row, VerifyingKey, Witness,
};

mod artifacts;
mod ceremony;

use artifacts::{load_proving_key, read_bounded, DOCUMENT_LIMIT};

fn main() {
    if let Err(error) = run() {
        eprintln!("zyronix-prover: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["ceremony", args @ ..] => ceremony::run(args)?,
        ["--help"] | ["help"] => println!("{USAGE}"),
        ["atlas-describe"] => {
            println!(
                "{}",
                serde_json::to_string(&zyronix_prover::atlas::constraint_counts()?)?
            );
        }
        ["atlas-setup", key_file] => {
            let key = zyronix_prover::atlas::setup(&mut OsRng)?;
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(key_file)?;
            let mut writer = BufWriter::new(file);
            key.serialize_compressed(&mut writer)?;
            writer.flush()?;
            println!("{}", serde_json::to_string(&verifying_key(&key))?);
        }
        ["atlas-commitments", witness_file] => {
            let witness: zyronix_prover::atlas::AtlasWitness =
                serde_json::from_reader(BufReader::new(File::open(witness_file)?))?;
            println!(
                "{}",
                serde_json::to_string(&zyronix_prover::atlas::commitments(&witness)?)?
            );
        }
        ["atlas-prove", key_file, witness_file, context, minimum] => {
            let key = artifacts::load_atlas_proving_key(key_file)?;
            let witness: zyronix_prover::atlas::AtlasWitness =
                serde_json::from_reader(BufReader::new(File::open(witness_file)?))?;
            println!(
                "{}",
                serde_json::to_string(&zyronix_prover::atlas::prove(
                    &key,
                    &witness,
                    parse_field(context)?,
                    minimum.parse()?,
                    &mut OsRng
                )?)?
            );
        }
        ["inspect-public", expected, package] => {
            let value: serde_json::Value =
                serde_json::from_slice(&read_bounded(package, DOCUMENT_LIMIT)?)?;
            println!(
                "{}",
                zyronix_prover::public_artifacts::inspect_public_proof(&value, expected)?
            );
        }
        ["describe"] => {
            println!("{}", serde_json::to_string(&constraint_description()?)?);
        }
        ["key-info", key_file] => {
            let key = load_proving_key(key_file)?;
            println!("{}", serde_json::to_string(&verifying_key(&key))?);
        }
        ["setup", key_file] => {
            let key = setup(&mut OsRng)?;
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(key_file)?;
            let mut writer = BufWriter::new(file);
            key.serialize_compressed(&mut writer)?;
            writer.flush()?;
            println!("{}", serde_json::to_string(&verifying_key(&key))?);
        }
        ["demo-witness", witness_file] => {
            let salt = || hex::encode(Fr::rand(&mut OsRng).into_bigint().to_bytes_be());
            let witness = Witness {
                weights: [2, 3],
                bias: 1,
                threshold: 10,
                rows: [
                    Row {
                        features: [1, 1],
                        label: false,
                    },
                    Row {
                        features: [3, 1],
                        label: true,
                    },
                    Row {
                        features: [0, 4],
                        label: true,
                    },
                    Row {
                        features: [0, 0],
                        label: false,
                    },
                ],
                model_salt: salt(),
                benchmark_salt: salt(),
            };
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(witness_file)?;
            serde_json::to_writer_pretty(&mut file, &witness)?;
        }
        ["commitments", witness_file] => {
            let witness: Witness =
                serde_json::from_reader(BufReader::new(File::open(witness_file)?))?;
            println!("{}", serde_json::to_string(&commitments(&witness)?)?);
        }
        ["prove", key_file, witness_file, context] => {
            let key = load_proving_key(key_file)?;
            let witness: Witness =
                serde_json::from_reader(BufReader::new(File::open(witness_file)?))?;
            println!(
                "{}",
                serde_json::to_string(&prove(&key, &witness, parse_field(context)?, &mut OsRng)?)?
            );
        }
        ["verify", key_file, evaluation_file] => {
            let key: VerifyingKey =
                serde_json::from_slice(&read_bounded(key_file, DOCUMENT_LIMIT)?)?;
            let evaluation: Evaluation =
                serde_json::from_slice(&read_bounded(evaluation_file, DOCUMENT_LIMIT)?)?;
            if !verify_evaluation(&key, &evaluation)? {
                return Err("proof does not verify for the supplied public inputs".into());
            }
            println!(r#"{{"valid":true}}"#);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

const USAGE: &str = "usage: zyronix-prover <describe | inspect-public RELATION PACKAGE | key-info KEY | atlas-describe | atlas-setup KEY | atlas-commitments WITNESS | atlas-prove KEY WITNESS CONTEXT_HEX MINIMUM | setup KEY | demo-witness WITNESS | commitments WITNESS | prove KEY WITNESS CONTEXT_HEX | verify VK EVALUATION | ceremony --help>";
