#![cfg(target_arch = "wasm32")]
//! The browser worker supplies Web Crypto entropy and owns this WASM instance.

use rand::{rngs::StdRng, RngCore, SeedableRng};
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::RefCell;
use zyronix_prover::{
    constraint_fingerprint, decode_key_for_shape, parse_field, prove, setup, verify_evaluation,
    verifying_key, Evaluation, Row, VerifyingKey, Witness,
};

const REQUEST_LIMIT: usize = 128 * 1024;
const KEY_LIMIT: usize = 1024 * 1024;

#[derive(Default)]
struct Exchange {
    request: Vec<u8>,
    key: Vec<u8>,
    result: Vec<u8>,
}

thread_local! {
    static EXCHANGE: RefCell<Exchange> = RefCell::new(Exchange::default());
}

// Reject implicit platform entropy. Every operation that needs randomness
// receives a fresh 32-byte seed from the worker's crypto.getRandomValues call.
fn no_implicit_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_implicit_entropy);

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Sample {
        seed: [u8; 32],
    },
    Prove {
        seed: [u8; 32],
        context: String,
        witness: Witness,
    },
    Verify {
        key: VerifyingKey,
        evaluation: Evaluation,
    },
}

// The worker copies input bytes into these buffers before calling execute.
// Nothing allocates or resizes either buffer between returning its pointer and
// execute. The worker reads the result before it starts another request.
#[no_mangle]
pub extern "C" fn allocate_inputs(request_len: usize, key_len: usize) -> bool {
    EXCHANGE.with_borrow_mut(|exchange| {
        if request_len == 0 || request_len > REQUEST_LIMIT || key_len > KEY_LIMIT {
            return false;
        }
        exchange.request.resize(request_len, 0);
        exchange.key.resize(key_len, 0);
        true
    })
}

#[no_mangle]
pub extern "C" fn request_ptr() -> *mut u8 {
    EXCHANGE.with_borrow_mut(|exchange| exchange.request.as_mut_ptr())
}

#[no_mangle]
pub extern "C" fn key_ptr() -> *mut u8 {
    EXCHANGE.with_borrow_mut(|exchange| exchange.key.as_mut_ptr())
}

#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    EXCHANGE.with_borrow(|exchange| exchange.result.as_ptr())
}

#[no_mangle]
pub extern "C" fn result_len() -> usize {
    EXCHANGE.with_borrow(|exchange| exchange.result.len())
}

#[no_mangle]
pub extern "C" fn execute() {
    EXCHANGE.with_borrow_mut(|exchange| {
        let result = run(&exchange.request, &exchange.key);
        exchange.request.fill(0);
        exchange.key.fill(0);
        exchange.result = match result {
            Ok(value) => json!({ "value": value }),
            Err(error) => json!({ "error": error.to_string() }),
        }
        .to_string()
        .into_bytes();
    });
}

fn run(request: &[u8], key_bytes: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    match serde_json::from_slice(request)? {
        Request::Sample { seed } if key_bytes.is_empty() => {
            let mut rng = StdRng::from_seed(seed);
            let witness = sample_witness(&mut rng);
            let key = setup(&mut rng)?;
            let proof = prove(&key, &witness, 0u64.into(), &mut rng)?;
            Ok(json!({ "evaluation": proof, "key": verifying_key(&key) }))
        }
        Request::Prove {
            seed,
            context,
            witness,
        } if !key_bytes.is_empty() => {
            let shape = constraint_fingerprint()?;
            let key = decode_key_for_shape(
                key_bytes,
                shape.instances,
                shape.witnesses,
                shape.constraints,
            )?;
            let proof = prove(
                &key,
                &witness,
                parse_field(&context)?,
                &mut StdRng::from_seed(seed),
            )?;
            Ok(json!({ "evaluation": proof, "key": verifying_key(&key) }))
        }
        Request::Verify { key, evaluation } if key_bytes.is_empty() => {
            Ok(json!({ "valid": verify_evaluation(&key, &evaluation)? }))
        }
        _ => Err("unexpected key file for this operation".into()),
    }
}

fn sample_witness(rng: &mut StdRng) -> Witness {
    let mut salts = [[0; 16]; 2];
    for salt in &mut salts {
        rng.fill_bytes(salt);
    }
    Witness {
        weights: [2, 1],
        bias: 0,
        threshold: 3,
        rows: [
            Row {
                features: [0, 0],
                label: false,
            },
            Row {
                features: [0, 1],
                label: false,
            },
            Row {
                features: [1, 1],
                label: true,
            },
            Row {
                features: [2, 1],
                label: true,
            },
        ],
        model_salt: format!("{:0>64}", hex::encode(salts[0])),
        benchmark_salt: format!("{:0>64}", hex::encode(salts[1])),
    }
}
