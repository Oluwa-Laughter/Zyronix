#[path = "../tests/support/mod.rs"]
mod support;
fn main() {
    let (constraints, instances, witnesses) = support::counts();
    eprintln!("constraints={constraints} instances={instances} witnesses={witnesses}");
    let v = support::generate(&support::sample(), ark_bls12_381::Fr::from(1u64));
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}
