#![no_std]

//! Typed Soroban client and wire types for invoking Zyronix from another contract.
pub use zyronix_contract::{
    Artifact, Certificate, Error, Policy, Profile, Proof, VerifyingKey, ZyronixClient,
};
