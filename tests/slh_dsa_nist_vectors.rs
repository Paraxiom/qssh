//! NIST's test vectors for qssh's SPHINCS+ parameter set, SLH-DSA-SHA2-128s (FIPS 205).
//!
//! The files under `tests/vectors/slh-dsa-sha2-128s/` are cut from NIST's ACVP-Server
//! repository (source, commit and checksums in the README there). Kept: the external
//! interface, pure (no pre-hash): every key generation case, every deterministic
//! signature case, every verification case.
//!
//! What this shows: the `slh-dsa` version in `Cargo.lock` computes what NIST's reference
//! computes, for the one parameter set qssh uses, and qssh's own sign and verify calls are
//! the standard's calls with an empty context. It is a run of known answers. It is not a
//! validation or a certification of anything, and it says nothing about side channels.

use serde_json::Value;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

const SET: &str = "SLH-DSA-SHA2-128s";

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/slh-dsa-sha2-128s/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    let text = case[field].as_str().unwrap_or_else(|| panic!("case {}: no {field}", case["tcId"]));
    hex::decode(text).unwrap_or_else(|e| panic!("case {}, {field}: {e}", case["tcId"]))
}

/// Every case of the file, after a check that the file holds this parameter set only.
fn cases(file: &Value) -> Vec<&Value> {
    let mut all = Vec::new();
    for group in file["testGroups"].as_array().expect("testGroups") {
        assert_eq!(group["parameterSet"], SET);
        all.extend(group["tests"].as_array().expect("tests"));
    }
    all
}

#[test]
fn key_generation_gives_nists_keys() {
    let file = load("SLH-DSA-keyGen-FIPS205");
    let all = cases(&file);
    assert_eq!(all.len(), 10);
    for case in all {
        let key = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &bytes(case, "skSeed"),
            &bytes(case, "skPrf"),
            &bytes(case, "pkSeed"),
        );
        assert_eq!(key.to_bytes().to_vec(), bytes(case, "sk"), "secret key, case {}", case["tcId"]);
        let public: &VerifyingKey<Sha2_128s> = key.as_ref();
        assert_eq!(public.to_bytes().to_vec(), bytes(case, "pk"), "public key, case {}", case["tcId"]);
    }
}

#[test]
fn deterministic_signatures_are_nists() {
    let file = load("SLH-DSA-sigGen-FIPS205");
    let all = cases(&file);
    assert_eq!(all.len(), 7);
    let mut with_an_empty_context = 0;
    for case in all {
        let (message, context, expected) = (bytes(case, "message"), bytes(case, "context"), bytes(case, "signature"));
        let key = SigningKey::<Sha2_128s>::try_from(bytes(case, "sk").as_slice()).expect("NIST's secret key");
        let signature = key.try_sign_with_context(&message, &context, None).expect("signing");
        assert!(signature.to_bytes().to_vec() == expected, "signature, case {}", case["tcId"]);

        if context.is_empty() {
            with_an_empty_context += 1;
            // The call qssh makes when it signs (`PqKeyExchange::sign`, the certificates, the
            // agent): the plain `Signer` call, which is the standard's with an empty context.
            let plain: Signature<Sha2_128s> = signature::Signer::try_sign(&key, &message).expect("signing");
            assert!(plain.to_bytes().to_vec() == expected, "plain signature, case {}", case["tcId"]);
            // And qssh's own verification accepts NIST's signature under NIST's public key,
            // and refuses it for another message.
            let ours = qssh::crypto::PqKeyExchange::new().expect("a key pair");
            let public = bytes(case, "pk");
            assert!(ours.verify(&message, &expected, &public).expect("verify"), "case {}", case["tcId"]);
            let mut other = message.clone();
            other[0] ^= 1;
            assert!(!ours.verify(&other, &expected, &public).expect("verify"), "case {}", case["tcId"]);
        }
    }
    assert!(with_an_empty_context >= 1, "no case with an empty context: qssh's own call was not run");
}

#[test]
fn verification_accepts_and_refuses_what_nist_says() {
    let file = load("SLH-DSA-sigVer-FIPS205");
    let all = cases(&file);
    assert_eq!(all.len(), 14);
    let (mut accepted, mut refused) = (0, 0);
    for case in all {
        let (message, context) = (bytes(case, "message"), bytes(case, "context"));
        let public = VerifyingKey::<Sha2_128s>::try_from(bytes(case, "pk").as_slice()).expect("NIST's public key");
        // A signature of the wrong length is refused where it is read.
        let verdict = match Signature::<Sha2_128s>::try_from(bytes(case, "signature").as_slice()) {
            Ok(signature) => public.try_verify_with_context(&message, &context, &signature).is_ok(),
            Err(_) => false,
        };
        let expected = case["testPassed"].as_bool().expect("testPassed");
        assert_eq!(verdict, expected, "case {}: {}", case["tcId"], case["reason"]);
        if expected {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (2, 12));
}
