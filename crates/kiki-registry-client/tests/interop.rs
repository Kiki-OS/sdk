//! Cross-language signature interop.
//!
//! The fixture `fixtures/signed_envelope.json` is produced by the registry
//! worker's signer (`kiki-cloud/workers/registry/src/sign.ts`): it canonicalizes
//! the envelope `{content_addr, dependencies, manifest}` and ed25519-signs it.
//! This test rebuilds the same `ResolvedArtifact` and verifies the signature
//! with the Rust verifier — proving the TS and Rust canonical-JSON encodings
//! agree byte-for-byte (otherwise the signature would not verify).

use kiki_registry_client::{DependencyRef, RegistryClient, ResolvedArtifact, TrustRoot};
use kiki_schema::ArtifactManifest;

const FIXTURE: &str = include_str!("fixtures/signed_envelope.json");

#[test]
fn ts_signed_envelope_verifies_in_rust() {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");

    let manifest: ArtifactManifest =
        serde_json::from_value(f["manifest"].clone()).expect("manifest");
    let dependencies: Vec<DependencyRef> =
        serde_json::from_value(f["dependencies"].clone()).expect("deps");

    let resolved = ResolvedArtifact {
        manifest,
        content_addr: f["content_addr"].as_str().unwrap().to_string(),
        blob_urls: vec![],
        signature_hex: f["signature_hex"].as_str().unwrap().to_string(),
        signing_key_id: f["signing_key_id"].as_str().unwrap().to_string(),
        dependencies,
    };

    let mut trust = TrustRoot::new();
    trust
        .insert_hex(
            f["signing_key_id"].as_str().unwrap(),
            f["public_key_hex"].as_str().unwrap(),
        )
        .expect("trust key");
    let client = RegistryClient::new(trust).expect("client");

    client
        .verify_manifest(&resolved)
        .expect("TS-signed envelope must verify in Rust");
}

#[test]
fn tampered_content_addr_fails_verification() {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let manifest: ArtifactManifest = serde_json::from_value(f["manifest"].clone()).unwrap();
    let resolved = ResolvedArtifact {
        manifest,
        // Flip the content address — the signature must no longer verify, proving
        // the address is bound into the signed envelope.
        content_addr: "2222222222222222222222222222222222222222222222222222222222222222".into(),
        blob_urls: vec![],
        signature_hex: f["signature_hex"].as_str().unwrap().to_string(),
        signing_key_id: f["signing_key_id"].as_str().unwrap().to_string(),
        dependencies: vec![],
    };
    let mut trust = TrustRoot::new();
    trust
        .insert_hex(
            f["signing_key_id"].as_str().unwrap(),
            f["public_key_hex"].as_str().unwrap(),
        )
        .unwrap();
    let client = RegistryClient::new(trust).unwrap();
    assert!(client.verify_manifest(&resolved).is_err());
}
