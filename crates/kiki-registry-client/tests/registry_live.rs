//! Live integration: the registry catalog client against the deployed
//! `kiki-cloud` registry worker (`kiki-beta-registry`).
//!
//! Real cross-repo, real-backend test. It exercises the actual client methods
//! (`list_catalog`, `publish`, `get_artifact`) against the live worker over
//! HTTPS, proving the publish → list → get round trip:
//!   1. publish a uniquely-named artifact,
//!   2. list the catalog and find it,
//!   3. fetch it by id and confirm the fields round-tripped.
//!
//! Gated behind `KIKI_CLOUD_TEST=1`. Run with:
//! ```sh
//! KIKI_CLOUD_TEST=1 KIKI_REGISTRY_URL=https://registry-preview.kiki-os.com \
//!   cargo test -p kiki-registry-client --test registry_live -- --nocapture
//! ```

use kiki_registry_client::{PublishRequest, RegistryClient, TrustRoot};

fn enabled() -> bool {
    std::env::var("KIKI_CLOUD_TEST").as_deref() == Ok("1")
}
fn registry_url() -> String {
    std::env::var("KIKI_REGISTRY_URL").unwrap_or_else(|_| "https://registry-preview.kiki-os.com".into())
}

#[tokio::test]
async fn publish_list_get_against_live_registry() {
    if !enabled() {
        eprintln!("skipped: set KIKI_CLOUD_TEST=1 to run");
        return;
    }
    let base = registry_url();
    let client = RegistryClient::new(TrustRoot::new()).expect("client");

    // ── 1. Baseline list (must succeed even if empty). ────────────────────────
    let before = client.list_catalog(&base, None, None).await.expect("list");
    println!("[registry] catalog size before publish: {}", before.len());

    // ── 2. Publish a uniquely-named artifact. ─────────────────────────────────
    let nonce = format!(
        "{}-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis(),
        std::process::id(),
    );
    let id = format!("did:kiki:rust-it/echo-{nonce}@1.0.0");
    let req = PublishRequest {
        id:            id.clone(),
        name:          format!("echo-{nonce}"),
        version:       "1.0.0".into(),
        artifact_type: "mcp-tool".into(),
        author_did:    "did:kiki:rust-it".into(),
        license:       "MIT".into(),
        source_url:    "https://github.com/Kiki-OS/agent".into(),
        ostree_ref:    "refs/heads/echo/1.0.0".into(),
        description:   Some("Integration-test artifact published from Rust".into()),
        icon_url:      None,
    };
    let published_id = client.publish(&base, "kiki_d_test_bearer", &req).await.expect("publish");
    println!("[registry] published id={published_id}");
    assert_eq!(published_id, id);

    // ── 3. List again and find it. ────────────────────────────────────────────
    let after = client.list_catalog(&base, None, None).await.expect("list after");
    println!("[registry] catalog size after publish: {}", after.len());
    let found = after.iter().find(|a| a.id == id)
        .unwrap_or_else(|| panic!("published artifact not present in catalog"));
    assert_eq!(found.name, format!("echo-{nonce}"));
    assert_eq!(found.artifact_type, "mcp-tool");
    assert_eq!(found.license, "MIT");

    // ── 4. Filter by name substring via the query param. ──────────────────────
    let filtered = client.list_catalog(&base, Some(&format!("echo-{nonce}")), None).await.expect("filtered");
    assert!(filtered.iter().any(|a| a.id == id), "query filter must surface the artifact");

    // ── 5. Fetch by id. ───────────────────────────────────────────────────────
    let got = client.get_artifact(&base, &id).await.expect("get");
    assert_eq!(got.id, id);
    assert_eq!(got.ostree_ref, "refs/heads/echo/1.0.0");
    assert_eq!(got.author_did, "did:kiki:rust-it");
    println!("[registry] get_artifact ok: {} ({})", got.name, got.artifact_type);
}
