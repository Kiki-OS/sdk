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
//! Gated behind `KIKI_CLOUD_TEST=1`. Publishing needs a real `kiki` CLI token
//! (the worker derives the org/author from it), so the publish leg additionally
//! requires `KIKI_CLI_TOKEN`. Run with:
//! ```sh
//! KIKI_CLOUD_TEST=1 KIKI_CLI_TOKEN=kiki_c_… \
//!   KIKI_REGISTRY_URL=https://registry-preview.kiki-os.com \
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

    // The publish leg needs a real CLI token; without one we can only exercise
    // the read paths, which the baseline list above already did.
    let Ok(cli_token) = std::env::var("KIKI_CLI_TOKEN") else {
        eprintln!("skipped publish leg: set KIKI_CLI_TOKEN to a `kiki` CLI token");
        return;
    };

    // ── 2. Publish a uniquely-named artifact. The worker derives the id and
    //       author from the token's org — we use the returned id downstream. ───
    let nonce = format!(
        "{}-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis(),
        std::process::id(),
    );
    let name = format!("echo-{nonce}");
    let req = PublishRequest {
        name:          name.clone(),
        version:       "1.0.0".into(),
        artifact_type: "mcp-tool".into(),
        license:       "MIT".into(),
        source_url:    "https://github.com/Kiki-OS/agent".into(),
        ostree_ref:    "refs/heads/echo/1.0.0".into(),
        description:   Some("Integration-test artifact published from Rust".into()),
        ..Default::default()
    };
    let id = client.publish(&base, &cli_token, &req).await.expect("publish");
    println!("[registry] published id={id}");
    assert!(id.ends_with(&format!("/{name}@1.0.0")), "server derives <ns>/<name>@<version>");

    // ── 3. List again and find it. ────────────────────────────────────────────
    let after = client.list_catalog(&base, None, None).await.expect("list after");
    println!("[registry] catalog size after publish: {}", after.len());
    let found = after.iter().find(|a| a.id == id)
        .unwrap_or_else(|| panic!("published artifact not present in catalog"));
    assert_eq!(found.name, name);
    assert_eq!(found.artifact_type, "mcp-tool");
    assert_eq!(found.license, "MIT");

    // ── 4. Filter by name substring via the query param. ──────────────────────
    let filtered = client.list_catalog(&base, Some(&name), None).await.expect("filtered");
    assert!(filtered.iter().any(|a| a.id == id), "query filter must surface the artifact");

    // ── 5. Fetch by id. ───────────────────────────────────────────────────────
    let got = client.get_artifact(&base, &id).await.expect("get");
    assert_eq!(got.id, id);
    assert_eq!(got.ostree_ref, "refs/heads/echo/1.0.0");
    assert!(!got.author_did.is_empty(), "author is the server-derived org");
    println!("[registry] get_artifact ok: {} ({})", got.name, got.artifact_type);
}
