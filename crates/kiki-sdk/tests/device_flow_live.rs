//! Live integration test: the SDK's OAuth2 Device Authorization Grant client
//! against the deployed Kiki Cloud auth worker.
//!
//! This is a real cross-repo integration: the `kiki-sdk` `DeviceFlow` client
//! talks to the deployed `kiki-cloud` `kiki-beta-auth` worker over HTTPS,
//! completing the full RFC 8628 handshake and minting a real 90-day session
//! Bearer token.
//!
//! Signup and the approval step are test scaffolding (a real user would approve
//! in the browser); the device-code issue and token-poll steps exercise the
//! actual SDK client code path.
//!
//! Gated behind `KIKI_CLOUD_TEST=1`. Requires the preview test-approver secret:
//! ```sh
//! KIKI_CLOUD_TEST=1 \
//! KIKI_AUTH_URL=https://auth-preview.kiki-os.com \
//! KIKI_TEST_APPROVER=<preview TEST_APPROVER_SECRET> \
//!   cargo test -p kiki-sdk --test device_flow_live -- --nocapture
//! ```

use kiki_sdk::device_flow::{DeviceFlow, DeviceFlowOutcome};

fn enabled() -> bool {
    std::env::var("KIKI_CLOUD_TEST").as_deref() == Ok("1")
}
fn auth_url() -> String {
    std::env::var("KIKI_AUTH_URL").unwrap_or_else(|_| "https://auth-preview.kiki-os.com".into())
}

#[tokio::test]
async fn device_flow_against_live_auth_worker() {
    if !enabled() {
        eprintln!("skipped: set KIKI_CLOUD_TEST=1 to run");
        return;
    }
    let approver = match std::env::var("KIKI_TEST_APPROVER") {
        Ok(s) if !s.is_empty() => s,
        _ => {
            eprintln!("skipped: KIKI_TEST_APPROVER (preview secret) not set");
            return;
        }
    };
    let base = auth_url();
    let http = reqwest::Client::new();

    // ── 1. Sign up a fresh user (better-auth email+password). ─────────────────
    // The Origin header must match the worker's trustedOrigins; sending the
    // worker's own URL makes it self-trust (same approach as the TS e2e suite).
    let email = format!(
        "rust-it-{}-{}@kiki-test.local",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis(),
        std::process::id(),
    );
    let signup: serde_json::Value = http
        .post(format!("{base}/api/auth/sign-up/email"))
        .header("origin", &base)
        .json(&serde_json::json!({ "email": email, "password": "TestPassword!1", "name": "Rust IT" }))
        .send().await.expect("signup request")
        .json().await.expect("signup json");
    let user_id = signup["user"]["id"].as_str()
        .unwrap_or_else(|| panic!("no user id in signup response: {signup}"))
        .to_string();
    println!("[device-flow] signed up user_id={user_id}");

    // ── 2. SDK: start the device flow (real client code path). ────────────────
    let flow = DeviceFlow::new(&base);
    let code = flow.start(Some("rust-it-node")).await.expect("device authorize");
    println!("[device-flow] user_code={} verification_uri={}", code.user_code, code.verification_uri);
    assert!(!code.device_code.is_empty());
    assert!(!code.user_code.is_empty());
    assert!(code.verification_uri.contains("/device"));

    // ── 3. Poll before approval → must be Pending. ────────────────────────────
    match flow.poll(&code.device_code).await.expect("poll pending") {
        DeviceFlowOutcome::Pending => println!("[device-flow] correctly pending before approval"),
        DeviceFlowOutcome::Authorized { .. } => panic!("authorized before approval!"),
    }

    // ── 4. Approve via the test-only endpoint (simulates browser approval). ───
    let approve = http
        .post(format!("{base}/api/device/_test/approve"))
        .header("x-test-approver", &approver)
        .json(&serde_json::json!({ "user_code": code.user_code, "user_id": user_id }))
        .send().await.expect("approve request");
    assert_eq!(approve.status().as_u16(), 200, "approve failed: {}", approve.text().await.unwrap_or_default());

    // ── 5. SDK: poll for the token (real client code path). ───────────────────
    let mut token = None;
    for _ in 0..5 {
        match flow.poll(&code.device_code).await.expect("poll token") {
            DeviceFlowOutcome::Authorized { access_token, token_type } => {
                assert_eq!(token_type, "Bearer");
                token = Some(access_token);
                break;
            }
            DeviceFlowOutcome::Pending => {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
    }
    let token = token.expect("device flow must authorize after approval");
    println!("[device-flow] minted token prefix={}", &token[..token.len().min(10)]);
    assert!(token.starts_with("kiki_d_"), "expected a kiki device session token, got: {token}");

    // ── 6. The minted Bearer token must authenticate against the API. ─────────
    // Proves the token the SDK obtained is actually usable downstream.
    let session = http
        .get(format!("{base}/api/auth/get-session"))
        .bearer_auth(&token)
        .send().await.expect("get-session");
    println!("[device-flow] get-session status={}", session.status());
    assert!(session.status().is_success(), "minted token should authenticate");
}
