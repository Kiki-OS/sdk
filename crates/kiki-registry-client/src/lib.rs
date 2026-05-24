//! Registry client — resolves and fetches Kiki artifacts.
//!
//! The registry exposes two surfaces:
//!
//! 1. **Metadata API** (HTTPS): resolves `kiki://registry/...@<version>` URIs to
//!    a [`ResolvedArtifact`] containing the manifest, signature, content addr
//!    (sha256), and dependency list.
//! 2. **Content delivery**: blobs are content-addressed by sha256 and pulled
//!    from a CDN-backed origin (R2 for the canonical registry).
//!
//! Manifests are signed with ed25519. The client verifies the signature
//! against a configured trust root before returning a manifest. Pull operations
//! verify the content hash bit-for-bit before yielding bytes to the caller.

use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use kiki_schema::ArtifactManifest;
use reqwest::{Client, StatusCode};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

const USER_AGENT: &str = concat!("kiki-registry-client/", env!("CARGO_PKG_VERSION"));
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A parsed `kiki://...` artifact URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactUri {
    pub registry: String,
    pub path:     String,
    pub version:  VersionSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSpec {
    Exact(Version),
    Latest,
}

impl ArtifactUri {
    /// Parse `kiki://registry.kiki-os.com/components/waveform@1.0.0`.
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        let url = Url::parse(s).map_err(|e| RegistryError::InvalidUri(e.to_string()))?;
        if url.scheme() != "kiki" {
            return Err(RegistryError::InvalidUri(format!(
                "expected scheme `kiki://`, got `{}://`",
                url.scheme()
            )));
        }
        let registry = url
            .host_str()
            .ok_or_else(|| RegistryError::InvalidUri("missing registry host".into()))?
            .to_string();

        let raw_path = url.path().trim_start_matches('/');
        if raw_path.is_empty() {
            return Err(RegistryError::InvalidUri("missing artifact path".into()));
        }

        let (path, version) = match raw_path.rsplit_once('@') {
            Some((p, "latest")) => (p.to_string(), VersionSpec::Latest),
            Some((p, v)) => {
                let parsed = Version::parse(v)
                    .map_err(|e| RegistryError::InvalidUri(format!("bad version `{v}`: {e}")))?;
                (p.to_string(), VersionSpec::Exact(parsed))
            }
            None => (raw_path.to_string(), VersionSpec::Latest),
        };

        Ok(Self { registry, path, version })
    }
}

/// What the registry returns after resolving a URI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedArtifact {
    pub manifest:        ArtifactManifest,
    /// Hex-encoded sha256 of the artifact's primary blob (or the manifest itself
    /// for code-only artifacts that distribute via OSTree refs).
    pub content_addr:    String,
    /// Where to download the primary blob from. Multiple mirrors may be tried.
    pub blob_urls:       Vec<Url>,
    /// ed25519 signature over the canonical-JSON serialization of `manifest`.
    pub signature_hex:   String,
    /// Hex-encoded ed25519 public key id used by the registry to sign `manifest`.
    /// The client matches this against its trust root before accepting.
    pub signing_key_id:  String,
    /// Dependent artifacts that must also be installed.
    #[serde(default)]
    pub dependencies:    Vec<DependencyRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyRef {
    pub uri:     String,
    pub purpose: DependencyPurpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyPurpose {
    /// Hard requirement — install fails without it.
    Required,
    /// Soft requirement — degraded functionality without it.
    Suggested,
    /// Conflicts — install fails if present.
    Conflicts,
}

/// Trust root: maps signing-key-id → ed25519 public key.
///
/// Built from the OS root-of-trust (`/etc/kiki/trust/*.pem`) plus
/// org-installed registry keys. Passed to the client at construction.
#[derive(Debug, Clone, Default)]
pub struct TrustRoot {
    keys: std::collections::BTreeMap<String, VerifyingKey>,
}

impl TrustRoot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key_id: impl Into<String>, key: VerifyingKey) -> &mut Self {
        self.keys.insert(key_id.into(), key);
        self
    }

    /// Insert a key from its hex-encoded 32-byte ed25519 public key.
    pub fn insert_hex(
        &mut self,
        key_id: impl Into<String>,
        public_key_hex: &str,
    ) -> Result<&mut Self, RegistryError> {
        let key = decode_verifying_key(public_key_hex)?;
        self.keys.insert(key_id.into(), key);
        Ok(self)
    }

    pub fn get(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Load a trust root from a directory of `*.ed25519` files. Each file's stem
    /// is the key id and its contents are the hex-encoded 32-byte public key.
    /// This is the OS root-of-trust (`/etc/kiki/trust`), baked into the image.
    /// A missing directory yields an empty trust root (not an error).
    pub fn from_dir(dir: impl AsRef<std::path::Path>) -> Result<Self, RegistryError> {
        let mut trust = Self::new();
        let entries = match std::fs::read_dir(dir.as_ref()) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(trust),
            Err(e) => return Err(RegistryError::Io(e)),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("ed25519") {
                continue;
            }
            let Some(key_id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let hex_str = std::fs::read_to_string(&path)?;
            trust.insert(key_id.to_string(), decode_verifying_key(hex_str.trim())?);
        }
        Ok(trust)
    }
}

/// Decode a hex-encoded 32-byte ed25519 public key into a [`VerifyingKey`].
fn decode_verifying_key(hex_str: &str) -> Result<VerifyingKey, RegistryError> {
    let bytes = hex::decode(hex_str).map_err(|e| RegistryError::BadSignature(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RegistryError::BadSignature("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| RegistryError::BadSignature(e.to_string()))
}

#[derive(Debug, Clone, Deserialize)]
struct TrustResponse {
    keys: Vec<TrustKey>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustKey {
    key_id:         String,
    public_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VersionsResponse {
    versions: Vec<Version>,
}

// ─── Catalog API ────────────────────────────────────────────────────────────
//
// The deployed registry worker (`kiki-beta-registry`) exposes a flat artifact
// catalog backed by D1 — distinct from the signed-manifest `resolve` surface
// above. These types and methods mirror that worker's wire contract exactly:
// list/get responses are Drizzle rows (camelCase keys); the publish request
// body is snake_case.

/// One artifact row from `GET /v1/artifacts` / `GET /v1/artifacts/:id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactSummary {
    pub id:           String,
    pub name:         String,
    pub version:      String,
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub author_did:   String,
    pub license:      String,
    pub source_url:   String,
    pub ostree_ref:   String,
    #[serde(default)]
    pub description:  Option<String>,
    #[serde(default)]
    pub icon_url:     Option<String>,
    /// Publish timestamp — the worker serializes this as an ISO string (Date) or
    /// epoch-ms number depending on the column mode; kept as raw JSON.
    #[serde(default)]
    pub published_at: Option<serde_json::Value>,
}

/// Request body for the URL-only `POST /v1/publish` path (snake_case, per the
/// worker). Mirrors the worker's `ManifestBody` JSON contract.
///
/// Two fields the worker owns are deliberately absent: the artifact **id** is
/// derived server-side as `<org-slug>/<name>@<version>`, and the **author** is
/// the publisher's cloud org (resolved from the authenticating token) — a client
/// cannot assert either. The content-addressed bundle path (multipart upload of
/// a signed `.kiki`) is CLI-only and not modeled here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublishRequest {
    pub name:        String,
    pub version:     String,
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub license:     String,
    pub source_url:  String,
    pub ostree_ref:  String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_url:    Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tagline:     Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_url:  Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category:    Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub screenshots_desktop: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub screenshots_mobile: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub variants:    Vec<String>,
    /// Type-specific structured data (provider/model/theme spec); stored verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec:        Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct CatalogResponse {
    items: Vec<ArtifactSummary>,
}

/// Streaming-capable registry client.
pub struct RegistryClient {
    http:  Client,
    trust: TrustRoot,
}

impl RegistryClient {
    pub fn new(trust: TrustRoot) -> Result<Self, RegistryError> {
        let http = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(RegistryError::Http)?;
        Ok(Self { http, trust })
    }

    /// Resolve a `kiki://...` URI to a fully-signed [`ResolvedArtifact`].
    ///
    /// The returned manifest's signature has been verified against the trust
    /// root; callers may pass it to install logic directly.
    pub async fn resolve(&self, uri: &ArtifactUri) -> Result<ResolvedArtifact, RegistryError> {
        // The artifact id (`<ns>/<name>@<version>`) is a single URL-encoded path
        // segment, mirroring the registry worker's `:id` route param.
        let id = match &uri.version {
            VersionSpec::Exact(v) => format!("{}@{}", uri.path, v),
            VersionSpec::Latest => format!("{}@latest", uri.path),
        };
        let endpoint = format!(
            "https://{}/v1/artifacts/{}/resolve",
            uri.registry,
            urlencode(&id)
        );
        let resp = self
            .http
            .get(&endpoint)
            .send()
            .await
            .map_err(RegistryError::Http)?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(RegistryError::NotFound(uri.path.clone())),
            s => return Err(RegistryError::Status(s)),
        }
        let resolved: ResolvedArtifact = resp.json().await.map_err(RegistryError::Http)?;
        self.verify_manifest(&resolved)?;
        Ok(resolved)
    }

    /// List all available versions of an artifact, newest first.
    pub async fn list_versions(
        &self,
        registry: &str,
        path: &str,
    ) -> Result<Vec<Version>, RegistryError> {
        let endpoint =
            format!("https://{registry}/v1/artifacts/{}/versions", urlencode(path));
        let resp = self
            .http
            .get(&endpoint)
            .send()
            .await
            .map_err(RegistryError::Http)?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(RegistryError::NotFound(path.to_string()));
        }
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status()));
        }
        let body: VersionsResponse = resp.json().await.map_err(RegistryError::Http)?;
        let mut versions = body.versions;
        versions.sort_by(|a, b| b.cmp(a));
        Ok(versions)
    }

    /// List the artifact catalog at `base_url` (e.g.
    /// `https://registry.kiki-os.com`). Optional `q` (name substring) and
    /// `type_filter` narrow the results. Maps to `GET /v1/artifacts`.
    pub async fn list_catalog(
        &self,
        base_url: &str,
        q: Option<&str>,
        type_filter: Option<&str>,
    ) -> Result<Vec<ArtifactSummary>, RegistryError> {
        let mut url = format!("{}/v1/artifacts", base_url.trim_end_matches('/'));
        let mut qs: Vec<String> = Vec::new();
        if let Some(q) = q { qs.push(format!("q={}", urlencode(q))); }
        if let Some(t) = type_filter { qs.push(format!("type={}", urlencode(t))); }
        if !qs.is_empty() { url.push('?'); url.push_str(&qs.join("&")); }

        let resp = self.http.get(&url).send().await.map_err(RegistryError::Http)?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status()));
        }
        let body: CatalogResponse = resp.json().await.map_err(RegistryError::Http)?;
        Ok(body.items)
    }

    /// Fetch a single artifact by its full id. Maps to `GET /v1/artifacts/:id`.
    pub async fn get_artifact(
        &self,
        base_url: &str,
        id: &str,
    ) -> Result<ArtifactSummary, RegistryError> {
        let url = format!("{}/v1/artifacts/{}", base_url.trim_end_matches('/'), urlencode(id));
        let resp = self.http.get(&url).send().await.map_err(RegistryError::Http)?;
        match resp.status() {
            StatusCode::OK => Ok(resp.json().await.map_err(RegistryError::Http)?),
            StatusCode::NOT_FOUND => Err(RegistryError::NotFound(id.to_string())),
            s => Err(RegistryError::Status(s)),
        }
    }

    /// Publish an artifact to the catalog. Maps to `POST /v1/publish`.
    ///
    /// `bearer` must be a `kiki` CLI token (the worker hashes it and resolves the
    /// publishing org); device/session tokens are rejected. Returns the
    /// server-derived artifact id (`<org-slug>/<name>@<version>`).
    pub async fn publish(
        &self,
        base_url: &str,
        bearer: &str,
        req: &PublishRequest,
    ) -> Result<String, RegistryError> {
        let url = format!("{}/v1/publish", base_url.trim_end_matches('/'));
        let resp = self.http.post(&url)
            .bearer_auth(bearer)
            .json(req)
            .send().await.map_err(RegistryError::Http)?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status()));
        }
        #[derive(Deserialize)]
        struct PublishResp { id: String }
        let body: PublishResp = resp.json().await.map_err(RegistryError::Http)?;
        Ok(body.id)
    }

    /// Verify the artifact's ed25519 signature against the trust root.
    ///
    /// The signature covers the canonical envelope
    /// `{content_addr, dependencies, manifest}` — binding the manifest's declared
    /// capabilities to the exact bundle bytes, so neither the manifest nor the
    /// content address can be altered by an untrusted mirror without detection.
    /// Called automatically by [`resolve`]; exposed for callers that received a
    /// [`ResolvedArtifact`] out-of-band (e.g. via fleet sync).
    pub fn verify_manifest(&self, resolved: &ResolvedArtifact) -> Result<(), RegistryError> {
        let key = self
            .trust
            .get(&resolved.signing_key_id)
            .ok_or_else(|| RegistryError::UntrustedKey(resolved.signing_key_id.clone()))?;
        let canonical = canonical_envelope(resolved)?;
        let sig_bytes = hex::decode(&resolved.signature_hex)
            .map_err(|e| RegistryError::BadSignature(e.to_string()))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|e| RegistryError::BadSignature(e.to_string()))?;
        key.verify(&canonical, &sig)
            .map_err(|e| RegistryError::BadSignature(e.to_string()))
    }

    /// Report an install of `id` on `node_id` to the registry. Maps to
    /// `POST /v1/artifacts/:id/install`. `bearer` is forwarded as `Authorization`.
    pub async fn report_install(
        &self,
        base_url: &str,
        bearer: &str,
        id: &str,
        node_id: &str,
    ) -> Result<(), RegistryError> {
        let url = format!(
            "{}/v1/artifacts/{}/install",
            base_url.trim_end_matches('/'),
            urlencode(id)
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(bearer)
            .json(&serde_json::json!({ "node_id": node_id }))
            .send()
            .await
            .map_err(RegistryError::Http)?;
        match resp.status() {
            StatusCode::OK => Ok(()),
            StatusCode::NOT_FOUND => Err(RegistryError::NotFound(id.to_string())),
            s => Err(RegistryError::Status(s)),
        }
    }

    /// Fetch the registry's advertised trust root (`GET /v1/trust`).
    ///
    /// NOTE: fetching keys over the wire is trust-on-first-use and only as strong
    /// as TLS. Production devices should bake the registry key at
    /// `/etc/kiki/trust` ([`TrustRoot::from_dir`]); use this for dev/bootstrap.
    pub async fn fetch_trust(base_url: &str) -> Result<TrustRoot, RegistryError> {
        let http = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(RegistryError::Http)?;
        let url = format!("{}/v1/trust", base_url.trim_end_matches('/'));
        let resp = http.get(&url).send().await.map_err(RegistryError::Http)?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status()));
        }
        let body: TrustResponse = resp.json().await.map_err(RegistryError::Http)?;
        let mut trust = TrustRoot::new();
        for k in body.keys {
            trust.insert(k.key_id, decode_verifying_key(&k.public_key_hex)?);
        }
        Ok(trust)
    }

    /// Download the artifact's primary blob to `dest`, verifying that its
    /// sha256 matches `resolved.content_addr`. Tries each `blob_urls` mirror in
    /// order. The destination directory must exist.
    pub async fn pull_blob(
        &self,
        resolved: &ResolvedArtifact,
        dest: &PathBuf,
    ) -> Result<u64, RegistryError> {
        let mut last_err: Option<RegistryError> = None;
        for url in &resolved.blob_urls {
            match self.pull_blob_from(url, &resolved.content_addr, dest).await {
                Ok(n) => return Ok(n),
                Err(e) => {
                    tracing::warn!(error = %e, url = %url, "mirror failed; trying next");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| RegistryError::NoMirrors))
    }

    async fn pull_blob_from(
        &self,
        url: &Url,
        expected_hash: &str,
        dest: &PathBuf,
    ) -> Result<u64, RegistryError> {
        use tokio::io::AsyncWriteExt;

        let resp = self
            .http
            .get(url.clone())
            .send()
            .await
            .map_err(RegistryError::Http)?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status()));
        }
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let mut file = tokio::fs::File::create(dest).await.map_err(RegistryError::Io)?;
        let mut stream = resp.bytes_stream();
        use futures_lite::StreamExt as _;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(RegistryError::Http)?;
            hasher.update(&chunk);
            file.write_all(&chunk).await.map_err(RegistryError::Io)?;
            written += chunk.len() as u64;
        }
        file.flush().await.map_err(RegistryError::Io)?;
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_hash) {
            let _ = tokio::fs::remove_file(dest).await;
            return Err(RegistryError::HashMismatch {
                expected: expected_hash.to_string(),
                actual,
            });
        }
        Ok(written)
    }
}

/// Percent-encode a query/path component (RFC 3986 unreserved set kept as-is).
fn urlencode(s: &str) -> String {
    s.bytes()
        .flat_map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => vec![b as char],
            _ => format!("%{b:02X}").chars().collect(),
        })
        .collect()
}

/// Serialize a manifest to canonical JSON for signing.
///
/// Canonical form: serde_json::to_vec on a sorted-map representation. Both the
/// registry signer and clients must agree on this exact encoding.
/// Canonical JSON of the signed envelope `{content_addr, dependencies, manifest}`.
/// Must match the registry signer (`workers/registry/src/sign.ts`) byte-for-byte.
fn canonical_envelope(resolved: &ResolvedArtifact) -> Result<Vec<u8>, RegistryError> {
    let value = serde_json::json!({
        "content_addr": resolved.content_addr,
        "dependencies": resolved.dependencies,
        "manifest":     resolved.manifest,
    });
    let mut out = Vec::with_capacity(256);
    write_canonical(&value, &mut out).map_err(RegistryError::Io)?;
    Ok(out)
}

fn write_canonical(v: &serde_json::Value, out: &mut Vec<u8>) -> std::io::Result<()> {
    use std::io::Write;
    match v {
        serde_json::Value::Null => out.write_all(b"null"),
        serde_json::Value::Bool(b) => out.write_all(if *b { b"true" } else { b"false" }),
        serde_json::Value::Number(n) => out.write_all(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            // serde_json's string encoding is canonical (escape rules deterministic).
            let encoded = serde_json::to_string(s).expect("string encoding");
            out.write_all(encoded.as_bytes())
        }
        serde_json::Value::Array(items) => {
            out.write_all(b"[")?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")?;
                }
                write_canonical(item, out)?;
            }
            out.write_all(b"]")
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.write_all(b"{")?;
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")?;
                }
                let encoded = serde_json::to_string(k).expect("key encoding");
                out.write_all(encoded.as_bytes())?;
                out.write_all(b":")?;
                write_canonical(&map[*k], out)?;
            }
            out.write_all(b"}")
        }
    }
}

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid artifact URI: {0}")]
    InvalidUri(String),

    #[error("artifact not found: {0}")]
    NotFound(String),

    #[error("registry returned unexpected status: {0}")]
    Status(StatusCode),

    #[error("no working mirrors available")]
    NoMirrors,

    #[error("manifest signed by untrusted key id `{0}`")]
    UntrustedKey(String),

    #[error("signature verification failed: {0}")]
    BadSignature(String),

    #[error("content hash mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uri_exact() {
        let u = ArtifactUri::parse("kiki://registry.kiki-os.com/components/waveform@1.0.0")
            .expect("parse");
        assert_eq!(u.registry, "registry.kiki-os.com");
        assert_eq!(u.path, "components/waveform");
        assert_eq!(u.version, VersionSpec::Exact(Version::parse("1.0.0").unwrap()));
    }

    #[test]
    fn parses_uri_latest_implicit() {
        let u = ArtifactUri::parse("kiki://r.kiki-os.com/apps/notes").expect("parse");
        assert_eq!(u.version, VersionSpec::Latest);
    }

    #[test]
    fn parses_uri_latest_explicit() {
        let u = ArtifactUri::parse("kiki://r.kiki-os.com/apps/notes@latest").expect("parse");
        assert_eq!(u.version, VersionSpec::Latest);
    }

    #[test]
    fn rejects_wrong_scheme() {
        let e = ArtifactUri::parse("https://r.kiki-os.com/apps/notes").unwrap_err();
        assert!(matches!(e, RegistryError::InvalidUri(_)));
    }

    #[test]
    fn rejects_bad_version() {
        let e =
            ArtifactUri::parse("kiki://r.kiki-os.com/apps/notes@not-semver").unwrap_err();
        assert!(matches!(e, RegistryError::InvalidUri(_)));
    }

    #[test]
    fn canonical_writer_sorts_keys() {
        let value = serde_json::json!({
            "content_addr": "abc",
            "manifest": { "artifact": 1, "capabilities": 2 },
            "dependencies": [],
        });
        let mut out = Vec::new();
        write_canonical(&value, &mut out).unwrap();
        let s = std::str::from_utf8(&out).unwrap();
        // Top-level keys sorted: content_addr < dependencies < manifest.
        let i_ca = s.find("\"content_addr\"").unwrap();
        let i_dep = s.find("\"dependencies\"").unwrap();
        let i_man = s.find("\"manifest\"").unwrap();
        assert!(i_ca < i_dep && i_dep < i_man, "expected sorted keys, got: {s}");
        // Nested keys sorted: artifact < capabilities.
        let i_art = s.find("\"artifact\"").unwrap();
        let i_cap = s.find("\"capabilities\"").unwrap();
        assert!(i_art < i_cap, "expected sorted nested keys, got: {s}");
    }
}
