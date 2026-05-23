//! OAuth2 Device Authorization Grant (RFC 8628) helper for OS provisioning.
//!
//! Call `DeviceFlow::start()` to begin provisioning. The returned `DeviceCode`
//! contains the `user_code` to display and the polling configuration.
//! Call `poll()` in a loop until `DeviceFlowOutcome::Authorized` returns the
//! Bearer token — then persist it with `SecureStore` or similar.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeviceFlowError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("authorization pending")]
    AuthorizationPending,
    #[error("slow down — polling too fast")]
    SlowDown,
    #[error("access denied by user")]
    AccessDenied,
    #[error("device code expired")]
    ExpiredToken,
    #[error("unexpected server error: {0}")]
    Server(String),
}

/// Response from POST /api/device/authorize
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceCode {
    pub device_code:      String,
    pub user_code:        String,
    pub verification_uri: String,
    pub expires_in:       u64,
    pub interval:         u64,
}

/// Outcome returned by `DeviceFlow::poll()`
#[derive(Debug)]
pub enum DeviceFlowOutcome {
    /// Still waiting — retry after `interval` seconds.
    Pending,
    /// User approved — contains the Bearer token to store.
    Authorized { access_token: String, token_type: String },
}

#[derive(Clone)]
pub struct DeviceFlow {
    cloud_url: String,
    client:    reqwest::Client,
}

impl DeviceFlow {
    pub fn new(cloud_url: impl Into<String>) -> Self {
        Self {
            cloud_url: cloud_url.into(),
            client:    reqwest::Client::new(),
        }
    }

    /// Start the device authorization flow. Display `DeviceCode::user_code`
    /// and `verification_uri` to the user (e.g. in the OOBE UI).
    pub async fn start(&self, node_label: Option<&str>) -> Result<DeviceCode, DeviceFlowError> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            node_label: Option<&'a str>,
        }
        let url  = format!("{}/api/device/authorize", self.cloud_url);
        let resp = self.client
            .post(&url)
            .json(&Req { node_label })
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.json().await?)
    }

    /// Poll for the token. Call this every `DeviceCode::interval` seconds.
    /// Returns `Pending` while the user hasn't approved yet.
    pub async fn poll(&self, device_code: &str) -> Result<DeviceFlowOutcome, DeviceFlowError> {
        #[derive(Serialize)]
        struct Req<'a> {
            device_code: &'a str,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Resp {
            Ok  { access_token: String, token_type: String },
            Err { error: String },
        }

        let url  = format!("{}/api/device/token", self.cloud_url);
        let resp = self.client
            .post(&url)
            .json(&Req { device_code })
            .send()
            .await?;

        let parsed: Resp = resp.json().await?;
        match parsed {
            Resp::Ok { access_token, token_type } => {
                Ok(DeviceFlowOutcome::Authorized { access_token, token_type })
            }
            Resp::Err { error } => match error.as_str() {
                "authorization_pending" => Ok(DeviceFlowOutcome::Pending),
                "slow_down"             => Err(DeviceFlowError::SlowDown),
                "access_denied"         => Err(DeviceFlowError::AccessDenied),
                "expired_token"         => Err(DeviceFlowError::ExpiredToken),
                other                   => Err(DeviceFlowError::Server(other.to_owned())),
            },
        }
    }
}
