// SPDX-License-Identifier: Apache-2.0
//! Browser confirmation identifies a deployment. Only this process can redeem its grant.
use crate::{
    account_registration::{RegistrationSetupView, review_native_setup},
    profile_context::ProfileRequest,
};
use scoplen_client_core::personal_server::RegistrationSetup;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use specta::Type;
use std::{
    fmt::Write as _,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const EXCHANGE: &str = "https://on.airily.io/console/api/v1/scoplen/sync/exchange";
const START: &str = "https://on.airily.io/scoplen/sync";
const EXPIRED: &str = "syncExpired";
const INVALID: &str = "syncInvalid";
const NETWORK: &str = "syncNetwork";

struct Request {
    generation: String,
    ticket: String,
    secret: Zeroizing<[u8; 32]>,
    expires: Instant,
}

#[derive(Default)]
pub struct PendingSync(tokio::sync::Mutex<Option<Request>>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response<'a> {
    state: &'a str,
    deployment_origin: Option<&'a str>,
    #[serde(borrow)]
    setup: Option<&'a serde_json::value::RawValue>,
}

enum Delivery {
    Waiting,
    SignIn(String),
    Register(RegistrationSetup),
}

#[derive(Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostedWorkspace {
    origin: String,
    setup: Option<RegistrationSetupView>,
    device_name: String,
    suggested_name: String,
}

fn decode(bytes: &[u8]) -> Result<Delivery, &'static str> {
    let response: Response<'_> = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    match (response.state, response.deployment_origin, response.setup) {
        ("pending", None, None) => Ok(Delivery::Waiting),
        ("expired", None, None) => Err(EXPIRED),
        ("registered", Some(origin), None) => {
            let url = tauri::Url::parse(origin).map_err(|_| INVALID)?;
            if url.scheme() != "https"
                || url.origin().ascii_serialization() != origin
                || url.domain().is_none()
            {
                return Err(INVALID);
            }
            Ok(Delivery::SignIn(origin.to_owned()))
        }
        ("available", expected, Some(raw)) => {
            let grant = RegistrationSetup::from_bytes(raw.get().as_bytes()).map_err(|_| INVALID)?;
            if expected.is_some_and(|origin| origin != grant.origin()) {
                return Err(INVALID);
            }
            Ok(Delivery::Register(grant))
        }
        _ => Err(INVALID),
    }
}

async fn exchange(secret: &[u8; 32]) -> Result<Delivery, &'static str> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .https_only(true)
        .user_agent(concat!("Scoplen/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| NETWORK)?;
    let mut body = Zeroizing::new(String::with_capacity(80));
    body.push_str("{\"verifier\":\"");
    for byte in secret {
        write!(body, "{byte:02x}").map_err(|_| INVALID)?;
    }
    body.push_str("\"}");
    let mut response = client
        .post(EXCHANGE)
        .header("Content-Type", "application/json")
        .header("Cache-Control", "no-store")
        .body(body.as_bytes().to_vec())
        .send()
        .await
        .map_err(|_| NETWORK)?;
    if response.status() == reqwest::StatusCode::GONE {
        return Err(EXPIRED);
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(NETWORK);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(8192));
    while let Some(chunk) = response.chunk().await.map_err(|_| NETWORK)? {
        if chunk.len() > 8192 - data.len() {
            return Err(INVALID);
        }
        data.extend_from_slice(&chunk);
    }
    decode(&data)
}

fn suggestion(name: &str, fallback: &str) -> String {
    let name = name.trim();
    if (3..=48).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return name.to_owned();
    }
    fallback.to_owned()
}

/// Start a single device-bound approval and return the public comparison code.
#[tauri::command]
#[specta::specta]
pub async fn start_hosted_sync(
    context: ProfileRequest,
    pending: tauri::State<'_, PendingSync>,
    ticket: String,
    chinese: bool,
) -> Result<String, String> {
    if !crate::personal_entry::hosted_personal_official() {
        return Err("hostedPersonalUnavailable".into());
    }
    context.get().map_err(|_| "profileChanged")?;
    let run = context.owner.register_operation(ticket.clone())?;
    let mut slot = pending.0.try_lock().map_err(|_| "busy")?;
    let mut secret = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *secret).map_err(|_| INVALID)?;
    let challenge = format!("{:x}", Sha256::digest(secret.as_slice()));
    let expires = Instant::now() + Duration::from_secs(900);
    if !matches!(exchange(&secret).await?, Delivery::Waiting) {
        return Err(INVALID.into());
    }
    run.check()?;
    let language = if chinese { "zh-Hans" } else { "en" };
    let url = format!("{START}?challenge={challenge}&lang={language}");
    tauri::async_runtime::spawn_blocking(move || {
        scoplen_client_platform::browser::open_https(&url)
    })
    .await
    .map_err(|_| "hostedPersonalBrowser")?
    .map_err(|_| "hostedPersonalBrowser")?;
    run.check()?;
    *slot = Some(Request { generation: context.generation(), ticket, secret, expires });
    Ok(challenge[..8].to_ascii_uppercase())
}

/// Fetch a browser decision once. Never retry uncertain grant delivery in the background.
#[tauri::command]
#[specta::specta]
pub async fn poll_hosted_sync(
    app: tauri::AppHandle,
    context: ProfileRequest,
    pending: tauri::State<'_, PendingSync>,
    ticket: String,
) -> Result<Option<HostedWorkspace>, String> {
    let mut slot = pending.0.try_lock().map_err(|_| "busy")?;
    let Some(request) =
        slot.as_ref().filter(|r| r.ticket == ticket && r.generation == context.generation())
    else {
        return Err(EXPIRED.into());
    };
    if request.expires <= Instant::now() {
        *slot = None;
        return Err(EXPIRED.into());
    }
    let run = context.owner.register_operation(ticket)?;
    let delivery = exchange(&request.secret).await;
    if matches!(delivery, Ok(Delivery::Waiting)) {
        return Ok(None);
    }
    *slot = None;
    run.check()?;
    let (origin, setup) = match delivery? {
        Delivery::SignIn(origin) => (origin, None),
        Delivery::Register(grant) => {
            let view = review_native_setup(&app, &context, &run, grant, None, false)?;
            (view.origin.clone(), Some(view))
        }
        Delivery::Waiting => return Ok(None),
    };
    if let Some(window) = crate::window_state::main_window(&app) {
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let device =
        std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    let username = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default();
    Ok(Some(HostedWorkspace {
        origin,
        setup,
        device_name: suggestion(&device, "My-computer"),
        suggested_name: suggestion(&username, "owner").to_ascii_lowercase(),
    }))
}

/// Drop only this opening's outstanding native verifier.
#[tauri::command]
#[specta::specta]
pub async fn cancel_hosted_sync(
    context: ProfileRequest,
    pending: tauri::State<'_, PendingSync>,
    ticket: String,
) -> Result<(), String> {
    context.owner.cancel_operation(Some(&ticket));
    pending.0.lock().await.take_if(|r| r.ticket == ticket && r.generation == context.generation());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_canonical_authenticated_discovery_can_lead_to_sign_in() {
        assert!(matches!(decode(br#"{"state":"pending"}"#), Ok(Delivery::Waiting)));
        assert!(matches!(
            decode(br#"{"state":"registered","deployment_origin":"https://sync.example.org"}"#),
            Ok(Delivery::SignIn(_))
        ));
        for origin in [
            "http://example.org",
            "https://user@example.org",
            "https://example.org/a",
            "https://example.org?secret",
            "https://example.org#other",
        ] {
            let body = serde_json::json!({"state":"registered","deployment_origin":origin});
            assert!(decode(body.to_string().as_bytes()).is_err());
        }
        assert!(decode(br#"{"state":"registered","deployment_origin":"https://sync.example.org","setup":{}}"#).is_err());
        assert!(decode(br#"{"state":"available","setup":{}}"#).is_err());
        assert!(decode(br#"{"state":"expired"}"#).is_err());
    }
}
