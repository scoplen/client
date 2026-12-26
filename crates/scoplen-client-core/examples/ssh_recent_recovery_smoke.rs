// SPDX-License-Identifier: Apache-2.0
//! Drive a real loopback SSH shell from separate Scoplen processes sharing an isolated profile.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use scoplen_client_core::connection::preparation::{PreparationEvent, PreparationResponse};
use scoplen_client_core::inventory::{Inventory, NewHost, RecentSessionOutcome, SignIn};
use scoplen_client_core::session_manager::{HistoryChange, SessionEvent, SessionManager};
use scoplen_client_core::store::Store;
use scoplen_client_core::terminal_output::TerminalSnapshot;
use scoplen_crypto::LocalDatabaseKey;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let scratch = args.next().ok_or("expected an isolated fixture directory")?;
    let mode = args.next().ok_or("expected fixture mode")?;
    let directory = Path::new(&scratch);
    let key = fs::read(directory.join("store-key"))?.try_into().map_err(|_| "invalid test key")?;
    let store = Arc::new(Store::open(&directory.join("local.db"), &LocalDatabaseKey::new(key))?);
    let inventory = Inventory::new(store.clone());
    match mode.as_str() {
        "setup" => {
            let host = inventory.add_host(NewHost {
                name: Some("Recent owner test".into()),
                address: "127.0.0.1".into(),
                port: Some(fs::read_to_string(directory.join("port"))?.trim().parse()?),
                username: "smoke".into(),
                sign_in: SignIn::Password {
                    password: fs::read_to_string(directory.join("password"))?,
                },
            })?;
            fs::write(directory.join("profile"), &host.logins[0].id)?;
        }
        "first" | "survivor" | "retry" => {
            let profile = if mode == "retry" {
                let interrupted = fs::read_to_string(directory.join("first.ready"))?;
                let target = inventory.reconnect_session(interrupted)?;
                target.target.profile_id().to_owned()
            } else {
                fs::read_to_string(directory.join("profile"))?
            };
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(shell(directory, &mode, &profile, store))?;
        }
        "live" | "recovered" | "forget" => {
            let first = fs::read_to_string(directory.join("first.ready"))?;
            let survivor = fs::read_to_string(directory.join("survivor.ready"))?;
            let recent = inventory.recent_sessions()?;
            let interrupted =
                recent.iter().find(|s| s.id == first).ok_or("missing first session")?;
            let surviving = recent.iter().find(|s| s.id == survivor).ok_or("missing survivor")?;
            assert_eq!(
                inventory.saved_terminal_output(first.clone())?.snapshot.data,
                "RECENT-first"
            );
            assert!(!surviving.ownership_unknown);
            if mode == "live" {
                assert!(interrupted.outcome.is_none() && !interrupted.ownership_unknown);
                assert!(inventory.forget_session(first).is_err());
            } else {
                assert_eq!(interrupted.outcome, Some(RecentSessionOutcome::Failed));
                if mode == "recovered" {
                    assert!(surviving.outcome.is_none());
                    assert!(inventory.forget_session(survivor).is_err());
                } else {
                    assert_eq!(surviving.outcome, Some(RecentSessionOutcome::Closed));
                    assert_eq!(
                        recent
                            .iter()
                            .filter(|s| s.outcome == Some(RecentSessionOutcome::Closed))
                            .count(),
                        2
                    );
                    inventory.forget_session(first.clone())?;
                    assert!(inventory.saved_terminal_output(first).is_err());
                    assert_eq!(
                        inventory.saved_terminal_output(survivor)?.snapshot.data,
                        "RECENT-survivor"
                    );
                }
            }
        }
        _ => return Err("unknown fixture mode".into()),
    }
    Ok(())
}

async fn shell(directory: &Path, name: &str, profile: &str, store: Arc<Store>) -> Result<()> {
    let manager = SessionManager::default();
    manager.reserve(name, true)?;
    let history = Arc::new(OnceLock::<String>::new());
    let notify = history.clone();
    let screen = Mutex::new(Vec::new());
    let marker = format!("RECENT-{name}");
    let finished = format!("RETURNED-{name}");
    let on_event = |event| {
        match event {
            SessionEvent::Preparation { transport_id, event } => {
                if let PreparationEvent::Trust { prompt_id, .. } = *event {
                    manager.respond(
                        name,
                        &transport_id,
                        &prompt_id,
                        PreparationResponse::AcceptHostKey,
                    )?;
                }
            }
            SessionEvent::Ready { transport_id, history_id } => {
                if history.get() != Some(&history_id) || history_id == transport_id {
                    return Err("shell readiness does not match the Recent entry".into());
                }
                // Octal escapes keep the shell's command echo distinct from the actual output marker.
                let line = format!(
                    "printf '\\122ECENT-{name}\\n'; while [ ! -f /tmp/recent-release ]; do sleep 0.1; done; printf '\\122ETURNED-{name}\\n'; exit\n"
                );
                manager.input(name, &transport_id, line.into_bytes())?;
            }
            SessionEvent::Closed { .. } => manager.close(name)?,
            SessionEvent::Failed { error, .. } => return Err(error),
            _ => {}
        }
        Ok(())
    };
    let ready_file = directory.join(format!("{name}.ready"));
    let on_output = |transport: uuid::Uuid, bytes: Vec<u8>| {
        let mut screen = screen.lock().unwrap();
        screen.extend(bytes);
        if screen.len() > 128 * 1024 {
            return Err("unexpected fixture output".to_owned());
        }
        if screen.windows(marker.len()).any(|w| w == marker.as_bytes()) && !ready_file.exists() {
            let snapshot =
                TerminalSnapshot { version: 1, columns: 80, rows: 24, data: marker.clone() };
            manager
                .save_output(&store, name, &transport.to_string(), 1, &snapshot)
                .map_err(|_| "checkpoint rejected")?;
            let id = history.get().ok_or("attempt did not open history")?;
            fs::write(&ready_file, id).map_err(|_| "cannot signal fixture")?;
        }
        Ok(())
    };
    let on_change = move |id: &str, change| {
        if change == HistoryChange::Opened {
            let _ = notify.set(id.to_owned());
        }
    };
    let session =
        manager.run(name, profile, None, true, store.clone(), on_event, on_output, on_change);
    tokio::time::timeout(Duration::from_secs(120), session).await??;
    if !screen.into_inner().unwrap().windows(finished.len()).any(|w| w == finished.as_bytes()) {
        return Err("shell ended without its final marker".into());
    }
    Ok(())
}
