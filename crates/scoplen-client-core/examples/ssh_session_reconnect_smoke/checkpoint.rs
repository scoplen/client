// SPDX-License-Identifier: Apache-2.0

use std::cell::{Cell, RefCell};
use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use scoplen_client_core::connection::preparation::{PreparationEvent, PreparationResponse};
use scoplen_client_core::inventory::{Inventory, NewHost, RecentSessionOutcome, SignIn};
use scoplen_client_core::session_manager::{SessionEvent, SessionManager};
use scoplen_client_core::store::Store;
use scoplen_client_core::terminal_output::TerminalSnapshot;
use scoplen_crypto::{LocalDatabaseKey, random_key};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use zeroize::Zeroizing;

const SESSION: &str = "checkpoint-fixture";
const CHECKPOINT: &str = "SCOPLEN-SAVED-BEFORE-EXIT";
const UNSAVED: &str = "SCOPLEN-UNSAVED-BEFORE-EXIT";
const FRESH: &str = "SCOPLEN-EXPLICIT-RECONNECT";
const CHECKPOINT_EXIT: i32 = 43;

pub async fn restart(
    host: &str,
    port: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let scratch = tempfile::tempdir()?;
    let database = scratch.path().join("local.db");
    let key = random_key()?;
    let connections = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port_arg = listener.local_addr()?.port().to_string();
    let target = format!("{host}:{port}");
    let count = connections.clone();
    let relay = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let target = target.clone();
            tokio::spawn(async move {
                if let Ok(mut peer) = TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut peer).await;
                }
            });
        }
    });
    let mut child = Command::new(std::env::current_exe()?)
        .args(["checkpoint-child", &port_arg, password])
        .arg(&database)
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    child.stdin.take().expect("the fixture pipes its test key").write_all(key.as_bytes()).await?;
    let exit = tokio::time::timeout(Duration::from_secs(30), child.wait()).await??;
    assert_eq!(exit.code(), Some(CHECKPOINT_EXIT), "the checkpoint writer exited early");
    assert_eq!(connections.load(Ordering::SeqCst), 1, "the writer opened one real SSH shell");

    let store = Arc::new(Store::open(&database, &key)?);
    let inventory = Inventory::new(store.clone());
    let recent = inventory.recent_sessions()?;
    assert_eq!(recent.len(), 1);
    assert!(recent[0].has_saved_output);
    let original = recent[0].id.clone();
    let saved = inventory.saved_terminal_output(original.clone())?;
    assert_eq!(saved.snapshot.data, format!("{CHECKPOINT}\r\n"));
    assert_eq!((saved.snapshot.columns, saved.snapshot.rows), (80, 24));
    assert_eq!(inventory.recent_sessions()?.len(), 1, "reading Recent output creates no attempt");
    tokio::task::yield_now().await;
    assert_eq!(connections.load(Ordering::SeqCst), 1, "reading the checkpoint does not dial");

    let output = RefCell::new(Vec::new());
    Box::pin(shell(
        store,
        saved.target.target.profile_id(),
        b"printf '\\123COPLEN-EXPLICIT-RECONNECT\\n'; exit\n",
        |_, _, bytes| {
            output.borrow_mut().extend(bytes);
            Ok(())
        },
    ))
    .await?;
    let output = output.into_inner();
    assert!(observed_line(&output, FRESH).is_some());
    assert!(
        observed_line(&output, CHECKPOINT).is_none() && observed_line(&output, UNSAVED).is_none()
    );
    assert_eq!(connections.load(Ordering::SeqCst), 2, "explicit Reconnect opens one new shell");
    let recent = inventory.recent_sessions()?;
    assert_eq!(recent.len(), 2);
    assert!(
        recent.iter().any(
            |entry| entry.id != original && entry.outcome == Some(RecentSessionOutcome::Closed)
        )
    );
    assert_eq!(inventory.saved_terminal_output(original)?.snapshot, saved.snapshot);
    relay.abort();
    println!(
        "checkpoint-restart: real OpenSSH output survived process exit, offline read and explicit Reconnect"
    );
    Ok(())
}

pub async fn record(
    port: &str,
    password: &str,
    database: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut key = Zeroizing::new([0; 32]);
    std::io::stdin().read_exact(key.as_mut())?;
    let database_key = LocalDatabaseKey::new(*key);
    drop(key);
    let store = Arc::new(Store::open(Path::new(database), &database_key)?);
    let inventory = Inventory::new(store.clone());
    let host = inventory.add_host(NewHost {
        name: Some("disposable checkpoint fixture".into()),
        address: "127.0.0.1".into(),
        port: Some(port.parse()?),
        username: "smoke".into(),
        sign_in: SignIn::Password { password: std::fs::read_to_string(password)? },
    })?;
    let output = RefCell::new(Vec::new());
    let written = Cell::new(false);
    Box::pin(shell(
        store.clone(),
        &host.logins[0].id,
        b"printf '\\123COPLEN-SAVED-BEFORE-EXIT\\n'\n",
        |manager, transport, bytes| {
            let mut output = output.borrow_mut();
            output.extend(bytes);
            if !written.get()
                && let Some(line) = observed_line(&output, CHECKPOINT)
            {
                let snapshot = TerminalSnapshot {
                    version: 1,
                    columns: 80,
                    rows: 24,
                    data: std::str::from_utf8(line).expect("the fixture line is ASCII").to_owned(),
                };
                manager
                    .save_output(&store, SESSION, transport, 1, &snapshot)
                    .map_err(|error| error.to_string())?;
                written.set(true);
                manager.input(
                    SESSION,
                    transport,
                    b"printf '\\123COPLEN-UNSAVED-BEFORE-EXIT\\n'\n".to_vec(),
                )?;
            }
            if written.get() && observed_line(&output, UNSAVED).is_some() {
                // Exit before the normal session and Store shutdown paths can run.
                std::process::exit(CHECKPOINT_EXIT);
            }
            Ok(())
        },
    ))
    .await?;
    Err("the writer's session ended before the unsaved marker".into())
}

async fn shell(
    store: Arc<Store>,
    profile: &str,
    command: &[u8],
    on_output: impl Fn(&SessionManager, &str, Vec<u8>) -> Result<(), String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let manager = SessionManager::default();
    manager.reserve(SESSION, true)?;
    tokio::time::timeout(
        Duration::from_secs(20),
        Box::pin(manager.run(
            SESSION,
            profile,
            None,
            true,
            store,
            |event| {
                match event {
                    SessionEvent::Preparation { transport_id, event } => {
                        if let PreparationEvent::Trust { prompt_id, .. } = *event {
                            manager.respond(
                                SESSION,
                                &transport_id,
                                &prompt_id,
                                PreparationResponse::AcceptHostKey,
                            )?;
                        }
                    }
                    SessionEvent::Ready { transport_id, .. } => {
                        manager.input(SESSION, &transport_id, command.to_vec())?
                    }
                    SessionEvent::Closed { .. } => manager.close(SESSION)?,
                    SessionEvent::Retrying { .. } => {
                        return Err(
                            "the checkpoint fixture requires one transport per shell".into()
                        );
                    }
                    _ => {}
                }
                Ok(())
            },
            |id, output| on_output(&manager, &id.to_string(), output),
            |_, _| {},
        )),
    )
    .await??;
    Ok(())
}

fn observed_line<'a>(output: &'a [u8], marker: &str) -> Option<&'a [u8]> {
    let line = format!("{marker}\r\n");
    output.windows(line.len()).find(|window| *window == line.as_bytes())
}
