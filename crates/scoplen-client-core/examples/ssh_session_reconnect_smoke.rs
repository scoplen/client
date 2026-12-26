// SPDX-License-Identifier: Apache-2.0

//! Exercise the public Rust session manager against disposable, real OpenSSH.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scoplen_client_core::connection::preparation::{
    PreparationEvent, PreparationPhase, PreparationResponse,
};
use scoplen_client_core::inventory::{
    Inventory, NewHost, RecentSessionOutcome, RouteDefinition, RouteInput, SignIn,
};
use scoplen_client_core::repository::{
    AccessProfile, AccessProfileChange, Credential, CredentialChange, Edit, Repository, RouteChoice,
};
use scoplen_client_core::session_manager::{SessionEvent, SessionManager};
use scoplen_client_core::store::Store;
use scoplen_crypto::{LocalDatabaseKey, SecretVec};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

#[path = "ssh_session_reconnect_smoke/checkpoint.rs"]
mod checkpoint;

const MODES: [&str; 15] = [
    "reconnect",
    "reconnect-input",
    "reconnect-resize",
    "normal-exit",
    "input-failure",
    "stop-backoff",
    "stop-preparation",
    "exhaustion",
    "exhaustion-jump",
    "exhaustion-after-stable",
    "config-change",
    "auth-change",
    "initial-dial",
    "initial-auth",
    "initial-config",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().collect::<Vec<_>>();
    let watch_quiet = args.last().is_some_and(|arg| arg == "--watch-quiet");
    if watch_quiet {
        args.pop();
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    if let [_, mode, host, port, password] = args.as_slice()
        && mode == "checkpoint-restart"
    {
        return runtime.block_on(Box::pin(checkpoint::restart(host, port, password)));
    }
    if let [_, mode, port, password, database] = args.as_slice()
        && mode == "checkpoint-child"
    {
        return runtime.block_on(Box::pin(checkpoint::record(port, password, database)));
    }
    if args.len() < 5
        || !MODES.contains(&args[1].as_str())
        || args.len() != if args[1] == "exhaustion-jump" { 6 } else { 5 }
    {
        return Err(format!(
            "usage: ssh_session_reconnect_smoke <{}|checkpoint-restart> <host> <port> <password-file> [jump-private-host] [--watch-quiet]",
            MODES.join("|")
        )
        .into());
    }
    runtime.block_on(Box::pin(run(&args, watch_quiet)))
}

async fn run(args: &[String], watch_quiet: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mode = args[1].as_str();
    let exhaustion = mode.starts_with("exhaustion");
    let second_loss = mode == "exhaustion-after-stable";
    let initial = mode.starts_with("initial-");
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let target = format!("{}:{}", args[2], args[3]);
    let (cut, generation) = watch::channel(0u64);
    let (stop_listener, mut stopped) = watch::channel(false);
    let relay = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! { biased;
                _ = stopped.changed() => break,
                connection = listener.accept() => {
                    let (mut local, _) = connection?;
                    let target = target.clone();
                    let mut cut = generation.clone();
                    cut.borrow_and_update();
                    connections.spawn(async move {
                        let mut remote = TcpStream::connect(target).await?;
                        tokio::select! { biased;
                            _ = cut.changed() => {},
                            _ = tokio::io::copy_bidirectional(&mut local, &mut remote) => {},
                        }
                        Ok::<(), std::io::Error>(())
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => { result??; },
            }
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let scratch = tempfile::tempdir()?;
    let store =
        Arc::new(Store::open(&scratch.path().join("local.db"), &LocalDatabaseKey::new([7; 32]))?);
    let inventory = Inventory::new(store.clone());
    let password = fs::read_to_string(&args[4])?;
    let mut host = inventory.add_host(NewHost {
        name: Some("disposable reconnect fixture".into()),
        address: "127.0.0.1".into(),
        port: Some(port),
        username: "smoke".into(),
        sign_in: SignIn::Password {
            password: if mode == "initial-auth" {
                "wrong-disposable-password".into()
            } else {
                password.clone()
            },
        },
    })?;
    if mode == "exhaustion-jump" {
        let route = inventory.create_route(RouteInput {
            name: "disposable Jump route".into(),
            definition: RouteDefinition::Jump { hops: vec![host.logins[0].id.clone()] },
        })?;
        host = inventory.add_host(NewHost {
            name: Some("disposable private target".into()),
            address: args[5].clone(),
            port: Some(2222),
            username: "smoke".into(),
            sign_in: SignIn::Password { password },
        })?;
        Repository::<AccessProfile>::new(&store).update(
            Uuid::parse_str(&host.logins[0].id)?,
            AccessProfileChange {
                route: Some(RouteChoice::Route(Uuid::parse_str(&route.id)?)),
                ..Default::default()
            },
        )?;
    }
    if mode == "initial-config" {
        Repository::<AccessProfile>::new(&store).update(
            Uuid::parse_str(&host.logins[0].id)?,
            AccessProfileChange { username: Some("x".repeat(4097)), ..Default::default() },
        )?;
    }
    let relay = if mode == "initial-dial" {
        stop_listener.send_replace(true);
        relay.await?.map_err(|error| error.to_string())?;
        None
    } else {
        Some(relay)
    };
    let profile = &host.logins[0].id;
    let manager = SessionManager::default();
    manager.reserve("fixture-terminal", true)?;
    let starts = Mutex::new(Vec::<String>::new());
    let ready = AtomicUsize::new(0);
    let retries = Mutex::new(Vec::<(u8, u8)>::new());
    let retry_at = Mutex::new(None::<Instant>);
    let observed_delays = Mutex::new(Vec::<u128>::new());
    let dial_positions = Mutex::new(Vec::new());
    let outputs = Mutex::new(BTreeMap::<Uuid, Vec<u8>>::new());
    let cut_once = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let closed = AtomicBool::new(false);
    let (quiet, mut waiting) = watch::channel(false);
    let (stable, mut stability_wait) = watch::channel(None::<Instant>);
    let stability_fault = second_loss.then(|| {
        let cut = cut.clone();
        let stop_listener = stop_listener.clone();
        tokio::spawn(async move {
            let ready_at = *stability_wait
                .wait_for(Option::is_some)
                .await
                .expect("second ready transport closed before the stability watch");
            let ready_at = ready_at.expect("window requires a ready transport");
            tokio::time::sleep_until(ready_at + Duration::from_millis(30_050)).await;
            println!(
                "exhaustion-after-stable: replacement transport remained ready for {} ms",
                ready_at.elapsed().as_millis()
            );
            cut.send_replace(2);
            stop_listener.send_replace(true);
        })
    });
    let close_or_observe = || {
        if watch_quiet && !(mode == "stop-backoff" && ready.load(Ordering::SeqCst) > 1) {
            quiet.send_replace(true);
            Ok(())
        } else {
            manager.close("fixture-terminal")
        }
    };
    let mut session = Box::pin(manager.run(
        "fixture-terminal",
        profile,
        None,
        true,
        store.clone(),
        |event| {
            match event {
                SessionEvent::Starting { transport_id, automatic } => {
                    let mut starts = starts.lock().unwrap();
                    assert!(!starts.contains(&transport_id));
                    starts.push(transport_id);
                    assert_eq!(
                        automatic,
                        starts.len() > 1 && !matches!(mode, "input-failure" | "stop-backoff")
                    );
                    if mode == "stop-preparation" && automatic {
                        manager.stop("fixture-terminal")?;
                    }
                }
                SessionEvent::Preparation { transport_id, event } => match *event {
                    PreparationEvent::Trust { prompt_id, .. } => manager.respond(
                        "fixture-terminal",
                        &transport_id,
                        &prompt_id,
                        PreparationResponse::AcceptHostKey,
                    )?,
                    PreparationEvent::CommandExecution { .. }
                    | PreparationEvent::Passphrase { .. }
                    | PreparationEvent::KeyboardInteractive { .. } => {
                        panic!("password fixture must not request a key passphrase")
                    }
                    PreparationEvent::Progress { context, phase: PreparationPhase::Connecting }
                        if exhaustion =>
                    {
                        assert_eq!(context.total, if mode == "exhaustion-jump" { 2 } else { 1 });
                        if context.position == 1 {
                            assert_eq!(context.address, "127.0.0.1");
                            assert_eq!(context.port, port);
                            if let Some(at) = retry_at.lock().unwrap().take() {
                                observed_delays.lock().unwrap().push(at.elapsed().as_millis());
                            }
                        } else {
                            assert_eq!(context.address, args[5]);
                            assert_eq!(context.port, 2222);
                        }
                        dial_positions.lock().unwrap().push(context.position);
                    }
                    PreparationEvent::Progress { .. } | PreparationEvent::Verified { .. } => {}
                },
                SessionEvent::Ready { transport_id, .. } => {
                    let count = ready.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 2 {
                        assert!(
                            manager
                                .input(
                                    "fixture-terminal",
                                    &starts.lock().unwrap()[0],
                                    b"must-not-replay\n".to_vec()
                                )
                                .is_err()
                        );
                        if second_loss {
                            stable.send_replace(Some(Instant::now()));
                        }
                    }
                    let command = if count == 1 {
                        "printf '\\123COPLEN-FIRST\\n'\n"
                    } else {
                        "printf '\\123COPLEN-SECOND\\n'\n"
                    };
                    manager.input(
                        "fixture-terminal",
                        &transport_id,
                        command.as_bytes().to_vec(),
                    )?;
                }
                SessionEvent::Retrying { attempt, delay_seconds, .. } => {
                    retries.lock().unwrap().push((attempt, delay_seconds));
                    *retry_at.lock().unwrap() = Some(Instant::now());
                    match mode {
                        "normal-exit" => panic!("normal shell exit must never retry"),
                        "stop-backoff" => manager.stop("fixture-terminal")?,
                        "config-change" => {
                            Repository::<AccessProfile>::new(&store)
                                .update(
                                    Uuid::parse_str(profile).unwrap(),
                                    AccessProfileChange {
                                        username: Some("x".repeat(4097)),
                                        ..Default::default()
                                    },
                                )
                                .map_err(|error| error.to_string())?;
                        }
                        "auth-change" => {
                            let credential = Repository::<AccessProfile>::new(&store)
                                .get(Uuid::parse_str(profile).unwrap())
                                .map_err(|error| error.to_string())?
                                .unwrap()
                                .credential
                                .unwrap();
                            Repository::<Credential>::new(&store)
                                .update(
                                    credential,
                                    CredentialChange {
                                        secret: Edit::Set(SecretVec::new(
                                            b"wrong-disposable-password".to_vec(),
                                        )),
                                        ..Default::default()
                                    },
                                )
                                .map_err(|error| error.to_string())?;
                        }
                        _ => {}
                    }
                }
                SessionEvent::Closed { exited_transport_id } => {
                    if mode == "normal-exit" {
                        assert_eq!(exited_transport_id.as_ref(), starts.lock().unwrap().last());
                    }
                    closed.store(true, Ordering::SeqCst);
                    close_or_observe()?;
                }
                SessionEvent::Failed { exhausted, error, .. } => {
                    if mode == "input-failure" {
                        assert!(!exhausted && !failed.swap(true, Ordering::SeqCst));
                        let recent = Inventory::new(store.clone()).recent_sessions().unwrap();
                        assert_eq!(recent.len(), 1);
                        assert_eq!(recent[0].outcome, Some(RecentSessionOutcome::Failed));
                        return if watch_quiet {
                            close_or_observe()
                        } else {
                            manager.retry("fixture-terminal")
                        };
                    }
                    assert!(
                        exhaustion || initial || matches!(mode, "config-change" | "auth-change"),
                        "unexpected manager failure in {mode}: {error}"
                    );
                    assert_eq!(exhausted, exhaustion, "{mode}: {error}");
                    failed.store(true, Ordering::SeqCst);
                    close_or_observe()?;
                }
                SessionEvent::Forwards { .. } => {}
            }
            Ok(())
        },
        |transport, bytes| {
            let replacement =
                starts.lock().unwrap().first().is_some_and(|id| *id != transport.to_string());
            let mut output = outputs.lock().unwrap();
            let output = output.entry(transport).or_default();
            output.extend(bytes);
            assert!(output.len() <= 1_048_576);
            if replacement {
                assert!(
                    !output
                        .windows(b"SCOPLEN-OLD-INPUT".len())
                        .any(|part| part == b"SCOPLEN-OLD-INPUT"),
                    "old input must not be replayed into the replacement shell"
                );
                if second_loss {
                    assert!(
                        !output
                            .windows(b"SCOPLEN-FIRST".len())
                            .any(|part| part == b"SCOPLEN-FIRST"),
                        "the old command must not be replayed into the replacement shell"
                    );
                }
            }
            if output.windows(b"SCOPLEN-FIRST".len()).any(|bytes| bytes == b"SCOPLEN-FIRST")
                && !cut_once.swap(true, Ordering::SeqCst)
            {
                if mode == "normal-exit" {
                    manager.input(
                        "fixture-terminal",
                        &transport.to_string(),
                        b"exit\n".to_vec(),
                    )?;
                } else if mode == "input-failure" {
                    manager.fail("fixture-terminal")?;
                } else {
                    cut.send_replace(1);
                    if second_loss || mode == "reconnect-input" {
                        let mut old_input = b"# SCOPLEN-OLD-INPUT ".to_vec();
                        old_input.resize(65_536, b'x');
                        for _ in 0..64 {
                            manager.input(
                                "fixture-terminal",
                                &transport.to_string(),
                                old_input.clone(),
                            )?;
                        }
                    } else if mode == "reconnect-resize" {
                        for columns in 80..143 {
                            manager.resize(
                                "fixture-terminal",
                                &transport.to_string(),
                                columns,
                                24,
                            )?;
                        }
                        manager.input(
                            "fixture-terminal",
                            &transport.to_string(),
                            b"printf '\\123COPLEN-OLD-INPUT\\n'\n".to_vec(),
                        )?;
                    }
                    if exhaustion && !second_loss {
                        stop_listener.send_replace(true);
                    }
                }
            }
            if !second_loss
                && output.windows(b"SCOPLEN-SECOND".len()).any(|bytes| bytes == b"SCOPLEN-SECOND")
            {
                manager.input("fixture-terminal", &transport.to_string(), b"exit\n".to_vec())?;
            }
            Ok(())
        },
        |_, _| {},
    ));
    let timeout = if watch_quiet {
        150
    } else if second_loss {
        90
    } else {
        55
    };
    let result = tokio::time::timeout(Duration::from_secs(timeout), async {
        tokio::select! {
            result = &mut session => result,
            result = async {
                waiting.wait_for(|requested| *requested).await.map_err(|error| error.to_string())?;
                tokio::time::sleep(Duration::from_secs(60)).await;
                if mode == "stop-backoff" {
                    assert_eq!(starts.lock().unwrap().len(), 1);
                    manager.retry("fixture-terminal")
                } else {
                    manager.close("fixture-terminal")
                }
            }, if watch_quiet => {
                result?;
                session.await
            }
        }
    })
    .await;
    if let Some(stability_fault) = stability_fault {
        stability_fault.abort();
    }
    stop_listener.send_replace(true);
    if let Some(relay) = relay {
        relay.await?.map_err(|error| error.to_string())?;
    }
    result??;

    let starts = starts.lock().unwrap();
    let retries = retries.lock().unwrap();
    match mode {
        "input-failure" => {
            assert_eq!(ready.load(Ordering::SeqCst), if watch_quiet { 1 } else { 2 });
            assert!(retries.is_empty());
            let recent = Inventory::new(store.clone()).recent_sessions().unwrap();
            assert_eq!(recent.len(), if watch_quiet { 1 } else { 2 });
            assert_eq!(recent.last().unwrap().outcome, Some(RecentSessionOutcome::Failed));
        }
        "normal-exit" => {
            assert_eq!(ready.load(Ordering::SeqCst), 1);
            assert!(retries.is_empty());
        }
        "stop-backoff" => {
            let expected = if watch_quiet { 2 } else { 1 };
            assert_eq!(starts.len(), expected);
            assert_eq!(ready.load(Ordering::SeqCst), expected);
            assert_eq!(*retries, [(1, 1)]);
        }
        "stop-preparation" => {
            assert_eq!(starts.len(), 2);
            assert_eq!(ready.load(Ordering::SeqCst), 1);
        }
        "exhaustion" | "exhaustion-jump" | "exhaustion-after-stable" => {
            let retry_budget = [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16)];
            let final_budget = if second_loss {
                assert_eq!(retries.first(), Some(&(1, 1)));
                &retries[1..]
            } else {
                retries.as_slice()
            };
            assert_eq!(final_budget, retry_budget);
            assert_eq!(starts.len(), 6 + usize::from(second_loss));
            assert_eq!(ready.load(Ordering::SeqCst), 1 + usize::from(second_loss));
            if second_loss {
                let outputs = outputs.lock().unwrap();
                let replacement = &outputs[&Uuid::parse_str(&starts[1])?];
                assert!(
                    replacement
                        .windows(b"SCOPLEN-SECOND".len())
                        .any(|part| part == b"SCOPLEN-SECOND")
                );
            }
            let positions = dial_positions.lock().unwrap();
            let expected: &[u32] = match mode {
                "exhaustion-jump" => &[1, 2, 1, 1, 1, 1, 1],
                "exhaustion-after-stable" => &[1; 7],
                _ => &[1; 6],
            };
            assert_eq!(positions.as_slice(), expected);
            let measured = observed_delays.lock().unwrap();
            assert_eq!(measured.len(), retries.len());
            for (&actual, (_, seconds)) in measured.iter().zip(retries.iter()) {
                let requested = u128::from(*seconds) * 1_000;
                assert!((requested..requested + 1000).contains(&actual));
            }
            println!("{mode}: elapsed retry delays in ms: {measured:?}");
            println!("{mode}: attempted route positions: {positions:?}");
        }
        "initial-dial" | "initial-auth" | "initial-config" => {
            assert_eq!(starts.len(), 1);
            assert_eq!(ready.load(Ordering::SeqCst), 0);
            assert!(retries.is_empty());
        }
        "config-change" | "auth-change" => {
            assert_eq!(starts.len(), 2);
            assert_eq!(ready.load(Ordering::SeqCst), 1);
            assert_eq!(retries.len(), 1);
        }
        "reconnect" | "reconnect-input" | "reconnect-resize" => {
            assert_eq!(ready.load(Ordering::SeqCst), 2);
            assert_eq!(*retries, [(1, 1)]);
        }
        _ => unreachable!(),
    }
    assert_eq!(
        failed.load(Ordering::SeqCst),
        exhaustion || initial || matches!(mode, "config-change" | "auth-change" | "input-failure")
    );
    assert_eq!(
        closed.load(Ordering::SeqCst),
        (mode == "input-failure" && !watch_quiet) || !failed.load(Ordering::SeqCst)
    );
    let recent = store.recent_sessions(20)?;
    assert_eq!(recent.len(), starts.len());
    assert!(recent.iter().all(|entry| entry.ended_at.is_some()));
    if watch_quiet {
        println!(
            "{mode}: 60 seconds with no additional automatic attempt after the terminal settled"
        );
        if mode == "stop-backoff" {
            println!("{mode}: manual retry opened a new shell in the retained terminal");
        }
    }
    println!("{mode}: real OpenSSH session policy passed");
    Ok(())
}
