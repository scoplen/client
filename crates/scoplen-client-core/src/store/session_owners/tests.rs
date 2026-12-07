// SPDX-License-Identifier: Apache-2.0
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use scoplen_crypto::LocalDatabaseKey;
use uuid::Uuid;

use crate::inventory::{
    Inventory, NewHost, RecentSessionKind, RecentSessionOutcome, SessionError, SignIn,
};
use crate::store::{
    Store,
    device::{SessionKind, SessionOutcome},
};
use crate::terminal_output::TerminalSnapshot;

fn database(dir: &tempfile::TempDir) -> PathBuf {
    let path = dir.path().join("local.db");
    let mut bytes = [0; 32];
    scoplen_crypto::random_bytes(&mut bytes).unwrap();
    let mut key = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    key.write_all(&bytes).unwrap();
    key.persist(path.with_extension("test-key")).unwrap();
    path
}

fn key(path: &Path) -> LocalDatabaseKey {
    LocalDatabaseKey::from_slice(&std::fs::read(path.with_extension("test-key")).unwrap()).unwrap()
}

fn open(path: &Path) -> Arc<Store> {
    Arc::new(Store::open(path, &key(path)).unwrap())
}

fn add_profile(inventory: &Inventory) -> String {
    inventory
        .add_host(NewHost {
            name: Some("Local fixture".into()),
            address: "127.0.0.1".into(),
            port: None,
            username: "tester".into(),
            sign_in: SignIn::Agent,
        })
        .unwrap()
        .logins[0]
        .id
        .clone()
}

#[test]
fn killed_owner_recovers_while_another_owner_stays_live() {
    const DATABASE: &str = "SCOPLEN_RECENT_CHILD_DATABASE";
    const PROFILE: &str = "SCOPLEN_RECENT_CHILD_PROFILE";
    if let Some(path) = std::env::var_os(DATABASE) {
        let store = open(Path::new(&path));
        let inventory = Inventory::new(store.clone());
        let child_row = inventory
            .open_session(std::env::var(PROFILE).unwrap(), RecentSessionKind::Terminal)
            .unwrap();
        store
            .save_scrollback(
                Uuid::parse_str(&child_row.id).unwrap(),
                &TerminalSnapshot {
                    version: 1,
                    columns: 80,
                    rows: 24,
                    data: "child checkpoint".into(),
                },
            )
            .unwrap();
        println!("ready:{}", child_row.id);
        std::io::stdout().flush().unwrap();
        // Parent failure closes this pipe. The successful path kills us without unwinding.
        let _ = std::io::stdin().read_exact(&mut [0u8]);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = database(&dir);
    let store = open(&path);
    let inventory = Inventory::new(store.clone());
    let profile = add_profile(&inventory);
    let survivor = inventory.open_session(profile.clone(), RecentSessionKind::Terminal).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::session_owners::tests::killed_owner_recovers_while_another_owner_stays_live",
            "--nocapture",
        ])
        .env(DATABASE, &path)
        .env(PROFILE, &profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some((_, id)) = line.split_once("ready:") {
                let _ = send.send(id.to_owned());
                break;
            }
        }
    });
    let child_row = receive.recv_timeout(Duration::from_secs(20)).unwrap();
    let reopened = Inventory::new(open(&path));
    let still_open = reopened.recent_sessions().unwrap();
    assert_eq!(still_open.len(), 2);
    assert!(still_open.iter().all(|s| !s.ownership_unknown && s.outcome.is_none()));
    assert!(reopened.close_session(child_row.clone(), RecentSessionOutcome::Closed).is_err());
    assert_eq!(reopened.forget_session(child_row.clone()), Err(SessionError::ActiveSession));
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let recovered = inventory.recent_sessions().unwrap();
    let failed = recovered.iter().find(|s| s.id == child_row).unwrap();
    assert_eq!(failed.outcome, Some(RecentSessionOutcome::Failed));
    assert!(
        failed.ended_at.as_ref().unwrap().parse::<u64>().unwrap()
            >= failed.started_at.parse::<u64>().unwrap()
    );
    assert_eq!(reopened.recent_sessions().unwrap(), recovered);
    assert_eq!(
        inventory.saved_terminal_output(child_row.clone()).unwrap().snapshot.data,
        "child checkpoint"
    );
    assert!(reopened.reconnect_session(child_row.clone()).is_ok());
    assert_eq!(reopened.reconnect_session(survivor.id.clone()), Err(SessionError::ActiveSession));
    let retry = inventory.open_session(profile, RecentSessionKind::Terminal).unwrap();
    inventory.close_session(retry.id, RecentSessionOutcome::Closed).unwrap();
    reopened.forget_session(child_row.clone()).unwrap();
    assert!(inventory.saved_terminal_output(child_row).is_err());
    assert_eq!(reopened.recent_sessions().unwrap().len(), 2);
    inventory.close_session(survivor.id, RecentSessionOutcome::Closed).unwrap();
}

#[test]
fn legacy_missing_lock_and_read_only_export_preserve_unproven_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = database(&dir);
    let store = open(&path);
    let profile = Uuid::parse_str(&add_profile(&Inventory::new(store.clone()))).unwrap();
    let legacy = store.record_session_start(profile, SessionKind::Terminal).unwrap();
    // Reconstruct the only representation older schemas provided for an open attempt.
    store
        .conn()
        .execute(
            "UPDATE session_history SET owner_slot=NULL WHERE id=?1",
            [legacy.as_bytes().as_slice()],
        )
        .unwrap();
    let missing = store.record_session_start(profile, SessionKind::Terminal).unwrap();
    let snapshot =
        TerminalSnapshot { version: 1, columns: 80, rows: 24, data: "retained output".into() };
    for id in [missing, legacy] {
        store.save_scrollback(id, &snapshot).unwrap();
    }
    drop(store);
    let slot = dir.path().join("local.db.session-owners/0");
    let export = Store::open_export_profile(&path, &key(&path), None).unwrap();
    assert!(
        export
            .recent_sessions(10)
            .unwrap()
            .iter()
            .all(|s| s.outcome.is_none() && s.ownership_unknown)
    );
    std::fs::remove_file(&slot).unwrap();
    let reopened = open(&path);
    let inventory = Inventory::new(reopened.clone());
    for id in [legacy, missing] {
        assert_eq!(inventory.saved_terminal_output(id.to_string()).unwrap().snapshot, snapshot);
        assert_eq!(inventory.reconnect_session(id.to_string()), Err(SessionError::ActiveSession));
    }
    let new = reopened.record_session_start(Uuid::now_v7(), SessionKind::Terminal).unwrap();
    assert!(!slot.exists());
    // An existing unusable filesystem entry is also inconclusive.
    std::fs::create_dir(&slot).unwrap();
    let another = open(&path);
    let independent = another.record_session_start(profile, SessionKind::Terminal).unwrap();
    another.record_session_end(independent, SessionOutcome::Closed).unwrap();
    assert_eq!(inventory.saved_terminal_output(missing.to_string()).unwrap().snapshot, snapshot);
    assert!(
        inventory
            .recent_sessions()
            .unwrap()
            .iter()
            .find(|row| row.id == missing.to_string())
            .unwrap()
            .ownership_unknown
    );
    for id in [legacy, missing] {
        assert!(reopened.session(id).unwrap().unwrap().ownership_unknown);
        assert!(reopened.forget_session(id).is_err());
        assert!(reopened.record_session_end(id, SessionOutcome::Closed).is_err());
    }
    reopened.record_session_end(new, SessionOutcome::Closed).unwrap();
    assert!(!reopened.session(new).unwrap().unwrap().ownership_unknown);
}

#[test]
fn slot_reuse_recovers_previous_rows_before_publishing_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = database(&dir);
    let writer = open(&path);
    let observer = open(&path);
    let first = writer.record_session_start(Uuid::now_v7(), SessionKind::Terminal).unwrap();
    drop(writer);
    let next = observer.record_session_start(Uuid::now_v7(), SessionKind::Terminal).unwrap();
    assert_eq!(observer.session(first).unwrap().unwrap().outcome, Some(SessionOutcome::Failed));
    let live = observer.session(next).unwrap().unwrap();
    assert!(live.outcome.is_none() && !live.ownership_unknown);
    assert_eq!(std::fs::read_dir(dir.path().join("local.db.session-owners")).unwrap().count(), 1);
}
