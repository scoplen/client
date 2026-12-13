// SPDX-License-Identifier: Apache-2.0

//! One foreground SSH operation on an exact, saved Scoplen Login.
//! No desktop IPC, implicit trust, interactive program approvals or automatic retries.

use std::{
    io::{self, Read, Write},
    net::IpAddr,
    time::Duration,
};

use scoplen_client_platform::terminal::{RawTerminal, size};
use scoplen_ssh::{ChannelEvent, PtyRequest};
use uuid::Uuid;

use super::{
    SshSession,
    preparation::{
        PreparationControl, PreparationEvent, prepare_resolved_connection, resolve_preparation_plan,
    },
};
use crate::{
    inventory::{HostConnectionLogin, HostSummary},
    profiles::OpenSshExportProfile,
};

/// The display row and Login revision that the caller selected together.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// Saved Host, including its port.
    pub host: &'a HostSummary,
    /// Exact Login, including its route.
    pub login: &'a HostConnectionLogin,
}

/// Return all saved choices. Never reduce a multi-route Host to its default.
pub fn choices(hosts: &[HostSummary]) -> impl Iterator<Item = Target<'_>> {
    hosts
        .iter()
        .flat_map(|host| host.connection_logins.iter().map(move |login| Target { host, login }))
}

fn address_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
        || matches!((left.parse::<IpAddr>(), right.parse::<IpAddr>()), (Ok(a), Ok(b)) if a == b)
}

/// Resolve names, IP literals and Login IDs without fuzzy, prefix or recent-session matches.
pub fn select<'a>(
    hosts: &'a [HostSummary],
    target: &str,
    port: Option<u16>,
) -> Result<Target<'a>, &'static str> {
    let (user, raw) = match target.rsplit_once('@') {
        Some((user, raw)) if !user.is_empty() => (Some(user), raw),
        Some(_) => return Err("Missing SSH username."),
        None => (None, target),
    };
    let (name, suffix) = if let Some(rest) = raw.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']').ok_or("Use [IPv6] or [IPv6]:port.")?;
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| "Invalid IPv6 address.")?;
        (
            ip,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or("Invalid port.")?)
            },
        )
    } else if raw.matches(':').count() == 1 {
        let (name, port) = raw.split_once(':').expect("one separator");
        (name, Some(port))
    } else {
        (raw, None)
    };
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err("Choose a saved Host or Login ID.");
    }
    let port = match (port, suffix) {
        (Some(_), Some(_)) => return Err("Specify the port only once."),
        (_, Some(value)) => Some(parse_port(value)?),
        (port, None) => port,
    };
    let mut matches = choices(hosts).filter(|row| {
        (row.login.id == name
            || row.host.name.eq_ignore_ascii_case(name)
            || address_eq(&row.host.address, name))
            && port.is_none_or(|p| row.host.port == p)
            && user.is_none_or(|u| row.login.username == u)
    });
    let first = matches
        .next()
        .ok_or("No matching saved Login. Check sssh host list or add a Host in Scoplen.")?;
    if matches.next().is_some() {
        return Err(
            "More than one saved Login matches. Use sssh host list, then sssh connect <login-id>.",
        );
    }
    Ok(first)
}

/// Parse a literal nonzero SSH port.
pub fn parse_port(value: &str) -> Result<u16, &'static str> {
    value
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0 && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("Use a port from 1 to 65535.")
}

/// Execute exactly once and return a peer-supplied status. An absent status is never success.
pub async fn run(
    profile: &OpenSshExportProfile,
    target: Target<'_>,
    command: Option<&str>,
) -> Result<u8, &'static str> {
    let store = profile.store();
    profile.recheck().map_err(|_| "The selected profile changed. Select it again.")?;
    let id = Uuid::parse_str(&target.login.id).map_err(|_| "Invalid saved Login ID.")?;
    let plan = resolve_preparation_plan(&store, id)
        .map_err(|_| "Check this Login, credential and route in Scoplen.")?;
    if plan.target_context().revision.as_ref() != Some(&target.login.revision) {
        return Err("The saved Login or route changed. Select it again.");
    }
    let control = PreparationControl::default();
    let connection = prepare_resolved_connection(&store, plan, &control, |event| match event {
        PreparationEvent::Progress { .. } | PreparationEvent::Verified { .. } => Ok(()),
        PreparationEvent::Trust { .. } => {
            Err("Review the host key in Scoplen before connecting.".into())
        }
        _ => Err("This Login requires interactive approval in Scoplen.".into()),
    })
    .await
    .map_err(|error| match error {
        super::preparation::PreparationError::Local(_) => {
            "Review the host key, credentials and route in Scoplen before connecting."
        }
        _ => "SSH connection or authentication failed. Check the saved Login in Scoplen.",
    })?;
    let result = async {
        profile.recheck().map_err(|_| "The selected profile changed. Select it again.")?;
        let mut session =
            connection.open_session().await.map_err(|_| "Could not open the SSH session.")?;
        let status = stream(&mut session, command).await?;
        status
            .map(|code| code as u8)
            .ok_or("SSH ended without an exit status. Check the remote state before retrying.")
    }
    .await;
    let _ = connection.close().await;
    result
}

async fn start_shell(session: &mut SshSession, dimensions: (u32, u32)) -> Result<(), &'static str> {
    let request = PtyRequest {
        term: b"xterm-256color".to_vec(),
        columns: dimensions.0,
        rows: dimensions.1,
        pixel_width: 0,
        pixel_height: 0,
        modes: vec![0],
    };
    let unavailable = "The server did not accept the terminal or shell request.";
    session.request_pty(&request).await.map_err(|_| unavailable)?;
    if !matches!(session.next_event().await, Ok(Some(ChannelEvent::Success))) {
        return Err(unavailable);
    }
    session.request_shell().await.map_err(|_| unavailable)?;
    if !matches!(session.next_event().await, Ok(Some(ChannelEvent::Success))) {
        return Err(unavailable);
    }
    Ok(())
}

async fn stream(
    session: &mut SshSession,
    command: Option<&str>,
) -> Result<Option<u32>, &'static str> {
    let lost = "SSH disconnected. Check the remote state before reconnecting.";
    let mut dimensions = size().unwrap_or((80, 24));
    let _mode = if let Some(command) = command {
        if command.len() > super::MAX_SSH_INPUT {
            return Err("Command exceeds the SSH input limit.");
        }
        session.channel.exec(true, command.as_bytes()).await.map_err(|_| lost)?;
        if !matches!(session.next_event().await, Ok(Some(ChannelEvent::Success))) {
            return Err("Command start unconfirmed. Check the remote state before retrying.");
        }
        None
    } else {
        start_shell(session, dimensions).await?;
        Some(RawTerminal::enter().map_err(|_| "Cannot use this terminal for interactive SSH.")?)
    };
    // A blocking console read must never hold up process exit after a remote disconnect.
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    std::thread::Builder::new()
        .name("sssh-input".into())
        .spawn(move || {
            let mut bytes = [0; 4096];
            let mut stdin = io::stdin().lock();
            loop {
                match stdin.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.blocking_send(Ok(bytes[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = tx.blocking_send(Err("Cannot read standard input."));
                        break;
                    }
                }
            }
        })
        .map_err(|_| "Cannot read this terminal.")?;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut input_open = true;
    let mut status = None;
    let mut output = io::stdout().lock();
    loop {
        tokio::select! {
            // Drain each bounded channel packet immediately. The accumulated-output
            // limit on buffered exec results does not apply to a foreground stream.
            event = session.channel.next_event() => match event.map_err(|_| lost)? {
                Some(ChannelEvent::Data(bytes)) => {
                    output.write_all(&bytes).and_then(|_| output.flush()).map_err(|_| "Could not write standard output.")?;
                }
                Some(ChannelEvent::ExtendedData { data, .. }) => {
                    io::stderr().lock().write_all(&data).map_err(|_| "Could not write standard error.")?;
                }
                Some(ChannelEvent::ExitStatus(code)) => status = Some(code),
                Some(ChannelEvent::Close) | None => return Ok(status),
                Some(ChannelEvent::ExitSignal { .. } | ChannelEvent::Failure) => return Err(lost),
                _ => {}
            },
            bytes = rx.recv(), if input_open => match bytes {
                Some(bytes) => session.send_data(&bytes?).await.map_err(|_| lost)?,
                None => {
                    input_open = false;
                    session.send_eof().await.map_err(|_| lost)?;
                }
            },
            _ = tick.tick(), if command.is_none() => {
                if let Some(next) = size().filter(|s| *s != dimensions) {
                    session.resize(next.0, next.1).await.map_err(|_| lost)?;
                    dimensions = next;
                }
            },
        }
    }
}
