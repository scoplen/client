// SPDX-License-Identifier: Apache-2.0

use super::{
    Failure, argument, data_directory, default_profile, identifier, passphrase, profile_label,
};
use scoplen_client_core::{
    connection::cli::{self, Target},
    inventory::{HostSource, Inventory, RouteLabel},
    profiles::OpenSshExportProfile,
};
use std::{
    collections::VecDeque,
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
};

#[derive(Debug, Default)]
struct Options {
    list: bool,
    json: bool,
    profile: Option<uuid::Uuid>,
    catalog: Option<PathBuf>,
    password: Option<PathBuf>,
    port: Option<u16>,
    target: Option<String>,
    command: Option<String>,
}

fn parse(mut args: VecDeque<OsString>) -> Result<Options, Failure> {
    let mut options = Options::default();
    let picker = args.is_empty();
    match args.front().and_then(|value| value.to_str()) {
        Some("host") => {
            args.pop_front();
            if !args.pop_front().is_some_and(|value| value == "list") {
                return Err(Failure::usage("Use sssh host list or sssh connect host."));
            }
            options.list = true;
        }
        Some("connect") => {
            args.pop_front();
        }
        _ => {}
    }
    let mut profile_set = false;
    while let Some(value) = args.front().and_then(|s| s.to_str()) {
        if !value.starts_with('-') {
            break;
        }
        match args.pop_front().and_then(|arg| arg.into_string().ok()).as_deref() {
            Some("--") if !options.list => break,
            Some("--json") if options.list && !options.json => options.json = true,
            Some("-p") if !options.list && options.port.is_none() => {
                let port = argument(&mut args)?;
                options.port = Some(
                    cli::parse_port(port.to_str().unwrap_or_default()).map_err(Failure::usage)?,
                );
            }
            Some("--profile") if !profile_set => {
                let profile = argument(&mut args)?;
                if profile != "local" {
                    options.profile = Some(identifier(profile)?);
                }
                profile_set = true;
            }
            Some("--passphrase-file") if options.password.is_none() => {
                options.password = Some(argument(&mut args)?.into());
            }
            Some("--catalog-passphrase-file") if options.catalog.is_none() => {
                options.catalog = Some(argument(&mut args)?.into());
            }
            _ => return Err(Failure::usage("Unknown or repeated option. See sssh --help.")),
        }
    }
    if !profile_set {
        options.profile = default_profile()?;
    }
    if options.profile.is_none() && options.catalog.is_some() {
        return Err(Failure::usage("Local uses --passphrase-file."));
    }
    if options.list && !args.is_empty() {
        return Err(Failure::usage("sssh host list takes no target."));
    }
    if !options.list && !picker {
        options.target = Some(
            argument(&mut args)?.into_string().map_err(|_| Failure::usage("Invalid target."))?,
        );
        if !args.is_empty() {
            let words = args
                .into_iter()
                .map(OsString::into_string)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Failure::usage("The command must be valid Unicode."))?;
            let command = words.join(" ");
            if command.trim().is_empty() {
                return Err(Failure::usage("Empty command."));
            }
            options.command = Some(command);
        }
    }
    Ok(options)
}

fn print_login(out: &mut impl Write, row: Target<'_>) -> io::Result<()> {
    let host = row.host;
    let login = row.login;
    let address = if host.address.contains(':') {
        format!("[{}]", host.address.escape_debug())
    } else {
        host.address.escape_debug().to_string()
    };
    let route = match &login.route {
        RouteLabel::Direct => "Direct".to_owned(),
        RouteLabel::Jump { name } => format!("Jump via {}", name.escape_debug()),
        RouteLabel::Proxy { name } => format!("Proxy via {}", name.escape_debug()),
        RouteLabel::Command { name } => format!("Command {}", name.escape_debug()),
        RouteLabel::Bastion { name } => format!("Bastion {}", name.escape_debug()),
    };
    writeln!(
        out,
        "{}  {}  {}@{}:{}  {}",
        login.id,
        host.name.escape_debug(),
        login.username.escape_debug(),
        address,
        host.port,
        route
    )
}

pub(super) fn run(args: VecDeque<OsString>, terminal: bool) -> Result<u8, Failure> {
    let options = parse(args)?;
    if !options.list && options.command.is_none() && !terminal {
        return Err(Failure::usage(
            "An interactive shell requires a terminal. Supply a remote command instead.",
        ));
    }
    #[cfg(target_os = "macos")]
    let _prompts = if terminal {
        None
    } else {
        scoplen_client_platform::keystore::suppress_keychain_prompts()
            .map_err(|_| Failure::operation("Could not disable Keychain prompts."))?
    };
    let profile = {
        let catalog = passphrase(options.catalog.as_deref())?;
        let password = passphrase(options.password.as_deref())?;
        OpenSshExportProfile::open(
            &data_directory()?,
            options.profile,
            catalog.as_deref().map(String::as_str),
            password.as_deref().map(String::as_str),
        )
        .map_err(Failure::operation)?
    };
    let hosts =
        Inventory::new(profile.store()).hosts(HostSource::All, String::new()).map_err(|_| {
            Failure::operation("Could not read saved Hosts. Check this profile in Scoplen.")
        })?;
    if options.list {
        profile.recheck().map_err(Failure::operation)?;
        let mut out = io::stdout().lock();
        if options.json {
            let logins = cli::choices(&hosts)
                .map(|row| {
                    serde_json::json!({
                        "loginId": row.login.id, "hostId": row.host.id, "host": row.host.name,
                        "username": row.login.username, "address": row.host.address,
                        "port": row.host.port, "route": row.login.route,
                    })
                })
                .collect::<Vec<_>>();
            writeln!(
                out,
                "{}",
                serde_json::json!({
                    "version": 1, "profile": profile_label(options.profile), "logins": logins
                })
            )?;
            return Ok(0);
        }
        writeln!(out, "LOGIN ID  HOST  USER@ADDRESS:PORT  ROUTE")?;
        for row in cli::choices(&hosts) {
            print_login(&mut out, row)?;
        }
        return Ok(0);
    }
    let selected = if let Some(target) = options.target {
        cli::select(&hosts, &target, options.port).map_err(Failure::operation)?
    } else {
        let mut out = io::stderr().lock();
        let rows = cli::choices(&hosts).collect::<Vec<_>>();
        if rows.is_empty() {
            return Err(Failure::operation("Add a Host in Scoplen first."));
        }
        for (i, row) in rows.iter().enumerate() {
            write!(out, "{}. ", i + 1)?;
            print_login(&mut out, *row)?;
        }
        write!(out, "Login number (Enter to cancel): ")?;
        out.flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if answer.trim().is_empty() {
            return Ok(3);
        }
        answer
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| rows.get(i))
            .copied()
            .ok_or_else(|| Failure::usage("Choose a number from the list."))?
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime
        .block_on(cli::run(&profile, selected, options.command.as_deref()))
        .map_err(|message| Failure { code: 255, message: message.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(input: &[&str]) -> Result<Options, Failure> {
        parse(input.iter().map(OsString::from).collect())
    }

    #[test]
    fn command_boundary_and_reserved_names_are_explicit() {
        for input in [["connect", "config"], ["--", "config"]] {
            assert_eq!(args(&input).unwrap().target.as_deref(), Some("config"));
        }
        let ssh = args(&["-p", "2222", "qa@build", "ls", "-l", "--", "my file"]).unwrap();
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.command.as_deref(), Some("ls -l -- my file"));
        assert!(args(&["host", "list", "--profile", "local"]).unwrap().list);
        for input in [
            &["-p", "0", "h"][..],
            &["-p", "65536", "h"],
            &["--"],
            &["connect"],
            &["host", "list", "h"],
            &["-o", "h"],
            &["-p", "22", "-p", "23", "h"],
        ] {
            assert_eq!(args(input).unwrap_err().code, 2);
        }
    }
}
