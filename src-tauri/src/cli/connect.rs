// SPDX-License-Identifier: Apache-2.0

use super::{
    Failure, argument, data_directory, default_profile, identifier, passphrase, profile_label,
};
use scoplen_client_core::{
    connection::cli::{self, Target},
    inventory::{HostSource, Inventory, RouteLabel},
    profiles::{AccountProfile, OpenSshExportProfile, OpenSshExportProfileError},
};
use std::{
    collections::VecDeque,
    ffi::OsString,
    io::{self, BufRead, Write},
    path::PathBuf,
};

#[derive(Debug, Default)]
struct Options {
    list: bool,
    json: bool,
    choose_workspace: bool,
    profile: Option<uuid::Uuid>,
    catalog: Option<PathBuf>,
    password: Option<PathBuf>,
    port: Option<u16>,
    target: Option<String>,
    command: Option<String>,
}

fn parse(mut args: VecDeque<OsString>, default: Option<OsString>) -> Result<Options, Failure> {
    let mut options = Options::default();
    let mut requires_target = false;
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
            requires_target = true;
        }
        _ => {}
    }
    let mut profile_set = false;
    while let Some(value) = args.front().and_then(|s| s.to_str()) {
        if !value.starts_with('-') {
            break;
        }
        match args.pop_front().and_then(|arg| arg.into_string().ok()).as_deref() {
            Some("--") if !options.list => {
                requires_target = true;
                break;
            }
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
        options.choose_workspace = !options.list && args.is_empty() && default.is_none();
        options.profile = default_profile(default)?;
    }
    if options.profile.is_none() && options.catalog.is_some() {
        return Err(Failure::usage("Local uses --passphrase-file."));
    }
    if options.list && !args.is_empty() {
        return Err(Failure::usage("sssh host list takes no target."));
    }
    if !options.list && (requires_target || options.port.is_some() || !args.is_empty()) {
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

fn pick_index(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    count: usize,
) -> Result<Option<usize>, Failure> {
    write!(out, "{label} number (Enter to cancel): ")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    if answer.trim().is_empty() {
        return Ok(None);
    }
    let index = answer
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .filter(|i| *i < count)
        .ok_or_else(|| Failure::usage("Choose a number from the list."))?;
    Ok(Some(index))
}

fn workspace_index(
    profiles: &[AccountProfile],
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Option<usize>, Failure> {
    if profiles.is_empty() {
        return Ok(Some(0));
    }
    writeln!(out, "1. Local")?;
    for (i, profile) in profiles.iter().enumerate() {
        writeln!(
            out,
            "{}. Personal  {}  {}",
            i + 2,
            profile.origin.escape_debug(),
            profile.account_id
        )?;
    }
    pick_index(input, out, "Workspace", profiles.len() + 1)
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
    let mut options = parse(args, std::env::var_os("SPL_CLI_PROFILE"))?;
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
    let mut profile = {
        let catalog = passphrase(options.catalog.as_deref())?;
        let password = passphrase(options.password.as_deref())?;
        OpenSshExportProfile::open(
            &data_directory()?,
            options.profile,
            catalog.as_deref().map(String::as_str),
            password.as_deref().map(String::as_str),
        )
        .map_err(|error| match error {
            OpenSshExportProfileError::Locked if options.choose_workspace => Failure::operation(
                "Local is locked. Run sssh --passphrase-file <path> to choose a workspace.",
            ),
            _ => Failure::operation(error),
        })?
    };
    if options.choose_workspace {
        let ready = profile.ready_profiles().map_err(Failure::operation)?;
        let Some(index) =
            workspace_index(&ready, &mut io::stdin().lock(), &mut io::stderr().lock())?
        else {
            return Ok(3);
        };
        if let Some(i) = index.checked_sub(1) {
            let selected = &ready[i];
            options.profile = Some(selected.id);
            profile = profile.select_personal(selected).map_err(|error| match error {
                OpenSshExportProfileError::Locked => {
                    let catalog = if options.password.is_some() {
                        " --catalog-passphrase-file <catalog-path>"
                    } else {
                        ""
                    };
                    Failure::operation(format!(
                        "Personal is locked. Run sssh --profile {}{catalog} --passphrase-file <path>.",
                        selected.id
                    ))
                }
                _ => Failure::operation(error),
            })?;
        }
    }
    let hosts =
        Inventory::new(profile.store()).hosts(HostSource::All, String::new()).map_err(|_| {
            Failure::operation("Could not read saved Hosts. Check this profile in Scoplen.")
        })?;
    if options.target.is_none() {
        profile.recheck().map_err(Failure::operation)?;
    }
    if options.list {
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
            let workspace = if options.profile.is_some() { "Personal" } else { "Local" };
            return Err(Failure::operation(format!(
                "No saved Logins in {workspace}. Add one in Scoplen or run sssh profile list."
            )));
        }
        for (i, row) in rows.iter().enumerate() {
            write!(out, "{}. ", i + 1)?;
            print_login(&mut out, *row)?;
        }
        let Some(index) = pick_index(&mut io::stdin().lock(), &mut out, "Login", rows.len())?
        else {
            return Ok(3);
        };
        rows[index]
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
        parse(input.iter().map(OsString::from).collect(), None)
    }

    #[test]
    fn only_an_unscoped_interactive_picker_offers_workspaces() {
        assert!(args(&[]).unwrap().choose_workspace);
        assert!(args(&["--passphrase-file", "local-key"]).unwrap().choose_workspace);
        for input in [
            &["host", "list", "--json"][..],
            &["build"],
            &["connect", "build", "uptime"],
            &["--profile", "local"],
        ] {
            let options = args(input).unwrap();
            assert!(!options.choose_workspace);
            assert_eq!(options.profile, None);
        }
        let id = uuid::Uuid::now_v7();
        let personal = args(&[
            "--profile",
            &id.to_string(),
            "--passphrase-file",
            "account-key",
            "--catalog-passphrase-file",
            "catalog-key",
        ])
        .unwrap();
        assert_eq!(personal.profile, Some(id));
        assert!(!personal.choose_workspace);
        assert!(personal.target.is_none());
        for (value, expected) in [("local".to_owned(), None), (id.to_string(), Some(id))] {
            let options = parse(VecDeque::new(), Some(value.into())).unwrap();
            assert!(!options.choose_workspace);
            assert_eq!(options.profile, expected);
        }
        assert_eq!(parse(VecDeque::new(), Some("invalid".into())).unwrap_err().code, 2);
    }

    #[test]
    fn workspace_choices_require_explicit_input_and_hide_private_identifiers() {
        let account = AccountProfile {
            id: uuid::Uuid::now_v7(),
            origin: "https://example.test\n\u{1b}[31m".into(),
            account_id: uuid::Uuid::now_v7(),
            personal_vault_id: uuid::Uuid::now_v7(),
            device_id: uuid::Uuid::now_v7(),
            operation_id: uuid::Uuid::now_v7(),
            ready: true,
        };
        let mut out = Vec::new();
        let mut input = io::Cursor::new("2\r\n");
        assert_eq!(workspace_index(&[], &mut input, &mut out).unwrap(), Some(0));
        assert!(out.is_empty());
        let ready = [account];
        assert_eq!(workspace_index(&ready, &mut input, &mut out).unwrap(), Some(1));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("1. Local\n2. Personal  https://example.test\\n\\u{1b}[31m"));
        assert!(text.contains(&ready[0].account_id.to_string()));
        assert!(!text.contains('\u{1b}'));
        for id in [ready[0].personal_vault_id, ready[0].device_id, ready[0].operation_id] {
            assert!(!text.contains(&id.to_string()));
        }
        let pick =
            |answer: &str| workspace_index(&ready, &mut io::Cursor::new(answer), &mut Vec::new());
        assert_eq!(pick("1\n").unwrap(), Some(0));
        assert_eq!(pick("").unwrap(), None);
        assert_eq!(pick("\n").unwrap(), None);
        for invalid in ["0", "3", "-1", "local", "2x"] {
            assert_eq!(pick(invalid).unwrap_err().code, 2);
        }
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
            &["--profile", "local", "--"],
            &["connect", "--profile", "local"],
            &["-p", "22"],
            &["--profile", "local", "--profile", "local"],
            &["host", "list", "h"],
            &["-o", "h"],
            &["-p", "22", "-p", "23", "h"],
        ] {
            assert_eq!(args(input).unwrap_err().code, 2);
        }
    }
}
