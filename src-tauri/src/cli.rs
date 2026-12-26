// SPDX-License-Identifier: Apache-2.0
//! Scoplen's command-line client, using the same saved inventory as the desktop.

use std::{
    collections::VecDeque,
    ffi::OsString,
    io::{self, BufRead, IsTerminal as _, Read as _, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use scoplen_client_core::{
    inventory::{
        Inventory, OpenSshExportAuthentication, OpenSshExportChoice, OpenSshExportSkipReason,
        OpenSshGeneratedAliasProblem, OpenSshGeneratedError, OpenSshGeneratedPreview,
        generated_open_ssh_include_line,
    },
    profiles::OpenSshExportProfile,
};
use zeroize::Zeroizing;

use crate::generated_open_ssh::GeneratedOpenSshState;

#[cfg(any(windows, target_os = "macos"))]
mod connect;
pub(crate) mod workspace;

const IDENTIFIER: &str = "com.scoplen.client";
const HELP: &str = "Scoplen CLI (sssh)

Usage:
  sssh                           Choose a workspace and saved Login
  sssh --profile <local|profile-uuid> [options]    Choose a Login
  sssh profile list [--json] [--catalog-passphrase-file <path>]
  sssh host list [--json] [options]
  sssh workspace list
  sssh workspace describe <operation>
  sssh workspace run <operation>   Supply a JSON object over stdin
  sssh workspace shell             Persistent native session over JSON lines
  sssh [connect] [options] [-p port] [user@]host [command ...]
  sssh -- host [command ...]      Use a name that matches a subcommand
  sssh config generate --list-profiles [--catalog-passphrase-file <path>]
  sssh config generate --profile <local|profile-uuid>
    [--identity-file <login-uuid> <path>]...
    [--catalog-passphrase-file <path>] [--passphrase-file <path>]
    [--dry-run | --yes]
  sssh export --profile <local|profile-uuid> --output <new-directory>
    [--identity-file <login-uuid> <path>]...
    [--catalog-passphrase-file <path>] [--passphrase-file <path>]
    [--dry-run | --yes]
  sssh --help
  sssh --version

Named targets and host list use --profile, then SPL_CLI_PROFILE, then Local.
With no target, sssh offers ready workspaces unless a profile is already set.
Options: --profile <local|profile-uuid>,
--passphrase-file <path>, --catalog-passphrase-file <path> (Personal).
Use a saved name, address, [IPv6]:port or Login ID from sssh host list.
Verify each host key in Scoplen first. Commands run once on the remote shell.

Use an installed device-local profile UUID from sssh profile list.
Passphrase files contain exact nonempty UTF-8; whitespace and final newlines count.
--dry-run prints the complete review without writing generated files.
Publication requires an interactive 'yes', or explicit --yes for noninteractive use.
Only compatible Logins are generated; the review includes every exclusion.
For config generate, add the printed Include line to your OpenSSH config manually.
Export writes a standalone OpenSSH config, known_hosts and any public identities
in a new directory under an existing parent. It leaves the Include untouched.
Saved passwords and private keys are never copied. Keep the export in place.
From that directory, run ssh -F config <alias> to avoid spaces in the ProxyJump
child process's config argument.
";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Interactive,
    DryRun,
    Yes,
}

#[derive(Debug)]
struct OpenSshOptions {
    profile: Option<uuid::Uuid>,
    export: Option<PathBuf>,
    choices: Vec<OpenSshExportChoice>,
    catalog_passphrase: Option<PathBuf>,
    passphrase: Option<PathBuf>,
    mode: Mode,
}

#[derive(Debug)]
enum Command {
    Help,
    Version,
    Profiles { catalog_passphrase: Option<PathBuf>, json: bool, legacy: bool },
    OpenSsh(OpenSshOptions),
}

#[derive(Debug)]
struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn usage(message: &str) -> Self {
        Self { code: 2, message: message.into() }
    }
    fn operation(message: impl ToString) -> Self {
        Self { code: 1, message: message.to_string() }
    }
}

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::operation("Could not read or write the command's input/output.")
    }
}

/// Run the CLI without starting a desktop application.
pub fn run() -> ExitCode {
    match dispatch(std::env::args_os().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn dispatch(mut args: VecDeque<OsString>) -> Result<u8, Failure> {
    if args.front().is_some_and(|word| word == "workspace") {
        args.pop_front();
        return workspace::dispatch(args);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let terminal = stdin.is_terminal() && stdout.is_terminal();
    let first = args.front().and_then(|s| s.to_str());
    #[cfg(windows)]
    if args.len() == 1 && matches!(first, Some("--install-user-path" | "--remove-user-path")) {
        scoplen_client_platform::command_path::register(first == Some("--install-user-path"))
            .map_err(|_| Failure::operation("Could not update the current user's PATH."))?;
        return Ok(0);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if !matches!(
        first,
        Some("profile" | "config" | "export" | "--help" | "-h" | "--version" | "-V")
    ) {
        if (args.is_empty() && !terminal)
            || (matches!(first, Some("connect" | "host"))
                && args.len() == 2
                && args[1].to_str().is_some_and(|arg| matches!(arg, "--help" | "-h")))
        {
            stdout.lock().write_all(HELP.as_bytes())?;
            return Ok(0);
        }
        return connect::run(args, terminal);
    }
    execute(parse(args)?, &mut stdin.lock(), &mut stdout.lock(), terminal)?;
    Ok(0)
}

fn parse(mut args: VecDeque<OsString>) -> Result<Command, Failure> {
    if args.len() == 1 {
        match args.front().and_then(|arg| arg.to_str()) {
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--version" | "-V") => return Ok(Command::Version),
            _ => {}
        }
    }
    let exporting = match args.pop_front().as_deref().and_then(|arg| arg.to_str()) {
        Some("profile") => {
            match args.pop_front().as_deref().and_then(|arg| arg.to_str()) {
                Some("list") => {}
                Some("--help" | "-h") if args.is_empty() => return Ok(Command::Help),
                _ => return Err(Failure::usage("Use sssh profile list or sssh connect profile.")),
            }
            let mut catalog_passphrase = None;
            let mut json = false;
            while let Some(flag) = args.pop_front() {
                match flag.to_str() {
                    Some("--json") if !json => json = true,
                    Some("--catalog-passphrase-file") if catalog_passphrase.is_none() => {
                        catalog_passphrase = Some(PathBuf::from(argument(&mut args)?));
                    }
                    _ => return Err(Failure::usage("Unknown or repeated profile list option.")),
                }
            }
            return Ok(Command::Profiles { catalog_passphrase, json, legacy: false });
        }
        Some("export") => true,
        Some("config") => match args.pop_front().as_deref().and_then(|arg| arg.to_str()) {
            Some("generate") => false,
            Some("--help" | "-h") if args.is_empty() => return Ok(Command::Help),
            _ => {
                return Err(Failure::usage(
                    "Expected 'sssh config generate'. Use --help for usage.",
                ));
            }
        },
        _ => {
            return Err(Failure::usage(
                "Expected 'sssh config generate' or 'sssh export'. Use --help for usage.",
            ));
        }
    };
    if args.len() == 1 && args.front().is_some_and(|arg| arg == "--help" || arg == "-h") {
        return Ok(Command::Help);
    }
    let mut profile = None;
    let mut list = false;
    let mut export = None;
    let mut choices = Vec::new();
    let mut catalog_passphrase = None;
    let mut passphrase = None;
    let mut mode = Mode::Interactive;
    while let Some(option) = args.pop_front() {
        match option.to_str() {
            Some("--list-profiles") if !exporting && !list => list = true,
            Some("--output") if exporting && export.is_none() => {
                export = Some(PathBuf::from(argument(&mut args)?));
            }
            Some("--profile") if profile.is_none() => {
                let value = argument(&mut args)?;
                profile = Some(if value == "local" { None } else { Some(identifier(value)?) });
            }
            Some("--catalog-passphrase-file") if catalog_passphrase.is_none() => {
                catalog_passphrase = Some(PathBuf::from(argument(&mut args)?));
            }
            Some("--passphrase-file") if passphrase.is_none() => {
                passphrase = Some(PathBuf::from(argument(&mut args)?));
            }
            Some("--identity-file") => {
                let login = identifier(argument(&mut args)?)?;
                let path = argument(&mut args)?
                    .into_string()
                    .map_err(|_| Failure::usage("Identity-file paths must be valid Unicode."))?;
                if choices
                    .iter()
                    .any(|choice: &OpenSshExportChoice| choice.profile_id == login.to_string())
                {
                    return Err(Failure::usage("Choose at most one identity file for each Login."));
                }
                choices.push(OpenSshExportChoice {
                    profile_id: login.to_string(),
                    identity_file: path,
                });
            }
            Some("--dry-run") if mode == Mode::Interactive => mode = Mode::DryRun,
            Some("--yes") if mode == Mode::Interactive => mode = Mode::Yes,
            _ => {
                return Err(Failure::usage(
                    "Unknown, repeated or conflicting argument. Use --help for usage.",
                ));
            }
        }
    }
    if exporting && export.is_none() {
        return Err(Failure::usage("Choose a new directory with --output <new-directory>."));
    }
    if list
        && (profile.is_some()
            || !choices.is_empty()
            || passphrase.is_some()
            || mode != Mode::Interactive)
    {
        return Err(Failure::usage("--list-profiles accepts only --catalog-passphrase-file."));
    }
    if list {
        return Ok(Command::Profiles { catalog_passphrase, json: false, legacy: true });
    }
    if profile.is_none() {
        return Err(Failure::usage(
            "Choose --profile local or an installed profile UUID from --list-profiles.",
        ));
    }
    if profile == Some(None) && catalog_passphrase.is_some() {
        return Err(Failure::usage(
            "Local uses --passphrase-file. The catalog option is for Personal or listing.",
        ));
    }
    Ok(Command::OpenSsh(OpenSshOptions {
        profile: profile.flatten(),
        export,
        choices,
        catalog_passphrase,
        passphrase,
        mode,
    }))
}

fn argument(args: &mut VecDeque<OsString>) -> Result<OsString, Failure> {
    args.pop_front()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::usage("A required argument is missing. Use --help for usage."))
}

fn identifier(value: OsString) -> Result<uuid::Uuid, Failure> {
    value
        .to_str()
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        .filter(|id| id.get_version_num() == 7)
        .ok_or_else(|| {
            Failure::usage("Use a valid version-7 UUID from the saved profile or Login.")
        })
}

fn default_profile(value: Option<OsString>) -> Result<Option<uuid::Uuid>, Failure> {
    match value {
        None => Ok(None),
        Some(value) if value == "local" => Ok(None),
        Some(value) => identifier(value).map(Some).map_err(|_| {
            Failure::usage("Set SPL_CLI_PROFILE to local or a device-local profile UUID.")
        }),
    }
}

fn profile_label(id: Option<uuid::Uuid>) -> String {
    id.map_or_else(|| "local".into(), |id| id.to_string())
}

fn data_directory() -> Result<PathBuf, Failure> {
    if let Some(directory) = std::env::var_os("SPL_DATA_DIR") {
        if directory.is_empty() {
            return Err(Failure::operation(
                "SPL_DATA_DIR must name the existing desktop data directory.",
            ));
        }
        // Keep its exact spelling: the platform keystore also uses this namespace.
        return Ok(PathBuf::from(directory));
    }
    scoplen_client_platform::data_directory::application_data_root()
        .map(|root| root.join(IDENTIFIER))
        .ok_or_else(|| {
            Failure::operation(
                "Could not locate desktop data. Set SPL_DATA_DIR to its existing directory.",
            )
        })
}

fn passphrase(path: Option<&Path>) -> Result<Option<Zeroizing<String>>, Failure> {
    let Some(path) = path else {
        return Ok(None);
    };
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .map_err(|_| Failure::operation("Could not read the passphrase file."))?;
    let text = std::str::from_utf8(&bytes)
        .ok()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Failure::operation("The passphrase file must contain nonempty UTF-8."))?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

fn execute(
    command: Command,
    input: &mut impl BufRead,
    output: &mut impl Write,
    terminal: bool,
) -> Result<(), Failure> {
    match command {
        Command::Help => {
            output.write_all(HELP.as_bytes())?;
            return Ok(());
        }
        Command::Version => {
            writeln!(output, "sssh {}", env!("CARGO_PKG_VERSION"))?;
            return Ok(());
        }
        Command::OpenSsh(ref options) if options.mode == Mode::Interactive && !terminal => {
            return Err(Failure::usage(
                "Noninteractive publication requires --yes. Use --dry-run to review without publishing.",
            ));
        }
        _ => {}
    }
    let directory = data_directory()?;
    #[cfg(target_os = "macos")]
    let _keychain_prompts = if terminal {
        None
    } else {
        scoplen_client_platform::keystore::suppress_keychain_prompts().map_err(|_| {
            Failure::operation("Could not configure noninteractive keychain access.")
        })?
    };
    if let Command::Profiles { catalog_passphrase, json, legacy } = command {
        let selected =
            if legacy { None } else { default_profile(std::env::var_os("SPL_CLI_PROFILE"))? };
        let catalog_passphrase = passphrase(catalog_passphrase.as_deref())?;
        let profiles = OpenSshExportProfile::list(
            &directory,
            catalog_passphrase.as_deref().map(String::as_str),
        )
        .map_err(Failure::operation)?;
        if json {
            let mut rows = vec![serde_json::json!({"id": "local", "kind": "local"})];
            rows.extend(profiles.iter().map(|profile| {
                serde_json::json!({
                    "id": profile.id.to_string(), "kind": "personal",
                    "origin": profile.origin, "accountId": profile.account_id.to_string()
                })
            }));
            writeln!(
                output,
                "{}",
                serde_json::json!({
                    "version": 1, "defaultProfile": profile_label(selected), "profiles": rows
                })
            )?;
            return Ok(());
        }
        if !legacy {
            writeln!(output, "CLI default: {}", profile_label(selected))?;
        }
        writeln!(output, "Device-local profiles:\nlocal\tLocal")?;
        for profile in profiles {
            writeln!(
                output,
                "{}\torigin={:?}\tAccount={}",
                profile.id, profile.origin, profile.account_id
            )?;
        }
        return Ok(());
    }
    let Command::OpenSsh(options) = command else { unreachable!() };
    let catalog_passphrase = passphrase(options.catalog_passphrase.as_deref())?;
    let selected_passphrase = passphrase(options.passphrase.as_deref())?;
    let opening = OpenSshExportProfile::open(
        &directory,
        options.profile,
        catalog_passphrase.as_deref().map(String::as_str),
        selected_passphrase.as_deref().map(String::as_str),
    )
    .map_err(Failure::operation)?;
    drop(catalog_passphrase);
    drop(selected_passphrase);
    let store = opening.store();
    if let Some(path) = options.export {
        let directory = export_directory(&path)?;
        let inventory = Inventory::new(store);
        let preview =
            inventory.preview_generated_open_ssh(options.choices).map_err(generation_error)?;
        writeln!(
            output,
            "Destination: {:?}\nNew export directory: {directory:?}",
            preview.destination
        )?;
        writeln!(output, "To connect from the export directory, run ssh -F config <alias>.")?;
        report(output, &preview)?;
        if preview.report.entries.is_empty() && options.mode != Mode::DryRun {
            return Err(Failure::operation(
                "No compatible Logins to export. Review the exclusions above.",
            ));
        }
        if !approve(options.mode, input, output)? {
            return Ok(());
        }
        opening.recheck().map_err(Failure::operation)?;
        if export_directory(&path)? != directory {
            return Err(Failure::operation(
                "The export path changed. Review the destination again.",
            ));
        }
        let exported =
            inventory.write_generated_open_ssh(&preview, &directory).map_err(generation_error)?;
        writeln!(
            output,
            "Exported OpenSSH configuration to {:?}. Compatible Logins: {}. Files: {}.",
            exported.directory, exported.hosts, exported.files
        )?;
        return Ok(());
    }
    let state = GeneratedOpenSshState::default();
    let receipt = uuid::Uuid::now_v7().to_string();
    let preview =
        state.preview(&store, receipt.clone(), options.choices).map_err(Failure::operation)?;
    let status = state.status(&store).map_err(Failure::operation)?;
    writeln!(
        output,
        "Destination: {:?}\nGenerated Include: {:?}",
        preview.destination, status.include_path
    )?;
    writeln!(output, "{}", status.include_line)?;
    report(output, &preview)?;
    if !approve(options.mode, input, output)? {
        return Ok(());
    }
    opening.recheck().map_err(Failure::operation)?;
    let published = state.generate(&store, &receipt, &preview.id).map_err(generation_error)?;
    writeln!(
        output,
        "Published {} compatible Logins in {} files.",
        published.hosts, published.files
    )?;
    Ok(())
}

fn export_directory(path: &Path) -> Result<PathBuf, Failure> {
    let invalid =
        || Failure::operation("Choose a new OpenSSH directory inside an existing folder.");
    let absolute = std::env::current_dir().map_err(|_| invalid())?.join(path);
    let parent = absolute.parent().ok_or_else(invalid)?.canonicalize().map_err(|_| invalid())?;
    if !parent.is_dir() {
        return Err(invalid());
    }
    let name = absolute.file_name().and_then(|name| name.to_str()).ok_or_else(invalid)?;
    #[cfg(windows)]
    {
        // The canonical parent uses a verbatim path. OpenSSH later uses a normal Win32 path.
        let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
        if name.ends_with([' ', '.'])
            || name.contains([':', '<', '>', '"', '|'])
            || matches!(stem.as_str(), "AUX" | "CON" | "PRN" | "NUL" | "CONIN$" | "CONOUT$")
            || ["COM", "LPT"].iter().any(|prefix| {
                stem.strip_prefix(prefix).is_some_and(|n| {
                    n.chars().count() == 1 && "123456789\u{b9}\u{b2}\u{b3}".contains(n)
                })
            })
        {
            return Err(invalid());
        }
    }
    let directory = parent.join(name);
    // A standalone config must also be usable as one literal OpenSSH Include.
    generated_open_ssh_include_line(&directory.join("config")).map_err(|_| invalid())?;
    match directory.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(directory),
        Ok(_) => Err(Failure::operation(
            "The export destination already exists. Choose a new directory.",
        )),
        Err(_) => Err(invalid()),
    }
}

fn approve(mode: Mode, input: &mut impl BufRead, output: &mut impl Write) -> Result<bool, Failure> {
    output.flush()?;
    if mode == Mode::DryRun {
        writeln!(output, "Review only. No generated files were written.")?;
        return Ok(false);
    }
    if mode == Mode::Interactive {
        write!(output, "Publish this compatible set, including the listed exclusions? Type yes: ")?;
        output.flush()?;
        if !confirmed(input)? {
            return Err(Failure {
                code: 3,
                message: "Publication declined. Generated files were not changed.".into(),
            });
        }
    }
    Ok(true)
}

fn generation_error(error: OpenSshGeneratedError) -> Failure {
    let message = match &error {
        OpenSshGeneratedError::WriteFailed { directory: Some(directory) } => {
            format!("{error}. Partial generated files remain at {directory:?}.")
        }
        _ => error.to_string(),
    };
    Failure::operation(message)
}

fn confirmed(input: &mut impl BufRead) -> Result<bool, Failure> {
    let mut answer = String::new();
    if input.read_line(&mut answer)? == 0 {
        return Ok(false);
    }
    let answer = answer.strip_suffix('\n').unwrap_or(&answer);
    Ok(answer.strip_suffix('\r').unwrap_or(answer) == "yes")
}

fn report(output: &mut impl Write, preview: &OpenSshGeneratedPreview) -> Result<(), Failure> {
    writeln!(output, "Compatible Logins ({}):", preview.report.entries.len())?;
    for entry in &preview.report.entries {
        writeln!(
            output,
            "  Login={} Host={} name={:?} login={:?} alias={:?}",
            entry.profile_id, entry.host_id, entry.host_name, entry.login_name, entry.alias
        )?;
        writeln!(
            output,
            "    user={:?} address={:?} port={} route={:?}",
            entry.username, entry.address, entry.port, entry.route
        )?;
        let requirement = match entry.authentication {
            OpenSshExportAuthentication::Password => {
                "OpenSSH prompts for the password; no saved password is exported."
            }
            OpenSshExportAuthentication::Agent => {
                "The exact public identity must be loaded in the external SSH agent."
            }
            OpenSshExportAuthentication::IdentityFile => {
                "OpenSSH uses the matching external private-key file and prompts for its passphrase when needed."
            }
        };
        writeln!(output, "    {requirement}")?;
        if let Some(path) = &entry.identity_file {
            writeln!(output, "    identity_file={path:?}")?;
        }
    }
    writeln!(output, "Excluded rows ({}):", preview.report.skipped.len())?;
    for row in &preview.report.skipped {
        let reason = match row.reason {
            OpenSshExportSkipReason::MissingLogin => "No saved Login.",
            OpenSshExportSkipReason::UnavailableCredential => {
                "The assigned Credential is unavailable."
            }
            OpenSshExportSkipReason::IdentityFileRequired => {
                "Choose a matching external private-key file with --identity-file."
            }
            OpenSshExportSkipReason::IdentityFileMismatch => {
                "The selected file does not match the saved private key."
            }
            OpenSshExportSkipReason::UnsupportedCredential => {
                "The Credential cannot be represented without exporting a secret."
            }
            OpenSshExportSkipReason::UnsupportedRoute => {
                "The route cannot be represented by this generator."
            }
            OpenSshExportSkipReason::RouteDependency => {
                "A required Direct Jump Login cannot be exported."
            }
            OpenSshExportSkipReason::UnsupportedOptions => {
                "Saved options or trust cannot be represented faithfully."
            }
            OpenSshExportSkipReason::InvalidValue => {
                "The endpoint or username cannot be represented safely."
            }
        };
        writeln!(
            output,
            "  Host={} Login={:?} name={:?} login={:?}: {reason}",
            row.host_id, row.profile_id, row.host_name, row.login_name
        )?;
    }
    writeln!(output, "Friendly alias outcomes ({}):", preview.aliases.len())?;
    for alias in &preview.aliases {
        let reason = match alias.problem {
            None => "Included.",
            Some(OpenSshGeneratedAliasProblem::InvalidName) => {
                "The complete Host name is outside the supported ASCII grammar."
            }
            Some(OpenSshGeneratedAliasProblem::DuplicateName) => {
                "Another Host has the same case-insensitive name."
            }
            Some(OpenSshGeneratedAliasProblem::ReservedName) => {
                "The Host name is reserved for UUID aliases."
            }
            Some(OpenSshGeneratedAliasProblem::MissingLogin) => "No live Login.",
            Some(OpenSshGeneratedAliasProblem::IncompatibleLogin) => {
                "The selected default or first Login is incompatible."
            }
        };
        writeln!(
            output,
            "  Host={} Login={:?} name={:?} alias={:?}: {reason}",
            alias.host_id, alias.profile_id, alias.host_name, alias.alias
        )?;
    }
    writeln!(
        output,
        "Ordinary trusted host-key records: {}. Missing trust requires OpenSSH first-use review.",
        preview.report.trust_records
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_requires_an_explicit_selection_and_single_mode() {
        for args in [
            vec![],
            vec!["config", "generate"],
            vec!["config", "generate", "--profile", "local", "--yes", "--dry-run"],
            vec!["config", "generate", "--list-profiles", "--yes"],
            vec!["config", "generate", "--profile", "local", "--profile", "local"],
            vec![
                "config",
                "generate",
                "--profile",
                "local",
                "--catalog-passphrase-file",
                "catalog",
            ],
        ] {
            assert_eq!(
                parse(args.into_iter().map(OsString::from).collect()).err().unwrap().code,
                2
            );
        }
    }

    #[test]
    fn confirmation_is_explicit_and_eof_declines() {
        for (answer, expected) in [
            ("yes\n", true),
            ("yes\r\n", true),
            ("", false),
            ("y\n", false),
            (" yes\n", false),
            ("YES\n", false),
        ] {
            let result = approve(Mode::Interactive, &mut io::Cursor::new(answer), &mut Vec::new());
            if expected {
                assert!(result.unwrap());
            } else {
                assert_eq!(result.unwrap_err().code, 3);
            }
        }
        assert!(approve(Mode::Yes, &mut io::empty(), &mut Vec::new()).unwrap());
        assert!(!approve(Mode::DryRun, &mut io::empty(), &mut Vec::new()).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn standalone_directory_must_keep_its_meaning_outside_the_verbatim_namespace() {
        let parent = tempfile::tempdir().unwrap();
        for name in ["new.", "new ", "file:stream", "CON", "prn.cfg", "COM1", "lpt2.txt"] {
            assert_eq!(export_directory(&parent.path().join(name)).unwrap_err().code, 1);
        }
        assert!(export_directory(&parent.path().join("config files")).is_ok());
    }

    #[test]
    fn identity_choice_keeps_the_literal_external_path() {
        let id = uuid::Uuid::now_v7().to_string();
        let path = "folder with spaces/key";
        let command = parse(
            ["config", "generate", "--profile", "local", "--identity-file", &id, path, "--dry-run"]
                .into_iter()
                .map(OsString::from)
                .collect(),
        )
        .unwrap();
        let Command::OpenSsh(options) = command else {
            panic!("generation");
        };
        assert_eq!(
            options.choices,
            vec![OpenSshExportChoice { profile_id: id, identity_file: path.into() }]
        );
        assert_eq!(options.mode, Mode::DryRun);
    }

    #[test]
    fn application_identifier_matches_the_desktop_configuration() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["identifier"], IDENTIFIER);
        assert!(config["app"]["appDirectoriesOverride"].is_null());
    }

    #[test]
    fn retained_partial_directory_is_reported_with_control_characters_escaped() {
        let failure = generation_error(OpenSshGeneratedError::WriteFailed {
            directory: Some("partial\n\u{1b}[31m".into()),
        });
        assert_eq!(failure.code, 1);
        assert!(failure.message.contains("partial\\n\\u{1b}[31m"));
        assert!(!failure.message.contains('\u{1b}'));
    }
}
