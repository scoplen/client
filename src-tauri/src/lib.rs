// SPDX-License-Identifier: Apache-2.0

//! Scoplen desktop entry points, update policy and generated frontend bindings.

mod updates;

// Tauri's capability compiler reads dialog permissions from direct dependencies.
// Scoplen Engine registers the plugin for both the desktop and workspace runner.
use tauri_plugin_dialog as _;

/// Path of the generated frontend bindings, relative to this crate.
pub const BINDINGS_PATH: &str = "../web/app/src/ipc/bindings.ts";

/// Register the desktop-only updater alongside the shared workspace commands.
pub fn ipc() -> tauri_specta::Builder<tauri::Wry> {
    scoplen_engine::workspace_ipc!(updates::desktop_update_status, updates::desktop_update)
}

/// Writes the TypeScript bindings for [`ipc`] to `path`.
pub fn write_bindings(path: &std::path::Path) -> Result<(), specta_typescript::Error> {
    let header = "// SPDX-License-Identifier: Apache-2.0\n// Generated from src-tauri by `pnpm bindings`. Do not edit.\n";
    ipc().export(specta_typescript::Typescript::default().header(header), path)?;

    // Specta emits spaces before the newline for some documented union members.
    // Normalize them here so the generated artifact remains diff-clean and the
    // committed file is byte-for-byte identical to `pnpm bindings` output.
    let original = std::fs::read_to_string(path)?;
    let generated = original
        .replace("export const commands = {", "export function makeCommands(__TAURI_INVOKE: typeof import(\"@tauri-apps/api/core\").invoke) { return {")
        .replace("};\n\n/** Events */", "}; }\n\nexport const commands = makeCommands(__TAURI_INVOKE);\n\n/** Events */");
    let normalized = generated.lines().map(str::trim_end).collect::<Vec<_>>().join("\n");
    let normalized = if generated.ends_with('\n') { format!("{normalized}\n") } else { normalized };
    if normalized != original {
        std::fs::write(path, normalized)?;
    }
    Ok(())
}

fn context() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}

fn builder() -> tauri::Builder<tauri::Wry> {
    tauri::Builder::default().plugin(tauri_plugin_updater::Builder::new().build())
}

/// Start the desktop application.
pub fn run() {
    scoplen_engine::run_desktop(context(), builder(), ipc(), updates::start);
}

/// Run the bundled command. Only a workspace invocation needs the desktop context.
pub fn run_cli() -> std::process::ExitCode {
    scoplen_engine::run_desktop_cli(
        env!("CARGO_PKG_VERSION"),
        ipc,
        context,
        builder,
        updates::start,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn application_identifier_matches_the_engine_data_directory() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["identifier"], scoplen_engine::cli::IDENTIFIER);
        assert!(config["app"]["appDirectoriesOverride"].is_null());
    }

    /// The committed bindings must be exactly what the command surface
    /// generates. Run `pnpm bindings` after changing a command.
    #[test]
    fn bindings_are_current() {
        let scratch = std::env::temp_dir().join(format!("spl-bindings-{}.ts", std::process::id()));
        super::write_bindings(&scratch).expect("bindings render");
        let generated = std::fs::read_to_string(&scratch).expect("generated bindings");
        let _ = std::fs::remove_file(&scratch);
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(super::BINDINGS_PATH);
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(committed == generated, "{} is out of date; run `pnpm bindings`", path.display());
    }
}
