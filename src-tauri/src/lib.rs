// SPDX-License-Identifier: Apache-2.0

//! The Scoplen desktop application shell: window management and the typed
//! IPC surface between the frontend and `scoplen-client-core`.

pub mod account_registration;
pub mod cli;
pub mod commands;
pub mod events;
pub mod file_drop;
pub mod forwards;
pub mod frames;
pub mod generated_open_ssh;
mod hosted_sync;
pub mod inventory;
pub mod local_data;
pub mod password_change;
pub mod password_sign_in;
mod personal_entry;
pub mod personal_inventory;
pub mod personal_server;
pub mod portable_archives;
pub mod profile_context;
pub mod session_directory_copy;
pub mod session_directory_sync;
pub mod session_editor;
pub mod session_transfers;
mod smoke;
pub mod snippets;
pub mod ssh;
mod sync_migration;
pub mod team_access_requests;
pub mod team_authoring;
pub mod team_grants;
pub mod team_inventory_import;
pub mod team_ssh;
pub mod teams;
pub mod terminal_profiles;
mod updates;
mod window_state;
pub mod workspaces;

use tauri::Manager as _;
use tauri_plugin_dialog::DialogExt as _;
use tauri_specta::{Builder, collect_commands, collect_events};

#[derive(Default)]
struct ForwardShutdown {
    requested: std::sync::atomic::AtomicBool,
    completed: std::sync::atomic::AtomicBool,
}

/// Path of the generated frontend bindings, relative to this crate.
pub const BINDINGS_PATH: &str = "../web/app/src/ipc/bindings.ts";

/// The typed command surface. The frontend bindings are generated from it, so
/// the frontend and the core cannot drift.
pub fn ipc() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        .commands(collect_commands![
            commands::app_info,
            commands::shell_ready,
            commands::paste_text,
            updates::desktop_update_status,
            updates::desktop_update,
            account_registration::account_profiles_snapshot,
            account_registration::registration_status,
            account_registration::choose_registration_setup,
            account_registration::stage_registration_setup,
            personal_entry::registration_setup_pending,
            personal_entry::hosted_personal_available,
            personal_entry::hosted_personal_official,
            personal_entry::open_hosted_personal,
            hosted_sync::start_hosted_sync,
            hosted_sync::poll_hosted_sync,
            hosted_sync::cancel_hosted_sync,
            sync_migration::review_local_sync,
            sync_migration::apply_local_sync,
            account_registration::clear_registration_setup,
            account_registration::prepare_account_registration,
            account_registration::save_registration_recovery,
            account_registration::exchange_account_registration,
            account_registration::stop_account_operation,
            account_registration::discard_registration_preparation,
            account_registration::select_account_profile,
            account_registration::install_registered_profile,
            password_sign_in::password_sign_in_status,
            password_sign_in::begin_password_sign_in,
            password_sign_in::exchange_password_sign_in,
            password_sign_in::discard_password_sign_in,
            password_sign_in::install_password_sign_in_profile,
            password_change::password_change_status,
            password_change::begin_password_change,
            password_change::exchange_password_change,
            password_change::discard_password_change,
            forwards::forward_start,
            forwards::forward_list,
            forwards::forward_snapshot,
            forwards::forward_respond,
            forwards::forward_stop,
            forwards::session_forward_list,
            forwards::session_forward_stop,
            ssh::session_respond,
            ssh::session_reserve_transport,
            ssh::session_connect,
            ssh::session_host_sample,
            ssh::session_input,
            snippets::snippets_list,
            snippets::snippets_create,
            snippets::snippets_update,
            snippets::snippets_delete,
            snippets::snippets_prepare,
            snippets::team_snippets,
            snippets::prepare_team_snippet,
            snippets::send_team_snippet,
            terminal_profiles::terminal_profiles_list,
            terminal_profiles::terminal_profiles_create,
            terminal_profiles::terminal_profiles_save,
            terminal_profiles::terminal_profiles_reset_default,
            terminal_profiles::terminal_profiles_delete,
            workspaces::workspaces_list,
            workspaces::workspaces_create,
            workspaces::workspaces_open,
            workspaces::workspaces_delete,
            ssh::session_resize,
            ssh::session_list_files,
            ssh::session_preview_file,
            ssh::session_compare_files,
            session_editor::session_edit_file,
            session_editor::session_editor_snapshot,
            session_editor::session_editor_open,
            session_editor::session_editor_upload,
            session_editor::session_editor_stop,
            session_directory_sync::session_prepare_directory_sync,
            session_directory_sync::session_apply_directory_sync,
            session_directory_sync::session_discard_directory_sync,
            session_directory_copy::session_prepare_directory_copy,
            session_directory_copy::session_enqueue_directory_copy,
            session_directory_copy::session_discard_directory_copy,
            session_transfers::session_transfer_queue,
            session_transfers::session_enqueue_upload,
            session_transfers::session_enqueue_download,
            session_transfers::session_cancel_transfer,
            session_transfers::session_pause_transfer,
            session_transfers::session_resume_transfer,
            session_transfers::session_acknowledge_transfer,
            file_drop::session_arm_file_drop,
            file_drop::session_revoke_file_drop,
            file_drop::session_consume_file_drop,
            file_drop::session_cancel_file_drop,
            ssh::session_create_remote_directory,
            ssh::session_rename_remote_entry,
            ssh::session_delete_remote_entry,
            ssh::session_cancel_file_operation,
            ssh::session_retry_transport,
            ssh::session_stop_reconnecting,
            ssh::session_fail_transport,
            ssh::session_close_transport,
            ssh::session_save_output,
            inventory::session_saved_output,
            inventory::inventory_areas,
            inventory::inventory_groups,
            inventory::inventory_hosts,
            inventory::inventory_parse_quick_connect,
            inventory::inventory_recent_sessions,
            inventory::session_open,
            inventory::session_close,
            inventory::session_reconnect,
            inventory::session_forget,
            inventory::inventory_host,
            inventory::inventory_add_host,
            inventory::inventory_set_favorite,
            inventory::inventory_update_host,
            inventory::inventory_create_group,
            inventory::inventory_update_group,
            inventory::inventory_access_profiles,
            inventory::inventory_forwards,
            inventory::inventory_create_forward,
            inventory::inventory_update_forward,
            inventory::inventory_delete_forward,
            inventory::inventory_create_access_profile,
            inventory::inventory_update_access_profile,
            inventory::inventory_delete_access_profile,
            inventory::inventory_restore_orphaned_host,
            inventory::inventory_restore_orphaned_object,
            inventory::inventory_credentials,
            inventory::inventory_create_credential,
            inventory::inventory_update_credential,
            inventory::inventory_delete_credential,
            inventory::inventory_routes,
            inventory::inventory_create_route,
            inventory::inventory_update_route,
            inventory::inventory_delete_route,
            inventory::inventory_delete_host,
            inventory::inventory_undo_delete,
            inventory::inventory_preview_open_ssh_config,
            inventory::inventory_import_open_ssh_config,
            inventory::inventory_preview_open_ssh_export,
            inventory::inventory_export_open_ssh_config,
            generated_open_ssh::generated_open_ssh_status,
            generated_open_ssh::generated_open_ssh_preview,
            generated_open_ssh::generated_open_ssh_generate,
            generated_open_ssh::generated_open_ssh_clear,
            generated_open_ssh::generated_open_ssh_discard,
            inventory::choose_open_ssh_config,
            inventory::choose_key_file,
            portable_archives::portable_archive_preview,
            portable_archives::portable_archive_import,
            portable_archives::portable_archive_export,
            portable_archives::portable_archive_discard,
            local_data::local_data_status,
            local_data::unlock_local_data,
            local_data::create_local_passphrase,
            local_data::set_local_passphrase,
            local_data::remove_local_passphrase,
            local_data::start_with_empty_local_data,
            personal_server::personal_server_status,
            personal_server::personal_account_snapshot,
            personal_server::query_personal_account,
            personal_server::authenticate_personal_server,
            personal_server::revalidate_retained_device,
            personal_server::personal_sync_key_status,
            personal_server::connect_personal_sync,
            personal_server::personal_sync_background_status,
            teams::teams_page,
            teams::team_capabilities,
            teams::team_assets,
            teams::refresh_team_assets,
            team_authoring::team_authoring_page,
            team_authoring::team_authoring_resource,
            team_authoring::pending_team_authoring,
            team_authoring::prepare_team_authoring,
            team_authoring::submit_team_authoring,
            team_authoring::discard_team_authoring,
            team_authoring::update_team_authoring,
            team_authoring::delete_team_authoring,
            team_authoring::preview_team_simple_rule,
            team_inventory_import::choose_team_inventory_import,
            team_inventory_import::retained_team_inventory_imports,
            team_inventory_import::clear_team_inventory_import_preview,
            team_inventory_import::prepare_team_inventory_import,
            team_inventory_import::pending_team_inventory_import,
            team_inventory_import::submit_team_inventory_import,
            team_inventory_import::review_team_inventory_import,
            team_inventory_import::discard_team_inventory_import,
            team_access_requests::check_team_access_request,
            team_access_requests::team_access_request_page,
            team_access_requests::review_team_access_request,
            team_access_requests::prepare_team_access_request,
            team_access_requests::prepare_team_access_request_action,
            team_access_requests::pending_team_access_request,
            team_access_requests::submit_team_access_request,
            team_access_requests::discard_team_access_request,
            team_access_requests::team_access_request_logins,
            team_grants::team_grants_page,
            team_grants::withdraw_team_grant,
            team_ssh::team_ssh_operations,
            team_ssh::team_user_ca,
            team_ssh::save_team_user_ca_krl,
            team_ssh::prepare_team_user_ca,
            team_ssh::confirm_team_ssh_operation,
            team_ssh::discard_team_ssh_operation,
            teams::team_settings,
            teams::update_team_name,
            teams::pending_team_creation,
            teams::prepare_team_creation,
            teams::submit_team_creation,
            teams::discard_team_creation,
            teams::pending_team_operations,
            teams::prepare_team_invitation,
            teams::preview_team_invitation,
            teams::prepare_team_acceptance,
            teams::prepare_team_dissolution,
            teams::submit_team_operation,
            teams::discard_team_operation,
            teams::reveal_team_invitation_password,
            teams::copy_team_invitation_password,
            teams::copy_team_invitation_link,
            teams::team_invitations,
            teams::team_members,
            teams::confirm_shared_vault_deployment_key,
            teams::shared_vaults_for_review,
            teams::prepare_shared_vault_recipient_review,
            teams::confirm_shared_vault_recipient_review,
            teams::prepare_teammate_key_review,
            teams::choose_teammate_safety_qr,
            teams::confirm_teammate_key_review,
            teams::revoke_team_invitation,
            teams::update_team_member,
            teams::remove_team_member,
            personal_inventory::personal_inventory_status,
            personal_inventory::preview_personal_inventory,
            personal_inventory::synchronize_personal_inventory,
            personal_inventory::restore_personal_inventory,
            personal_inventory::restore_personal_inventory_recovery,
            personal_inventory::query_personal_inventory_history,
            personal_inventory::restore_personal_inventory_history,
        ])
        .events(collect_events![
            events::StoreChanged,
            profile_context::ProfileChanged,
            events::SessionChanged,
            events::PersonalSyncChanged,
            personal_entry::RegistrationSetupOpened,
            forwards::ForwardChanged,
            file_drop::SessionFileDrag
        ])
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

/// Starts the application.
pub fn run() {
    run_native(false);
}

fn run_workspace() -> ! {
    run_native(true);
    std::process::exit(1);
}

fn run_native(workspace: bool) {
    let mut context = tauri::generate_context!();
    let ipc = ipc();
    let smoke = smoke::SmokeTest::from_env();
    let builder = tauri::Builder::default();
    #[cfg(windows)]
    let builder = if workspace {
        builder
    } else {
        builder.plugin(tauri_plugin_single_instance::init(|app, arguments, _| {
            personal_entry::open_forwarded_setup(app, arguments);
        }))
    };
    let builder = if workspace {
        let window = &mut context.config_mut().app.windows[0];
        window.visible = false;
        window.focus = false;
        window.skip_taskbar = true;
        window.url = tauri::WebviewUrl::App("workspace.html".into());
        builder.channel_interceptor(cli::workspace::channel)
    } else {
        builder
    };
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(personal_entry::RegistrationSetupLaunch::at_startup())
        .manage(hosted_sync::PendingSync::default())
        .manage(std::sync::Arc::new(scoplen_client_core::profiles::LocalSyncReviews::default()))
        .manage(smoke)
        .invoke_handler(ipc.invoke_handler())
        .setup(move |app| {
            ipc.mount_events(app);
            // Opening two profile catalogs would invalidate the first process's generation.
            let dir = if let Some(path) = std::env::var_os("SPL_DATA_DIR") {
                std::path::PathBuf::from(path)
            } else { app.path().app_data_dir()? };
            std::fs::create_dir_all(&dir)?;
            let lock = std::fs::File::options().create(true).read(true).write(true).truncate(false).open(dir.join(".workspace.lock"))?;
            if lock.try_lock().is_err() {
                if workspace {
                    eprintln!("The workspace is open. Close the desktop or other workspace session before retrying.");
                    std::process::exit(1);
                }
                app.dialog().message("Another Scoplen workspace session is using this data folder. Close it before continuing.").blocking_show();
                std::process::exit(1);
            }
            app.manage(lock);
            if !workspace {app.state::<smoke::SmokeTest>().arm(app.handle().clone());}
            let local = local_data::LocalDataState::start(app.handle());
            if !workspace && let (Some(store), Some(window)) =
                (local.store(), window_state::main_window(app.handle()))
            {
                window_state::restore(&window, &store);
            }
            app.manage(local);
            let forwards = forwards::ForwardManager::default();
            app.manage(ssh::SessionManager::with_forward_manager(forwards.clone()));
            app.manage(forwards);
            app.manage(ForwardShutdown::default());
            app.manage(inventory::InventoryState::default());
            app.manage(std::sync::Arc::new(portable_archives::PortableArchiveState::default()));
            app.manage(std::sync::Arc::new(generated_open_ssh::GeneratedOpenSshState::default()));
            app.manage(scoplen_client_core::personal_server::PersonalServer::default());
            app.manage(scoplen_client_core::personal_server::TeamAccessRequests::default());
            let background = std::sync::Arc::new(scoplen_client_core::personal_server::PersonalSyncRuntime::default());
            background.set_store(app.state::<local_data::LocalDataState>().store());
            let owner = background.clone();
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                owner.run(&handle.state::<scoplen_client_core::personal_server::PersonalServer>()).await;
            });
            app.manage(background);
            app.manage(std::sync::Arc::new(profile_context::NativeProfiles::default()));
            updates::start(app.handle());
            app.manage(std::sync::Arc::new(
                scoplen_client_core::personal_inventory::PersonalInventorySettings::default(),
            ));
            if workspace {
                let handle = app.handle().clone();
                std::thread::spawn(move || cli::workspace::serve(handle));
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            file_drop::on_window_event(window, event);
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let app = window.app_handle();
                app.state::<std::sync::Arc<profile_context::NativeProfiles>>().cancel_operation(None);
                if let (Some(store), Some(main)) = (
                    app.state::<local_data::LocalDataState>().store(),
                    window_state::main_window(app),
                ) && main.label() == window.label()
                {
                    window_state::save(&main, &store);
                }
            }
        })
        .build(context)
        .expect("the application failed to start")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Opened { urls } = &event
                && let [url] = urls.as_slice()
                && url.scheme() == "file"
                && let Ok(path) = url.to_file_path()
                && app.state::<personal_entry::RegistrationSetupLaunch>().offer(path)
            {
                use tauri_specta::Event as _;

                let _ = personal_entry::RegistrationSetupOpened.emit(app);
            }
            if let tauri::RunEvent::ExitRequested { api, code: None, .. } = &event
                && let Some(window) = window_state::main_window(app)
            {
                api.prevent_exit();
                // Route an ordinary application quit through the same final-checkpoint close.
                let _ = window.close();
                return;
            }
            if matches!(event, tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }) {
                app.state::<std::sync::Arc<scoplen_client_core::personal_server::PersonalSyncRuntime>>().shutdown();
            }
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                use std::sync::atomic::Ordering;

                let shutdown = app.state::<ForwardShutdown>();
                if !shutdown.completed.load(Ordering::Acquire) {
                    api.prevent_exit();
                    if !shutdown.requested.swap(true, Ordering::AcqRel) {
                        if app.state::<forwards::ForwardManager>().shutdown().is_err() {
                            eprintln!("Scoplen could not confirm tunnel admission shutdown.");
                        }
                        let handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if handle.state::<forwards::ForwardManager>().stop_all().await.is_err() {
                                eprintln!("Scoplen could not confirm tunnel cleanup before exit.");
                            }
                            handle.state::<ForwardShutdown>().completed.store(true, Ordering::Release);
                            handle.exit(code.unwrap_or(0));
                        });
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn commands_starting_transfer_workers_are_async() {
        use crate::profile_context::ProfileRequest;
        use crate::ssh::SessionManager;

        // Synchronous commands run on the WebView thread, where starting a Tokio worker panics.
        type Manager = tauri::State<'static, SessionManager>;
        fn transfer<T>(
            _: impl AsyncFnOnce(ProfileRequest, Manager, String, String, String, String) -> T,
        ) {
        }
        fn transport<T>(_: impl AsyncFnOnce(ProfileRequest, Manager, String) -> T) {}

        transfer(crate::session_directory_copy::session_enqueue_directory_copy);
        transfer(crate::session_transfers::session_cancel_transfer);
        transfer(crate::session_transfers::session_resume_transfer);
        transport(crate::ssh::session_retry_transport);
        transport(crate::ssh::session_stop_reconnecting);
        transport(crate::ssh::session_fail_transport);
        transport(crate::ssh::session_close_transport);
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
