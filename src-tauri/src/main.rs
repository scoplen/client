// SPDX-License-Identifier: Apache-2.0

//! The Scoplen desktop application.

// Preview installers also ship debug builds. Only the separate sssh helper needs a console.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    scoplen_client_app::run();
}
