# Changelog

## 0.1.0-rc.4

### Added

- Run the bundled `sssh` without a target to choose Local or a ready Personal workspace, then a saved login. Named targets still use Local unless you select a profile.

### Changed

- A successful shell exit saves the output and closes its pane. The last pane closes the tab. Disconnects, uncertain exits, failed saves and unfinished file operations keep the pane open.
- The workspace menu shows sync status. Account settings and backup options now keep details behind expandable controls.

### Fixed

- The connection overlay covers the whole terminal. Scrolled sessions keep the button for returning to the latest output in view.

### Removed

- Removed the extra system scrollbar beside the terminal.

### Security

- A passphrase supplied to unlock Local stays with Local. Use an explicit profile to unlock a protected Personal workspace.

### Migration notes

Upgrading from RC.3 requires no database migration, API or server configuration changes. To return to RC.3, reinstall its verified package. RC.1 users must install RC.4 manually.

### Known issues

The Windows x64 installer has no Authenticode signature and may trigger SmartScreen. Verify the download against `SHA256SUMS`.

## 0.1.0-rc.3

This candidate expands the desktop workflows while keeping Local SSH independent
of an account or hosted service.

### Added

- Parse reviewed ssh://, host:port and bracketed IPv6 endpoints in Quick Connect.
- Open a read-only Linux host monitor on a separate SSH channel without interrupting the terminal.
- Search and filter SFTP directories, preview and search remote text, format JSON for reading and download the original file.
- Search snippets, insert a reviewed command without sending it, run a reviewed command across selected terminals and inspect delivery status.
- Pin and rename tabs, jump between them with keyboard shortcuts, maximize a split pane and show unread output on hidden sessions.
- Inspect connection timing and byte counters without copying host names or terminal output.

### Changed

- Team controls are rendered only after the server capability check confirms that Teams are enabled.
- Clipboard copies for team invitation passwords request exclusion from supported clipboard history integrations.
- OpenSSH export matching accepts legacy PKCS#1 RSA private keys already supported for connection authentication.
- Preview release discovery accepts GitHub's public Atom feed and continues to verify signed update manifests.

### Compatibility

RC.3 introduces no database migration or server configuration change from RC.2.
The Windows x64 preview remains unsigned until Authenticode credentials are available.

## 0.1.0-rc.2

Install this candidate manually if you use RC.1. It includes the desktop
app and `sssh`. See [installation and verification](https://github.com/scoplen/client/releases/tag/v0.1.0-rc.2).

### Added

- Check for signed updates to the desktop and bundled `sssh` in **Settings → Updates**. Automatic checks and downloads are optional. Installation waits for your confirmation.
- Toggle **Aa** to match case in terminal searches, including saved output.
- Pick any open tab from a list when the title bar fills up, or scroll through the tabs with the mouse wheel.

### Changed

- **Enable Sync** opens **Account** with **Self-hosted** selected. Only **Continue with airily.io** starts hosted authorization.
- Simplified the workspace picker, host actions, saved output and OpenSSH configuration review.
- Bundled Chinese fonts for headings, labels and controls.

### Fixed

- Removed title bar scrollbars and adjusted the macOS window controls.

### Compatibility

RC.2 introduces no database migration or server configuration change from RC.1.
The Windows x64 preview still lacks an Authenticode signature.

## 0.1.0-rc.1

### Desktop and terminal

- Connect from a host name or SSH command, or review an OpenSSH import before saving.
- Use saved credentials, SSH agent identities, jump hosts and proxies. Review host keys at each hop.
- Split terminals, reopen saved layouts and review commands before sending them to several sessions.
- Browse SFTP files, compare folders and start TCP or SOCKS tunnels from the workspace.

### Accounts and devices

- Sign in through one Account page. Connect a second computer to the same Personal workspace.
- Copy selected Local data into an account after reviewing credentials and host fingerprints.
- Access team inventory and request temporary access when the team policy allows it.

### Command line

- Install `sssh` with the desktop. Connect by name, run remote commands and generate OpenSSH configuration.
- Use `sssh workspace` to discover operations and run them individually or over a persistent JSON Lines session.
