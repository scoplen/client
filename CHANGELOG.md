# Changelog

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
