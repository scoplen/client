<p align="center">
  <img src="src-tauri/icons/128x128.png" width="80" height="80" alt="Scoplen app icon">
</p>
<h1 align="center">Scoplen</h1>

<p align="center"><strong>Save a host once. Open it from your desktop or your terminal.</strong><br>
SSH, SFTP and port forwarding for macOS and Windows.</p>

<p align="center">
  <a href="https://scoplen.com/">Website</a> ·
  <a href="docs/interface.md">Desktop</a> ·
  <a href="docs/cli.md">sssh CLI</a> ·
  <a href="docs/sync.md">Device sync</a>
</p>

## Connect to your first host

Find the universal macOS `.pkg` and Windows x64 installer in
[Releases](https://github.com/scoplen/client/releases). Both include `sssh`.
The macOS package is signed and notarized. The Windows preview is unsigned
and may trigger SmartScreen. Check the release instructions to verify the
download, or [build from source](docs/development.md).

Open Scoplen and start in **Local**. No account is required.

1. In **Hosts**, enter `user@host` and choose **Review connection**.
2. Choose a credential. Under **More options**, set **Name** to `build` and select **Save and connect**.
3. Compare the SSH fingerprint with a trusted source before accepting it.

Already have an SSH config? [Import OpenSSH aliases](docs/openssh.md) to review
credentials, jump hosts and known keys before saving anything.

## Connect with `sssh`

Both desktop installers include `sssh`. For a terminal-only installation,
see [standalone sssh](https://github.com/scoplen/sssh). Keep one installation
on your PATH.

Open a new terminal after installation and run `sssh --version`. With a verified
host and a login that needs no prompts, you can close the desktop and list
your hosts, open a shell or run a single command.

```sh
sssh host list
sssh build
sssh build uptime
```

See the [CLI guide](docs/cli.md) for profiles, interactive workspace commands and OpenSSH export.

## Bring your workspace with you

| I want to… | In Scoplen |
| :--- | :--- |
| Keep several shells together | [Split panes and save a layout](docs/interface.md#terminal-panes-and-saved-workspaces) with its file panels and tunnels. |
| Work with remote files | [Open Files](docs/interface.md#files) on the existing SSH connection to preview, compare and transfer files. |
| Reach a private service | [Start a tunnel](docs/interface.md#tunnels) on demand or attach it to a login. |
| Find a common action | Use the connection palette to add a host, import OpenSSH settings, or open workspaces, tunnels and settings. |
| Run a command across sessions | Open **Run on active terminals**, select the shells at a prompt and review the command before sending. |
| Reuse a sent command | **Command history** lists commands queued through that panel for this connection. It never records terminal keystrokes. |
| Move to a second computer | [Enable Sync](docs/sync.md), review what leaves Local and sign in to the same workspace. |

Scoplen encrypts the local store with SQLCipher. Direct SSH and local editing
remain available when the sync service is offline. [Data and privacy](docs/architecture.md#data-and-privacy) · [Desktop updates](docs/interface.md#desktop-updates)

---

Scoplen is a Plystra project. **Exploration · Active maintenance**

[Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache 2.0](LICENSE)
