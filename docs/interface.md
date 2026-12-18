# Scoplen desktop guide

## Hosts and logins

In an empty **Hosts** view, enter a hostname, IP address, `user@host` or
`ssh -p 2222 user@host`. Choose **Review connection**. Set the address, username
and credential, then choose **Save only** or **Save and connect**. A cancelled or
failed connection leaves the saved host in your inventory.

A host can have multiple logins. Each login selects a username, credential and
route. Connect directly, through a SOCKS5 or HTTP CONNECT proxy, through jump
hosts or with a saved local ProxyCommand. Only run a local program you trust.
You can also [import an OpenSSH config](openssh.md).

Check the fingerprint of each host on the route against an independent trusted
source. Stop if a key changes unexpectedly. For an encrypted private key, enter
its passphrase when prompted after verifying the host.

## Terminal panes and saved workspaces

When tabs no longer fit, scroll over the tab strip or choose a session from
the tab list. In **Find**, **Aa** toggles **Match case**. Matching is
case-sensitive by default. Changing this setting repeats the search.

Choose **Hosts → Recent → View output** to search a saved session. The
output is read-only. Choose **Reconnect** to open a new shell.

Select **Split right** or **Split below** for a separate connection using the
selected login. A tab supports up to eight panes across three levels. Use
**Previous pane** and **Next pane** to move focus. Each pane has its own shell
and Files view.

Open **Workspaces** to save the layout, focused panes and open file directories.
Select the tunnels you want to start with it. A layout can contain tunnels alone.
Saved output and team sessions cannot be saved as part of a layout.

Choose **Review layout** to inspect it before opening. Opening starts new SSH
sessions with the current credentials and trust settings. Remote processes,
old commands and transfer jobs are never replayed.

## Command snippets

In a connected terminal, open **Snippets**. Save a single-line command with
text, integer or choice variables. Substitution is literal. Check shell quoting
and leave each target at an empty shell prompt.

Choose **Use snippet**, select the ready terminals and choose **Review command**.
Check the expanded command and every target before sending. **Sent to terminal**
means the input was queued locally. Inspect the remote result before sending again,
especially if the result is unknown.

## Files

Open **Files** in a connected terminal to use SFTP over that SSH connection.
If the file channel fails to start, choose **Retry** to open another channel.

| Action | What to expect |
| --- | --- |
| Preview | Read an ordinary UTF-8 file up to 256 KiB without downloading a working copy. |
| Edit locally | Choose a location outside the encrypted store. Saving in the editor changes the local copy. Upload explicitly to change the remote file. |
| Compare folders | Pick a direction and review files and empty subfolders before applying. Destination-only entries stay in place. |
| Upload folder or Download folder | Copy into a new folder. Completed files and directories remain after cancellation or failure. |

Check progress in **Transfers**. If an upload result is unknown, inspect the remote
destination before starting another transfer.

## Tunnels

Open **Hosts → Tunnels** to save a Local TCP, Remote TCP or Dynamic SOCKS tunnel.
Use a loopback bind address to restrict access to the listening machine.
Choose **Start** and select a login. You can leave the view while the tunnel runs.
Use **Continue setup** for a pending prompt and **Stop** to close a running tunnel.

Attach a tunnel to a Local or Personal login to start it when that terminal
connects. The tunnel uses the same authenticated route. A failed tunnel leaves
the shell and other successful tunnels open.

## Account and teams

Use **Settings → Account** for both personal and team access.
[Connect a second computer](sync.md) to the same workspace. Choose **Refresh teams**
to see memberships or **Create team** to create a team.

If a team host refuses certificate access and offers **Review access**, check the
host and username, enter a duration and reason, then review and submit the request.
Checking eligibility alone does not submit it.

## Desktop updates

**Using `v0.1.0-rc.1`?** This build has no update verification key. When a
version with signed updates is available, install it manually once from
[Releases](https://github.com/scoplen/client/releases).

In builds with signed updates, open **Settings → Updates** and choose
**Check for updates**, then **Download update**. The package includes the
desktop and bundled `sssh`. Automatic checks and downloads are off by default.
When enabled, Scoplen checks immediately, at startup and every 24 hours
while running. It verifies the signed manifest, package and version.

Finish transfers and account operations, close sessions and `sssh` commands,
and stop tunnels before choosing **Install and restart**. Scoplen waits for
your confirmation and blocks installation during active sessions, tunnels
or account operations. The download stays in memory until you install,
check again or exit. See [signing and mirrors](development.md#signed-desktop-updates).
