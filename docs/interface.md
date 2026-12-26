# Scoplen desktop guide

## Hosts and logins

In an empty **Hosts** view or **Find or connect**, enter a hostname, IP address,
`user@host:2222`, `ssh -p 2222 user@host` or `ssh://user@[2001:db8::1]:2222`.
Use brackets for IPv6 with a port. Leave passwords, paths and commands out of
SSH links. Choose **Review connection**. Set the address, username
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

Right-click a terminal tab to rename or pin it. F2 renames a focused tab.
Pins and names last for that tab. Pinned tabs stay open on middle-click or
when closing a group. A dot marks new output in a hidden pane.

| Shortcut | Action |
| --- | --- |
| Ctrl+Tab or Ctrl+Shift+Tab | Cycle through terminal tabs in either direction. |
| Alt+1 through Alt+9 (Option on Mac) | Select a tab by its position after pinning. |
| Ctrl+Shift+M (Command+Shift+M on Mac) | Maximize the current split pane or restore its neighbors. |
| Ctrl with +, − or 0 (Command on Mac) | Enlarge, shrink or reset text for the focused terminal. Saved profiles stay unchanged. |

When tabs no longer fit, scroll over the tab strip or choose a session from the
tab list. **Find** searches as you type. Use **Aa** for case sensitivity (on by
default), **Match whole word** to skip partial words, and **Highlight matches**
to mark results. Enter and Shift+Enter move between occurrences.

Choose **Hosts → Recent → View output** to search a saved session. The
output is read-only. Choose **Reconnect** to open a new shell.

Select **Split right** or **Split below** for a separate connection using the
selected login. A tab supports up to eight panes across three levels. Use
**Previous pane** and **Next pane** to move focus. Each pane has its own shell
and Files view.

When the remote shell exits successfully, Scoplen saves the output and closes
that pane. The last pane closes its tab. An interrupted connection, an
unconfirmed or unsuccessful exit, unfinished file work or a failed save
keeps the pane open.

Open **Workspaces** to save the layout, focused panes and open file directories.
Select the tunnels you want to start with it. A layout can contain tunnels alone.
Saved output and team sessions cannot be saved as part of a layout.

Choose **Review layout** to inspect it before opening. Opening starts new SSH
sessions with the current credentials and trust settings. Remote processes,
old commands and transfer jobs are never replayed.

## Inspect a connection

Open **Connection details** to see connection times, terminal byte counts and
recent events. **Copy events without host details** copies timestamps and event
types, leaving out the terminal text, addresses and credentials.

For a Linux host in Local or Personal, choose **More terminal actions → Linux
monitor**. The host must allow SSH commands and provide `/proc`, `awk` and
`df` for the full view. CPU and network rates need two readings. The monitor
samples every five seconds while visible. Pause it or close it to stop sampling.
Switching panes or reconnecting closes it. No software is installed on the host.

## Command snippets

In a connected terminal, open **Snippets**. Save a single-line command with
text, integer or choice variables. Substitution is literal. Check shell quoting
and leave each target at an empty shell prompt.

Choose **Use snippet**, select the ready terminals and choose **Review command**.
Check the expanded command and every target before sending. **Sent to terminal**
means the input was queued locally. Inspect the remote result before sending again,
especially if the result is unknown.

Search snippets by name, folder or tag. With a personal snippet and just the
current Local or Personal terminal selected, **Insert only** leaves the
expanded line at the prompt for editing. It sends no Enter key.

Pasting multiple lines opens a review. Check every line before confirming.
Scoplen rejects hidden control and direction-changing characters in clipboard
text, including escape sequences. Tabs and ordinary line breaks are allowed.

## Files

Open **Files** in a connected terminal to use SFTP over that SSH connection.
If the file channel fails to start, choose **Retry** to open another channel.

Filter the current folder, show or hide dotfiles, and sort by name, size or
type. Back, Forward and up to 16 pinned folders stay with this open Files
panel. Closing it or reconnecting clears these shortcuts.

Right-click an entry to copy its exact UTF-8 path. In Local or Personal, insert
a quoted path at an empty POSIX shell prompt without pressing Enter. For paths
relative to the SFTP home, **Insert path from $HOME** assumes the shell and
SFTP share a home directory. Check the path before using it.

| Action | What to expect |
| --- | --- |
| Preview | Read an ordinary UTF-8 file up to 256 KiB. Find text, jump to a line, wrap long lines or format JSON for viewing. Download always uses the original remote file. |
| Edit locally | Choose a location outside the encrypted store. Saving in the editor changes the local copy. Upload explicitly to change the remote file. |
| Compare folders | Pick a direction and review files and empty subfolders before applying. Destination-only entries stay in place. |
| Upload folder or Download folder | Copy into a new folder. Completed files and directories remain after cancellation or failure. |

Select an absolute path in terminal output and right-click to preview it or
locate it in Files. In a preview, Ctrl+F and Ctrl+G (Command on Mac) focus
search and line number. Large and non-text files can be downloaded directly.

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

Use the laptop or cloud menu in the title bar to switch profiles. **Local**
keeps data on this computer. A single saved account appears as **Personal**.
With several accounts, look for the server name and a short suffix for similar
names. Expand the destination in the confirmation dialog to verify its full
server URL and account ID before switching. Open the menu to read sync status.

Use **Settings → Account** for both personal and team access.
[Connect a second computer](sync.md) to the same workspace. Choose **Refresh teams**
to see memberships or **Create team** to create a team.

If a team host refuses certificate access and offers **Review access**, check the
host and username, enter a duration and reason, then review and submit the request.
Checking eligibility alone does not submit it.

## Desktop updates

**Using `v0.1.0-rc.1`?** This build has no update verification key.
Install `v0.1.0-rc.2` or a newer release manually once from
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
