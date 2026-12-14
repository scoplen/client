# OpenSSH and Scoplen

On an empty Hosts screen, enter a hostname, IP address, `user@host`, or
`ssh -p 2222 user@host` and choose **Review connection**. Complete the host form
and choose **Save and connect** or **Save only**. Connect runs the ordinary SSH
host-key review and authentication after the host is saved. A cancelled or failed
connection leaves the saved entry in Hosts. Quick connect accepts the `-p` option
for the port. Use OpenSSH import for saved routes and other options.

## Import a config

On the empty Hosts screen or in Settings > Data > Import and export, choose
**Import OpenSSH config** to select a configuration and review Create, Update and
Unchanged rows before confirming. Literal aliases receive applicable global and wildcard
`Host` rules in source order, including lexically ordered `Include` files. Relative Includes
use `~/.ssh`; relative identity and known-host paths use the client's working directory.
Source files remain read-only. Available private OpenSSH keys become encrypted-store
Credentials; public identity files select that exact key in the system agent. Missing,
unusable or multiple identities require an explicit source-key or saved-Credential choice.
Create a saved password Credential first for password-only aliases. Confirmation requires
one usable identity for every included alias and commits the entire reviewed batch together.

Direct routes, `ProxyJump` chains of imported Direct aliases and literal-argument
`ProxyCommand` values map to existing Routes. Shell operators and expansion in ProxyCommand,
inline Jump user/port overrides, nested routes, `Match`, Include character classes and
other unrepresentable directives are reported with source locations; affected aliases are
skipped. Ordinary exact `known_hosts` entries bind to the evaluated address and port.
Hashed, wildcard, CA and revoked entries are reported; conflicting ordinary keys of one
algorithm and keys marked revoked do not become ordinary trusted keys.

Reimporting the same source preserves object identities and writes only reviewed changes.
For listed aliases, confirmation replaces source-owned fields and removes imported trust
no longer supplied by that source; manually added trust remains. Removing an entire alias
from the configuration does not delete its migrated inventory. Edits to reviewed files or
imported objects require a fresh preview. The constrained `PreferredAuthentications password`
or `publickey`, `IdentitiesOnly yes`, `IdentityAgent none` and literal `HostKeyAlias` forms emitted by export are
also understood. Password blocks require an explicit saved password Credential; key and
public Agent sidecars retain their ordinary import behavior.

## Export a copy

In Settings > Data > Import and export, choose Export OpenSSH to review all Logins in the current Local or Personal profile,
including rows outside the active search or group filter. Compatible Direct and explicit
Direct-hop Jump Logins produce standard `config` and `known_hosts` files in a fresh
`scoplen-openssh-<timestamp>` child of the selected folder. Run `ssh -F config <alias>` from that directory.
Stable aliases and Host/Login comments identify each block. Existing files are never overwritten.

Password blocks ask for the password in external OpenSSH; saved passwords are never included.
Agent blocks include only the exact public identity in `identities/*.pub`; its private key
must already be available in the system agent. Software keys reference a verified existing
private-key file with the same public half as the actual saved key. Imported source files
are discovered automatically when still available; otherwise choose a matching file in the
review. External OpenSSH uses that file with its own passphrase and disables Agent substitution
for the source-key block. No private key is copied, and
generated or pasted keys without an external source remain excluded.

Each exported Host gets its own `HostKeyAlias`, preserving independent trust even when Hosts
share an address and port. Only ordinary host-specific keys accepted by the current trust
policy are written. A Host with no saved trust still requires OpenSSH first-use review.
Unsupported credentials, routes, options or saved trust semantics are reported per Login;
an excluded Jump hop also excludes its dependent target. Key paths or destination paths with
unrepresentable expansion syntax are refused. Inventory or selected source changes require
a fresh review. If a write fails, the newly created child is removed; if cleanup fails, the
dialog identifies the retained partial directory.

## Generate an Include file

Settings > Data also provides Generate OpenSSH config for the current Local profile or
selected Account's Personal vault. Review the same authentication and compatibility report,
then generate a stable native-owned Include file. Copy the displayed Include line into your
own OpenSSH config manually; Scoplen never reads or edits that config for generation.
Every compatible Login retains its `scoplen-<Login UUID without hyphens>` alias. A complete
ASCII Host name matching `[A-Za-z0-9][A-Za-z0-9._-]*` also gets a lowercase friendly alias
when it is unique among all live Hosts in that namespace and outside the UUID alias namespace.
The friendly alias uses the Host's valid saved default Login, otherwise its first live Login
by UUID. An incompatible selected Login does not silently select another username. The
review explains every omitted friendly alias; Jump references always retain UUID aliases.

Generate and Regenerate are explicit operations: inventory edits do not update these files
automatically. A complete generation contains its own `config`, `known_hosts` and public
identity sidecars; its stable Include wrapper changes only after all files are written and
synced. Old complete generations remain available until Clear. Local and each Personal vault
have independent stable paths, and a reopened profile uses its original path. An empty or
fully excluded inventory can publish a generation with no Login blocks. Clear first publishes
a valid empty Include wrapper, then removes only that namespace's marked generations. It does
not change inventory, external private-key files, or the user's OpenSSH config. A stale review,
changed key source or target, or failed publication preserves the previous active generation;
failed cleanup identifies the retained directory. Generated configuration is an output and is
never read back into inventory.

If the desktop or helper publishes while you review, refresh the preview before generating
or clearing. The new review shows the current state and Clear requires confirmation again.

See also [generate or export from sssh](cli.md#generate-or-export-an-openssh-configuration).
