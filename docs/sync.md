# Sync two computers

Use the same Scoplen account on both computers. [Local data](architecture.md#data-and-privacy) stays on its original device until you choose what to copy.

**Using `v0.1.0-rc.1`?** For self-hosting, go directly to **Settings → Account**
and enter your server's HTTPS address. **Local → Enable Sync** starts
airily.io authorization in your browser in this release.

In builds from the current source, **Local → Enable Sync** and
**Settings → Account** both open the same screen with **Self-hosted**
selected. Opening the screen or switching options keeps you in Scoplen
without contacting airily.io.

## Self-hosted accounts

1. [Host a Scoplen server](https://github.com/scoplen/server) or ask your
   administrator for its HTTPS address. No airily.io account is needed.
2. Enter the address, username, password and device name. Choose **Sign in**
   for an existing account, then **Admit this device**. Team members sign in
   here too. If registration is open, choose **Create account** to register
   instead. Save your recovery key offline and confirm that you have it.
3. On the second computer, use the same server URL and Scoplen credentials
   with a different device name. You can copy the URL under **Settings →
   Account → Copy server URL**. The first computer can be offline.

## Hosted Personal sync

1. Select **airily.io** and choose **Continue with airily.io**.
   Sign in or register in your system browser. Private Alpha requires an invitation.
   Compare the eight characters with the ones on this computer. Cancel on a mismatch.
2. Select an existing workspace or review the Space, region and USD 0.00
   price before enabling free sync. There is one free Personal Shared
   allocation per user across Spaces. Reuse it for all your computers.
3. Back in Scoplen, review the server and device. For a new workspace,
   choose your Scoplen username and password, save the recovery key offline
   and confirm custody. Existing users enter their Scoplen credentials and
   choose **Sign in and trust this device**. Finish active transfers, sessions
   and tunnels before opening the account.
4. Review any existing Local items. Check dependencies and host fingerprints,
   authorize selected encrypted secrets or keep the data local. You can
   return to **Settings → Account → Sync data from Local…** later. Only the
   account copy syncs. Offline changes wait for the server.
   Settings shows the last successful sync on this device and the number of
   pending changes. Older profiles show no recorded time until the next full sync.
5. Repeat the browser connection on the second computer and sign in to the
   same workspace. Check that a saved host appears and that renaming it
   updates the first computer after it reconnects.

## Use a setup file

If you already have a one-time `.scoplen-setup` file, open it in Scoplen or
choose **Self-hosted → Create account → Choose setup file…**. Review the server
address, enter a Scoplen username, password and device name, save the recovery
key and confirm registration. For another computer, use the same HTTPS address
and choose **Sign in**. You don't need another setup file.

Builds without official hosting show the server form directly. If your build
provides a custom setup site, **Open hosted setup** opens it in your browser.

The packaged macOS and Windows apps handle a `.scoplen-setup` file opened through the
operating system. If Scoplen is already running, its existing window handles the review.
When several files arrive before the app is ready to review them, it keeps the latest one.
Keep the file private until registration is confirmed. For a pending operation, use its
original file or **Replace setup file…** when Submit or Retry is available. **Confirm
original result** uses the original native keys and can run without the file.
