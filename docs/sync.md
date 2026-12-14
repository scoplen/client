# Sync two computers

Use the same Scoplen account on both computers. [Local data](architecture.md#data-and-privacy) stays on its original device until you choose what to copy.

## Hosted Personal sync

1. Choose **Local → Enable Sync** or **Settings → Account → Continue with airily.io**.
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

## Manual setup and server URL fallback

1. In Local, open **Settings → Account**. Everyone signs in here, including
   team members. To start a hosted workspace, choose **Create on airily.io**.
2. Sign in to airily.io or register with a valid invitation during Private Alpha.
   Verify your email, select or create a Space and choose **Personal → Shared**.
   Each user has one free Shared allocation across all Spaces. Confirm the
   displayed price before creating an instance. Reuse an existing instance
   when you want both computers to share its inventory.
3. Open the one-time `.scoplen-setup` file from the instance details in Scoplen.
   Alternatively use **Create account → Choose setup file…**. Review the
   server address, enter a Scoplen username, password and device name, save the
   recovery key and confirm registration. Scoplen opens the verified workspace.
4. Select the account in the header and add a Host. Existing Local data stays
   in Local. In **Settings → Account**, choose **Copy server URL**.
5. On the second computer open **Settings → Account**. Enter the instance URL,
   your Scoplen username and password and a new device name. Choose **Sign in**,
   then **Admit this device**. You don't need the first computer online.
   After sync, check that the Host appears, rename it and check the first
   computer for the change.

The packaged macOS and Windows apps handle a `.scoplen-setup` file opened through the
operating system. If Scoplen is already running, its existing window handles the review.
When several files arrive before the app is ready to review them, it keeps the latest one.
Keep the file private until registration is confirmed. For a pending operation, use its
original file or **Replace setup file…** when Submit or Retry is available. **Confirm
original result** uses the original native keys and can run without the file.

## Self-hosted accounts

Use **Settings → Account** and the HTTPS address provided by your administrator. Choose **Sign in** for an existing account or **Create account** if registration is enabled. Team members use the same sign-in screen. Learn how to [host a Scoplen server](https://github.com/scoplen/server).
