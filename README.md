# Secretive [![Test](https://github.com/maxgoedjen/secretive/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/maxgoedjen/secretive/actions/workflows/test.yml) ![Release](https://github.com/maxgoedjen/secretive/workflows/Release/badge.svg)


Secretive is an app for protecting and managing SSH keys with the Secure Enclave.
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="/.github/readme/app-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="/.github/readme/app-light.png">
  <img src="/.github/readme/app-dark.png" alt="Screenshot of Secretive" width="600">
</picture>


## Why?

### Safer Storage

The most common setup for SSH keys is just keeping them on disk, guarded by proper permissions. This is fine in most cases, but it's not super hard for malicious users or malware to copy your private key. If you protect your keys with the Secure Enclave, it's impossible to export them, by design.

### Access Control

If your Mac has a Secure Enclave, it also has support for strong access controls like Touch ID, or authentication with Apple Watch. You can configure your keys so that they require Touch ID (or Watch) authentication before they're accessed.

<img src="/.github/readme/touchid.png" alt="Screenshot of Secretive authenticating with Touch ID" width="400">

### Approving repeated requests

Run your command. When a key needs authentication, Secretive opens the review window automatically. Check the key and destination or signing purpose. For repeated requests, adjust the process selectors and **Duration**, choose **Allow for 5 minutes** (or your chosen duration), then complete the macOS prompt. The timer starts when authentication succeeds.

The review appears above your work while your keystrokes stay in the app you’re using. Click the review when you’re ready, or choose **Show Pending Requests…** from the menu bar lock to give the panel keyboard focus. The macOS authentication prompt takes focus after you choose an approval. Closing the review leaves Secretive’s main window in the background.

The initial selection is the current app instance for five minutes. Secretive remembers your last confirmed caller and duration separately for SSH and Git. It suggests them again only for the same key, verified executable chain and destination or signing namespace. A saved choice always requires fresh confirmation after the approval ends. **Allow Once** and **Allow Batch Once** leave these defaults unchanged.

The tree starts with the app. Each indented program was started by the program above it. Secretive shows the app name or executable filename when available. Open **Verification details** to inspect process IDs, paths and the reason for each warning. Every matching request must use the same key and the same signed programs in the same order.

If macOS denies Secretive permission to inspect a program, choose **Grant Read Access…** beside it when available. Select the named executable in the folder that opens. Secretive rechecks the running programs and the connected client. If all checks pass, you can choose a duration in the same review. Granting file access alone never approves a signature. You can also cancel the picker and choose **Allow Once** or **Deny**.

Secretive remembers read access only for that executable at that path. An extension update that installs in a new directory requires a new grant. Choose **Forget Read Access** from the menu bar lock to remove a saved grant. Use **End Now** to end an active signing approval separately. Unsigned programs and invalid signatures remain ineligible for timed approval.

- **This instance** requires the same running process and selects its parents too. Choose it on a shell to limit the approval to that shell session.
- **Any instance** allows new runs of that program and the programs below it. Choose it on the top row to include other app instances and relaunches during the approval.
- For example, select **This instance** on Code Helper and **Any instance** on `bash` to allow new shells under that particular helper. When several requests are waiting, use **Show processes** to inspect a different request before choosing a scope.

If the client disconnects during a timed review, the original request ends. You can dismiss the review or finish authenticating for future matches. A matching retry joins the same review. If a required process has exited, Secretive marks it unavailable and leaves the decision to change its scope to you. One-time approvals end when their clients disconnect.

SSH logins must also match the username and verified server key, including aliases that share that key. Git signing covers the `git` namespace across repositories within the selected scope. SSH login and Git signing require separate approvals. If a request is ineligible for timed approval, the review window explains why and offers one-time approval.

Timed approvals are available for Secure Enclave keys. Smart cards can still approve individual requests or a matching batch once, so the card can ask for its PIN.

The menu bar lock shows active approvals, signature counts, and expiration times. Choose **End Now** to revoke an approval early. To go directly to macOS authentication for individual requests, turn off **Review before authentication** in **Settings → Agent**. You can then choose **Review Next Request…** from the lock menu to review a particular command.

### Notifications

Secretive notifies you when a key is used. Repeated signatures in a single batch or timed approval update a quiet summary in Notification Center.

<img src="/.github/readme/notification.png" alt="Screenshot of Secretive notifying the user" width="600">

### Support for Smart Cards Too!

For Macs without Secure Enclaves, you can configure a Smart Card (such as a YubiKey) and use it for signing as well.

## Getting Started

### Installation

#### Personal build of this fork

For a local installation without an Apple Developer account, see [Secretive Local](Local/README.md).
It runs the agent inside the sandboxed app and uses its own login Keychain records.
Create new keys in the local app and keep the original agent available until you have tested every destination.

#### Direct Download

You can download the latest release over on the [Releases Page](https://github.com/maxgoedjen/secretive/releases)

#### Using Homebrew

    brew install secretive

### FAQ

There's a [FAQ here](FAQ.md).

### Auditable Build Process

Builds are produced by GitHub Actions with an auditable build and release generation process. Starting with Secretive 3.0, builds are attested using [GitHub Artifact Attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Attestations are viewable in the build log for a build, and also on the [main attestation page](https://github.com/maxgoedjen/secretive/attestations).

### A Note Around Code Signing and Keychains

While Secretive uses the Secure Enclave to protect keys, it still relies on Keychain APIs to store and access them. Keychain restricts reads of keys to the app (and specifically, the bundle ID) that created them. If you build Secretive from source, make sure you are consistent in which bundle ID you use so that the Keychain is able to locate your keys.

### Backups and Transfers to New Machines

Because secrets in the Secure Enclave are not exportable, they are not able to be backed up, and you will not be able to transfer them to a new machine. If you get a new Mac, just create a new set of secrets specific to that Mac.

## Security

Secretive's security policy is detailed in [SECURITY.md](SECURITY.md). To report security issues, please use [GitHub's private reporting feature.](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability#privately-reporting-a-security-vulnerability)

## Acknowledgements

### sekey
Secretive was inspired by the [sekey project](https://github.com/sekey/sekey).

### Localization
Secretive is localized to many languages by a generous team of volunteers. To learn more, see [LOCALIZING.md](LOCALIZING.md). Secretive's localization workflow is generously provided by [Crowdin](https://crowdin.com).
