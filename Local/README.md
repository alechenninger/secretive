# Secretive Local

This edition runs on the Mac that builds it. It uses Xcode’s ad-hoc signing and has no Apple account or provisioning profile to renew. It is intended for personal use. Keep another way to access your accounts while testing or updating it.

## Install and test

Use Xcode 27 with the macOS SDK and an unlocked Mac with a Secure Enclave. Run these commands from the checkout root.

```sh
Local/build.sh --test
Local/build.sh --install
open "$HOME/Applications/Secretive Local.app"
```

The test builds a separate sandboxed app with disposable Keychain records. It checks the install location from inside the sandbox, migrates old records, compares them byte for byte and checks deletion. It also tests P-384 signing after relaunch, refusal of silent signing on a user-presence key, settings, certificates, the XPC parser, and OpenSSH signing in the Git namespace. It verifies an SSH client and a signed shell outside the sandbox and checks that the review uses the shell’s full executable name.

The test opens a review above another app, checks that it fits a single request without taking keyboard focus, then checks that the review stays open when the test client disconnects. It dismisses the review without asking for a fingerprint and checks that the original app stays active.

- `Local/build.sh --test-focus` also checks explicit keyboard focus from **Show Pending Requests…** and the native authentication prompt. Run it with another app such as Terminal in front. The test cancels the prompt as soon as macOS takes focus and checks that the original app regains focus while the management window stays in the background. No password or fingerprint is needed.
- `Local/build.sh --test-locked` skips the window checks and tests the user-presence restriction directly on a disposable P-384 token because the production store needs an unlocked Mac to create a protected key.
- Run `Local/build.sh` without arguments to build without installing.

Keep the app in `~/Applications/Secretive Local.app`. The sandboxed parsers have a read-only exception for the host executable at the build and install paths so they can check its signature. Moving or renaming the app can break those connections.

The menu bar lock and SSH agent run inside the app. Closing the window keeps them running. Quitting the app stops them. **Open at login** is optional and available in setup and the agent status popover.

## Switch over gradually

1. Create an **ecdsa-384** key with **Require Authentication**. Register its public key at your destinations. For GitHub, add authentication and signing keys separately as needed.
2. Test the new socket without changing your normal shell. Confirm that the expected fingerprint appears, a login succeeds and authentication prompts work.

   ```sh
   sock="$HOME/Library/Containers/local.secretive.Host/Data/socket.ssh"
   SSH_AUTH_SOCK="$sock" ssh-add -l
   ssh -o "IdentityAgent=$sock" -T git@github.com
   ```

3. Test a Git signature using the public key path shown by the local app. From a repository with an existing commit, this creates an unreferenced commit object without moving a branch.

   ```sh
   pub="/path/from/Secretive/Local.pub"
   SSH_AUTH_SOCK="$sock" git -c gpg.format=ssh -c gpg.ssh.program=/usr/bin/ssh-keygen \
     -c user.signingkey="$pub" commit-tree -S 'HEAD^{tree}' -m 'Local signing test'
   ```

4. Run a command with an authentication-protected key. Choose **This instance** on your shell in the review tree. Its parents should switch to **This instance** too. Leave the programs below it on **Any instance**, choose a duration and click **Allow for 5 minutes** (or your chosen duration). After completing the macOS prompt, repeat the command in that shell and then in another tab. Only the original shell should reuse the approval. Choose **End Now** from the menu bar lock. Try again and interrupt the command while reviewing it. You can still approve future matches and retry the command in the same shell. SSH login and Git signing have separate approvals. Test after signing out or restarting before relying on automatic launch.
5. Update any SSH `IdentityAgent` directives, shell `SSH_AUTH_SOCK` exports, Git signing wrappers and `user.signingkey`. Keep your old settings for rollback. To retire the Homebrew installation, disable its agent in the original app, quit it and run `brew uninstall --cask secretive`. Avoid `--zap` if you want to retain the old containers.

## Storage and updates

The local build has a separate bundle identifier, `local.secretive.Host`. The management window and agent share one process. They load wrapped Secure Enclave tokens, settings and certificates from a single versioned login Keychain item named **Secretive Local** (`local.secretive.Host.archive`). After migration, the app reads it once per launch and keeps the contents in memory. Changes are saved to the item before they take effect. The login Keychain’s access controls differ from the standard build’s provisioned Keychain group. Never give all applications access to the item.

**The first upgrade from separate Keychain items** may prompt once for each old item. **Allow Once** is enough for the import. Secretive Local reads all the originals, saves the combined item and checks the saved bytes before using it. If you deny access, quit and reopen the app to retry. The old items remain available for rollback. They do not receive new keys or edits, and deleting a key or certificate from Secretive Local removes its old copy too. Avoid making changes with an older build after upgrading. Keep the combined item even if you restore the previous app.

On subsequent upgrades, **Allow Once** grants the read for this launch. **Always Allow** lets the trusted build read that item again. macOS can still ask for permission to make changes. The Secure Enclave continues to enforce each key’s authentication policy. Settings include the last confirmed caller choice and duration for SSH and Git, each associated with a fingerprint of the key, verified chain and intended use. Timed approvals live in memory and end when Secretive Local quits, including approvals that cover multiple launches of the calling app.

**Grant Read Access…** uses the macOS file picker to let the sandbox inspect one executable. The app saves its path and a read-only security-scoped bookmark in its local preferences. It checks the path and verifies the code again on future connections. A stale bookmark or a new version directory requires another grant. Use **Forget Read Access** in the menu bar lock to remove a bookmark.

P-384 restoration relies on the undocumented `toid` attribute. A future macOS release could break it. The app checks that the restored key is a Secure Enclave key and passes along the authentication context used by the approval handler. There is no software key fallback. The local edition cannot import keys from the prebuilt app, and the wrapped tokens do not transfer to another Mac.

Local builds skip the upstream updater. To upgrade, quit the local app, move the previous copy aside, then repeat the build and install commands. Keep the previous copy until you have tested the replacement. A rebuild can change the ad-hoc code hash, so macOS may prompt for Keychain or container access again. Only approve the app you built and expect to be running. If necessary, quit the replacement and restore the previous copy at its original path.

To uninstall, disable **Open at login**, quit the app and remove the local app bundle. Keep its Keychain items until you are certain you no longer need those keys.
