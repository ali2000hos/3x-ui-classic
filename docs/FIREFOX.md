# Firefox VPN in Core Manager

The optional Firefox card runs the independent [Arman VPN console client](https://github.com/armanlife/arman-vpn-client). It uses the service associated with Firefox’s built-in VPN. Mozilla VPN subscriptions are separate. Check your account eligibility and applicable service terms before connecting.

## Interactive sign-in on Linux

Install the verified v1.0.24 core and enable Web security headers. In a new Firefox VPN profile, open the panel over HTTPS or loopback, select **Sign in with Mozilla via Arman** and enter the account email and password. Use only a trusted panel server. The server receives the submitted password and challenge answers. Disable request body logging in intermediaries. Follow the [Arman challenge](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/doc/AUTHENTICATION.md) and choose an eligible country or the recommended location. Save within four minutes.

The private helper uses app mode with the proxy stopped and an authenticated loopback dashboard. Linux procfs must allow inspection of the child socket. Arman may write its encrypted password and key to a private temporary directory on /dev/shm. The panel retains only the refresh token for profile creation and stops the helper after successful authorization, cancellation, error or timeout. The server expires the pending operation after five minutes. After an abrupt panel failure, the next start removes the directory unless a helper still uses it. The regular VPN instance keeps its dashboard disabled.

## Offline alternative

The panel accepts an Arman OAuth **refresh token**. Keep the token as private as a password. Never include a password, browser session, TOTP code or complete Arman backup in an imported file. The helper uses Python 3 and its standard library. Run it locally from the project directory.

If you already signed in through Arman on your own device, choose that account’s file and export only the needed field offline.

```sh
sh scripts/firefox-profile.sh --from-file /path/to/arman/accounts/ACCOUNT_ID/credentials.json ./firefox-private.json
```

For interactive sign-in on Linux, first download the console archive matching the **operator machine** from [Arman v1.0.24](https://github.com/armanlife/arman-vpn-client/releases/tag/v1.0.24). For example, on amd64 run the following command.

```sh
sh scripts/firefox-profile.sh --archive ./arman-vpn-core-linux-amd64.tar.gz ./firefox-private.json
```

The helper verifies the pinned SHA-256, runs the upstream CLI directly in your terminal, and writes a new 0600 JSON file. It refuses to overwrite an existing path. The CLI asks for email and password, can request verification by email link or code, and may display your email. Use a private terminal. For an authenticator app challenge or a blocked CLI sign-in, use Arman desktop and the offline export above. Keep two-factor authentication enabled.

Arman itself saves an encrypted password and its key during interactive login. The helper script confines that data to a private temporary directory under /dev/shm and removes it on exit. Check for leftover arman-* directories after a forced termination. Neither the password nor its key is exported. If local password entry is unsuitable, use the offline command. The helper never reads browser storage.

### Why there is no panel OAuth callback

[Mozilla account metadata](https://accounts.firefox.com/.well-known/openid-configuration) advertises no device authorization endpoint or public VPN scope. A [browser relying party](https://mozilla.github.io/ecosystem-platform/fxa-sitemap/flow-oauth-relying-party) would need its own registered redirect and permission for VPN and offline access. [Arman’s token refresh](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/internal/fxa/fxa.go) uses a fixed OAuth client. Tokens for an independent panel client are unverified. The [CLI](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/cmd/arman-vpn-core/commands.go) and [desktop TOTP implementation](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/internal/fxa/signin.go) have different sign-in capabilities.

## Configure and verify

1. In Core Manager, install a verified Arman version. Available releases are [v1.0.24](https://github.com/armanlife/arman-vpn-client/releases/tag/v1.0.24) and [v1.0.22](https://github.com/armanlife/arman-vpn-client/releases/tag/v1.0.22) on Linux amd64, arm64 and compatible ARMv7 builds. Installation, upgrade and rollback require administrator action.
2. Create a Firefox instance. Import the private JSON over HTTPS. Only use non-sensitive account and city labels, since both are visible in the panel. Use a separate instance for another account or transport. Remove temporary exports once imported.
3. Choose a preferred transport. `firefox-h2` uses HTTP/2, `firefox-h1` uses HTTP/1.1 and `firefox-h3` prefers QUIC. [Arman may retry H2 or H1](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/internal/proxy/transport.go). A two-letter country selects a location, `fastest` lets Arman measure candidates and blank uses its recommendation. City is a label only.
4. Start the instance. Its listener accepts SOCKS5 and HTTP on the same IPv4 loopback port. Local processes can use it without credentials. Arman’s dashboard, API relays and shared relay are off. Core Manager does not run a TUN helper or alter system routing. Use the existing managed SOCKS outbound or smart connection settings to send selected traffic through it.
5. Check a permitted HTTPS endpoint through this outbound. Local SOCKS readiness alone cannot verify account access, quota or transfer. Without a network route Arman can wait before opening the listener. [Arman documents CONNECT targets](https://github.com/armanlife/arman-vpn-client/blob/v1.0.24/core/internal/proxy/session.go) on TCP 80, 443, 8080 and 8443. Other ports and UDP have no general availability guarantee.

The private profile may also include the OAuth fields `access_token`, `obtained_at` (RFC 3339), `expires_in` (seconds) and `scope`. Unknown fields, including `password`, are rejected. Arman may refresh credentials and register a device when used. Restarting or rolling back the same profile preserves refreshed credentials. Replacing it resets the instance’s Arman account store on start. Core data and backups can contain usable credentials. Restrict host access and encrypt backups.

### Stored session and usage

The managed Arman process uses a private tmpfs workspace under `/dev/shm`. Refreshed tokens and account metadata are checkpointed in `cores/data/<instance>/arman.vault` when changed, every five seconds and at shutdown. A forced exit can lose the latest refresh and leave a workspace behind (`/dev/shm/xui-*`). The next start of the same installation removes it unless a process still uses it. Directories directly in `/dev/shm` are not removed automatically: `arman-*`, `aether-*` and `wsnet-login-*` of older releases, and `wsnet-check-*` of an interrupted WSNet check, which holds no account data. Do not remove files belonging to a running instance. Back up the entire core state including `cores/provider.key` using [encrypted backups](LOCAL_SERVICES.md).

The panel reports access-token expiry when available. It can show Arman’s last reported quota and its check time. Unknown usage stays absent and readings past the stated reset are discarded. Usage can be stale even while the local listener is healthy. This is separate from traffic measured by the panel.

## Verification scope

Linux arm64 isolated tests used both pinned archives and synthetic credentials. Tests covered six preferred-transport and version combinations, local SOCKS5 negotiation, redaction, switching and rollback. With Docker networking disabled Arman normally waited for connectivity. A test-only chroot without procfs let the real client start its loopback listener without internet access. The helper reached the real CLI prompt, then cancelled without credentials. Offline export, file mode, filtering and failure cases were tested separately. Live provider sign-in, email verification, TOTP, token renewal, remote transfer and the other CPU architectures remain unverified.

The sign-in helper was run in isolated ARM64 Docker. The local API accepted the authenticated status request and rejected an unauthenticated request and expired challenge. Challenge transitions, token filtering, saving and session isolation were tested with synthetic data. Chrome used simulated account responses and live country discovery. Live account authorization remains unverified.
