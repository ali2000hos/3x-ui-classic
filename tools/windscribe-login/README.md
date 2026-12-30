# Optional Windscribe login helper for Linux

This executable signs in through the public [WSNet 1.5.51 SDK](https://github.com/Windscribe/wsnet/tree/1.5.51) pinned by [Windscribe Desktop 2.26.9](https://github.com/Windscribe/Desktop-App/blob/v2.26.9/cmake/fetch_wsnet.cmake). Use a personal account with the relevant entitlement (OpenVPN requires a paid plan) and check [Windscribe's terms](https://windscribe.com/terms) before deployment. Datacenter use, sharing accounts and commercial automation can result in suspension. A public SDK does not guarantee server acceptance of third-party clients.

## Managed installation

On Linux amd64 and arm64 with a verified embedded archive, use Core Manager → VPN Providers → Windscribe to install, upgrade, repair or roll back. Installation is opt-in. The list comes from the current panel build. Revisions 1.5.51-1 through 1.5.51-4 use SDK 1.5.51. Revision 2 adds an offline self-check and disables core dumps. Revision 3 adds authenticated WireGuard inventory and registration. Revision 4 adds opt-in WireGuard session storage, inventory sync, usage and logout. Revision 3 keeps one-time WireGuard login. Revisions 1–2 and manually pinned helpers support OpenVPN login only. A previously pinned manual installation can remain the rollback target. Without an embedded bundle, an earlier managed selection is ignored but kept for a later bundled build. Use the manual instructions below or enter OpenVPN service credentials.

For maintainers, build all four helper revisions (revision 1 from f632be1f4, revision 2 from c7fcc0858 and revision 3 from 27687036a) against identical libraries on Debian trixie. Set WSNET_SOURCE and VCPKG_SHARE to the SDK checkout and the triplet share directory. Run `tools/windscribe-login/package.sh DIR1 DIR2 DIR3 DIR4 OUTPUT.tgz` with the respective libexec directories. Verify the archive and library hashes against the architecture-specific pins before embedding it in `coremgr/wsnetbundle/linux-ARCH.tgz`. The private bundles are excluded from public promotion pending distribution review.

## Build separately

Use a clean Linux build environment, a C++17 compiler, CMake 3.21+, Git, Ninja, pkg-config, Perl, Python 3, Autotools, curl, zip, unzip, tar and a bootstrapped [vcpkg](https://github.com/microsoft/vcpkg) checkout. Set VCPKG_ROOT to that checkout. WSNet supplies its own vcpkg registry and manifests, including the required OpenSSL, RapidJSON, Boost, curl and c-ares dependencies. From the panel repository root, run

```sh
set -eu
build=$(mktemp -d)
sdk="$build/wsnet"
git clone --branch 1.5.51 --depth 1 https://github.com/Windscribe/wsnet.git "$sdk"
test "$(git -C "$sdk" rev-parse HEAD)" = 658beeac643d2da6c21e033ce804cf50207ba1ff
cmake -S tools/windscribe-login -B "$build/out" \
  -DWSNET_SOURCE="$sdk" -DVCPKG_MANIFEST_DIR="$sdk" \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$build/out" --parallel 2
ctest --test-dir "$build/out" --output-on-failure -R login-transitions
sudo cmake --install "$build/out" --prefix /usr/local
sha256sum /usr/local/libexec/3x-ui/windscribe-login
```

Install only in root-owned directories with no group or world write access. Protect the adjacent libwsnet.so, libssl.so.4 and libcrypto.so.4 as carefully as the executable. These OpenSSL libraries come from the Windscribe registry and belong in the helper directory only. Never replace the host libraries. Run `ldd /usr/local/libexec/3x-ui/windscribe-login` on the target architecture and check that all three libraries resolve inside the helper directory. Set XUI_WINDSCRIBE_LOGIN_SHA256 in the panel service environment to the executable's verified lowercase hash and restart the panel. Keep the variable unset to disable this method. A glibc build cannot run unchanged in a musl-only image. The standard panel and Docker build do not require this SDK.

## Runtime contract

Run only through the authenticated panel. The program reads one newline-terminated JSON request over a pipe. Username, password, optional TOTP, optional CAPTCHA challenge token and the user's answer stay off the command line. WSNet runs without a logger or persistent settings. The helper uses the panel version, Linux platform and the SDK desktop session type. No VPN daemon, system network changes or Docker socket are needed.

The panel holds an unanswered CAPTCHA token in memory and shows only its ASCII prompt. A missing TOTP triggers a fresh attempt and can require a fresh CAPTCHA. No challenge is solved automatically. On successful OpenVPN sign-in, the helper requests the authenticated server inventory and OpenVPN credentials and calls deleteSession for this sign-in before returning them through the private pipe. Failure to confirm logout blocks delivery. A crash or interrupted network request can still leave a remote session. Review active sessions with Windscribe after an interruption. For WireGuard, the panel generates a key pair locally and sends only the public key for registration. Signing in for a new profile can consume a key slot even if the form is later cancelled. The helper never requests deletion of an older key. Refresh on a stopped login-created profile requests only the authenticated locations and server list and preserves the existing keys. The vault retains the profile and a filtered server snapshot for Auto and Anti-403. By default each sign-in ends with logout. To update the inventory without entering credentials again, explicitly opt in to keeping the WireGuard session on revision 4. The vault holds the session token. The token grants account access, so protect the vault and backups. Sync requests session status, inventory and the current WireGuard port map. It does not register a new key. The server reports usage in bytes when available. Logout uses deleteSession. If a rollback leaves an older helper active, reinstall revision 4 for sync and logout, or revoke access directly with Windscribe. While the bundled helper is busy or unusable, sign-out keeps the saved session and reports it. A build without the bundle cannot sign out remotely, so it removes only the local session and asks you to review active sessions with Windscribe. A revoked key requires a new profile. Never record helper input or output in logs.

The fixture test exercises success, missing or rejected TOTP, a user-solved challenge, malformed data, ineligible accounts, destination filtering and logout on error, explicit retention, session sync and expiry. It uses no network. A live paid account is required to verify server acceptance, inventory overlap and OpenVPN connectivity after logout.

For offline fixtures without the SDK, install CMake, a C++17 compiler and development headers for RapidJSON and OpenSSL. Run from the repository root.

```sh
tests=$(mktemp -d)
cmake -S tools/windscribe-login -B "$tests" -DFIXTURES_ONLY=ON
cmake --build "$tests"
ctest --test-dir "$tests" --output-on-failure
```

## Optional panel container on Linux ARM64

The tested panel image already carries an isolated Debian trixie glibc loader for Slipstream. The WSNet helper also needs matching Debian libm and libstdc++. On the same ARM64 Debian trixie build host, install the four files above and copy the two runtime libraries into a separate root-owned directory. Verify their source and architecture. Never mount the host's whole library tree.

```sh
sudo install -d -m 755 /opt/3x-ui/wsnet-runtime
sudo install -m 644 /lib/aarch64-linux-gnu/libm.so.6 /lib/aarch64-linux-gnu/libstdc++.so.6 /opt/3x-ui/wsnet-runtime/
export XUI_WINDSCRIBE_LOGIN_SHA256=$(sha256sum /usr/local/libexec/3x-ui/windscribe-login | cut -d' ' -f1)
```

Add the following override only to the compatible ARM64 panel deployment. Set the verified hash in the Compose environment for future recreations. Leave the existing volumes intact.

```yaml
services:
  3xui:
    environment:
      XUI_WINDSCRIBE_LOGIN_SHA256: "${XUI_WINDSCRIBE_LOGIN_SHA256:?set the verified helper digest}"
    volumes:
      - /usr/local/libexec/3x-ui:/usr/local/libexec/3x-ui:ro
      - /opt/3x-ui/wsnet-runtime/libm.so.6:/lib/aarch64-linux-gnu/libm.so.6:ro
      - /opt/3x-ui/wsnet-runtime/libstdc++.so.6:/lib/aarch64-linux-gnu/libstdc++.so.6:ro
```

The login helper and SDK were built from public sources and tested in a Linux ARM64 container with networking disabled. The panel detected the pinned helper and rejected an offline sign-in with synthetic inputs. A successful vendor login and data transfer require an eligible account and have not been verified.
