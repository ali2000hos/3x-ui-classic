![3X-UI Classic](media/classic/header.png)

<p align="center">
<a href="README.md">English</a> · <a href="README.fa_IR.md">فارسی</a> · <a href="README.ar_EG.md">العربية</a> · <a href="README.zh_CN.md">中文</a> · <a href="README.es_ES.md">Español</a> · <a href="README.ru_RU.md">Русский</a>
</p>

# 3X-UI Classic

Manage **one Linux server** from the familiar 3X-UI 2.9 interface. Set client quotas, publish subscription links, route traffic through local processes and preview Nginx changes before applying them.

[Quick start](#quick-start) · [Screenshots](docs/GALLERY.md) · [Operations](OPERATIONS.md) · [Documentation](docs/README.md) · [Development](AGENTS.md)

> [!IMPORTANT]
> **Source preview.** This independent fork starts from [MHSanaei/3x-ui v2.9.4](https://github.com/MHSanaei/3x-ui/tree/v2.9.4). The panel still reports 2.9.4. Use the Git commit to identify your build. Keep an independent backup and test in isolation before deployment. Upstream 3.x installation commands target a different project.

[![Core Manager showing the local Xray process and available Aether, Paqet and Tor versions](media/classic/en-cores.png)](docs/GALLERY.md)

## What you can manage

| Task | Where to start |
|---|---|
| Create inbounds, set traffic limits and expiry, or issue client links | Inbounds and [subscriptions](OPERATIONS.md) |
| Configure DNS, routing rules, outbounds, reverse tunnels and balancers | Xray Configs |
| Run Aether, Paqet or a system Tor client and connect local SOCKS outputs to Xray | [Core Manager](docs/CORE_MANAGER.md) |
| Share port 443 across domains with TLS, Cloudflare rules, optional HTTP/3 and per-route User-Agent filtering | [Domains & backups](docs/LOCAL_SERVICES.md) |
| Schedule SQLite snapshots, include local core data and download age-encrypted archives | [Backup and recovery](OPERATIONS.md) |
| Integrate automation with scoped API tokens and opt-in MCP | [Access and automation](OPERATIONS.md) |

## Quick start

**Docker warning.** A new database without initial credentials uses `admin/admin`. Set both `XUI_INIT_USERNAME` and `XUI_INIT_PASSWORD` before first start. The supplied Compose file uses host networking. [Local release checks](docs/PHASE12.md)

Use Git and Docker on a trusted build machine matching your Linux target architecture. The build downloads dependencies, Xray and geo data.

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
./scripts/package.sh
```

This creates an archive and its `.sha256` file in `dist/`. For an isolated local trial, follow the [Docker instructions](OPERATIONS.md#docker). For a new **Linux amd64** host, review the scripts first, then run from the checkout on that host.

```sh
(cd dist && sha256sum -c x-ui-linux-amd64.tar.gz.sha256)
sudo bash ./install.sh --no-ssl ./dist/x-ui-linux-amd64.tar.gz
```

Use `arm64` for an ARM64 build. The installer prints private credentials and a random URL. This fresh installation binds the panel to loopback. Use an SSH tunnel or a TLS reverse proxy. For an existing installation, follow the [upgrade procedure](OPERATIONS.md#upgrade).

## Before you deploy

- Core downloads require administrator action. Paqet is experimental and may require elevated network privileges.
- Nginx management, scheduled backups and MCP start disabled. Keep the age private key off the server. Plaintext archives can expose credentials.
- Local tests cover Go, JavaScript, browser flows and isolated Linux services. Public DNS, certificate issuance and connectivity depend on your deployment. See the [roadmap](docs/ROADMAP.md).

[Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [Credits](docs/CREDITS.md) · [GPL-3.0](LICENSE)
