# xboard-node

Node backend for [Xboard](https://github.com/cedar2025/Xboard). Supports `sing-box` / `xray-core` dual kernels.

> **Disclaimer**: This project is for educational and learning purposes only.

## Features

- Protocols: V2Ray family, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS
- Sync: WebSocket push + REST polling dual channel
- User controls: speed limit, device limit, alive-IP tracking, hot update
- Deploy modes: node mode, machine mode, standalone mode
- Multi-instance: single process binding multiple panels / nodes

## Install

### Docker (including an Alpine host with Docker)

Use a published, versioned image. Copy `config.yml.example` to `config.yml` and
configure the machine instance; do not commit credentials.

```bash
VERSION=v1.13-mydss.1
docker run -d --name xboard-node --restart=always --network=host \
  -v "$PWD/config.yml:/etc/xboard-node/config.yml:ro" \
  "ghcr.io/mydss-dev/xboard-node:${VERSION}"
```

### Installer (Linux with systemd)

Use the machine install command from your XBoard admin panel. It installs
the script and both binaries from the exact same release. On a Debian/Ubuntu
test host the equivalent flow is:

```bash
VERSION=v1.13-mydss.1
curl -fsSLo install.sh "https://github.com/mydss-dev/Xboard-Node/releases/download/${VERSION}/install.sh" &&
  sudo bash install.sh --version "$VERSION" --mode machine \
    --panel https://panel.example.com --token TOKEN --machine-id 1
```

Use `bash` directly when already root. This installer does not support
Alpine/OpenRC. Use a fresh test machine first.

### Preparing an owned release

A version tag triggers tests on Linux, AMD64/ARM64 builds, and a draft GitHub
Release with `install.sh`, both binaries for each architecture, and SHA-256
files. Check that all assets exist before publishing the release and before
enabling that panel install command. `xbctl upgrade --version <tag>` uses the
owned release and verifies both binaries before replacing installed files.

## xbctl

Run `xbctl` after installation for help. Common commands:

```bash
xbctl list                          # list all instances
xbctl status                        # running status
xbctl bind add-node --panel URL --token TOKEN --node-id 1
xbctl bind add-machine --panel URL --token TOKEN --machine-id 1
xbctl bind remove-node --panel URL --node-id 1
xbctl service restart
```

## Configuration

Legacy single-panel config is fully compatible. Appending bindings auto-migrates to `instances` format. See `config.yml.example`.

## Extensions

- Custom routes: [docs-custom-routes.md](docs-custom-routes.md)
- Custom outbounds: [docs-custom-outbounds.md](docs-custom-outbounds.md)
- DNS providers (ACME DNS-01): [docs-dns-providers.md](docs-dns-providers.md)

## License

MPL-2.0.
