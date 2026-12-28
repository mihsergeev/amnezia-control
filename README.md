<p align="center">
  <img src="docs/logo.png" alt="Amnezia Control" width="380" />
</p>

<p align="center">
  <b>Self-hosted web panel to manage a fleet of VPN servers</b> — deploy nodes, issue and revoke client configs, watch traffic and server health, all from one place. A replacement for managing servers by hand through the AmneziaVPN desktop client.
</p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/License-AGPL%20v3-blue" alt="License: AGPL v3" />
  <img src="https://img.shields.io/badge/backend-FastAPI-009688" alt="FastAPI" />
  <img src="https://img.shields.io/badge/frontend-React%20%2B%20Vite-61DAFB" alt="React + Vite" />
  <img src="https://img.shields.io/badge/deploy-Docker-2496ED" alt="Docker" />
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen" alt="PRs welcome" />
</p>

<p align="center"><a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/mihsergeev/amnezia-control/releases">Releases</a></p>

![Amnezia Control demo](docs/demo.gif)

Nodes are managed over plain SSH (no agent installed on them). Four protocols are supported side by side: **AmneziaWG**, **AmneziaWG 3.1**, **OpenVPN over Cloak**, and **XRay / REALITY**. Clients are issued in the AmneziaVPN `vpn://` format (with a scannable animated QR) and, for WireGuard, as a plain `.conf`.

## Why Amnezia Control

The [AmneziaVPN desktop client](https://amnezia.org) is great for personal use — set up a server, connect, share access. Amnezia Control is for when you run **several nodes for a team** and doing it by hand stops scaling.

| Capability | Desktop AmneziaVPN | Amnezia Control |
|---|:---:|:---:|
| Manage a whole server fleet | Partial | ✅ |
| Import existing servers (`vpn://` or bulk) | ❌ | ✅ |
| Clients from a single interface | ❌ | ✅ |
| Auto-expiring access | ❌ | ✅ |
| Pause & resume a client (keep the slot) | ❌ | ✅ |
| Traffic & node-health monitoring | ❌ | ✅ |
| Two-server cascade: enter in one country, exit in another | ❌ | ✅ |
| Encrypted AWG / REALITY cascades with link checks | ❌ | ✅ |
| Telegram & webhook alerts (server, cascade, clients gone, disk) | ❌ | ✅ |
| Config snapshots & one-click rollback | ❌ | ✅ |
| Scheduled backups & restore | ❌ | ✅ |
| Audit log & panel 2FA | ❌ | ✅ |

**What sets it apart**

- **Made for networks with DPI filtering.** The cascade wizard tests AmneziaWG 3.1, VLESS Reality and GRE independently through temporary tunnels and shows each result as it completes. Encrypted AmneziaWG 3.1 over UDP is the default; VLESS Reality over TCP is another encrypted option. Bare GRE remains an explicit unencrypted option. Sites of the entry's own country go straight from the entry by geo databases, the rest leaves through the exit in another country, and if the exit is down nothing leaks past it.
- **One screen for the whole fleet.** Groups, search by name, address, note or protocol, a problems filter, node load and disk right in the server card. A cascade exit is part of its entry and does not clutter the list.
- **Alerts you act on.** Short Telegram cards: what, where and why in three lines. Short blips are filtered out, one alert per outage and a message when it is over. Besides a dead server the panel catches what plain monitoring misses: a cascade that stopped passing traffic, clients disappearing from a node whose address is being blocked, a changed SSH host key.
- **Nothing extra on the nodes.** The panel works over plain SSH, with no agent. What it installs (protocol containers, cascade services) is removed from the same menu.
- **Safe to operate.** Config snapshots and rollback, scheduled backups with a self-test, an audit log, 2FA, and a password prompt for destructive actions.
- **Integration API** with per-key server scopes for issuing and revoking clients from your own systems.

> Independent open-source project — not affiliated with or endorsed by [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client).

---

## Features

**Servers & nodes**
- Add servers with one-command onboarding (auto-setup over SSH password, or a copy-paste root script)
- Import already-deployed servers from an AmneziaVPN "full access" `vpn://` link or a bulk host list
- Deploy AmneziaWG / AmneziaWG 3.1 / XRay / OpenVPN-over-Cloak to a clean server (build-on-target, config-preserving); a busy port is caught before the install starts, and the install window offers another one
- **OpenVPN over Cloak settings**: subnet, the OpenVPN and Cloak ports, a client profile (DNS, cipher, routes, extra directives) without reissuing certificates, router files (`.ovpn` + `ck-client.json`) for Keenetic/Entware and built-in diagnostics
- **AmneziaWG 3.1** as a separate protocol next to 2.0 and legacy: own container, port and subnet, so both versions run on one node. The AmneziaVPN app labels these connections "version 3.1"
- **In-place upgrade from 2.0 to 3.1** ("Upgrade to 3.1" on the 2.0 tab): same container, port, server key and subnet, with a snapshot taken first for rollback. 2.0 clients stop connecting afterwards and have to be reissued. Nodes installed back on 3.0 move to 3.1 with **Rebuild**
- AmneziaWG 3.1 is built from source at pinned tags and installs on old Docker too (19.03 and early 20.10)
- **Cascade of two servers** (**+ Cascade**): clients connect to the entry in one country and reach the internet from the exit server in another. Sites of the entry's country (its national domains and IP ranges) open from the entry directly, everything else leaves through the exit server's address. For Russia the entry also sends sites blocked there through the exit. The wizard picks both servers (or adds new ones), tests the link between them and defaults to encrypted AmneziaWG 3.1 with separate tunnel keys and optional UDP ports on each node. VLESS Reality is another encrypted option; bare GRE is explicitly marked unencrypted. Each transport has its own temporary tunnel and receiver-confirmed byte/time measurement. Missing prerequisites are reported as unavailable; the wizard does not install images for a probe or change existing clients. Successful AWG test ports are reused during installation. The panel then sets up both sides itself: a gateway with geo databases on the entry, the tunnel and internet access on the exit, all as systemd services. If the exit goes down, clients' traffic does not leak past it. The entry carries only TCP and UDP through the gateway, so clients' ping (ICMP) to internet hosts is blocked there instead of leaving from the entry's address. The card shows the route with a **Check the cascade** button that walks it (gateway, tunnel, internet through the exit, the address clients really go out from) and marks each step; a click on the exit in the route opens the exit server, and on the exit's card the entry opens the entry. **Remove the cascade** is in **More**. A cascade set up by hand (the panel only sees that clients go out in another country) gets the same button: it checks the clients' path from inside a VPN container, the exit address and country, and whether Google, Telegram, Instagram and YouTube open, with response times. The list shows each managed cascade once, with both server names and country flags. Open either node from the route to manage its own clients and protocols. For manually installed VLESS cascades the panel detects the configured peer, uses its inventory name when available, and accepts a custom name in server settings. Encryption and current link health are reported separately. Updating the panel preserves existing transports and client configurations; externally configured GRE-over-AWG links are protected from destructive reinstallation or removal
- Update the server core in one click; live deploy log
- Per-node resource monitoring: real CPU usage (with load average shown separately), RAM, disk, uptime - right on the card
- Organize servers into collapsible **groups** (folders) — by company, location, etc.

**Clients**
- Issue / revoke / reissue configs per protocol, with search, sorting and notes
- **Rename a client** from its menu; the new name is written to the node too, so the AmneziaVPN app shows it
- **Bulk revoke**: tick clients in the list and revoke them in one go
- **Paused clients across the fleet**: the Search page has a **Paused** button that lists every paused client on all servers with the time it was paused, and resumes them right there; regular search marks paused clients too. A click on a found client opens it: the server's Clients window shows just this client with all its actions
- **Remove a protocol** from a node with all its clients: in the server card under **More**, away from issuing configs (password required; a config snapshot is kept on the node)
- Animated QR in the exact AmneziaVPN format the app scans, plus plain `.conf` for WireGuard
- **Send a config as a one-time link** instead of a file in a messenger: host [sup3rS3cretMes5age](https://github.com/algolia/sup3rS3cretMes5age) or [Password Pusher](https://github.com/pglombardo/PasswordPusher) yourself, add its address under ⚙ → Config links, and the config window gets a **Link** button. The link opens once and expires by itself in 7 days; the audit log records who sent which client, not the config
- **Expiry**: set a lifetime per client (7 / 30 / 90 days or a custom date) — a background task auto-revokes on the node when it lapses
- **Per-client traffic history** (AmneziaWG & OpenVPN) with a speed chart and cumulative totals
- **Top clients by traffic** across all servers on the dashboard
- **Torrent blocking** per server (a checkbox in "Edit server"): AmneziaWG and OpenVPN containers drop clients' torrent traffic (peer handshake, DHT, HTTP and UDP trackers). Whoever downloads gets a "torrent" mark in the client list and an alert with the client's name, at most once a day. Optionally the panel pauses such a client by itself. Encrypted torrents and HTTPS trackers may get through, XRay clients are not covered

**Monitoring & alerts**

Server alerts are off by default, including existing servers after upgrading to
0.82.0. Enable "Send alerts for this server" in "Edit server" for each server
you want to monitor. Cascade alerts are enabled when either endpoint is opted
in. Torrent blocking works independently. Panel security and backup alerts are
global and use the configured channels.
- Overview dashboard: aggregate traffic and online-clients charts (24 h), per-server breakdown
- **Server-down alerts** and **low-disk alerts** to Telegram and/or a webhook, configured from the UI. Every alert is a short card: level, server, what happened, one line of detail. Alerts come in English or Russian, set in ⚙ > Alerts
  - The server-down alert fires after 30 minutes of continuous unreachability by default. Failed deliveries are retried on the next monitoring pass. The separate **Clients gone** alert requires at least 8 clients in its historical baseline by default.
- **"Clients gone" alert**: the node still answers, but far fewer clients are active than at the same time yesterday and a week ago. This is what it looks like when ISPs start blocking a node's address. One alert per drop, at most once a day per server, and no "clients are back" message
- **"Cascade down" alert**: the panel checks every cascade from its entry every 2 minutes and alerts with the reason when traffic has not gone through the exit for 10 minutes, then says when it works again
- **"External address of VPN clients has changed" alert**: clients of the server go out from another address, for example after a tunnel configured by hand went down. Checked once an hour and confirmed by a second check

**Operations & security**
- **Two-factor auth (TOTP)** for panel login
- Action **audit log** (who issued / revoked / deployed / deleted, and when)
- **Debug logs** in the settings menu: filter operation failures, inspect their stages, and download a support ZIP. Only fixed error categories and allowlisted metadata are retained; raw commands, configurations, credentials, server names, domains, and addresses are excluded. Access requires panel login; logs survive restarts and are limited to seven days and 5 MiB. Captures new failures after the update.
- DB **backup & restore** (download an archive, or restore from one) + scheduled auto-backups with rotation
- **Dark / light theme** and **English / Russian** UI
- Edge TLS + IP allow-list via `caddy-docker-proxy` labels (or bring your own reverse proxy)

---

## Client connection diagnostics

Open the diagnostic action for a client in the panel and create a one-time link
when the client is ready. Ask them to enable the VPN on the affected device,
open the link, and run the browser check within 60 seconds. The panel combines
the result with available handshake and transfer counters for the selected
client. The operator who created the link can download the report as JSON.
Copy and share the link before closing the dialog. To see the result, reopen
the diagnostic action for the same client in the same panel tab.
The exit address comparison applies to the browser check. Routes for other sites
and apps may differ.

The diagnostic page and its check requests must be reachable from the client's
network. A reverse-proxy IP allow-list or external sign-in requirement can block
the link even when the authenticated panel is working for operators.

## IPv6 between cascade nodes

The cascade wizard defaults to IPv4. Select **IPv6** at the link step to use IPv6
only between the entry and exit. SSH management addresses and existing IPv4 VPN
client profiles stay unchanged. AWG, VLESS Reality and GRE support this choice;
GRE uses an IPv6 outer tunnel with an IPv4 inner network.

The entry and exit need a common IP family for the interserver link. The wizard checks this when the connection step opens. To build an AWG cascade, first run a successful transport check with the endpoints and UDP ports you intend to use. If a check fails, download its diagnostic report from the result. It lists what each server observed. For an installed cascade, open **Check cascade** to download a report of the server-side route checks.

The AmneziaWG connectivity check sends 32 KiB through a temporary tunnel. The entry verifies the exit's acknowledgement and checksum. The wizard uses this result to decide whether the cascade can be created. A separate, optional speed test sends up to 20 MiB. If it reaches the time limit, the wizard estimates the transfer rate from the bytes confirmed by the exit.

Leave both IPv6 fields empty to discover a single stable global IPv6 address on
each server, or enter the addresses explicitly when a server has several prefixes.
Both addresses must be reachable from the opposite node and match the outgoing
route's source address. Missing or ambiguous addresses, unavailable IPv6 routes,
and failed probes are reported without silently retrying over IPv4. Existing
cascades keep their saved address family and endpoints during reinstallations.

## Docker image downloads for cascades

The installer and the wizard's **Prepare and check** action use cached pinned
images first. Downloads and retries have time limits. If a download fails, the
panel reports DNS, network, TLS, timeout or digest errors. The installation log
also shows separate HTTPS checks from the node over IPv4 and IPv6. Docker
confirms the download of the pinned image. The panel leaves the node's resolver
and Docker daemon configuration intact.

You can set `VPNPANEL_XRAY_REGISTRY_MIRROR` in the backend process environment.
For a Compose deployment, set it under `services.backend.environment` in a
Compose override. Use a repository reference such as
`registry.example.test/cache/xray-core`. The panel appends its pinned digest.
The registry must be reachable from the nodes and serve a copy of the same OCI
index and layers. The upstream GHCR image remains the first download source.
Keep the mirror available when using it to install cascades, and retain its
cached image on the nodes for restart and recovery.

## Server country and cascade routing

Leave **Server country** empty for automatic detection. The panel first looks up
the SSH management address. If it cannot locate that address, a successful SSH
check queries fixed public IP services from the managed host itself and looks
up that public egress. This never changes the SSH target and never uses the VPN
clients' cascade exit as the entry country. Enter a two-letter country code to
keep a manual choice across checks; clear it to restore automatic detection.

Changing server geography does not silently reload an active cascade. Open
**Configure routes** to select its entry country (empty means automatic), inspect
the actual gateway rules, and explicitly **Apply routes**. Each manual rule sends a domain or an IP network through the entry or through the exit, or **blocks** it in the gateway, for example networks known to probe for VPN servers. This briefly restarts
the gateway after validating its candidate configuration. The VPN transport,
tunnel keys, client profiles, and unrelated gateway settings are preserved.
The previous configuration is restored if the reload fails. Legacy saved entry
countries are retained until an administrator explicitly switches to automatic.

The editor distinguishes synchronized rules, changes pending application, and
unknown state. Unknown means the running configuration could not be confirmed
(for example SSH failure, ownership mismatch, pending recovery, a newer disk
edit, or custom rules that cannot be classified). Saved database geography is
not evidence of the currently applied rules. Use **Check the cascade** after
applying to verify the actual client path as well.

## Screenshots

![Overview dashboard](docs/screenshots/dashboard.png)

| Servers (dark) | Servers (light) |
|---|---|
| ![Servers](docs/screenshots/servers-dark.png) | ![Servers light](docs/screenshots/servers-light.png) |

**Cascade wizard** (earlier version shown): current versions default to encrypted AWG and also offer REALITY or explicitly unencrypted GRE:

| Link test | Cascade ready |
|---|---|
| ![Cascade link test](docs/screenshots/cascade-link.png) | ![Cascade ready](docs/screenshots/cascade-done.png) |

**Checking a running cascade** (the **Check the cascade** button next to the route) walks the route and marks each step, up to the address clients really go out from (asked from inside a VPN container on the entry); a broken part turns red and the verdict names the reason:

<img src="docs/screenshots/cascade-check.png" alt="Cascade check" width="620" />

**Alerts in Telegram**:

<img src="docs/screenshots/telegram-alerts.png" alt="Alerts in Telegram" width="520" />

| Clients | Server-down alerts | Two-factor auth |
|---|---|---|
| ![Clients](docs/screenshots/clients.png) | ![Alerts](docs/screenshots/alerts.png) | ![2FA](docs/screenshots/two-factor.png) |

| Deploy a protocol | Action log | Import servers |
|---|---|---|
| ![Deploy](docs/screenshots/deploy.png) | ![Action log](docs/screenshots/audit.png) | ![Import](docs/screenshots/import.png) |

**Issuing a client config** — an animated QR in the exact format the AmneziaVPN app scans, plus a plain `.conf` for the AmneziaWG / WireGuard apps:

| AmneziaWG `.conf` | AmneziaVPN app (`vpn://`) |
|---|---|
| ![Config .conf](docs/screenshots/issue-conf.png) | ![Config vpn://](docs/screenshots/issue-vpn.png) |

---

## Architecture

- **Backend** — Python 3.15, FastAPI, SQLAlchemy (async) + Alembic, node management over SSH via `asyncssh`
- **Database** — PostgreSQL 18 (SQLite in tests)
- **Frontend** — React + Vite + TypeScript, hand-rolled SVG charts, no UI framework
- **Delivery** — Docker Compose on a single host; the panel builds protocol images *on the target node* from the official `amneziavpn/*` base images, so only a tiny script travels over SSH

The panel holds its own SSH keypair and connects to each node as an unprivileged `acontrol` user (docker access via group or `sudo`). Client private keys for WireGuard/OpenVPN are generated **on the panel** — only the public key / CSR ever reaches a node.

---

## Requirements

- A Linux host for the panel with **Docker** and **Docker Compose** (v2)
- A reverse proxy for HTTPS (nginx / Caddy / Traefik) — an optional caddy-docker-proxy override is included
- VPN **nodes**: Linux with Docker; reachable over SSH from the panel

---

## Quick start

> **Requires** Docker Engine + the Compose plugin. On a fresh server: `curl -fsSL https://get.docker.com | sh`.

**Prebuilt images (fastest)** — multi-arch (amd64/arm64) images are published to GHCR on every release, so no local build:

```bash
git clone https://github.com/mihsergeev/amnezia-control.git acontrol && cd acontrol
cp .env.example .env && chmod 600 .env
# edit .env: set ACONTROL_ADMIN_PASSWORD, ACONTROL_DB_PASSWORD (openssl rand -hex 24),
# ACONTROL_JWT_SECRET (openssl rand -hex 32) and ACONTROL_PANEL_IP
docker compose pull && docker compose up -d
```

**Build from source** — same, but build the images yourself:

```bash
docker compose up -d --build
```

This is **standalone**: the panel is published on the host at `ACONTROL_BIND` (default `127.0.0.1:8080`). Open it at http://127.0.0.1:8080, or set `ACONTROL_BIND=0.0.0.0:8080` to expose it on all interfaces. Generate the JWT secret with `openssl rand -hex 32`. Pin a version with `ACONTROL_VERSION=` in `.env` (default `latest`).

### HTTPS / reverse proxy

The panel serves plain HTTP — **put a reverse proxy with TLS in front**. It's a login-protected control panel, so don't expose it over plain HTTP on the internet.

**HTTPS in one step (recommended) — bundled Caddy + a free [sslip.io](https://sslip.io) domain.** No domain of your own needed: sslip.io turns your server's IP into a hostname (dashes for dots — `203.0.113.10` → `203-0-113-10.sslip.io`), and a bundled Caddy fetches a real Let's Encrypt certificate for it automatically.

```bash
# in .env — use YOUR server's public IP with dashes:
#   ACONTROL_DOMAIN=203-0-113-10.sslip.io
# leave ACONTROL_ALLOW_IPS= empty to open it to everyone (login + 2FA guard it)
docker compose -f compose.yml -f compose.tls.yml up -d
```

Open `https://<your-ip-dashed>.sslip.io`. Ports **80 and 443 must be reachable** (Let's Encrypt validates over them). To **lock it to specific IPs** (everyone else gets 403), set an allow-list — no whitelist needed to just get going:

```bash
# in .env:
ACONTROL_ALLOW_IPS=203.0.113.10 198.51.100.0/24
```

(or put `COMPOSE_FILE=compose.yml:compose.tls.yml` in `.env` and just run `docker compose up -d`).

**Advanced — existing caddy-docker-proxy.** If you already run [caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy) — the *label-reading* proxy — an override joins its network and configures TLS + an IP allow-list via labels:

```bash
# in .env: set ACONTROL_DOMAIN, ACONTROL_ALLOW_IPS, and
# ACONTROL_CADDY_NETWORK (the network your caddy-docker-proxy watches), then:
docker compose -f compose.yml -f compose.caddy.yml up -d --build
```

(or put `COMPOSE_FILE=compose.yml:compose.caddy.yml` in `.env`). The panel's frontend must share the **same Docker network** as caddy-docker-proxy — set `ACONTROL_CADDY_NETWORK` if it isn't named `caddy`. Leave `ACONTROL_ALLOW_IPS` empty to allow from any IP (rely on the login + 2FA).

**IPv6 and the allow-list.** On a host with a public IPv6 address, Docker hands IPv6 connections to a container through its userland proxy whenever the Docker network the ports are published from has no IPv6. Caddy then sees the network gateway (`172.x.0.1`) instead of the client, so with an allow-list set every IPv6 client is refused, even one that is on the list. Do not work around that by adding Docker subnets (`172.16.0.0/12`) or private ranges to `ACONTROL_ALLOW_IPS`: every IPv6 client arrives from that gateway, and the panel opens to the whole IPv6 internet with only the login in front. Give the network IPv6 instead, and Docker forwards IPv6 with the real client address. For caddy-docker-proxy (Docker 27+ picks the IPv6 subnet itself):

```bash
docker network create --ipv6 caddy
```

An existing network can't be switched: stop the stacks attached to it, `docker network rm caddy`, create it again with `--ipv6` and bring the stacks back. If something on the same host must reach the panel through the proxy (a local health check), allow only that network's gateway as a `/32`, and only once the network has IPv6:

```bash
docker network inspect caddy -f '{{(index .IPAM.Config 0).Gateway}}'
```

The bundled Caddy (`compose.tls.yml`) publishes its ports from the panel's own network, which has no IPv6: with an allow-list set, IPv6 clients get 403. Reach the panel over IPv4, or enable IPv6 on that network in a compose override (`networks: internal: enable_ipv6: true`, Docker 27+).

**Any other proxy** (plain Caddy with a Caddyfile, nginx, Traefik) doesn't read these labels — use standalone mode instead: publish the port (`ACONTROL_BIND`) and point your proxy at it, or attach your proxy to the `acontrol_internal` network and proxy to `acontrol-frontend-1:80`. The proxy must replace `X-Forwarded-For` with the client address rather than append to it (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`; Caddy does this by default): the panel trusts Docker networks by default, so an appended header lets a client choose the address the sign-in limit and the audit log see. Keep containers you don't control off the networks that reach the panel frontend.

With nginx, raise its defaults as well: a node operation can take several minutes, and a restored backup is larger than 1 MB. On a timeout the browser gets an error while the operation still completes, so a repeated click can issue a second client.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 800s;
    proxy_send_timeout 800s;
    client_max_body_size 200m;
    proxy_request_buffering off;
}
```

---

## Adding a VPN node

Add the server in the panel (name, host, SSH port, SSH user) and pick a setup method:

1. **With a script** (recommended for a fresh node) — save, then run the shown script as **root** on the node (SSH in and paste it). It **creates the SSH user**, installs the panel's key and, when selected, adds source-specific SSH firewall permissions. Then click **Check** on the card. The script can also prepare access when the current firewall blocks the panel.
2. **Auto-setup by SSH password** — the panel connects once with the given user's password, installs its key and confirms a separate key-authenticated connection before reporting success. The password is not stored. The user must already exist with a password, and the node needs `PasswordAuthentication yes`.

You can also **import** existing AmneziaVPN servers via their "full access" `vpn://` link, or add many at once from a `host:port user password` list. The panel shows the SSH key fingerprint of every new server first and sends a password only to the servers you confirm.

**SSH access settings** choose direct access or one existing, directly reachable node as a jump. The latter carries panel management connections: checks, metrics, protocol operations and website diagnostics. The panel creates a separate key and restricted forwarding account for each target; private keys stay in the panel, and existing VPN client profiles stay unchanged. Prepare a new jump route after running the target's setup script. Forwarding is limited to that target's SSH address and port; host keys are checked separately on both nodes. OpenSSH with an included `sshd_config.d` directory and a systemd reload operation is required for the scoped forwarding role.

Advanced settings choose the management key's allowed IP/CIDR sources and whether to add SSH firewall permissions or leave the firewall untouched. Set `ACONTROL_PANEL_IP` for the default source policy, or select an explicit source list. Unrestricted key sources are a separate, explicit choice. Existing rules and other users' keys are preserved; the panel does not enable, disable or reset the firewall. These key restrictions do not close SSH access provided by other keys or existing broad firewall rules.

Changes to existing SSH access require a preview and a separate connection check, with a recovery journal and rollback of the operation's own key and firewall changes. An unavailable old endpoint can be corrected without deleting its server or client metadata. Retired forwarding keys are revoked where the old jump is reachable; an unconfirmed revocation produces a warning. Empty, locked system accounts and their restrictive drop-ins may remain. See the [SSH access guide](docs/ssh-access.html).

> The **VPN port** is opened for clients by the protocol deployment step (Docker publish + ufw / firewalld). SSH access policy is configured separately.

---

## Configuration

Set in `.env` (see [`.env.example`](.env.example)):

| Variable | Default | Meaning |
|---|---|---|
| `ACONTROL_ADMIN_USER` / `ACONTROL_ADMIN_PASSWORD` | `admin` / — | Panel login |
| `ACONTROL_DB_PASSWORD` | — | PostgreSQL password (internal) |
| `ACONTROL_JWT_SECRET` | — | JWT signing secret (32+ random bytes) |
| `ACONTROL_PANEL_IP` | — | Public IP of the panel (written into node firewall rules) |
| `ACONTROL_BIND` | `127.0.0.1:8080` | Host address and port the panel is published on in standalone mode (`0.0.0.0:8080` = all interfaces, plain HTTP) |
| `ACONTROL_VERSION` | `latest` | Image tag for prebuilt GHCR images; pin an exact version (e.g. `0.55.7`) for reproducible deploys |
| `ACONTROL_DOMAIN` | (empty) | Panel domain for edge TLS (`compose.tls.yml` / `compose.caddy.yml`); leave empty in standalone mode |
| `ACONTROL_ALLOW_IPS` | (empty) | Edge IP allow-list, space-separated IPs/CIDRs (empty = open to everyone) |
| `ACONTROL_CADDY_NETWORK` | `caddy` | Docker network of an existing caddy-docker-proxy (`compose.caddy.yml` only) |
| `ACONTROL_PANEL_URL` | `https://<ACONTROL_DOMAIN>` | Public URL of the panel for links in alerts and the watchdog heartbeat; empty when no domain is set |
| `ACONTROL_API_DOCS` | `1` | Swagger/OpenAPI at `/api/docs` (0 = off) |
| `ACONTROL_TRUSTED_PROXIES` | (empty) | Proxies trusted in `X-Forwarded-For`; empty = loopback and Docker networks. Add your own proxy if it reaches the panel from another network |
| `ACONTROL_DEFAULT_SSH_USER` | `acontrol` | Prefilled SSH user for new servers |
| `ACONTROL_STATS_INTERVAL` | `300` | Metrics/monitoring interval, seconds (0 = off) |
| `ACONTROL_EXPIRY_INTERVAL` | `300` | Expired-client auto-revoke scan, seconds (0 = off) |
| `ACONTROL_DISK_ALERT_PERCENT` | `90` | Low-disk alert threshold, % (0 = off) |
| `ACONTROL_ONLINE_DROP_PERCENT` | `35` | "Clients gone" alert: active clients in the last 2 h at or below this % of the same hours yesterday and a week ago, node still answering (0 = off) |
| `ACONTROL_ONLINE_DROP_MIN_CLIENTS` | `8` | Check only nodes that had at least this many active clients yesterday and a week ago |
| `ACONTROL_BACKUP_INTERVAL_HOURS` | `24` | Auto-backup interval (0 = off) |
| `ACONTROL_BACKUP_KEEP` | `14` | Auto-backups to keep |
| `ACONTROL_BACKUP_INCLUDE_TRAFFIC` | `0` | 1 = include traffic history in backups (can be hundreds of MB) |
| `ACONTROL_PG_SHARED_BUFFERS` / `ACONTROL_PG_EFFECTIVE_CACHE` | `256MB` / `1536MB` | PostgreSQL `shared_buffers` / `effective_cache_size` |
| `ACONTROL_PG_WORK_MEM` / `ACONTROL_PG_MAINT_MEM` | `16MB` / `128MB` | PostgreSQL `work_mem` / `maintenance_work_mem` |
| `ACONTROL_ADMIN_PASSWORD_RESET` | `0` | Break-glass reset of the admin password and 2FA (see *Security notes*) |
| `COMPOSE_FILE` | (empty) | Compose files a plain `docker compose` uses, e.g. `compose.yml:compose.tls.yml` |

The `ACONTROL_PG_*` defaults suit a small cloud VM; raise them on a bigger host. Telegram / webhook alert channels are configured **from the UI** (⚙ > Alerts) and stored in the DB.

---

## Integration API

Other systems (a billing panel, your own portal) can manage AmneziaWG clients over
a versioned HTTP API at `/api/v1`. Interactive docs are at **`/api/docs`** and the
OpenAPI schema is at **`/api/openapi.json`**. Set `ACONTROL_API_DOCS=0` in `.env`
to turn off Swagger/OpenAPI while keeping the API enabled.

Create a **Client operations** key (`clients` scope) in the panel under **API keys**.
It is shown once and only a hash is kept. Use **Edit** to limit it to the servers
it needs and give it an expiry date. Send it in the `X-API-Key` header.
`GET /api/v1/servers` lists the available server IDs. Requests for servers
outside the key's scope return `404`.

Choose the client path for the protocol running on the server:

- AmneziaWG (the existing integration path) uses `/api/v1/servers/{server_id}/clients`.
- AmneziaWG 3 (3.0 and 3.1) uses `/api/v1/servers/{server_id}/awg3/clients`.

Use the corresponding path when both protocols run on one server. AWG3 uses the
same container detection as the panel. A standard `amnezia-awg3` container
needs no renaming. Live AWG3 operations return `409` if the panel cannot detect
a running AWG3 container.

| Method | Path after the client path | Result |
| --- | --- | --- |
| `GET` | No suffix | `200` with active and paused clients. `has_config` indicates a stored profile. |
| `POST` | No suffix | `201` with `client` (including `public_key`), `config` and `config_amnezia`. Send JSON with `name` and optional `expires_at` (an ISO 8601 timestamp). |
| `GET` | `/config?public_key=…` | `200` with `name`, `config` and `config_amnezia`, or `404` if the panel has no stored profile. |
| `DELETE` | `?public_key=…` | `204`, including on a repeated revocation. |
| `POST` | `/pause?public_key=…` | `204`. |
| `POST` | `/resume?public_key=…` | `204`. The previous profile works again. |

URL-encode `public_key` (base64 can contain `/`, `+` and `=`). `config` is the
`.conf` text and `config_amnezia` is the `vpn://` link. Both contain private
client credentials. For AWG3, both responses include `Cache-Control: no-store`.

To issue an AWG3 client, set `PANEL_URL` to the panel's HTTPS URL and set
`SERVER_ID` and `API_KEY`. The example prints the response file's name only.

```bash
(
  set +x
  : "${PANEL_URL:?}" "${SERVER_ID:?}" "${API_KEY:?}"
  umask 077
  response_file=$(mktemp ./awg3-client.XXXXXX) || exit
  printf 'X-API-Key: %s\n' "$API_KEY" | curl -q --fail --silent --show-error \
    -H @- -H 'Content-Type: application/json' --data '{"name":"test-client"}' \
    --output "$response_file" "${PANEL_URL%/}/api/v1/servers/$SERVER_ID/awg3/clients" &&
    printf '%s\n' "$response_file"
)
```

A key's permissions are deliberately narrow: it may list servers and issue,
fetch, revoke, pause and resume clients — it **cannot** deploy or delete servers,
change settings, export full access, or create further keys. Revoke a key at any
time from the same page; everything it did is in the audit log as `apikey:<name>`.

### Monitoring

Create a **Statistics only** key for a dashboard or scheduled report. Send it in
`X-API-Key` to `/api/stats/overview`, `/api/stats/history`, `/api/stats/nodes`,
`/api/stats/node-history` or `/api/stats/top-clients`. The key respects the
server and expiry restrictions in the key editor. Use repeated `server_id`
parameters to request specific servers. Monitoring keys cannot use `/api/v1`,
and top clients use pseudonymous identifiers for monitoring requests.

The Overview shows CPU, memory usage and 1-minute load average for the selected
node. The existing collector records samples, with the same retention as
traffic history. Resource history starts after upgrading.

### Rolling back AmneziaWG 3.1

Installing 3.1 is **additive**: it brings up a separate container
(`amnezia-awg3`) with its own port, subnet and config directory. Running
2.0/legacy containers are neither recreated nor reconfigured. Verified on a live
production node: after the install the 2.0 container kept the same container ID,
the same config hash, the same clients and live handshakes.

Before installing, the panel snapshots **every AmneziaWG container on the node**
(`~/.acontrol/snapshots/...`), and the target port is checked up front: if another
container or a host process already holds it, the deploy refuses to start
(otherwise the script would remove whoever occupies that port).

To roll 3.1 back completely, on the node:

```bash
sudo docker rm -f amnezia-awg3
sudo systemctl disable --now awg3-up.service && sudo rm -f /etc/systemd/system/awg3-up.service && sudo systemctl daemon-reload
sudo rm -rf /opt/amnezia/awg3 /opt/acontrol/build-awg3 /opt/acontrol/awg3-version
sudo docker rmi acontrol-awg3
sudo ufw delete allow <3.1 port>/udp   # if you use ufw
```

None of this touches 2.0 clients. To restore a **config** (rather than remove the
protocol), use "Roll back" on the protocol tab in the panel — it lists snapshots.

### Replacing the OpenVPN server certificate

Servers installed by the AmneziaVPN application, and by older versions of the panel, have an OpenVPN server certificate valid for 825 days. When it ends, no client can connect. The panel sends an alert 30 days ahead if alerts are on for the server. To issue a new certificate for 10 years, run this on the node:

```bash
C=amnezia-openvpn-cloak   # acontrol-openvpn-native for OpenVPN without Cloak
sudo docker exec -i $C sh -es <<'EOF'
D=/opt/amnezia/openvpn
N=$(basename "$(sed -n 's/^cert *//p' $D/server.conf)" .crt)
cd /usr/share/easy-rsa
export EASYRSA_PKI=$D/pki EASYRSA_BATCH=1 EASYRSA_CERT_EXPIRE=3650
cp -p $D/$N.crt $D/$N.crt.old
mv $D/pki/issued/$N.crt $D/pki/issued/$N.crt.old
./easyrsa sign-req server $N
cp $D/pki/issued/$N.crt $D/$N.crt
EOF
sudo docker restart $C
```

The key and the CA stay the same, so clients keep their profiles and only reconnect. If the CA itself is ending, reinstall the protocol and issue new profiles.

## Security notes

- Set a strong `ACONTROL_JWT_SECRET` (`openssl rand -hex 32`) and admin password — **the panel refuses to start** on empty/default values.
- Change the admin password from the UI (⚙ > Change password); it invalidates all existing sessions. Enable **2FA** (⚙ > Two-factor authentication).
- The panel **pins each node's SSH host key** on first connect (TOFU) and verifies it after. If you rebuild a node, delete its line from `data/ssh/known_hosts` so the new key can be pinned. When a new server is set up with a password, the panel first shows the host key fingerprint and sends the SSH and sudo passwords only after you confirm it, even if a background check has already pinned that key (compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server). Imports from links or a host list work the same way.
- Keep the edge **IP allow-list** tight (Caddy labels) — an **empty** `ACONTROL_ALLOW_IPS` means "allow all", leaving only the login in front.
- Never put Docker subnets (`172.16.0.0/12`) or private ranges into `ACONTROL_ALLOW_IPS`. On a host with IPv6 they let every IPv6 client in (see *IPv6 and the allow-list* above).
- Put **HTTPS** in front (Caddy edge or your own proxy) — the full-access link and QR configs are secrets in transit.
- The **"Full access" export** produces a `vpn://` link containing a private SSH key that is root-equivalent on the node — treat it like a secret. It uses a dedicated key that works from any address and does not expire; regenerating invalidates the old one. Revoke it with "Revoke full access" in the server menu; deleting a server with key removal also removes it.
- DB backups (`db.json`) contain secrets (password hash, client private keys, panel SSH key) — store them safely; the auto-backups dir is `0700`.
- **Security events** — brute-force lockout, a node's host key changing (possible MITM), and password change are written to the **audit log** and sent to your **Telegram/webhook alerts** (⚙ > Alerts) if configured. Watch for them.
- **Lost the password *and* 2FA?** Set `ACONTROL_ADMIN_PASSWORD_RESET=1` (with a new `ACONTROL_ADMIN_PASSWORD`) and run `docker compose up -d` once to reset the password and disable 2FA, then set it back to `0` and run `docker compose up -d` again. A plain `docker compose restart` does not re-read `.env`, so it won't apply the flag.

---

## Backups

All backup actions are in the ⚙ menu in the header.

- **⚙ > Download backup** grabs a `tar.gz` with a JSON dump of all tables plus the panel's SSH key.
- **⚙ > Restore from file** replaces the current state from such an archive.
- Scheduled auto-backups are written to `./data/backups` with rotation; browse and download them from **⚙ > Auto backups**.

---

## Updating

**From the web interface.** For installs using prebuilt images, [enable the host updater](docs/panel-updater.md). Confirm the update in Settings → Updates with your password and a current 2FA code. The updater verifies both images, takes a backup, and rolls back if the new stack fails its checks.

Open **Settings > Updates** to see the installed version and the latest stable GitHub release. The backend checks automatically when the signed-in panel opens, caches the result and supports a manual check. The release link opens its notes on GitHub. To disable these requests to `api.github.com`, set `VPNPANEL_RELEASE_CHECK_ENABLED=false` in the backend service's environment.

Grab a DB backup first (**⚙ > Download backup**) as a restore point, and read the [CHANGELOG](CHANGELOG.md) for the versions you skip.

**Going back.** A migrated database does not open in an older version, so changing the image tag alone is not enough. Set the previous version, start it with an empty database (keep the old one: rename the volume or the directory instead of deleting it), sign in with the initial account and restore the backup taken before the update.

**Prebuilt images (default).** Update the checkout so the compose files match the release, then pull the new images. With `ACONTROL_VERSION=latest` in `.env` this takes the newest release; if you pinned a version, change `ACONTROL_VERSION` to the one you want first:

```bash
cd acontrol
git pull
docker compose pull && docker compose up -d
```

If the host updater is enabled, `compose.updater.images.yml` pins the images by digest and `ACONTROL_VERSION` has no effect. Update from the panel, or [reset that file first](docs/panel-updater.md).

**Build from source.** Check out the release tag and rebuild:

```bash
cd acontrol
git fetch --tags && git checkout vX.Y.Z
docker compose up -d --build
```

Database migrations run automatically on backend startup.

- **Overrides.** If you run the panel with `compose.tls.yml` or `compose.caddy.yml`, keep it in `COMPOSE_FILE` in `.env` (e.g. `COMPOSE_FILE=compose.yml:compose.tls.yml`), otherwise a plain `docker compose up -d` brings the panel up from `compose.yml` alone, without the proxy. Or pass the files every time: `docker compose -f compose.yml -f compose.tls.yml ...`.
- **PostgreSQL major upgrades.** A new PostgreSQL major version can't open the old data directory as is. Before an update that changes the `db` image major version, read the CHANGELOG entry for it and follow its migration steps.

## Development

```bash
# backend
cd backend
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m uvicorn app.main:app --reload   # http://localhost:8000/api/docs
.venv/bin/python -m pytest

# frontend (proxies /api to :8000)
cd frontend
npm install
npm run dev                                          # http://localhost:5173
```

DB migrations (Alembic) run automatically on backend startup.

The backend image installs its dependencies only from `backend/requirements.lock`
(pinned, with hashes). After changing dependencies in `pyproject.toml`, or to pick
up library updates, regenerate it for the image's platform:

```bash
cd backend
docker run --rm -v "$PWD:/w" -w /w python:3.15-slim sh -c \
  "pip install -q pip-tools && pip-compile -q --generate-hashes --strip-extras \
   --allow-unsafe --no-header -U -o requirements.lock pyproject.toml"
```

---

## Contributing

Issues and pull requests are welcome.

1. Fork, create a branch.
2. Backend: `cd backend && pytest` must pass; keep it typed and minimal.
3. Frontend: `cd frontend && npm run build` must pass (`tsc` + `vite`).
4. Keep the UI bilingual — add both the Russian source string and its English translation in `frontend/src/i18n.tsx`.

For larger changes, open an issue first to discuss the direction.

## AmneziaWG settings

See [deployment, advanced parameters and reversible settings changes](docs/awg-settings.html) (English and Russian).

## License

**GNU AGPL-3.0** — see [`LICENSE`](LICENSE). You may self-host and modify it freely; if you run a modified version as a network service, you must make your source available to its users (AGPL §13).
