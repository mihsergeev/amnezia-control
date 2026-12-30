# Changelog

All notable changes to Amnezia Control are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project follows
[Semantic Versioning](https://semver.org/).

## [0.84.119] - 2026-12-30

### Fixed

- WireGuard and OpenVPN installed by the panel come back after a crash of the Docker daemon. Docker takes such a crash for a stop by hand and leaves containers with the `unless-stopped` policy down. The policy of installed protocols is changed in the background, without a restart.
- AWG cascades: the link between the servers is back in a few seconds after Docker is restarted, updated or crashes. It used to take up to 35 seconds. Installed cascades are updated in the background, without a break in the connection.
- Packets with the inner addresses of VPN clients no longer leave the container while the protocol starts, restarts or has lost its tunnel. On the entry of a cascade such packets, with the address of the site as their source, went out through the external interface of the server. Requests of the clients did not. Connections opened in the first moments no longer hang either. Applies to AmneziaWG, WireGuard and OpenVPN installed by the panel, after the protocol is updated or reinstalled.

## [0.84.118] - 2026-12-28

### Added

- An alert when VPN clients of a server start to go out from another external address, for example after a manually configured tunnel went down or the provider changed the route. The change has to be confirmed by a second check. Cascades set up by the panel keep their own alert.

### Fixed

- A connection to a node that freezes during sampling is replaced with a new one after 9 seconds. The panel used to wait for 40 seconds and lose the sample, while all the other nodes waited for the next cycle.
- A connection lost halfway through sampling no longer looks like a node without protocols.
- A command on a node can return at most 32 MB. A broken or compromised node could exhaust the memory of the panel.
- A DNS failure no longer makes the own address of a server look like the exit of a tunnel.
- Cascades: `firewall-cmd --reload` on an entry with direct rules or `FirewallBackend=iptables`, and a restart of firewalld, no longer let clients out past the cascade until the rules are restored. On entries with firewalld the same ban is repeated in an nftables table of its own. The scripts on the entries are updated automatically.
- Cascades can be installed and checked on nodes with Python 3.6 (RHEL 8 and its clones).
- The routes of a cascade are read from nodes with Python 3.7-3.10 as well.
- Installation scripts left by earlier versions are also deleted on nodes where `~/.acontrol` is a symlink.

## [0.84.117] - 2026-12-28

### Security

- Installation scripts no longer stay on the nodes. `~/.acontrol/<protocol>/run.sh` contains keys of the server; it now removes itself when it starts, and the panel deletes the scripts left by earlier versions. The logs stay.
- The version tag and `latest` are put on an image only after the published image has passed the smoke test on both platforms and has been attested. A broken image could get the tags before the test.

### Added

- An alert 30 days before the OpenVPN server certificate or its CA expires, repeated weekly. Servers set up by the AmneziaVPN application have a certificate for 825 days, and after that no client can connect. The README explains how to replace it without new client profiles.

### Fixed

- A restart of the panel during the installation or update of a protocol no longer loses the result: the panel goes on watching the node, sends the alert about a failure and refreshes the server card.

### Changed

- Dependabot no longer proposes a new major version of PostgreSQL. It does not start on the data of the previous one and needs a separate release with a migration.

## [0.84.116] - 2026-12-27

### Security

- A cascade entry keeps every known Docker network behind the gateway when Docker does not answer. Clients of `amnezia-dns-net` could go out directly after a reboot at such a moment. A protocol whose traffic bypasses the exit is now reported by the cascade check.
- Removing a protocol asks for the password and the 2FA code before it waits for the node, so a code cannot expire in the queue.

### Fixed

- The cascade wizard could not add a new server by password: since 0.84.115 the panel requires a confirmed SSH key fingerprint and the wizard did not ask for it. It now shows the fingerprint and sends the password only after you confirm.
- Updating or reinstalling AmneziaWG no longer removes another container that uses the same UDP port. The operation stops and names that container.
- Updates of AmneziaWG and OpenVPN over Cloak keep the published address of the container, not only its port. The firewall is opened for the actual port, after the container has started.
- A config snapshot with another port or subnet is not restored over a running container.
- After a restore from a backup, clients whose term has expired are not revoked for 7 days. Extending a client after the backup was made used to be lost, and the panel deleted its keys at once. The panel sends an alert with the names instead.
- A restore keeps traffic history only for servers that are still the same nodes, and a damaged archive is noticed even if the damage is after the data.
- A backup with traffic history that is too big to restore is made again without the history.
- Two devices on one OpenVPN profile no longer inflate the traffic of the panel.
- Traffic charts no longer lose the traffic of an interval in which both a panel restart and a counter reset happened.
- A cascade interrupted by a panel restart is monitored again, a hanging check is reported as a failure, and the watcher does not take a gateway installed by another panel for its own.
- Forced removal of a cascade cleans the exit when the connection to the entry is lost halfway.
- A failed gateway service on the entry starts again without a reboot. An interrupted update of the geo databases does not leave files behind.
- The connection check in the cascade wizard works on nodes with firewalld. Removing an old VLESS exit closes its firewalld port.
- An alert about a client paused for torrents is repeated if it was not delivered.
- `ops/panel-watchdog.sh` reports a dead panel even if it has already reported a broken alert channel. Copy the new script over the installed one.
- The host updater finishes the rollback when the disk is full.
- Invalid values such as a NUL byte or a number out of range return 422 instead of 500, and one bad server does not stop an import.

### Changed

- Server error messages are shown in the language of the interface. The audit log has names for all actions and records a changed server address.
- Mass revocation works for more than 500 clients.
- FastAPI 0.169.0.
- The Russian README covers IPv6 between cascade nodes, image downloads, server country and SSH access settings. Both versions explain how to go back to the previous release.

## [0.84.115] - 2026-12-27

### Security

- Adding a single server with a password always shows the SSH key fingerprint first. A key that a background check had already pinned used to count as confirmed, so the password went out without a question. Scripts that call `/api/servers/{id}/bootstrap` have to send `host_key_fingerprint`, which `/api/servers/{id}/host-key` returns.
- Changing the port of AmneziaWG or OpenVPN over Cloak closes the previous port in ufw and firewalld. The port stays open if something still listens on it, another container publishes it, or the rule carries a comment.

### Fixed

- GRE and AmneziaWG cascades work through an exit with firewalld. It rejected the tunnel and the traffic from it to the internet. Ports of the exit itself stay closed for the tunnel. Reinstall an existing cascade to get the rules.
- Changing the AmneziaWG port also adds the `ufw route` rule, like the installation does. Without it nodes with strict Docker rules in ufw did not accept clients on the new port.

## [0.84.114] - 2026-12-26

### Security

- Importing servers from `vpn://` links or a list shows the SSH key fingerprints first. The password goes only to servers whose key you confirmed, even if the panel has already seen that key. Unconfirmed servers are added without auto-setup. Scripts that call `/api/import/amnezia` or `/api/import/bulk` have to send `host_keys`, which `/api/import/host-keys` returns.
- Removing a protocol closes the port its installation opened in ufw and firewalld. The port stays open if something still listens on it, another container publishes it, or the rule carries a comment.
- A cascade entry blocks outgoing IPv6 of the VPN containers. If IPv6 was enabled in the Docker network of the entry, Xray could reach IPv6 sites from the entry address, past the exit. Existing entries get this on the next cascade check. Incoming connections over IPv6 keep working.
- The database, frontend and Caddy containers run with only the Linux capabilities they need, like the backend already did.

### Upgrade notes

- `compose.yml` and `compose.tls.yml` changed, so the Updates screen cannot install this release. Update the checkout and run `docker compose pull && docker compose up -d` as described in the README. The database image and the schema stay the same.
- To go back to an earlier version on a panel with cascades, first remove the cascades whose entry has IPv6 in its Docker network, or reboot those entries afterwards: older versions do not know the IPv6 rules and leave them in place.

## [0.84.113] - 2026-12-26

### Security

- Password and 2FA confirmation inside the panel that gets locked after wrong attempts is written to the audit log and sends a security alert, like sign-in already did.
- Turning on 2FA is refused if the password or the 2FA state changed while the setup window was open.
- Creating a backup, adding or importing a server and applying SSH access settings are recorded in the audit log.
- After a reboot of a cascade entry, client traffic stays blocked until the gateway rules are in place, instead of going out directly for a few seconds.

### Fixed

- Updating or reinstalling AmneziaWG and OpenVPN over Cloak on a node keeps the previous container until the new one is running. If anything fails, such as a full disk or a refused start, the container, its config and the image are put back. An Xray update interrupted by a reboot is recovered on the next run.
- Updating an OpenVPN over Cloak container without a mounted directory takes its current clients instead of an older copy on the host.
- AmneziaWG containers keep their connection to `amnezia-dns-net` after an update or a settings change.
- AmneziaWG settings can be changed on a container that was upgraded to 3.1 in place, and such a container can be reinstalled even if it is missing.
- The 2.0 engine refuses to start on a 3.1 config instead of disconnecting every client.
- Restarting `systemd-networkd` on a node no longer takes the cascade down. The gateway rules are changed atomically and a failed gateway repairs itself.
- A cascade whose reinstall failed while the previous gateway kept working is monitored again.
- Force-deleting a cascade with an unreachable entry server still cleans up the exit server.
- A VLESS cascade exit opens its port in firewalld.
- Alerts about a dead AmneziaWG interface, a changed SSH host key, a sudden drop of clients, torrents and cascades are repeated until a channel accepts them.
- One busy node no longer makes the panel lose torrent hits of the others, and requests waiting for a node no longer use up the database connections.
- A slow external address check no longer marks a server as offline.
- Expired clients on a node with an unfinished AmneziaWG settings change are reported instead of being retried silently.
- A backup or restore interrupted by a restart is reported, and unfinished backup files are removed on start.
- Client names cut in the middle of an emoji no longer break the client list.
- Adding, checking, importing and preparing a server no longer fails with 504 while the node is slow.
- The installation window keeps following an installation after its first answer is lost, and does not take the log of an earlier one for it.
- The client list is refreshed when the answer to an issue or reissue is lost, and a note or an expiry date stays in the editor if saving fails. More server errors are shown in the interface language.
- The host watchdog counts failed checks even when the disk is full.

### Changed

- Updated FastAPI, python-dotenv, Vite, the React plugin and oxlint.

## [0.84.112] - 2026-12-25

### Fixed

- Building a VPN image on a node no longer hangs when the main Alpine package server is too slow from that network: the build moves on to two other mirrors, and package signatures are still verified. A build that takes more than 20 minutes ends with an error, and the running container is kept.
- An alert about a failed installation or update is also sent when it fails later than six minutes after the start.
- Updating Xray no longer refuses a container whose port is published separately for IPv4 and IPv6.
- Updating Xray no longer refuses a container created by the Amnezia app and connected to `amnezia-dns-net`; the connection is kept.

## [0.84.111] - 2026-12-24

### Security

- Docker is installed on a new node from the official package repository with the signing key checked against its known fingerprint, instead of running the `get.docker.com` script as root. Supported: Debian, Ubuntu, Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux, Oracle Linux and their derivatives; on other systems install Docker manually first.
- The panel process can no longer replace the database and Caddy directories inside `/data` with links to other host directories: `/data` itself now belongs to root, the panel keeps write access to its own files.
- Database errors no longer carry client configs into logs and API responses.
- Issuing a full access key for a server sends a security alert.
- `ops/acontrol_update_verify.py` refuses a release whose commit is not on `main`.

### Fixed

- OpenVPN: the revocation list was valid for 180 days, and after that the server refused every client. The panel now renews it in time on existing servers and issues it for 10 years. On an older OpenVPN over Cloak container the renewal restarts the container once.
- Updating AmneziaWG as a non-root user with a restrictive umask no longer overlooks the existing server config, which could replace it and drop the clients. A full disk no longer empties config files during an update.
- The in-place upgrade of AmneziaWG stops if clients were issued or revoked while the new image was being built, instead of restoring the old list.
- Issuing, pausing and reissuing a client is saved together with its expiry date, note and pause record. If the panel cannot save them, the change on the node is undone, so a client no longer keeps working without its expiry date.
- A VLESS cascade lost client traffic when the entry server had `net.ipv4.conf.all.src_valid_mark=1`, which `wg-quick` and Tailscale enable. Existing cascade entries get the corrected routing rule automatically, without interrupting clients.
- Reinstalling a VLESS cascade also updates Xray on its exit server; the exit used to stay on the version it was created with.
- An AmneziaWG 2.0 container upgraded to 3.1 in place can be reinstalled again; the panel treated it as foreign and even offered to adopt it, which would have replaced the engine with 2.0 and disconnected its clients.
- A failed image build of native WireGuard or OpenVPN is shown as an error and sends an alert; it used to stay "in progress" forever.
- One node returning impossible counters no longer stops monitoring and alerts for all servers.
- Expiry alerts and the host watchdog alert are repeated until a channel accepts them. A node where the revoke keeps failing is reported once a day.
- An AWG settings change interrupted by a restart is finished even when torrent blocking is off.
- Opening a port in firewalld no longer reloads it, which dropped runtime rules added by other software.
- OpenVPN over Cloak is reported as installed only when both OpenVPN and Cloak are running.
- Password confirmation works with non-Latin passwords for server transfer, backups and client archives.
- Server limits, client labels, the egress check and cascade creation no longer fail with 504 while they wait for a busy node.
- OpenVPN extra directives accept `topology`, `disable-dco`, `allow-recursive-routing`, host names in `route` and trailing comments.
- The client list is refreshed after an issue or reissue that ended with an error, a note is not lost when saving fails, menus stay within the screen, and node errors are shown in the interface language.

### Changed

- Xray 26.12.22 on Xray nodes and cascade exits. Cascade configs use the flat VLESS settings that this version requires; existing nodes are offered the update.
- AmneziaWG 3.1 is built from `amneziawg-go` v3.1.20261221.
- Updated Python base image and backend libraries.

## [0.84.110] - 2026-12-21

### Security

- OpenVPN over Cloak: the extra directives of the client profile are checked against an allowlist (buffers, MTU, timers, logging, routes, DNS and similar) instead of a blocklist, so options that run programs, load modules or providers or read files on the client (`win-sys`, `providers`, `engine`, `iproute`, `setenv` and others) can no longer reach client configs. A profile file on the node passes the same check: refused lines are left out of client files and listed in **Diagnostics**, the rest of the profile is kept. Directives that were accepted before and are not on the list (for example `comp-lzo` or `auth-retry`) are dropped from client files; save the profile again to review it.
- The Cloak port read from a node must be a valid port number.
- Bulk export of client profiles asks for the password (and the 2FA code) again and sends a security alert.
- The 2FA code used to enable 2FA can no longer be reused to sign in.
- A new password longer than 72 bytes is refused with a clear message; existing passwords keep working.
- Access tokens must carry the expiry, subject and version claims.
- Backup restore refuses archives with oversized PAX or GNU long-name headers instead of reading them into memory.
- The source address seen by an SSH jump node is validated like other addresses; the AWG 3.0 -> 3.1 migration no longer writes the config to `/tmp`.
- The host watchdog reads only a regular heartbeat file with a timeout and no longer expands brackets in alert URLs.

### Fixed

- Expired clients revoked before a timeout are removed from the panel, large batches finish over several passes, and a slow node no longer raises "server unreachable" alerts. Bulk revoke from client search reports each client correctly when the node times out midway.
- Expired Xray clients are revoked in batches through the management API instead of restarting Xray for every client; AWG and WireGuard revoke a batch in one step.
- Expiry alerts arrive as one message per server, and warnings are not repeated after a panel restart.
- A long AWG operation no longer makes the node look offline because of torrent sampling.
- Geo database downloads no longer end up in backups, and abandoned download directories are removed at start.
- Automatic backups keep running when the backups directory holds an unreadable copy.
- AWG settings, protocol removal, REALITY keys, deploy and cascade operations no longer fail with 504 while they wait for a busy node.
- The web frontend reaches a recreated backend container without a restart.
- Overlong client keys and ids, and non-text names in server files, return 422/400 instead of 500; long server names from Amnezia links are cut to 128 characters. API key expiry is stored in UTC.

### Changed

- Xray 26.11.9 on Xray nodes and cascade exits. Existing nodes are offered the update on the protocol tab.
- AmneziaWG 3.1 is built from `amneziawg-go` v3.1.20261116 (Go 1.27, Alpine 3.25).
- The Xray, OpenVPN over Cloak and native WireGuard/OpenVPN containers are built on Alpine 3.25; OpenVPN over Cloak gets OpenVPN 2.7. A new container is used after the protocol is reinstalled or updated; clients and keys are kept.
- PostgreSQL 18.7 on Alpine 3.25 (same major version, no data migration), the current `node:26-alpine` build image, updated frontend packages (React 19.3, Vite 8.4, TypeScript 7.1) and backend libraries.

## [0.84.109] - 2026-12-21

- The backend runs on Python 3.15 (`python:3.15-slim` base image); CI runs the backend tests on 3.15 as well.

## [0.84.108] - 2026-12-20

- The frontend image is built on the current `nginx:1.31.11-alpine3.24` base image, and the backend image on the current `python:3.14-slim` base image.

## [0.84.107] - 2026-12-18

- The frontend image is built on the current `nginx:1.31.10-alpine3.24` base image.
- The backend image applies the Debian shadow security update (CVE-2026-150246).
- The frontend build uses Vite 8.3.8, which fixes a development-server advisory (GHSA-p4f5-76q4-ffq7). The panel does not run the Vite dev server, so released images were not affected.

## [0.84.106] - 2026-12-13

- OpenVPN over Cloak: a revoked client could connect again until the container restarted. The server drops its privileges after start and could not reread the updated CRL, because the panel's data directory on the node is closed to other users. Revoking now always takes effect: a container started by this version reads a copy of the CRL it can reload, and on older containers the panel restarts the container on every revoke. Restarting or rebuilding the container (**Reinstall**) also applies certificates revoked earlier.
- OpenVPN over Cloak: a paused client kept connecting for the same reason (the server could not read the pause files). A container started by this version reads a copy of them. On an older container the pause is refused with a hint to reinstall the protocol first instead of reporting a pause that does nothing. Clients and keys are kept by the reinstall.
- OpenVPN over Cloak writes its client status every 10 seconds instead of 60, so a client that has just connected is seen online and is disconnected at once when revoked.

## [0.84.105] - 2026-12-13

- OpenVPN over Cloak gets a settings window (**Cloak settings** on the protocol tab). Server part: the OpenVPN subnet, the OpenVPN port inside the container and the public Cloak TCP port. The change is applied by rebuilding the container: certificates, Cloak keys, clients and the client profile are kept, Cloak's ProxyBook follows the OpenVPN port, and stored client configs are rebuilt with the new public port. A subnet that overlaps the networks of the server, Docker or another VPN, a busy public port and an OpenVPN port taken by Cloak or Shadowsocks are refused before anything changes. The same subnet and port can be set when the protocol is deployed.
- Client profile of OpenVPN over Cloak: DNS, the data cipher (one the server accepts), full tunnel or a list of routed networks, and extra OpenVPN directives such as `remap-usr1 SIGTERM`. Saving the profile rebuilds the configs stored in the panel without reissuing certificates or touching Cloak keys. Directives that run programs or replace the server, keys or management (`up`, `script-security`, `remote`, `ca`, `management` and similar) are refused. The profile is kept on the node, so it survives a rebuild and an update of the panel.
- **Router files (.ovpn + Cloak)** in a client's menu: a zip with a plain `.ovpn` that connects to a local Cloak client (127.0.0.1, port from the profile, 1194 by default), `ck-client.json` for Cloak 2.x and a short README with the `ck-client` command. Meant for routers such as Keenetic with Entware, where the AmneziaVPN app is not available.
- Container NAT and forwarding rules of OpenVPN over Cloak live in their own chains and are recreated on every start, so restarts no longer add duplicates. Removing the protocol does not touch other protocols.
- **Diagnostics** in the settings window checks the OpenVPN, Cloak and Shadowsocks processes, listening ports, ProxyBook, the published port, `tun0`, NAT, forwarding, internet access from the container and a TLS handshake with the Cloak port from the panel.
- Updating the container allows the ciphers AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305 on the server (`data-ciphers`). Existing client configs keep working.

## [0.84.104] - 2026-12-10

- AmneziaWG client protocols restart their interface by themselves. When `amneziawg-go` dies inside a running container (for example, killed by the OOM-killer on a small node), `awg0` disappears while the container stays up, and nothing brought it back until the next reboot. A root timer on the node (`acontrol-awg-heal@awg2`, `@awg3`) checks the interface every minute and reruns the node's own boot unit when it is down. A live interface is never reloaded. The timer does nothing while the protocol is being deployed, when its container is stopped, or after the protocol is removed. It also lowers the OOM priority of `amneziawg-go`.
- New AWG deployments install the timer. The panel adds it to existing nodes in the background without restarting the VPN, and removes it with the protocol.
- The server check tells a dead interface from a protocol without online clients: the protocol is shown in red, the server appears under Problems, and alerts report an interface that stays down, comes back, or was restarted automatically.
- The backend image installs the Debian glibc security update (CVE-2026-136270).

## [0.84.103] - 2026-12-07

- A server cannot be deleted while a cascade with it is being installed. Before, the installer could finish into a cascade created later under the same id.
- A route change on a cascade gateway waits up to 20 seconds for the gateway to listen again. A gateway with large geo files could need more than the previous five seconds, and a valid change was rolled back.
- A disk space alert that no channel accepted is sent again on the next collection pass instead of being recorded as reported.

## [0.84.102] - 2026-12-07

- Host watchdog (`ops/panel-watchdog.sh`): values read from the heartbeat file are checked before use. The timestamp must be a number, and the Bot API address and webhook must be plain http(s) URLs, so a value can no longer reach the root shell or `curl` as an option. Replace an installed copy with this one. The alert settings accept only such URLs and a Chat ID without spaces.
- OpenVPN profiles (Cloak and native) are built only from parsed node material: the CA and client certificate are decoded and re-encoded, the client certificate must match the request the panel signed, and `ta.key` must be a valid OpenVPN static key. Anything else in those node files no longer reaches the client profile.
- XRay and OpenVPN refuse a client change when the node's `clientsTable` does not parse, as AmneziaWG already did. Before, the table was read as empty and the next write kept only the new client's name.
- `POST /api/v1/servers/{server_id}/clients` creates the peer and its panel records together: if saving fails, the peer is removed from the node. Responses with a config are marked `Cache-Control: no-store`, a repeated pause returns 204, revoke also clears the client's note, and the API key's server access is checked before waiting for the node.
- AmneziaWG reissue restores the node if saving the new config fails, instead of leaving the old peer removed.
- A client term must be in the future and is stored in UTC. A custom date in the issue form can no longer be saved empty (which meant no term) or in the past.
- A right password with a wrong 2FA code sends a security alert (at most one per user every 10 minutes).
- Restoring a backup also reports the restore to the alert channels set before it, and drops API key limits that point to servers missing from the archive.
- Revoking clients from search keeps only the clients that failed ticked, not every remaining result.
- A change that the panel already applied is no longer reported as failed when the sign-in changed in another tab meanwhile.
- The full-access key replaces only the line with its own tag in `authorized_keys`, under the same lock as other key changes.
- The bundled reverse proxy waits for client operations of every protocol, bulk issue, export and revoke. `index.html` is revalidated on each load so a new release reaches browsers at once, and a missing bundle file returns 404.

## [0.84.101] - 2026-12-04

- Telegram alerts can go to a topic of a group with topics: set the optional Topic ID (`message_thread_id`) below Chat ID in the alert settings, or `VPNPANEL_ALERT_TELEGRAM_TOPIC` as the default. Empty sends to the main chat as before. The host watchdog (`ops/panel-watchdog.sh`) reads the topic from the heartbeat; a watchdog copy installed before this release keeps sending to the main chat until it is replaced (#93).
- The backend image installs the Debian OpenSSL security update (CVE-2026-107494, CVE-2026-124709) that the pinned Python base image does not have yet, and the frontend image the BusyBox update (CVE-2026-140044).

## [0.84.100] - 2026-12-01

- The bundled reverse proxy now waits for every AmneziaWG client operation, including `POST /api/v1/servers/{server_id}/clients` and pause, resume, revoke and reissue in the panel. Before, a busy node could make the proxy answer 504 after 60 seconds while the operation still completed, and an integration that retried the request created a second client.
- An automatic backup refused because a client operation was in progress is retried every 5 minutes for up to an hour instead of being skipped until the next day with a critical alert.
- Panel updater: a new update removes earlier update attempts and keeps only the newest one as a manual rollback copy, and requires at least 1 GiB or 5% of the filesystem to stay free after the data copy.
- Monitoring API keys no longer receive client notes as client names in top clients. Notes are free text and stay in the panel.
- A cascade check no longer waits up to two minutes for a node busy with another operation (for example, an install on a shared exit) to upgrade the AmneziaWG link helper. The upgrade runs on a later check.
- Cascade probes on nodes with Python older than 3.10 report a socket timeout as a timeout, not as an unknown failure.

## [0.84.99] - 2026-11-30

- List, issue, download, revoke, pause and resume AmneziaWG 3.0 and 3.1 clients through `/api/v1/servers/{server_id}/awg3/clients` with a server-scoped API key (#85).
- Use the existing `/api/v1/servers/{server_id}/clients` path for AmneziaWG when both protocols run on the same server. The AWG3 path uses the panel's container detection.
- Let the bundled reverse proxy wait for the AWG3 API operations to finish and forward each request without retrying it.

## [0.84.98] - 2026-11-29

- Create a one-time diagnostic link and run a browser check from the VPN client's device within 60 seconds.
- Compare the browser request with available handshake data, transfer counters and the expected exit address. Download a JSON report from the operator's authenticated panel. The check uses connection metadata and a test request.

## [0.84.97] - 2026-11-29

- Check the AmneziaWG cascade link with a 32 KiB transfer. The entry verifies the exit's acknowledgement and checksum before the wizard enables cascade creation.
- Run an optional speed test of up to 20 MiB. If it reaches the time limit, the wizard estimates the rate from the bytes confirmed by the exit. The wizard uses the connectivity result to decide whether the cascade can be created.

## [0.84.96] - 2026-11-29

- Show the measured transfer size and the stage reached on each server in cascade transport checks. Distinguish a partial transfer from an unconfirmed measurement and show which server needs a local image before retrying VLESS.
- Download a diagnostic report for the current transport check or for a check of an installed cascade. Reports include observed stages and outcomes, with addresses, credentials, client details and raw logs excluded.

## [0.84.95] - 2026-11-29

- Check whether the entry and exit have a common IP family when the cascade wizard reaches the connection step. Explain which endpoint lacks IPv4 or IPv6 when the two cannot connect.
- Require a successful AmneziaWG transport check in the wizard before building a cascade. Changing the endpoints or transport settings requires a new check.

## [0.84.94] - 2026-11-28

- Validate the IPv4 address returned by each cascade egress check before marking the gateway ready. An invalid or incomplete response now triggers the fallback check. If both checks fail, installation rolls back and the log records the status of each attempt.

## [0.84.93] - 2026-11-28

- Allow an IPv4 cascade entry behind NAT to specify the source address seen by its exit. Use the same address in transport checks, peer configuration, and firewall rules. The wizard also lets administrators override the routing country when the detected country is wrong.
- Give slow direct IPv4 GEO downloads more of the shared time budget while retaining the short timeout for a stalled proxy and the integrity checks for both databases.
- Mark a cascade ready after node locks are released. Increase the removal timeout in the bundled reverse proxy and check the result if the browser loses the response.
- Bound SSH channel opening and remote command time during cascade removal. Preserve the cascade record when normal teardown cannot be confirmed.
- Let the bundled proxy wait for the server when issuing an AmneziaWG 2 or 3 client profile. Forward the result without retrying the request.

## [0.84.92] - 2026-11-28

- Simplify the sign-in screen, fix the remembered-sign-in checkbox, and present two-factor verification as a separate step.
- Move updates to a dedicated page with clear version information, installation actions, and progress for signature verification, backup, installation, and health checks.

## [0.84.91] - 2026-11-28

- Switch cascade GEO downloads from a stalled or slow SOCKS5 route to direct IPv4 and IPv6. Bound connection, transfer and retry times across GitHub redirects, and log which route was used (#81).
- Keep both installed GEO databases if either download or SHA256 check fails. Update the downloader on existing managed cascades (#81).

## [0.84.90] - 2026-11-28

- Keep an active AmneziaWG 3.1 interface during node boot to prevent a second connection drop. Update the legacy panel-managed boot unit in place without restarting the VPN.
- Recheck recovery scripts on AWG cascade exits so an exit restored independently can catch up with the entry.
- Prefer live GRE and REALITY transport evidence when an old AWG helper is still present.

## [0.84.89] - 2026-11-28

- Preserve active sessions during AmneziaWG cascade recovery. Existing links get the updated recovery scripts in place, with no client or tunnel reconfiguration (#54).
- Check the AWG handshake after the traffic probes. Treat ambiguous responses from the fallback IP service as inconclusive instead of reporting a confirmed bypass (#54).

## [0.84.88] - 2026-11-28

- Use cached pinned images, time-limited downloads, and retries for temporary errors when preparing images for cascades. Distinguish DNS, network, TLS, timeout, and digest failures and log separate IPv4 and IPv6 HTTPS checks.
- Allow a configured registry mirror for the pinned cascade Xray image. The mirror must serve the exact same digest as GHCR (#77).

## [0.84.87] - 2026-11-27

- Retry AWG 3.x base image downloads when Docker Hub is unavailable, using Docker's official IPv4 registry on Amazon ECR Public and then the Google Docker Hub cache if needed. Keep Go and Alpine pinned to the same digests and report registry failures separately from legacy Docker seccomp errors (#74).

## [0.84.86] - 2026-11-27

- Install the latest stable panel release from Updates with a password and a current 2FA code after enabling the host updater. The updater verifies both signed images, checks compatibility, backs up the panel, and rolls back automatically if the new stack fails its checks (#67).

## [0.84.85] - 2026-11-27

- Show the installed version and the latest stable release in the panel's Updates settings. The panel checks automatically after sign-in and offers a manual check and a link to the release notes (#67).

## [0.84.84] - 2026-11-27

- Add optional 30-day browser trust after sign-in with a password and 2FA. Subsequent sign-ins from that browser still require the password. Trusted devices can be revoked in settings, and sensitive actions still require the configured 2FA (#65).

## [0.84.83] - 2026-11-27

- Add optional remembered sign-in over HTTPS for up to 30 days, expiring after 7 days without renewal. Remembered sessions can be revoked individually in the panel settings. Sensitive actions still require the password and configured 2FA (#65).

## [0.84.82] - 2026-11-27

- Replace a rebuilt server's pinned SSH host key from its card after verifying the new fingerprint through a trusted console and confirming the action with the panel password and configured 2FA (#66).

## [0.84.81] - 2026-11-27

- When creating an AWG or GRE cascade, skip internal subnets already in use on either node. The conflict message identifies the interface and subnet and asks the operator to verify ownership (#47).
- Keep partial results from the fallback IP service when checking a cascade. Distinguish a missing direct measurement from a missing gateway response and still require a distinct exit address for confirmation (#54).

## [0.84.80] - 2026-11-27

- Show CPU, memory usage and 1-minute load history on Overview for the selected node, using the existing collector (#61).
- Add statistics-only API keys with server and expiry restrictions for external monitoring. Client management stays in its own key scope, and monitoring responses use pseudonymous client identifiers (#62).

## [0.84.79] - 2026-11-25

- The frontend image is built on the current `nginx:1.31.9-alpine3.24` base image.
- The release workflow uses `docker/login-action` 4.8.0, pinned by commit.
- Once the latest geo database release is accepted, the panel clears the record of an earlier refusal, so the stored state no longer shows an old refused tag.

## [0.84.78] - 2026-11-25

- Fix: the geo database check refused a normal release in which the Russian "available only inside" list gained about 260 municipal sites in the .ru and .рф zones. Growth of the direct lists is now counted only outside the zones the gateway already sends direct; generic zones and well-known blocked sites in a direct list are still refused.

## [0.84.77] - 2026-11-25

- When a new cascade cannot be installed because its subnet overlaps an address or route on a server, the install log now names the conflicting network and interface. If it is left over from a cascade removed without teardown, the log lists the commands that remove it (#47).
- Geo databases for cascade gateways are downloaded over IPv4 first when the gateway is not used, so a broken IPv6 route on the entry no longer makes cascade creation time out (#52).

## [0.84.76] - 2026-11-25

- Fix: updating the geo databases on a cascade entry no longer loads them into a second xray next to the running gateway, and downloads them to disk instead of /tmp. On an entry with 1 GB of memory, no swap and /tmp in memory, the update pushed the host into hours of page-cache thrashing. With the gateway running, the new files are swapped in and the gateway restarted; if it does not come back, the previous files are restored. Installed entries get the new script through the periodic cascade check.
- Backend image: Debian's zstd security update (CVE-2026-124851) is applied on top of the pinned base image.

## [0.84.75] - 2026-11-25

- Fix: cascade entries where the panel logs in as a regular user and the cascade directory is closed never received newer entry scripts, because the check could not see their revision. Those entries missed the client ICMP block of 0.84.59 and the geo databases pin of 0.84.74. The check now reads the revision with sudo, and the periodic check brings such entries up to date without a reinstall.
- Security: the scripts upgrade removes group and world write permission from the cascade directories, whose scripts run as root.

## [0.84.74] - 2026-11-25

- Security: cascade geo databases are vetted by the panel. Entry gateways used to take the latest release of the third-party geo database repository every day on their own, although its "direct" lists decide which traffic leaves through the entry's provider instead of the exit. The panel now checks each new release (digests, the categories the gateway uses, no country-wide catch-all networks, no foreign addresses in the Russian list, no generic zones or well-known blocked sites in the direct lists, blocked lists that did not shrink sharply) and gives gateways the exact release and hashes it accepted. A release that fails the checks raises an alert and is not used. Installed cascades switch through the periodic cascade check, without a reinstall.

## [0.84.73] - 2026-11-24

- Security: the cascade entry gateway lists private networks itself instead of taking them from its geo databases. The databases are a third-party download refreshed daily, and an altered "private" list would have let VPN clients reach the entry's own networks, loopback, link-local and cloud metadata addresses. Installed gateways are moved by the periodic cascade check, without a reinstall.

## [0.84.72] - 2026-11-24

- Security: what nodes download is pinned to content. The Cloak server binary is checked against its sha256, the cascade xray image is pulled by digest, the AmneziaWG 3.x sources are checked against their commits before the build, and an xray release without a pinned hash is refused instead of being installed unchecked. Images already built on nodes are not touched; the checks apply to the next build.
- Release images carry signed build provenance, so an image under a release tag can be checked against the workflow run that built it from that tag. A manual workflow run no longer overwrites the image of a released version, and the release build no longer uses a shared build cache.
- Base images, the build tools and the hatchling build backend are pinned by digest or hash, so the image scanned in CI and the released image are built from the same parts. Dependabot proposes updates to these pins.

## [0.84.71] - 2026-11-24

- Security: large uploads (backup restore, server import) are streamed to the backend instead of being buffered by nginx, so a client without a login can no longer make the panel store hundreds of megabytes on disk before it is refused. Update recommended.
- Wrong API keys are checked one at a time per address, so a parallel burst stops at the limit. An API key with an unreadable server list allows no servers instead of all of them.
- Adding a share service over plain http needs explicit consent, and such services are marked in the list: the profile with its private key travels to the service and to the link recipient in clear text. Replies from a share service are limited in size and total time.
- Requests without a login no longer write to the diagnostics log, so they cannot push real events out of it.
- Brute-force lockout alerts are sent at most once per kind every 10 minutes, with a count of the lockouts in between, and never repeat a login that does not exist on the panel.
- README: a custom reverse proxy in front of the panel must replace `X-Forwarded-For`, not append to it.

## [0.84.70] - 2026-11-24

- Security: sign-in and password confirmation attempts are now checked one at a time per address and per login. Parallel requests could pass the lockout check before the first failure was counted, so a burst got more password or 2FA guesses than the limit allows. Update recommended.
- After a restart the panel restores recent successful sign-in addresses from the audit log, so a brute-force lock on the login does not keep the admin out of their usual address.
- The break-glass password reset from `.env` also revokes API keys, and enabling 2FA signs out other sessions.
- Deleting a server removes it from API key restrictions. A key that was limited to deleted servers only is revoked instead of getting access to all servers; leftovers from earlier deletions are cleaned up on startup.

## [0.84.69] - 2026-11-24

- Stop the cascade entry from resolving client site names itself (#22). The entry gateway routed with `IPIfNonMatch` and no DNS section, so names of client sites that matched no domain rule were looked up in clear text with the entry hosting provider's resolver. Gateways now use `AsIs`: domain rules use the sniffed name, IP rules use the original destination, and nothing is resolved on the way. Installed cascades are switched by the panel's periodic check, without a reinstall.
- Cascade routes can block a destination (#21): a manual rule can send a domain or an IP network to the gateway's blackhole instead of through the entry or the exit, for example networks known to probe for VPN servers.

## [0.84.68] - 2026-11-24

- Harden every value the panel puts into node scripts. A review of deployment, protocols, clients and cascades found no path from the API, a transfer file or a backup to an unquoted shell token; the remaining spots that relied on a caller or on an outside service are now safe on their own. Docker Hub digests are used only when they are real digests, container names and node-reported values are checked strictly and quoted, and the legacy GRE settings file keeps node values quoted.
- Client DNS no longer accepts line breaks, and refreshing a client profile keeps a stored endpoint literal.

## [0.84.67] - 2026-11-23

- Security: validate IP addresses strictly before they are used on nodes. Some address checks accepted values that are not plain IP addresses, which could then reach node setup and firewall scripts. SSH hosts and sources, jump hosts, paused client addresses, cascade peers and client DNS values now accept only plain IPv4 and IPv6 addresses or DNS names, and the scripts check them again where they are used. Restoring a backup now also checks each server's client address. Update recommended.
- Panel restore refuses archives that unpack to more than 512 MiB or 5000 entries, so an oversized archive can no longer exhaust the host's memory or disk. Real backups are far smaller.

## [0.84.66] - 2026-11-23

- Never lose a node when an SSH access change is interrupted. The firewall allow is now committed before the new panel key, so a connection drop between the two leaves the key staged and its watchdog restores the previous one. Before, the key could be final while the firewall watchdog removed its allow. If an allow is left after a change is undone, the server card and the audit log name the sources.
- Close an SSH access change whose server is gone. "Close the SSH change without the server…" in the server menu tries recovery first and, after the password is entered again, closes what it cannot reach, so backups, server deletion and SSH changes work again.
- The auto-backup alert now says when a backup waits for another operation instead of suggesting to check disk space.

## [0.84.65] - 2026-11-23

- Keep users signed in when the server clock steps back slightly. A clock correction of a second or two (NTP, a virtual machine catching up) made a freshly issued login token look "not yet valid", so the next request was refused and the user was logged out right after sign-in. Tokens now tolerate 30 seconds of clock difference; their lifetime is unchanged.

## [0.84.64] - 2026-11-23

- Confirm the server's SSH host key before the panel sends a setup password. When a new server is set up with a password, the panel now shows the host key fingerprint (ed25519 when available) with the `ssh-keygen -lf` command to compare it on the server, and sends the SSH and sudo passwords only after confirmation, to that exact key. Before, the first key seen was trusted and the passwords went to whoever answered on that address. Imports from links and host lists still trust the first key.

## [0.84.63] - 2026-11-23

- Let the full-access SSH key be revoked from the panel. The key from the "Full access" export is root-equivalent and works from any address with no expiry, so the server menu now offers "Revoke full access" while one is installed, and the export dialog says so. Deleting a server with key removal now removes the full-access key too, not only the panel key.

## [0.84.62] - 2026-11-23

- Fix SSH access changes that could stay unfinished forever. When preparing a change stopped early on the node (for example without `flock`, or on a lost connection), the panel could not undo it even once the node was healthy again. An unfinished change blocks panel backups, including automatic ones, server deletion and further SSH changes. Such a change is now undone at once or closed by recovery, and a server whose change never got past preparation can be deleted even if the node is gone.

## [0.84.61] - 2026-11-22

- Report in the server check whether the SSH user can use sudo without a password, and warn on the server card when it cannot. Protocol installs and node changes need it; before, the problem surfaced only when a deployment was refused.
- Run CI weekly and on demand so dependency audits and image scans pick up new advisories between releases. These runs also scan the published images, which is what panels run.

## [0.84.60] - 2026-11-22

- Validate the server SSH address everywhere it enters the panel: the server form and the Amnezia link and bulk imports now accept only an IP address or a DNS name, as transfer files and backups already did. Spaces, line breaks, ports and shell or ssh option syntax are rejected, and spaces around an address typed into the form are trimmed.

## [0.84.59] - 2026-11-22

- Block cascade clients' ping (ICMP) on the entry server. The entry gateway only carries TCP and UDP, so ICMP to internet hosts was forwarded from the entry address, including while the exit was down. Existing cascades pick up the rule on their next periodic check, without a reinstall.

## [0.84.58] - 2026-11-19

- Restore AmneziaWG 3.1 client listing and statistics for a running container whose local image is explicitly tagged `acontrol-awg3:managed-local`. The tag must point to the exact image the container uses.

## [0.84.57] - 2026-11-19

- Update the frontend to NGINX 1.31.9 and apply Alpine's OpenSSL security fixes.
- Pin the default Compose database to PostgreSQL 18.7 and the optional standalone TLS proxy to Caddy 2.11.9, including their security updates.

## [0.84.56] - 2026-11-18

- Keep SSH source input intact while typing and use only the active source mode. Offer the setup script for the same server after automatic setup fails, and retry a failed script download without registering the server again.
- Save server details separately after SSH access is applied. Reuse the confirmed settings if the apply response is lost and the panel can verify the saved policy.
- Keep entry and exit SSH settings separate in the cascade wizard, wait for jump server preparation, and clear the one-time password after sending it or switching to script setup. Reject reuse of an SSH endpoint when its saved access settings differ from those requested.

## [0.84.55] - 2026-11-18

- Style the SSH settings card and controls consistently in light and dark themes. Clarify advanced settings and firewall choices, and prevent SSH port and user fields from overflowing narrow dialogs. Applies to adding and editing servers and to the cascade wizard.

## [0.84.54] - 2026-11-18

- Keep the server editor open with unsaved metadata when SSH preparation succeeds but saving the remaining fields fails. Apply the canonical SSH settings returned by the panel, including normalized source lists, and retry only the metadata. Update the server card from the save response even if refreshing the list fails.
- Keep SSH previews, application and recovery tied to the server being edited. Prevent stale responses and duplicate submissions. Apply the resolved SSH policy without losing draft metadata, clear the pending flag after completed recovery, and handle expired sessions during setup and recovery.
- Arm SSH firewall rollback before adding rules and journal both possible firewalld outcomes before mutation. Resume incomplete rollback after interruption or a lost response, preserve unrelated rules, and block confirmation once rollback begins.
- Validate SSH host names and ports before restoring backups or importing servers, while accepting supported local names with underscores. Validate server transfer data before removing stale keys and reject non-boolean torrent-blocking flags. Keep AmneziaWG recovery journals on the original panel and block a server transfer while recovery is pending.
- Stage full-restore files before committing database changes. Restore the previous files and permissions after a confirmed failure, roll back PostgreSQL sequence changes, and retain copies for manual reconciliation if the commit outcome is uncertain.
- Make dependency audits blocking in CI. Temporarily accept [GHSA-fc5q-39xc-vjpf (CVE-2026-112366)](https://github.com/advisories/GHSA-fc5q-39xc-vjpf) only for the locked frontend build dependency chain. The audit output and warning remain visible, and production dependencies must pass a separate audit with zero findings. Remove the exception when a patched build dependency is available.

## [0.84.53] - 2026-11-17

- Add per-node SSH source policies with explicit IP/CIDR lists or unrestricted key sources, plus a choice to add source-specific SSH firewall permissions or preserve the firewall. Keep existing nodes on direct access and preserve other users' keys and firewall rules.
- Add explicit one-hop SSH management through an existing node across checks, metrics, deployment and website diagnostics. Use separate per-target forwarding identities, exact destination restrictions and host-key checks on both nodes while keeping private keys in the panel and preserving VPN client profiles.
- Add SSH change previews, independent connection verification, durable recovery and rollback of owned key and firewall changes. Protect newer operations from stale callbacks, recover kernel locks after process failure, and warn when retiring an old forwarding key cannot be confirmed. Preserve server identity and client metadata during endpoint repair, and report failed key login after bootstrap as a failure.
- Preserve SSH policies, keys and trust data in backups and use portable jump addresses in single-server transfers. Reject invalid routes and unresolved preparation plans, keep incomplete routes available for subsequent checking, and prevent restored inventory IDs from inheriting unrelated local forwarding identities. Document the setup and recovery workflow.

## [0.84.52] - 2026-11-16

- Verify current AmneziaWG configuration, live port and interface address before resolving restored recovery journals. Reject incomplete original-state fingerprints before restoring a backup, and block stale profile exports when the node no longer matches the saved operation.
- Guard interrupted AmneziaWG rollback against newer node configurations and, for new transactions, unrelated containers. Replace configuration files atomically, preserve server and client keys, and keep ambiguous recovery states blocked with an explicit explanation.
- Correct the IPv4 keyed GRE tunnel MTU from 1476 to 1472 and repair that former default without recreating the interface. Preserve custom MTUs, unkeyed GRE and existing IPv6 behavior.
- Update the frontend runtime's libxslt and zlib packages to Alpine security fixes.

## [0.84.51] - 2026-11-16

- Add an explicit IPv6 choice for the interserver AWG, VLESS Reality and GRE channel, with optional endpoint selection, IPv6 link measurements and matching firewall cleanup. Preserve SSH management addresses, IPv4 VPN client profiles and existing IPv4 cascade behavior; do not fall back silently when IPv6 is unavailable.

## [0.84.50] - 2026-11-16

- Add automatic or manual AmneziaWG UDP port, private IPv4 subnet and interface address selection during deployment, with checks for local network overlaps and port conflicts.
- Add version-aware advanced settings for AmneziaWG 2.0, existing 3.0 installations and 3.1, with generated defaults, input validation and only the parameters supported by the installed engine.
- Allow settings changes for standard standalone AmneziaWG containers after explicit disconnect confirmation. Preserve server and client keys, update saved profiles and paused client addresses, and instruct administrators to redistribute the updated profiles.
- Validate candidates with the installed engine before switching, keep configuration backups and a durable recovery journal, and restore or reconcile interrupted changes. Guard cascades, custom container settings and unfinished bulk issuance, serialize profile exports and policy updates, and preserve torrent blocking during apply, rollback and restart.
- Include the AmneziaWG recovery journal in consistent panel backups, validate its profile references before restore, refuse replacement of unresolved live changes, and reseed only numeric PostgreSQL IDs.

## [0.84.49] - 2026-11-16

- Add an optional manual server country with automatic detection by the SSH address and the managed host's public egress as a fallback for private management addresses. Keep manual countries during periodic checks and preserve SSH targets.
- Apply cascade country GeoIP/GeoSite rules in place after explicit confirmation, preserving transport resources, keys, client profiles, other parameters, and custom gateway settings. Validate the candidate and restore the previous configuration if the gateway cannot restart.
- Show the desired country separately from the rules observed in the running gateway, including pending and unknown states. Keep country-dependent health evidence from an older configuration out of new results.
- Update the pinned OpenTelemetry API dependency to 1.45.2 to address CVE-2026-126360.

## [0.84.48] - 2026-11-12

- Redesign the server website check as a compact list with multiline input, per-address results, and timing details.
- Select HTTPS automatically for bare domains and IPv4 addresses, preserve explicit HTTP or HTTPS origins, and check different protocols for the same host separately.
- Check up to 100 input addresses in one parallel SSH batch, normalize names on the server, retain input order, identify duplicates, and retry only unchecked addresses.
- Reject paths, ports, credentials, queries, fragments, and unsupported URL schemes per row while retaining existing time limits, public-address checks, TLS verification, and read-only VPN behavior.

## [0.84.47] - 2026-11-12

- Add informational HTTP and HTTPS checks for batch cascade addresses from the selected entry or exit server. Show exact response codes and separate destination errors from an unreachable check server, without blocking valid route additions.
- Add Check website to the server menu, with HTTP results and DNS, TCP, TLS, and total timings from that server's network.
- Make the protocol explicit, with HTTPS selected by default. Send GET / and inspect response headers without reading response bodies, following redirects, or switching protocols automatically.
- Limit each address to three seconds and run checks in parallel within a twelve-second request budget. Mark addresses left unchecked by the deadline and retry only those addresses while retaining earlier results.
- Authenticate and bound read-only checks using existing SSH host trust, pinned public DNS answers, and verified TLS. Preserve VPN clients, configurations, and ordered cascade routes.
- Ignore stale results after input, protocol, source, or dialog changes, and verify response source identity. Support Russian and English, narrow screens, and both themes.

## [0.84.46] - 2026-11-12

- Replace cascade route cards with a compact ordered list, a shared entry/exit summary, address search that retains global priorities, and bulk direction changes.
- Add batch route entry with per-address validation, visible reasons for skipped invalid or duplicate addresses, domain and IPv4 subnet overlap warnings, and an explicit 100-rule limit without truncation.
- Normalize domains, IDNA names, IPv4 addresses, and strict subnets through a bounded authenticated preview endpoint using the existing server validator, without SSH or gateway changes during validation.
- Support individual route creation, editing, deletion, and explicit priority changes while retaining the order of other routes. Append valid unique batch addresses to the end of the list.
- Save the complete ordered draft through the existing atomic route update after confirming the brief gateway restart. Guard unsaved drafts, duplicate submissions, stale responses, and failed saves.
- Support Russian and English, narrow screens, and both themes, with the editor header and save actions kept visible while the route list scrolls.

## [0.84.45] - 2026-11-12

- Group existing VPN profiles by person in one action while retaining each device label, client credentials, and configuration.
- Add devices to an existing person directly from their group.
- Apply group changes atomically, with validation for all selected profiles before saving.
- Preserve person and device labels across Xray UUID aliases, label edits, and reissuance, and remove all matching labels when a client is revoked.
- Add inline client profile issuance for supported VPN protocols, with profile download and QR access after creation.
- Default new clients to unlimited access and keep optional expiry in Advanced settings.
- Add optional person and device labels stored separately from VPN configurations, with each device retaining its own client credentials.
- Preserve existing clients, keys, and configuration contents when creating profiles or editing labels.
- Preserve client metadata through backup and restore.
- Prevent duplicate UI submissions and ignore stale configuration and metadata responses.

## [0.84.43] - 2026-11-11

- Redesign cascade setup with separate entry and exit progress, actual operation stages, elapsed time, and a clear indication of the failing endpoint. Support narrow screens and both themes.
- Check only the selected transport on request instead of automatically running every transport check when opening the connection step.
- Show image preparation and transport checks as distinct operations, with independent endpoint progress and an explicit action to prepare missing images.
- Keep cascade installation running when the wizard is closed. Restore its current progress when reopened, and make detailed logs available without crowding the main view.
- Protect progress polling with authenticated, user-scoped operation identifiers and bounded retention. Preserve temporary tunnel cleanup, cancellation handling, existing VPN configurations, and client credentials.

## [0.84.42] - 2026-11-11

- Add an optional server name to cascade setup. When left blank, use the verified SSH hostname after a successful check, and resolve the country flag immediately.
- Preserve explicit names, country overrides, and existing server records during onboarding. Prevent delayed checks from overwriting concurrent server edits.
- Start temporary AmneziaWG and GRE transfer checks only after both endpoints are ready, avoiding false failures when one endpoint takes longer to prepare. Preserve cleanup safeguards and existing VPN configurations.

## [0.84.41] - 2026-11-10

- Add Debug logs to the settings menu, with operation and severity filters, expandable error details, and a downloadable support ZIP.
- Record API failures, deployment and cascade job failures, transport check failures, and SSH monitoring failures. Link related events with an operation ID and distinguish accepted tasks from completed installations.
- Export only fixed error categories and allowlisted metadata. Exclude raw messages, commands, configurations, credentials, server names, domains, and addresses. Restrict access to signed-in panel users.
- Keep diagnostics across panel restarts with seven-day retention and a 5 MiB storage limit. Run file access outside the event loop and protect the store against unsafe file links and concurrent writers.

## [0.84.40] - 2026-11-10

- Fix false cleanup failures after temporary cascade transport checks. Keep cleanup safeguards active when a timed-out container launch remains uncertain.
- Show transfer results separately from cleanup failures, identify the affected endpoint, and explain connection, incomplete transfer, and data integrity failures.
- Preserve unrelated firewall and policy routing rules during cascade recovery. Validate conflicts and replace legacy cleanup helpers before stopping the old gateway.
- Honor current server alert preferences and destination settings before delivery. Keep recovery notifications tied to confirmed outage deliveries to the same destination.
- Hide saved alert secrets in API responses, preserve unchanged secrets and environment defaults, and prevent concurrent settings updates from losing changes.
- Require password confirmation when adding a configuration sharing service. Validate service URLs and returned links, and refuse redirects during service detection.
- Reject stale concurrent password changes after credentials have already changed.
- Validate import size, nesting, and SSH ports, and avoid exposing internal errors from malformed imports.
- Reject conflicting backup paths before restoring data, and keep API keys revoked across repeated restores of older backups.

## [0.84.39] - 2026-11-10

- Retry server outage and recovery alerts on a later monitoring pass if Telegram or the webhook could not be reached. Track delivery separately for each channel.
- Hide secret webhook URLs in delivery errors.

## [0.84.38] - 2026-11-10

- Recover a cascade entry in the setup wizard when the old TPROXY helper is missing or unusable and its routing rules remain. Preserve existing VPN clients and profiles.
- Identify TPROXY cleanup failures in the wizard instead of reporting a generic recovery failure.

## [0.84.37] - 2026-11-10

- Recover a leftover cascade gateway directly in the setup wizard and continue with the selected exit. When replacing a recorded cascade, carry over its saved route overrides.
- Fix cleanup of partially removed AmneziaWG gateways and preserve the installation draft when a recovery response is lost. Existing VPN clients and profiles are preserved.

## [0.84.36] - 2026-11-10

- Recover a cascade entry and choose a new exit when the old exit is unreachable, even if the original cascade was already removed from the panel. Existing VPN clients and profiles are preserved.
- Retry a failed installation after safely removing a leftover gateway or ownership marker. Carry saved route overrides into the replacement wizard when the original record is available.

## [0.84.35] - 2026-11-10

- Include a looping GIF for each multi-frame AmneziaVPN import QR in client ZIP exports. Keep the individual PNG frames and all configuration files available.

## [0.84.34] - 2026-11-10

- Keep unfinished bulk issuance requests on the panel that created them. Server transfers still include saved client profiles, and imports skip unfinished requests from older archives.
- Show the latest cascade check in the server list and details while preserving the background alert state.
- Keep the last complete traffic sample when Xray statistics are temporarily unavailable.

## [0.84.33] - 2026-11-10

- Fully revoke paused Xray profiles when a bulk request uses an equivalent UUID spelling. The panel removes the pause record and related metadata so the revoked profile cannot be resumed.

## [0.84.32] - 2026-11-09

- Make bulk client actions easier to scan on desktop and mobile, with compact client rows, themed controls, and a selection count next to the main action.
- Keep retries for unconfirmed bulk revocations available even if the profiles are gone from the list, and scope issuance drafts to the signed-in account.
- Check Client Endpoint DNS before exporting AmneziaWG and WireGuard ZIP archives. Show why paused Xray profiles cannot be selected for export.
- Prevent restored batch requests or alternate spellings of an Xray UUID from reactivating revoked profiles.

## [0.84.31] - 2026-11-09

- Inspect live Xray REALITY settings and edit SNI and the TLS target after validation. Preserve existing client IDs, keys, and accepted server names, and restore the previous configuration if activation fails.
- Issue and revoke batches of AmneziaWG 3.1, WireGuard, and Xray REALITY profiles from the panel. Recover interrupted issuance with the same names and credentials, honor the Client Endpoint, and record bulk operations in the audit log.
- Filter and select existing clients for ZIP export, with configuration files, QR codes and connection links where available, and a manifest explaining skipped profiles. Xray profiles are generated from the current server settings.
- Manage Xray batches through a private Unix socket without restarting the service. Existing nodes need an explicit Xray update to enable this API. Revoking an Xray profile blocks new connections while existing connections continue until closed.

## [0.84.30] - 2026-11-09

- Persist AmneziaWG and WireGuard peer removal across restarts. Honor the `users` alias when managing or counting clients on Xray VLESS inbounds.
- Limit Cloak replacement to its own container and verify the OpenVPN PKI. Report revocation failures and replace the certificate revocation list atomically.
- Surface failed configuration snapshot restores. Verify cascade packet rules before committing gateway changes, and recover interrupted route updates against the original container.
- Keep revoked API keys revoked across successive backup restores, including restores from before a key was created.
- Refuse redirects when sending configurations to a one-time link service.
- Fix the packaged backend version and check it against the changelog in CI.

## [0.84.28] - 2026-11-09

- Preserve separate VLESS client lists when enabling Xray statistics or managing a client. Read counters from the configured local API and avoid using a port reserved by another inbound.
- Refuse Xray updates that would drop custom Docker networks or mounts. Keep existing firewall rules when replacing the container.

## [0.84.27] - 2026-11-09

- Count Xray clients with custom statistics identifiers and expire stale activity after interrupted polls.
- Preserve existing Xray statistics settings, keys, client configurations and port bindings during updates. Restore the previous container and configuration if the replacement fails to listen.
- Check TLS 1.3 and HTTP/2 for custom REALITY targets, avoid conflicts with the internal Xray statistics port, and verify the pinned Xray download.
- Preserve DNS, routes, MTU, keepalive and obfuscation when exporting saved AmneziaWG and WireGuard profiles with a Client Endpoint.

## [0.84.26] - 2026-11-09

- Keep Xray activity visible on mixed-protocol servers when another protocol temporarily fails to report. Keep the Xray client total when its statistics API is unavailable.
- Validate the TLS certificate and SNI of custom REALITY targets before installation. Block targets on the internal Xray statistics port.
- Preserve existing Xray configurations, keys and published ports when replacing a container. Restore the previous container when its replacement fails to start listening.
- Keep the endpoint and port consistent across saved AmneziaWG configuration files and `vpn://` links, including imported profiles and after changes to the SSH host.

## [0.84.25] - 2026-11-09

- Add an optional Client Endpoint for AmneziaWG and WireGuard profiles. Use a domain or IP for client connections while keeping the existing SSH host.
- Download saved profiles with the new endpoint without recreating clients or changing their keys, port, or obfuscation settings. Report DNS lookup failures before returning a profile.

## [0.84.24] - 2026-11-09

- Set an optional SNI and REALITY target (Dest) when installing Xray. New client profiles use the configured SNI.
- Keep the default REALITY settings when both fields are blank and protect existing configurations from being overwritten by custom settings.

## [0.84.23] - 2026-11-09

- Fix the Xray online client count in the server list and overview by counting clients that transferred data between consecutive successful polls.
- Ignore historical traffic on the first poll or after a statistics outage and keep the total client count available when Xray statistics cannot be read.

## [0.84.22] - 2026-11-08

- Verify cascade egress from both the gateway and the VPN client network. Report missing, mismatched, or indistinguishable routes and avoid premature recovery alerts.
- Preserve the previous gateway if a replacement fails, and make cascade installation and cleanup safe to retry.
- Prevent duplicate cascade creation after a lost response and reject conflicting reservations made through aliases of the same physical server.
- Reuse an SSH server record when retrying setup, and keep its selected port and the wizard's submitted settings.
- Respect reserved exit ports when testing transports, and support native WireGuard and OpenVPN in the server egress check.
- Use the saved entry country and manual route rules when explaining cascade checks and routing.

## [0.84.21] - 2026-11-08

- Reject unsupported entry country codes and require a code before retrying when automatic detection fails.
- Check the local route from the VPN network and show a warning when client egress cannot be confirmed.
- Run the independent cascade checks concurrently so a slow IP lookup cannot hold up the other checks.
- Allow safe retry and removal when a new cascade reuses the ID of a deleted cascade.
- Show the specific cascade setup failure when the operation also reports a generic error.

## [0.84.20] - 2026-11-08

- Stop cascade setup before installing either side if the entry country cannot be determined.
- Let administrators enter the country in the setup wizard or retry with it, and use the saved country for route checks.

## [0.84.19] - 2026-11-08

- Report the correct panel version and reject backend images with a version that differs from the release tag.

## [0.84.18] - 2026-11-08

- In cascade checks and the setup wizard, confirm direct routing only when the test site sees the entry address and the exit has a different address.
- Look up the entry country during setup when a new server has not yet been checked by the collector.

## [0.84.17] - 2026-11-08

- Keep the cascade record and leave the exit intact if teardown cannot confirm that traffic interception on the entry has stopped.

## [0.84.16] - 2026-11-08

- Fix server export with non-ASCII names and preserve the Unicode filename in downloads.
- Explain cascade and full-access conflicts in the interface and log their causes without including connection details.
- Let administrators dismantle a failed cascade from the wizard, preserve active installer locks, and limit waiting when a node stops responding.
- Apply Debian's zlib security update to the backend image.

## [0.84.15] - 2026-11-07

- Optionally append Amnezia Control after a custom browser tab title and preview the result in About.

## [0.84.14] - 2026-11-07

- Customize or hide the label beside the header logo and set a separate browser tab title in About.

## [0.84.13] - 2026-11-06

- Adjust the sign-in page logo size separately in About, with live previews for light and dark themes.

## [0.84.12] - 2026-11-06

- Set separate desktop and phone header logo sizes in About, with live previews for both light and dark themes.

## [0.84.11] - 2026-11-06

### Changed

- Show custom logos larger in the panel header on desktop and mobile while preserving their proportions.

## [0.84.10] - 2026-11-06

### Fixed

- Show the configured logo on the sign-in page and in the panel header after a reload without flashing the standard logo or tab icon.

## [0.84.9] - 2026-11-06

### Changed

- Use the saved panel logo as the browser tab icon. The icon follows the panel theme, preserves the logo proportions, and resets with the logo.
- Move logo settings to About → Appearance → Logo. The About page shows the panel version and links to the source, issue tracker, and license.

## [0.84.8] - 2026-11-06

### Added

- Upload a custom panel logo and preview it in light and dark themes. The panel trims transparent margins, adjusts contrast, and preserves the image proportions.
- Show the custom logo in the header and on the sign-in page, with an option to restore the default logo.

## [0.84.7] - 2026-11-06

### Added

- Prepare missing AmneziaWG and VLESS Reality images from the cascade wizard, then measure throughput through a temporary tunnel.
- Reuse existing images when available and keep newly prepared images for later checks. Temporary tunnel resources are cleaned up and existing VPN profiles and services are preserved.

## [0.84.6] - 2026-11-05

### Fixed

- Allow reissuing a paused AmneziaWG profile when another client already uses its old address.
- Give the restored client a free address and a new key, preserving its name, note, and expiration. The current owner keeps their address and profile.

## [0.84.5] - 2026-11-04

### Fixed
- Show the SSH address and the actual connection error when checking a new cascade server.
- Explain DNS lookup failures and ask for an IP address or a domain the panel can resolve.

## [0.84.4] - 2026-11-03

### Changed
- Show entry and exit server names and addresses beside each cascade route.
- Run the server and cascade checks from one button on the server card.

## [0.84.3] - 2026-11-03

### Added
- Configure per-cascade routes by domain, IPv4 address, or subnet and choose the entry or exit server for internet access.

## [0.84.2] - 2026-11-03

### Added
- Link to the official GitHub repositories for sup3rS3cretMes5age and Password Pusher from the config link settings.

## [0.84.1] - 2026-11-03

### Fixed
- Wrap long VPN links and one-time sharing details inside the client configuration dialog while preserving the exact text when copied.
- Open the share-service menu above its button so it stays visible, including in narrow dialogs and with many services.

## [0.84.0] - 2026-11-02

### Added
- Issue standard OpenVPN profiles over UDP or TCP and standard WireGuard profiles with QR codes, separately from existing Amnezia protocols.
- Manage native clients with pause, resume, expiry, notes, search, bulk revocation and key reissue. Retain their profiles and metadata in panel backups and server transfers.
- Connect multiple cascade entries to one shared exit, with separate transport resources, keys, ports and health checks for each route.

### Fixed
- Preserve native clients and listener settings when updating their protocol. Pair WireGuard configuration snapshots with the matching panel metadata.
- Keep long client configurations scrollable while leaving dialog titles and download buttons visible on narrow screens.
- Adjust native WireGuard MTU and TCP MSS to prevent stalled transfers, and block IPv6 bypass in IPv4-only native VPN profiles.
- Guard detached cascade operations across panel restarts so delayed installation tasks cannot recreate a removed route or interfere with another entry.

### Upgrade notes
- Existing VPN clients, configurations and cascade transports are retained. Updating the panel does not install or rebuild VPN protocols.
- Schema rollback is refused while native profiles or new isolated cascade routes exist. Automatic OpenVPN PKI rollback is disabled to avoid restoring revoked certificates.

## [0.83.3] - 2026-11-02

### Fixed
- Check AmneziaWG 3.1, VLESS Reality and GRE independently through temporary isolated tunnels, with measured results or an explicit unavailable status for each transport.
- Show each completed channel check immediately, with actual running and queued states instead of estimated progress. Keep results tied to their transport and tested UDP ports.
- Measure received data and transfer time separately for each tunnel, distinguish incomplete transfers from successful checks, and clean up temporary resources without changing existing VPN clients or configurations.

## [0.83.2] - 2026-11-02

### Changed
- Remove country-name text from cascade sidebar rows to leave more room for server names, while keeping both country flags and the country details inside the server view.

## [0.83.1] - 2026-11-02

### Fixed
- Preserve manual cascade peer names and country flags after scheduled checks and protocol refreshes, with metadata bound to the configured endpoint.
- Keep cascade hostnames and flags together in a compact sidebar row, without empty columns between nodes, while retaining aligned client counters.
- Show the destination country after the exit server. Hide descriptive hostname suffixes in cascade rows while retaining full stored names, tooltips and search.

## [0.83.0] - 2026-11-02

### Added
- Create encrypted AmneziaWG 3.1 cascades from the panel, with dedicated tunnel keys, automatic or separate UDP ports, and a fail-closed gateway.
- Show runtime encryption separately from tunnel availability, including previously configured GRE-over-AWG links.
- Detect the configured peer of manually installed VLESS cascades and allow a custom peer name in server settings.

### Fixed
- Show both cascade server names and country flags on one list line. Shorten descriptive suffixes first, keep client counts aligned, and use available screen width.
- Preserve externally configured GRE-over-AWG links during checks and refuse destructive reinstallation or removal through the panel.

### Security
- Restrict remote installation job directories and files to their owner, including scripts containing tunnel credentials.

### Upgrade notes
- Existing VPN client configurations and cascade transports are retained. Updating the panel does not automatically convert existing links to AWG.

## [0.82.6] - 2026-11-02

### Fixed
- Keep cascade entry and exit names with both country flags on one sidebar line.
  Shorten long names with ellipsis and show the complete route on hover.

## [0.82.5] - 2026-11-02

### Fixed
- Restore country flags in cascade list entries and manually configured egress
  routes on systems without native flag emoji support.
- Show complete entry and exit names on separate lines, and keep the server
  list and header within narrow viewports.
- Fit cascade and egress check diagrams inside their dialogs, using vertical
  routes on small screens instead of horizontal scrolling.

## [0.82.4] - 2026-11-02

### Fixed
- Show each cascade once in the server list. Counts, search and problem filters
  cover both its entry and exit nodes.
- Open either node from the cascade path while keeping its list entry selected,
  including access to direct clients and individual server actions.
- Preserve node selection across refreshes and browser navigation. Removing a
  cascade restores separate server entries.

### Security
- Remove the build-only Python installer and its vendored libraries from the
  backend runtime image. Block CI on fixable high or critical image findings.

## [0.82.3] - 2026-11-01

### Security
- Pin XRay and cascade images to 26.10.31, whose default listener disables
  MPTCP to reduce exposure to Linux kernel CVE-2026-98432. Also disable MPTCP
  through GODEBUG and, where supported, the standalone container namespace.
- Refresh cascade geo-validation startup scripts with the same opt-out.

### Upgrade notes
- Older REALITY clients without the X25519MLKEM768 key share may need a client
  application update. Existing UUIDs, keys and configuration files can be kept.
- The host kernel vulnerability still requires a patched kernel. MPTCP opt-out
  is a mitigation, not a kernel fix. Updating the panel alone does not replace
  existing VPN containers or restart their listeners.

## [0.82.2] - 2026-11-01

### Fixed
- Keep raw SQLite database files and sidecars out of backups and restores so
  they cannot overwrite restored data or undo session revocation.
- Reject malformed dates in backups and server imports instead of silently
  removing client expiry limits.
- Recheck expiry limits after waiting for a node and serialize client changes
  through their metadata commit, including API integrations and bulk revocation.
- Isolate stored configurations and notes by AWG protocol.
- Revoke paused clients on the node even after snapshot restoration, and retain
  their metadata when revocation cannot be confirmed.
- Preserve running containers and restore staged configuration directories when
  protocol removal fails.
- Increment session versions atomically and reset the replay counter when
  setting up a new two-factor authentication secret.
- Prevent service URL credentials from appearing in new share links, responses
  and audit entries.
- Ignore outdated share-link and client-history responses after changing the
  configuration, closing its window or selecting another time range.

## [0.82.1] - 2026-11-01

### Fixed
- Keep VPN client NAT working when Docker changes interface numbering on a
  container connected to multiple networks. Preserve VPN peer-to-peer traffic.
- Remove frontend hook-dependency and component-export lint warnings without
  restarting data polling when the interface language changes.

### Upgrade notes
- The NAT fix applies to newly installed or rebuilt protocols. Updating the panel
  does not restart or rebuild existing VPN containers.

## [0.82.0] - 2026-10-31

### Changed
- Server alerts are off by default, including on existing servers after upgrade.
  Enable "Send alerts for this server" in its settings to receive availability,
  cascade, disk, client expiry, deployment and torrent alerts. Torrent blocking
  and automatic pausing still work with alerts off. Panel security and backup
  alerts remain global. Imported servers start with alerts off.
- API key creation and changes, alert channel changes and server exports now
  require password confirmation and a 2FA code when enabled. Password changes
  revoke API keys and existing sessions; integrations need new keys afterward.

### Fixed
- Update frontend build dependencies to address reported development-tool
  vulnerabilities without changing dependency version ranges.
- Prevent spoofed forwarded client addresses and login lockout abuse.
- Preserve node configs and SSH authorized keys on write failures; validate
  node-supplied keys before using them in client configurations.
- Serialize node operations and reject overlapping protocol deployments and
  cascade creation. Preserve operation conflict and timeout responses.
- Fix password-based server setup, legacy client expiry and protocol removal.
- Include cascades in backups, reject unsafe restore data, preserve revoked
  credentials across restores, and avoid replacing daily backups on restarts.
- Aggregate long traffic history in SQL and preserve traffic totals when a
  client is revoked. Bound SSH waits and release idle database transactions.
- Fix deployment polling, stale search responses, duplicate client creation,
  confirmation dialogs and unsaved alert settings after theme/language changes.
- Allow large backup restores and server imports through the frontend proxy,
  preserve certificate ownership at startup and send valid watchdog webhook JSON.

## [0.81.0] - 2026-10-30

### Fixed
- **Paused clients showed zero traffic and "never connected".** A paused
  client is removed from the node, so the node reports nothing for it. Now
  AmneziaWG remembers the client's traffic counters and last handshake at the
  moment of the pause, and the list shows them. For clients paused before
  this version, and for XRay and OpenVPN, the traffic comes from the panel's
  own per-client history (the last sample before the pause), and the last
  connection is taken as the last time that traffic grew.

## [0.80.0] - 2026-10-30

### Added
- **A search result opens the client.** A click on a row of the Search page
  (or of the paused list) opens the Clients window of that server on this
  one client: traffic, last handshake, config and QR, pause, rename, expiry
  and the traffic chart, the same actions as from the server card. "Show all
  the server's clients" switches to the full list. The search results stay
  in place and are refreshed when the window is closed.

### Fixed
- **Search showed "no name" for clients found by their note.** The name from
  the node, the name of an issued config and the note live in different
  tables, and a hit only took fields from the table where the query matched.
  Now every hit gets its name, note and config mark whatever matched.

## [0.79.0] - 2026-10-30

### Changed
- **The cascade link test is visual now.** Instead of a "checking, up to a
  minute" line, TCP and GRE each get a bar: the running one fills with moving
  stripes, the next one waits in the queue, and the line between the entry
  and the exit runs while data is sent. When the result comes, each bar stops
  at the share of the 20 MB that reached the exit: a full green bar for a
  working link, a short red stub where TCP stalls after a few dozen
  kilobytes or GRE does not pass at all. The line turns green or red too.

## [0.78.0] - 2026-10-30

### Added
- **The cascade link test explains a GRE that does not pass because of the
  host's NAT.** Some clouds give a server a private address on its interface
  and reach it from outside through a public address on their NAT. Such NAT
  passes TCP, UDP and ICMP, but usually not GRE, which has no ports. The
  wizard used to show only "timed out" for GRE; now, when the entry or the
  exit is behind such NAT, it says so under the result. Found on a cloud in
  Uzbekistan: GRE packets left the server there, and none arrived in either
  direction, while the same entry ran GRE to Kazakhstan without loss.

## [0.77.0] - 2026-10-30

### Changed
- **Cascade actions moved from the More menu onto the card.** The route on
  the server card has a **Check the cascade** button, and a click on the
  exit in the route opens the exit server. The exit's card now shows the
  route too (clients, the entry, this server) with the same button, and a
  click on the entry opens it. **Remove the cascade** stays in More.

### Added
- **Checking a cascade set up by hand.** The panel only sees that such a
  server's clients go out in another country, so it had no cascade check.
  Now **Check the cascade** on its route opens a client exit check: from
  inside a VPN container, the way client traffic goes, it shows the exit
  address with its country and provider, where sites of the server's
  country go (directly or through the exit), and whether Google, Telegram,
  Instagram and YouTube open, with response times. The probes run the
  host's curl in the container's network namespace, so they work with any
  container (AmneziaWG and OpenVPN images have no curl) and leave nothing
  behind in it.

### Fixed
- The cascade check could report "clients reach the internet bypassing the
  exit" when the address service answered from different servers. It is now
  reported only when clients go out from the entry's own address.

## [0.76.0] - 2026-10-29

### Fixed
- **Cascade entries set up by the Amnezia app sent clients around the
  cascade.** The app also attaches its containers to `amnezia-dns-net`, and
  Docker then routes them to the internet through that network instead of
  `docker0`, where the cascade picked traffic up. Clients went out from the
  entry's own address while the cascade check stayed green. The entry now
  sends traffic from the `amnezia-dns-net` bridge into the cascade too.
- **Clients lost the internet when networkd dropped the cascade routing
  rules.** `networkctl reconfigure` and `netplan apply` remove ip rules that
  networkd did not create, without restarting itself. A VLESS cascade then
  stopped passing client traffic; a GRE cascade sent it out from the entry
  directly. A small service on the entry now checks the rules every 20
  seconds and restores them, and a GRE entry drops marked traffic instead of
  letting it out directly while the rules are missing.

### Added
- The cascade check looks from inside a VPN container on the entry, the way
  client traffic goes, and fails with "clients reach the internet bypassing
  the exit" when that address differs from the exit's. It also reports a
  missing routing rule. The server card shows the address from the
  container.

- Existing cascades get the fix by themselves: the check (the button and the
  one every two minutes) sees entry scripts of an older revision and replaces
  them in place, without touching the gateway, the tunnel or the VPN
  containers.
- Checked on VMs: a container attached to `amnezia-dns-net` went out directly
  with the 0.75.0 scripts and through the gateway after one check; a live
  AmneziaWG client worked through the cascade; after `networkctl
  reconfigure` the rules came back within 20 seconds; a GRE entry without
  its rules sent the gateway's traffic out directly before the fix and
  dropped it after.

## [0.75.0] - 2026-10-29

### Added
- **A cascade exit can also serve clients of its own.** The exit used to be
  hidden inside its entry, so its own accounts (without the cascade) could
  not be managed. The entry's More menu now has "Open the exit server": its
  card opens, and protocols are deployed there as on any server. Once the exit
  has a protocol of its own, it is listed as a regular server (counters,
  Overview, filters), its clients go to the internet from it directly, and
  the cascade keeps working. The exit card says which entry it serves and has
  "Open the entry server". An exit without protocols stays hidden as before.
- Checked end to end on two VMs with a VLESS cascade: AmneziaWG 3.1 on the
  exit next to the cascade, live clients of the entry (through the cascade)
  and of the exit (directly), the cascade check, and removing the cascade
  with the exit's own protocol and clients kept.

## [0.74.0] - 2026-10-29

### Added
- **Paused clients across the fleet.** The Search page has a "Paused"
  button: it lists every paused client on all servers and protocols, with the
  server, protocol, note and when it was paused. A query in the field narrows
  the list. Each row has "Resume", and paused clients can be revoked in bulk
  like any search result. The list is not preselected, unlike a search.
- Regular search finds paused clients too (their names live in the panel,
  not on the node) and marks them "paused".

## [0.73.0] - 2026-10-29

### Changed
- **CPU in the server card is real CPU usage now**, not load average divided
  by cores. On a 1 vCPU node load easily goes above 1 while waiting for IO,
  and the card showed 171% in red with the CPU 30% busy. The collector reads
  the /proc/stat counters and computes the share of busy time (user, system,
  irq, softirq, steal) between two samples. Load is shown below without
  percent ("load 1.71, cores 1"). The card turns amber from 70% CPU and red
  from 90%, or from CPU pressure (PSI some avg60) of 30% and 60%.

### Performance
- Lighter collection on nodes. Every panel command used to call `docker info`
  first to decide between `docker` and `sudo docker`; that is now a check of
  the docker socket permissions, with no call to the daemon. The container
  list and protocol versions (docker ps plus an exec into every container) are
  checked at most every 5 minutes instead of every cycle, and XRay reads its
  three files in one exec and looks up its container once. On a 1 vCPU node
  with collection every minute this was a few percent of CPU in dockerd.

### Fixed
- Zombie `ssl_client` processes piled up in AmneziaWG containers, one per
  hour. The client egress probe ran busybox wget over HTTPS, its helper was
  left an orphan, and the container's PID 1 (`tail -f /dev/null`) never reaps
  children. The probe now uses curl for HTTPS and busybox wget only over HTTP.
- PID 1 of AmneziaWG containers built by the panel now reaps orphans and stops
  right away on `docker stop` (tail ignored SIGTERM, so stop waited 10
  seconds). Running containers get it with the next Rebuild or install; the
  zombies they already have go away with that restart.

## [0.72.0] - 2026-10-29

### Added
- **Torrent blocking per server.** "Edit server" has a "Block torrents"
  checkbox. The panel puts iptables rules into the AmneziaWG (2.0, 3.1,
  Legacy) and OpenVPN containers of the node: packets from clients with
  BitTorrent signatures (peer handshake, also inside uTP, DHT queries and
  replies, HTTP tracker announces, UDP tracker connect) are dropped. Only the
  first 8 KB of every connection are inspected, so the rest of the traffic
  costs nothing. The rules come back by themselves after a container restart
  and are removed when the checkbox is cleared.
- The kernel `recent` list remembers who sent such packets; the collector
  reads and clears it every cycle and maps the tunnel address to the client.
  The client list shows a "torrent" mark with how many times and when, the
  server card shows that blocking is on and who downloaded in the last day.
- Alert "A client is downloading torrents" with the client's name, protocol
  and attempts, at most once a day per client and only from 3 attempts per
  cycle, so a random string match does not page anyone.
- Optional "Pause whoever downloads them": such a client is paused the same
  way as from the panel (resume brings it back), recorded in the audit log
  as "paused for torrents", and the alert says so.
- Encrypted torrents (MSE/PE) and HTTPS trackers may get through. XRay is not
  covered: all its clients share one process, packets carry no client address.

## [0.71.1] - 2026-10-29

### Fixed
- The cascade check no longer shows "state UNKNOWN" next to a working GRE
  tunnel: Linux reports a working GRE interface as UNKNOWN. A tunnel that
  exists but is switched off (DOWN) now counts as a failure, in the check
  window and in the cascade-down alert ("GRE tunnel is down").

### Changed
- README: a screenshot of the cascade check window, and the check is a new
  scene in the demo GIF.

## [0.71.0] - 2026-10-29

### Changed
- **Cascade link check is a window, not a one-line message.** It draws the
  route clients, entry, tunnel, exit, internet. While the entry answers, the
  links animate and a progress bar fills; then the steps light up one by one:
  gateway running, clients through the gateway, GRE tunnel up, internet
  through the exit, the entry country's sites directly. Broken parts of the
  route turn red and the verdict names the reason. "Check again" reruns it.
- **The whole protocol row in the server card opens its clients.** It
  highlights on hover and works from the keyboard, the Clients button stays
  as a hint.

## [0.70.1] - 2026-10-29

### Changed
- **Removing a protocol moved to the server's More menu.** The button sat at
  the bottom of the clients window, next to issuing and reissuing configs.
  Now each installed protocol has its own "Remove protocol ..." item at the
  end of the server card's More menu, below a divider. The confirmation and
  the password prompt are the same as before.

## [0.70.0] - 2026-10-29

### Changed
- **XRay and the panel can share port 443 on a node with two addresses.**
  When XRay is published on one address of the node (for example
  `docker run -p 203.0.113.3:443:443`), reinstalling or upgrading it keeps that
  address instead of taking 443 on every address. The port check before an
  install looks at the address too: a web server on another address of the
  same port is no longer a conflict, while one on all addresses or on the same
  address still is.

## [0.69.1] - 2026-10-29

### Security
- The backend container no longer gets `DAC_READ_SEARCH`. The entrypoint
  hands `/data` to the panel user with `CHOWN`, `SETUID` and `SETGID` only,
  and skips that work when everything already belongs to the panel user.
- The panel never falls back to running as root. If files in `/data` can't
  be handed over (a custom compose without those capabilities, or root-owned
  files the entrypoint can't reach), the container stops and the log names
  the files and the command to run on the host.

## [0.69.0] - 2026-10-29

### Added
- **Alert language.** ⚙ > Alerts has a language switch, English or Russian.
  Every alert card, the test alert and the host watchdog use it. Panels that
  had alerts set up before keep sending in Russian until the language is
  changed there.

### Changed
- **A cascade works for any entry country, not only Russia.** The entry lets
  sites of its own country go directly: the national domains and the
  country's IP ranges from the geo databases. Russia keeps its extra lists
  (sites blocked in Russia go through the exit, sites that only work from
  inside go directly), Iran gets its domain list too. When the entry's
  country is unknown, all client traffic goes through the exit. The wizard
  and the server card speak of "sites of the entry's country" instead of
  Russian sites. Cascades with a Russian entry work as before.
- The alert settings window is called **Alerts** and lists what the panel
  sends.
- README: English only in the English version, new overview, server list,
  cascade and Telegram alert screenshots, and a new demo GIF.

## [0.68.1] - 2026-10-28

### Changed
- Cascade alerts have no topic icon: the level icon and the entry server name
  are enough.
- README: what sets the panel apart, the cascade wizard and Telegram alerts
  with new screenshots.

## [0.68.0] - 2026-10-28

### Changed
- **Alerts are short cards.** Every alert now has the same three lines: the
  level and topic icons with the server name (a link to the panel in
  Telegram), what happened in bold, and one line of detail. Alerts about the
  panel itself (logins, passwords, backups) are signed with the panel domain,
  so when several panels write to one chat it is clear which one it is. The
  host watchdog (`ops/panel-watchdog.sh`) uses the same layout.

## [0.67.0] - 2026-10-28

### Added
- **Alert when a cascade stops working.** Both servers can answer over SSH
  while client traffic does not get through the exit: GRE blocked on the way,
  the gateway on the entry stopped, the exit no longer lets traffic out. The
  server alerts stay silent then. The panel now runs the cascade check on the
  entry every 2 minutes and sends an alert with the reason when the cascade
  has been down for longer than `cascade_down_minutes`
  (`VPNPANEL_CASCADE_DOWN_MINUTES`, default `10`, `-1` turns the check off),
  one alert per outage and a message when it works again. The entry server
  turns red in the list and its card says since when and why.
- The cascade check asks a second address service when the first one does
  not answer, so one service being down is not taken for a dead exit.

## [0.66.3] - 2026-10-28

### Changed
- **A cascade exit is part of its entry server.** The exit server has no
  clients of its own, so it no longer shows up as a separate server in the
  server list, the counters, the overview and the server filters. The entry
  shows the exit in its route, search by the exit name or address finds the
  entry, and when the exit does not respond the entry gets a red status and
  the error, since its clients lose foreign sites.

## [0.66.2] - 2026-10-28

### Fixed
- **Cascade geo databases are downloaded through the exit.** The entry server
  fetched about 90 MB of geo databases from GitHub directly, which from some
  networks in Russia is too slow, and the install stopped at the third step.
  The gateway now starts without the geo rules first, the databases come
  through the exit, and then the gateway restarts with the full rules. The
  daily update also goes through the exit and falls back to a direct download.
  It checks the checksums first and skips databases that did not change.

## [0.66.1] - 2026-10-28

### Fixed
- **Cascade wizard after more test runs.**
  - A failed install marked the wrong step: the exit got the cross even when
    the entry failed, and the log tail was shown twice. The failed side is
    now stored with the cascade, so it is right after a panel restart too;
    an install cut short by a restart marks no step.
  - One failed status request (for example while the panel restarts) stopped
    the install window from updating. It now keeps asking and clears the
    error once the panel answers.
  - After **Remove the cascade** the GRE badge and the route stayed until
    the next server check. Both servers are now checked right away.
  - The wizard hid every server whose exit address differs from its own,
    which is also true behind NAT or with several addresses. Only servers
    with a GRE tunnel or clients exiting in another country count as being
    in a cascade now.
  - A server added from the wizard is named by its address, and the route
    showed that address twice; the second line now says entry or exit.

## [0.66.0] - 2026-10-28

### Added
- **Cascade wizard.** A cascade of two servers used to be built by hand: a
  gateway on the entry, a tunnel, routing rules, geo databases, firewall
  holes on both sides. Now **+ Cascade** next to **+ Add server** does it.
  Pick the entry (where clients connect) and the exit (whose address they
  browse from), either from the panel or as a new server by password or
  setup script. The panel then tests the link by sending 20 MB from the
  entry to the exit over plain TCP and over a temporary GRE tunnel, and
  recommends one of two transports:
  - **VLESS Reality**, an encrypted tunnel that looks like HTTPS, when TCP
    passes;
  - **GRE**, a bare tunnel without encryption, for providers whose filters
    let only a few dozen kilobytes of TCP through to the exit's network.

  The install runs in the background, exit first, then entry, with a step
  list and a live log; the window can be closed. On the entry an xray-core
  gateway takes the outgoing traffic of the VPN containers: Russian domains
  and addresses (runetfreedom geo databases, updated daily) go out directly,
  the rest goes to the exit. Clients are switched over only after a test
  request through the gateway succeeds, and if the exit or the tunnel goes
  down their traffic goes nowhere instead of leaking past it. Everything
  lives in `/opt/acontrol/cascade` as systemd services and survives a
  reboot. The entry's card shows the route, the exit is marked **exit** in
  the list, and **More** has **Cascade: test the link** and **Remove the
  cascade**, which takes both sides apart.

### Fixed
- **Servers stayed offline on SQLite after the exit address was checked.**
  The background collector compared a stored time without a time zone with
  the current time and failed, so with an SQLite database a server with a
  protocol was marked offline once its exit address had been checked.
  PostgreSQL installs were not affected.

## [0.65.1] - 2026-10-28

### Fixed
- **One-time link is shown in full.** The link sat in a one-line field next
  to the copy button, so a long link was cut off. It is now shown as wrapped
  text across the whole window, with the note and the **Copy** button below
  it.

## [0.65.0] - 2026-10-28

### Added
- **Send a client config as a one-time link.** Configs used to leave the
  panel only as copied text or a downloaded file, which then stays in a
  messenger forever. Now you can host a secret-sharing service yourself,
  [sup3rS3cretMes5age](https://github.com/algolia/sup3rS3cretMes5age) or
  [Password Pusher](https://github.com/pglombardo/PasswordPusher), and add
  its address under the gear menu, **Config links**; the panel detects which
  of the two it is. The config window (AmneziaWG, XRay and OpenVPN) then
  gets a **Link** button: the panel puts the shown config into the service
  and returns a link that opens once and expires by itself in 7 days. The
  link is copied right away. With several services the button opens a list;
  a service named like the server's group comes first. The audit log
  records who sent which client and through which service, but not the
  config or the link.

## [0.64.0] - 2026-10-28

### Changed
- **"Clients gone" alert: one alert per drop, no repeats.** The alert kept
  coming back for the same drop: whether it had already been sent was kept
  in memory, so every panel restart (each update) sent it again, and a node
  hovering around the threshold sent "gone" and "back" in turn. Now:
  - the state is stored in the database, so a restart does not resend it;
  - the baseline is the lower of the same 2 hours yesterday and a week ago,
    so only a new drop alerts. When clients were moved to another server or
    the address has been blocked since yesterday, it is not news;
  - a second alert for the same server comes at most once a day;
  - there is no "clients are back" message.
  On update, every server starts with a day of quiet for this alert, so drops
  the previous version already reported are not sent again.

## [0.63.0] - 2026-10-28

### Added
- **GRE badge on servers with a GRE tunnel.** Some networks freeze TCP to
  foreign hosting after a few dozen kilobytes but let plain GRE through, so a
  cascade can run over a GRE tunnel. The server check now lists the node's
  GRE tunnels that are up (`ip -o -d link show type gre`, the idle `gre0`
  device is skipped). Such servers get a **GRE** badge in the list; on the
  server card the badge sits on the route between the server and its
  internet exit, or shows the tunnel peer address when the exit is not
  known.

## [0.62.1] - 2026-10-28

### Fixed
- **Servers page: long server names are no longer cut off in the list.** The
  list was a fixed 340px wide, so a name with a location suffix and the new
  exit flag ended in "...". The list now grows to fit the longest name (up
  to 460px), and a name longer than that wraps to a second line instead of
  being cut.

## [0.62.0] - 2026-10-28

### Added
- **Cascade route on the Servers page.** A server whose VPN clients reach the
  internet from another address (the entry of a cascade or a tunnel) was shown
  only with its own country, so two entries in the same country looked the
  same. The panel now asks the node which address client traffic leaves from:
  it runs a request from inside an amnezia container, the same path clients
  take, once an hour and on **Check**. When that address differs from the
  server's own, the list shows the exit country next to the server's flag
  (for example RU -> FI) and the server card shows the route: clients, this
  server, then the exit address with its country and provider. Servers that
  send traffic out directly look as before. The probe asks api.ipify.org
  (ifconfig.me as a fallback) from the node; the country and provider come
  from ipwho.is, the same lookup that already sets the server flag.

## [0.61.0] - 2026-10-28

### Changed
- **Servers page: list on the left, selected server on the right.** With many
  servers the full-width cards took a lot of scrolling. Servers are now a
  compact list grouped by folder, with online/total clients next to each name,
  a search box (name, IP, note or protocol) and a **Problems** filter
  (unreachable servers, CPU load of 1 per core and up, memory or disk at 90%
  and up). The selected server opens on the right: address, uptime, note, the
  last check error, clients online, CPU, RAM and disk, and every protocol with
  its own **Clients** button that opens the client list on that protocol's
  tab. Groups still collapse, and servers and groups are still reordered by
  dragging in the list. The selected server is remembered in the browser.

## [0.60.0] - 2026-10-27

### Added
- **Rename a client.** **Rename** in the client's menu, on every protocol tab.
  The name is changed in the protocol's client table on the node (the
  AmneziaVPN app shows it with full access) and everywhere in the panel:
  saved configs, expiry dates, search. A paused client can be renamed too.

## [0.59.0] - 2026-10-27

### Added
- **Bulk revoke in the client list.** Every protocol tab (AmneziaWG, Legacy,
  3.1, OpenVPN/Cloak, XRay) has checkboxes; tick clients, or all of them from
  the header, and revoke them in one go. Failures are listed per client, the
  rest are revoked anyway.
- **Remove a protocol from a node.** The button at the bottom of the client
  list removes the protocol's container together with all its clients, for
  example an old AmneziaWG Legacy left next to 2.0. It asks for your password.
  Before removing, the panel takes a config snapshot on the node, and the
  protocol's config directories on the host are renamed to
  `<dir>.removed-<time>` instead of deleted, so deploying the protocol again
  starts clean and does not bring the old clients back. The panel's notes,
  expiry dates and saved configs for that protocol are removed too.

### Changed
- **Bulk revoke uses one SSH connection per node and protocol.** Revoking ten
  clients on one server used to open ten connections one after another.

## [0.58.0] - 2026-10-27

### Added
- **"Clients gone" alert.** When ISPs start blocking a node's address, the node
  itself stays reachable: SSH works, stats are collected, and the server-down
  alert stays quiet, while clients can no longer connect. The panel now
  compares how many clients were active (their traffic counter moved) over the
  last 2 hours with the same 2 hours a week ago. If the node answers but has
  at most 35% of last week's active clients for two checks in a row (checks run
  every 30 minutes), an alert goes to Telegram/webhook, and another one when
  the clients come back. A week ago rather than yesterday, so weekends do not
  look like an outage. Nodes with fewer than 8 active clients a week ago are
  not checked. Tune with `ACONTROL_ONLINE_DROP_PERCENT` (0 = off) and
  `ACONTROL_ONLINE_DROP_MIN_CLIENTS`. The check needs a week of per-client
  history, so on a new install it starts after a week.

## [0.57.0] - 2026-10-24

The rest of the review from 0.56.0: the backend no longer runs as root, API keys
can be limited, and a few remaining gaps are closed.

### Security
- **The backend process runs as an unprivileged user (uid 10001).** It holds
  the panel SSH key to every node. The container starts as root only to hand
  `./data` over to that user (files there were created by root on older
  installs; `./data/postgres` is left alone) and then drops all privileges.
  `compose.yml` now drops every capability except the four the entrypoint needs
  for that. An older `compose.yml` keeps working as is.
- **API keys can be limited to servers and given an expiry date.** Use
  **Edit** in the key list. Other servers return 404 for such a key, and an
  expired key is rejected. Existing keys stay as they were: all servers, no
  expiry.
- **`X-Forwarded-For` is trusted only from the panel's own proxies** (loopback
  and Docker networks, `ACONTROL_TRUSTED_PROXIES`). Before, every private
  address counted as a proxy, so a client on a LAN or a mesh network could
  forge its address and get around the login lockout.
- **`/api/health` no longer shows the panel version** to anyone who is not
  logged in. The version is in the header after login, as before.
- **Backend dependencies are installed from `backend/requirements.lock`**, with
  exact versions and hashes, so an image build no longer picks up whatever was
  released that day. README, *Development*, shows how to refresh it.

### Fixed
- **Revoking an OpenVPN client that is connected right now ends its session.**
  The CRL only applies on the next TLS handshake, so the client kept working for
  up to an hour. If the revoked client is online, the container is restarted;
  other clients reconnect on their own.
- **A hung command on a node no longer blocks the panel.** A node operation
  that takes longer than 5 minutes is stopped with an error, and the node is
  free for the next one.

### Notes
- Database migration 0024 adds the key limits and runs on backend start.
- On the first start the backend changes the owner of `./data` (except
  `./data/postgres`) to uid 10001. If you run the backend with your own compose
  file that drops all capabilities, it keeps running as root and says so in
  the log.

## [0.56.0] - 2026-10-24

A security and reliability release from a full review of the panel. Some API
calls now ask for the panel password again, see **Changed** before you upgrade
an integration that uses them.

### Security
- **An SSH user name from an import file can no longer run commands on the
  panel host's nodes as root.** Names are now checked against a strict pattern
  everywhere they come in: the server form, Amnezia import, bulk import, the
  server transfer file and backup restore.
- **Downloading a backup asks for the panel password and is written to the
  audit log.** A backup holds the panel SSH key to every node, the 2FA secret and
  client keys; one stolen session token was enough to take it.
- **Restoring a backup asks for the panel password**, checks the file before
  touching the database and sends a security alert.
- **Turning 2FA on or off asks for the panel password**, and the code to turn
  it off can no longer be brute-forced: wrong passwords and codes share one
  lockout.
- **Login lockout really lasts 15 minutes** and also counts failures per user
  name across addresses (30 tries). IPv6 clients are counted per /64.
- **Logout revokes the session token** on the server, not only in the browser.
- **A TOTP code can't be used twice** even by two requests at the same moment.
- **The DNS field of a new client can't add lines to its config.**
- **Setup by password checks the node's host key** like every other connection.
- **The Telegram bot token no longer ends up in the log** when sending fails.
- **With `VPNPANEL_DEBUG=1` a weak JWT secret is replaced by a random one**
  instead of being accepted.
- **A password longer than 72 bytes no longer breaks login or the backend start**
  (bcrypt 5 rejects such input). Existing hashes keep working.
- **bcrypt runs off the event loop**, so a burst of logins doesn't stall the panel.
- **A forgotten `ACONTROL_ADMIN_PASSWORD_RESET=1` is visible**: every reset is
  written to the audit log and sent as a security alert.
- Swagger no longer remembers API keys in the browser; `ACONTROL_API_DOCS=0`
  turns `/api/docs` off.

### Fixed
- **Two operations on one node no longer run at the same time.** Adding two
  clients at once (or a double Enter) could give both the same IP. Operations
  on a node now wait for each other, and a busy node answers "try again in a
  minute" after two minutes.
- **The IP of a paused client is no longer given to a new client**, and resuming
  a client that is already live no longer duplicates its peer.
- **Expiry dates and traffic history on the 3.1 and Legacy tabs** were stored as
  if they belonged to 2.0. Each version keeps its own now (database migration
  0023 sorts the existing rows).
- **Auto-revoke by expiry no longer reports success when the 3.1 or Legacy
  container is down**: it retries later. If the protocol was removed from the
  node altogether, the expiry is dropped instead of alerting every day.
- **Bulk revoke from search** now really revokes 3.1 and Legacy clients.
- **Reissuing a client creates the new one first** and keeps its expiry date,
  so a failed reissue no longer leaves the client with nothing.
- **A paused client with a past expiry is no longer resumed without one**, and
  revoking a paused client also removes it from the node.
- **Backups include paused clients and API keys.** Auto-backups are written to a
  temporary file and checked before old copies are rotated out.
- **Rolling back a 2.0 snapshot goes into the container it was taken from**
  (Legacy snapshots used to land in the 2.0 container). The same goes for
  OpenVPN with and without Cloak.
- **Writing XRay and OpenVPN files on the node is checked**: a failed write
  (for example a full disk) is reported and leaves the old file intact.
- **"Full access" on a node with only 3.1** no longer installs a key before
  saying it can't be used.
- **Traffic charts no longer show false spikes** when one protocol of a node
  could not be read for one cycle.
- **The server transfer file** no longer brings expiry dates that have already
  passed (they would revoke live clients right after import) or runtime tables.
- **Changing `ACONTROL_ADMIN_USER`** renames the admin instead of creating a
  second account.
- **The audit log keeps one year** (`audit_retention_days`), and search no
  longer shows clients that are gone from the node.
- Web UI: switching between the 2.0, 3.1 and Legacy tabs quickly can no longer
  send a revoke to the wrong one; rollback errors are shown; rollback, rebuild
  and "Upgrade to 3.1" stay available when Docker Hub is unreachable; only a
  401 logs you out, and logging out closes all windows; Escape in a note, a
  menu or a config window closes only that; 422 errors show the actual reason;
  "Copy" for an API key works over plain http; the deploy window no longer
  calls every 409 "port in use" and keeps polling after one failed request.
  Missing English translations added.
- README: the update steps now cover installs from prebuilt images, the
  break-glass reset uses `docker compose up -d`, and the configuration table
  lists all variables.

### Changed
- API: `GET /api/backup` is replaced by `POST /api/backup/download` with
  `{"password": ...}`; `POST /api/backup/file/{name}` takes the same body.
  `POST /api/backup/restore` needs the `X-Confirm-Password` header.
  `POST /api/auth/2fa/setup`, `/enable` and `/disable` need `password` in the
  body. New `POST /api/auth/logout`.
- CI actions are pinned by commit; `latest` is published only for a stable
  release. Backend dependencies have upper version bounds.

### Notes
- The migration runs on backend start. Back up the database first
  (**⚙ > Download backup**), as before every update.

## [0.55.7] - 2026-10-23

### Fixed
- **Rebuilding an AmneziaWG 2.0 container that was upgraded to 3.1 in place no
  longer takes the node down.** The button on the 2.0 tab rebuilt the container
  from the 2.x image but kept the config, which after an in-place upgrade is a
  3.1 config the 2.x engine cannot bring up, so every client on the node lost
  the connection. Such a container is now rebuilt with the 3.1 engine and its
  current config as is: keys, port and clients stay, and the node gets the
  current 3.1 engine. The button reads **Rebuild** there, and the 2.x
  "update available" hint is no longer shown for it.

### Added
- **The previous engine image is kept for rollback.** Rebuilding AmneziaWG 3.1
  (the 3.1 tab, or the in-place upgrade and rebuild on the 2.0 tab) first tags
  the image the container was running as `acontrol-awg3:prev` /
  `acontrol-awg31:prev`, instead of leaving it unnamed for the next cleanup.

### Notes
- After a rebuild some clients show "Connected" without traffic until they
  reconnect; turning the VPN off and on again fixes it. Configs stay valid.

## [0.55.6] - 2026-10-23

### Fixed
- **XRay installs and updates no longer pull a version that locks clients
  out.** The panel installed whatever GitHub marked as the latest Xray-core
  release. On 2026-10-22 that became v26.10.21, which carries the REALITY change
  from v26.9.8: the server rejects a ClientHello without an X25519MLKEM768 key
  share, and clients that do not send one stop connecting with nothing more than
  `reality verification failed`. That is every sing-box based client (Hiddify,
  Karing, NekoBox), whatever the fingerprint (SagerNet/sing-box#4520). Install,
  "Update core" and "Reinstall" now all use a pinned, tested version, v26.3.27,
  and "update available" only points up to it. The pin moves once the clients
  catch up. v26.10.21 is also an urgent fix for compromised root certificates;
  that matters where Xray verifies outgoing TLS, and the server config the panel
  writes only has a direct (`freedom`) outbound. The XRay tab no longer asks
  GitHub for the latest release either, so it works where GitHub is unreachable.
- **AmneziaWG 3.1 engine moves to amneziawg-go v3.1.20260828.** With
  `DisableCookies = on`, which the panel sets, a busy server silently dropped
  handshakes: under load it still checked MAC2 but could not answer with a
  cookie. Random content padding could also push a packet past the UDP window.
  New installs get the new engine; existing nodes get it with **Rebuild** on
  the 3.1 tab, which keeps the config and clients.

### Docs
- The READMEs describe AmneziaWG 3.1 instead of 3.0, the in-place upgrade from
  2.0, the port check before install and support for old Docker.

## [0.55.5] - 2026-10-13

### Fixed
- **AmneziaWG 3.1 also installs on early Docker 20.10 releases.** 0.55.4 chose
  the build path by the Docker version, but ENOSYS for unknown system calls
  needs runc 1.0.0-rc93 as well, and early 20.10.x shipped with rc92 (seen on
  Docker 20.10.1), so the build failed the same way. The panel now runs a two
  second probe instead, `make` in Alpine under the default seccomp profile, and
  compiles without seccomp whenever the probe fails, whatever the version says.

## [0.55.4] - 2026-10-13

### Fixed
- **AmneziaWG 3.1 installs on Docker older than 20.10.** The build stopped at
  `make: /bin/sh: Operation not permitted`. The seccomp profile of those Docker
  versions answers system calls it does not know with EPERM, while musl in
  Alpine 3.14+ falls back from `faccessat2` only on ENOSYS. `docker build` has
  no way to lift seccomp for its steps, so on such Docker the panel now compiles
  the binaries in one-off `docker run` containers without seccomp and builds the
  same final image on top of them. The binaries are kept together with their
  source tags, so a reinstall does not compile again. Docker 20.10 and newer
  build exactly as before. Covers fresh installs, updates and the in-place
  upgrade to 3.1.

## [0.55.3] - 2026-10-08

### Fixed
- **Installing a protocol on a busy port no longer fails at the very end.** The
  panel used to find out about a taken port only at `docker run`, after the image
  was built, keys generated and the firewall opened. XRay on 443 next to the
  panel's own web server ended with `port is already allocated`. Now the port is
  checked before anything starts, for containers and for plain host processes
  such as nginx alike, and the install window asks for another port right away
  (for XRay with 443 taken it suggests 8443). Reinstalling over the panel's own
  container on the same port still works.
- **A container that fails to start is removed.** XRay, OpenVPN/Cloak and
  AmneziaWG used to leave it in the `created` state with an error, which
  monitoring reported as a broken container and a retry hit as a taken name.
- **AmneziaWG install could remove a web server on the same port number.**
  Clearing the target port used a Docker filter without a protocol, which
  matches TCP only. AmneziaWG on 443/udp would have removed a web server
  publishing 443/tcp, the panel's own entry point included. The scripts now
  touch UDP holders only, and a UDP service next to a TCP web server on the
  same port is no longer treated as a conflict.

## [0.55.2] - 2026-10-08

### Added
- **The panel can be installed on a phone.** It now ships a web app manifest and
  icons, so "Add to Home Screen" gives a proper app icon (the logo mark, without
  the wordmark that turns into noise at icon size) and opens the panel in its own
  window instead of a browser tab. Android gets a maskable icon that survives
  round and squircle masks. nginx serves the manifest with the right content
  type; its stock `mime.types` has none for `.webmanifest`.

### Fixed
- **Rare deploy failure while generating AmneziaWG headers.** Each of the
  `H1`-`H4` ranges started at the upper bound of the previous one, so when a
  bound landed on 2^31-1 the next range was empty and the deploy failed with
  `ValueError: empty range` (about once in 50,000 runs; the test suite caught
  it in roughly 2% of runs). The same scheme sometimes let two neighbouring
  ranges share a value, so one header matched two packet types. The bounds
  are now eight distinct random numbers, sorted, which can neither fail nor
  overlap. Applies to new AmneziaWG 2.0 and 3.1 configs; existing nodes keep
  their headers.

## [0.55.1] - 2026-10-07

### Fixed
- **AmneziaWG 3.1 nodes dropped 10-30% of packets.** The panel generated
  different `S1`-`S4` together with `RandomTrailers = on`. With random trailers
  the engine checks handshake sizes as "longer than", so a full data packet
  passes them, and then reads the type field at the wrong offset: with the
  wide `H1`-`H4` ranges the panel uses, a large share of data packets is taken
  for handshakes and silently discarded (amneziawg-go PR #183). Every packet
  reaches the node, yet TCP over the tunnel crawls at tens of KB/s, which
  looks like the protocol being blocked. New 3.1 configs now use equal
  `S1`-`S4` (12-20), as Amnezia's documentation recommends with random
  trailers: loss drops to zero and the same node goes from ~40 KB/s to
  50-100 Mbit/s. The 3.0 -> 3.1 rebuild sets `S1`-`S3` to the value of `S4`.

### Upgrading
- Nodes already on 3.1 keep their config. To fix one, set `S1`, `S2` and `S3`
  to the value of `S4` in `/opt/amnezia/awg3/awg0.conf` (or the in-place
  `amnezia-awg2` config), restart the container and reissue its clients: the
  junk sizes are part of the client config.

## [0.55.0] - 2026-10-07

### Added
- **vless:// links for XRay clients.** The config dialog now has a second tab
  with a plain `vless://` link and QR next to the AmneziaVPN `vpn://` one, so the
  same client can be imported into Happ, v2rayN/v2rayNG, INCY, Shadowrocket and
  other Xray-based apps. Previously the panel produced only `vpn://`, which no
  other client understands.
- **XHTTP variant on the same port.** If the node's main VLESS REALITY inbound
  falls back to an XHTTP inbound (`settings.fallbacks` pointing at its socket or
  port), the panel detects it and offers a second variant, "VLESS XHTTP
  Reality", with the same keys and port and the XHTTP path. Clients issued,
  paused, resumed or revoked in the panel are mirrored into every extra VLESS
  inbound, so the XHTTP variant works for exactly the same set of users.
- `POST .../xray/clients`, `.../xray/config` and `.../xray/reissue` return a new
  `configs` list (`key`, `label`, `amnezia`, `uri`). `config_amnezia` is kept and
  equals the Vision variant.

### Changed
- **Client TLS fingerprint is `firefox` instead of `chrome`** in newly generated
  XRay configs. Since spring 2026 REALITY with the `chrome` fingerprint gets
  blocked more often in Russia. Configs already handed out keep working; the
  server does not check the fingerprint.

## [0.54.1] - 2026-09-29

### Fixed
- **Blank protocol badges in the Overview's top clients.** The table only knew
  the `awg`, `openvpn` and `xray` keys, so clients of AmneziaWG Legacy and 3.x
  showed an empty badge, and `awg` said just "AmneziaWG" without a version.
  Clients are now labelled with the version the node actually runs, read from
  its last check - the same label as on the server card: "AmneziaWG 2.0",
  "AmneziaWG 3.1", "AmneziaWG Legacy", and "AmneziaWG 1.0" for Amnezia's
  `amnezia-awg2` container that in fact runs 1.0.
- **Client search labelled any 3.x node as 3.0** and a container upgraded in
  place to 3.1 as plain "AmneziaWG". Search and the Overview now share one
  labelling function.

## [0.54.0] - 2026-09-29

### Changed
- **Overview charts rebuilt in the style of the Kervax monitoring panel.** Dense
  grid on round steps, time labels on round hours, a legend that shows every
  series' value under the cursor, a tooltip with all series at once, and
  drag-to-zoom as before.
  - **Traffic** is a mirrored chart, like network charts in Grafana: download up,
    upload down, as a speed (MiB/s) rather than "bytes per point", so the numbers
    mean the same thing on a 3-hour and a 90-day window.
  - **Clients online** is stacked by server: the bands add up to the total, and
    the colour shows where people actually are. The largest servers get their own
    band, the tail folds into "others". The server table shows each server's
    band colour next to its name.
  - The per-client traffic chart uses the same mirrored view.
- **The server picker on the Overview was redesigned.** Server names are shown in
  full: in a real fleet they differ at the end (`-manager`, `-developer`,
  `-admin`), which is exactly what truncation used to cut off. The list is wider,
  in two columns by group, with the country flag and status of each server; the IP
  moved to a tooltip and is still searchable. Every server and group has an
  "only" action that selects just it in one click, and a reset link sits at the
  top. On a phone the list spans the full screen width.

### Fixed
- **False spikes on the traffic chart.** Speed was taken from the difference of
  fleet-wide totals, so a server that missed one collection dropped out of the
  sum and came back with its whole counter since boot: a spike of hundreds of
  gigabytes that never happened. Traffic is now computed per server, and each
  server's speed over its own interval between samples, before being added up.
- **A missed collection no longer cuts through the stacked chart.** Gaps of up
  to three points inside a series are bridged with the last value, like
  "connect null values" in Grafana; a server that was really down for longer
  still shows as a gap.

### API
- `GET /api/stats/history` points carry `rx_rate` and `tx_rate` (bytes per
  second), and `by_server=true` adds a per-server `clients_online` breakdown
  aligned with the points.

## [0.53.0] - 2026-09-29

### Added
- **Filter the Overview by server** ([#17](https://github.com/mihsergeev/amnezia-control/issues/17)).
  A picker next to the Overview title narrows the whole page to one server, a
  hand-picked set, or a whole group: the summary cards, both charts, the
  per-server table and the top-clients list all follow the selection, so
  "servers online 2 / 3" means the three you picked, not the fleet. Ticking a
  group selects all of its servers; a partially selected group shows a dash.
  The choice is remembered in the browser. A server deleted since then is
  dropped from the saved selection instead of leaving an empty Overview, and
  ticking every server one by one collapses back to "all servers", so a server
  added later is not silently left out.
- `GET /api/stats/overview`, `/api/stats/history` and `/api/stats/top-clients`
  accept a repeated `server_id` parameter (`?server_id=1&server_id=3`). A single
  `server_id` on `/history` works as before.

## [0.52.1] — 2026-08-31

### Fixed
- **Checkboxes looked like empty text fields.** The base `input` rule was written
  for text inputs, and its padding, border and background applied to checkboxes
  too, turning them into pale rectangles that floated above their labels. They are
  now drawn as proper 16px boxes with a tick — in the delete-server dialog and the
  client-search table as well.

### Changed
- **The server transfer dialogs were rewritten.** What travels is a short list
  rather than a paragraph, the warning about private keys is a note rather than a
  line of error-red text, counts after an import are shown by what they are
  ("stored configs") instead of table names, and the next steps are spelled out.
  The file picker is a button with the chosen file name next to it, and Import
  stays disabled until a file is picked.

## [0.52.0] — 2026-08-31

### Added
- **Move one server to another panel.** A full backup carries the whole panel and
  overwrites the receiving one, so it was no good for handing a single project
  over. Adding the server by hand was not enough either: the receiving panel
  reads live clients off the node, but the panel-side data — stored client
  configs (without them a client can only be reissued, not handed its file or QR
  again), notes, expiry dates and pauses — lived in the old panel's database and
  would have been lost silently. **More → Export to file** writes it all to a
  readable JSON file, and **From file** on the servers page loads it into another
  panel, leaving that panel's existing servers untouched.
  - Traffic history is opt-in: on a busy node it runs to hundreds of thousands of
    rows, and the receiving panel collects it again by itself.
  - The panel's SSH key is deliberately not included — one key serves every node,
    so exporting it would hand the receiving panel the whole fleet. The import
    result says what is left to do: run the setup script on the node.
  - Server-scoped tables are discovered from the model registry, so a table added
    later travels by default instead of being forgotten.

## [0.51.0] — 2026-08-27

### Added
- **Upgrade an AmneziaWG 2.0 node to 3.1 in place**, from the 2.0 tab. The
  AmneziaVPN app identifies a protocol by `protocol_version` inside the container
  it knows — not by the container's name — so the panel's separate
  `amnezia-awg3` container is invisible to it: a node could be running 3.1 next
  door and full access would still hand the app a 2.0 server and the "AmneziaWG
  2.0 is no longer supported" banner. The new button rebuilds the protocol inside
  the same `amnezia-awg2` container, keeping its port, server key and subnet, so
  the app sees a genuine 3.1 server. A snapshot is taken first, and the
  confirmation states plainly that existing 2.0 configs stop working and every
  client has to be reissued.
- **Junk sizes are raised to what the 3.x engine accepts.** A 2.0 config may
  carry `S1`–`S4` below 12; with `HeaderProtectionKey` present the engine refuses
  anything under its header cipher nonce size, so an upgrade that copied the old
  values verbatim would leave the interface down. They are regenerated within
  valid bounds.

### Fixed
- **The protocol version in a link now follows the node's config everywhere.** It
  used to be fixed per endpoint — the 2.0 routes always said `"2"` — which was
  wrong the moment a container was upgraded in place. Both the client link and the
  full-access object read the config instead.
- **NAT rules follow the tunnel's own subnet.** The upgrade path derived them from
  the panel's default instead of the node's `Address`, which would have left
  clients on an adopted node connected but without internet.

## [0.50.2] — 2026-08-25

### Fixed
- **A 3.0 node no longer hands out links that claim to be 3.1.** The version in a
  `vpn://` link was hardcoded to whatever the panel deploys today, so a node still
  running 3.0 — deployed before 3.1 existed — produced links labelled `"3.1"`
  without the keys that version implies. The version is now read from the node's
  actual config: with `RandomTrailers`/`DisableCookies` it is `"3.1"`, without them
  `"3"`, which the app doesn't recognise and therefore flags for an update. That
  is the correct signal — such a node does need rebuilding.

### Added
- **The 3.x tab says when a node is still on 3.0** and what to do about it: press
  Rebuild to migrate the config to 3.1, then reissue clients. Previously nothing
  distinguished the two, and the only clue was the protocol badge on the card.

## [0.50.1] — 2026-08-25

### Fixed
- **Rebuilding a 3.0 server left it half-upgraded.** A rebuild deliberately keeps
  the existing config so clients survive, which meant an upgrade to 3.1 replaced
  the binaries but not the config: the server stayed on 3.0 settings while links
  already claimed `protocol_version = "3.1"`. The rebuild now adds the missing
  3.1 keys (`RandomTrailers`, `DisableCookies`) to the `[Interface]` section of an
  existing config — before the first `[Peer]`, or at the end if the server has no
  peers yet.

  **Clients must be reissued after this upgrade.** Verified on a production node:
  a config without the two new keys gets no handshake at all against an upgraded
  server (0 B received, 100% packet loss), while a freshly issued 3.1 config runs
  20/20 pings clean. The deploy log says so as it migrates.

## [0.50.0] — 2026-08-01

### Added
- **AmneziaWG 3.1 — the panel now deploys and hands out the version the app
  actually expects.** Amnezia shipped 3.1 in client 5.0.1.5, and the app treats
  *any* AmneziaWG container whose `protocol_version` isn't exactly `"3.1"` as
  outdated, showing an "update your protocol" banner — which is why 2.0 servers
  suddenly looked broken. Deployments now build from the 3.1 upstream tags
  (`amneziawg-go v3.1.20260814`, `amneziawg-tools v3.1.20260812`) and configs
  carry the two keys 3.1 added, `RandomTrailers` and `DisableCookies` (booleans,
  `on`/`off`, both on by default as in the app). Links are stamped
  `protocol_version = "3.1"` — the exact string from the app's own constants,
  where the previous `"3"` was recognised by nothing.
- **The panel tells 3.1 apart from 3.0.** Node checks read the container's config,
  so a server shows what it really runs: the two new keys mean 3.1, their absence
  with `HeaderProtectionKey` means 3.0.

### Changed
- 3.1 replaces 3.0 as the third-version protocol rather than becoming a fourth
  tab: 3.1 is a strict superset (nothing was removed upstream), and only "3.1" is
  recognised by the app. Existing 3.0 servers move over with **Rebuild**.

Verified end to end on clean nodes: the panel deploys 3.1 (`amneziawg-tools
v3.1.20260812` + `amneziawg-go v3.1.20260814` on the node, both new keys applied
to the live interface), issues a client, and that client completes a handshake
with traffic actually routed through the server. 3.1 and 2.0 run side by side on
one node, each on its own container and port.

## [0.49.3] — 2026-08-01

### Changed
- **Search page: a search box instead of a wall of text.** The description had
  grown into a paragraph of matching rules that pushed the input into a narrow
  stub — the one control the page exists for. The field is now full width with
  the hint in its placeholder, and the explanation is a single line about what
  the page does.

## [0.49.2] — 2026-08-01

### Fixed
- **Search never listed AmneziaWG 3.0 clients at all.** The collector that fills
  the name cache read only a node's primary container and tagged everything
  `awg`, so 3.0 clients were invisible to search (and to traffic stats), and a
  legacy container sitting next to a 2.0 one was merged into it. It now walks
  every AmneziaWG container on the node and records each under its own protocol —
  which also matters for revocation, since the protocol selects the container.
- **Search results labelled every AmneziaWG client simply "AmneziaWG".** The
  protocol key carries no version (1.0 and 2.0 share `awg`), so results couldn't
  tell you what a client actually sits on. Each hit now carries a display label
  resolved from the node check, which detects the version from the container's
  config: "AmneziaWG 1.0 / 2.0 / 3.0", "AmneziaWG Legacy", "OpenVPN/Cloak",
  "XRay/REALITY".

## [0.49.1] — 2026-08-01

### Fixed
- **Client search matched unrelated people through their keys.** Searching a
  surname ("ifed") pulled in a stranger whose random base64 public key happened
  to contain "IfeD" — and since results come pre-selected, that was a direct path
  to revoking the wrong person's access. Names and notes still match
  case-insensitively; keys now require an exact, case-sensitive fragment of at
  least 8 characters, which is how you would search for a key anyway.

### Changed
- Reworded the search page description to state the actual matching rules and
  batch behaviour instead of a general blurb.

## [0.49.0] — 2026-08-01

### Added
- **Global client search across the whole fleet, with bulk revocation.** When
  someone leaves, their access is usually scattered over several nodes and
  protocols, and walking server by server is slow and easy to get wrong. A new
  **Search** page finds clients everywhere at once — by name, note or key — and
  revokes everything selected in one action. Search runs against the panel's own
  data (the collector's name cache, notes, issued configs), so it stays instant
  instead of SSH-ing into a dozen nodes per keystroke; the cache also covers
  clients created outside the panel. Revocation itself goes to the nodes, reusing
  the same code path as expiry-driven auto-revoke, a few nodes in parallel.
- Each client is reported individually: one unreachable node no longer aborts the
  batch. Panel-side data is cleared **only** for clients actually revoked — a
  client left behind on an unreachable node stays searchable so the revoke can be
  retried, instead of vanishing from the panel while keeping access.
- Bulk revocations are written to the audit log together with the search term.

### Fixed
- **Legacy AmneziaWG clients were skipped by automatic revocation.** The expiry
  job knew `awg`, `awg3`, `openvpn` and `xray` but not `awglegacy`, so an expired
  legacy client stayed on its node. Now handled (and shared with bulk revoke).

## [0.48.3] — 2026-08-01

### Fixed
- **Full access presented an AmneziaWG 3.0 server as "AmneziaWG Legacy".** The
  container `amnezia-awg3` matched the `amnezia-awg` prefix check and went into
  the link as the legacy container, so the AmneziaVPN app listed a Legacy
  protocol on a node that has none — and of course could not manage it. The app
  (5.0.0.5) only knows `amnezia-awg`, `amnezia-awg2` and `amnezia-openvpn-cloak`;
  an unknown name becomes `DockerContainer::None`, so 3.0 is now left out of the
  full-access link entirely instead of being disguised as something else. If a
  node runs *only* 3.0, the panel refuses with an explanation rather than
  shipping a container the app would fail to find. Regular client configs for 3.0
  are unaffected and keep working — that is the way to hand out 3.0 access today.

## [0.48.2] — 2026-08-01

### Fixed
- **Installing AmneziaWG 3.0 aimed at the 2.0 port and left no way out.** The
  deploy dialog sent port `47180` for every AmneziaWG flavour, so on a node
  already running 2.0 the 3.0 install hit the port guard — correctly refusing,
  but with no field to pick a different port, which was a dead end. 3.0 now
  defaults to its own port `47300`, and when a port really is taken the dialog
  shows a port input (pre-filled with the next one) and a retry button.

## [0.48.1] — 2026-08-01

### Changed
- **Protocol tabs are ordered newest first: 3.0, then 2.0, then Legacy.** The
  first tab is the one that opens by default, and on a node that already runs 3.0
  there is no point landing on 2.0.

## [0.48.0] — 2026-08-01

### Added
- **The panel now shows the protocol version a node actually runs, read from the
  config inside the container instead of guessed from its name.** Container names
  don't carry the version — Amnezia names the container `amnezia-awg2` for old
  1.0 servers too, so the card said "AmneziaWG" for everything. The node check now
  inspects each container's config: `HeaderProtectionKey` means 3.0, an `I1` line
  (even commented out) means 2.0, neither means 1.0/legacy. Badges read
  "AmneziaWG 1.0 / 2.0 / 3.0" accordingly. Verified against production nodes,
  where it immediately revealed a server named `amnezia-awg2` that is in fact
  running 1.0 (single-value `H1`–`H4`, no `I1`). Servers show the neutral old
  label until their next check populates the new data.

## [0.47.5] — 2026-07-31

### Fixed
- **Imported servers no longer carry a frozen "protocols: …" note.** The importer
  wrote the protocol list from the `vpn://` link into the server's note, where it
  stayed forever: the server later changed (a protocol removed, AmneziaWG 3.0
  added) while the card kept showing the original list right under the live
  protocol badges — and contradicting them. Live protocols come from the node
  check and are shown as badges; the stale duplicate is gone. Existing notes are
  left untouched (they are user-editable text) — clear one by editing the server.

## [0.47.4] — 2026-07-31

### Fixed
- **AmneziaWG 2.0 servers offered a bogus "update" to a 3.0 image.** On
  2026-07-31 the upstream `:latest` tag moved to 3.0.x, and the 2.0 version check
  compared against `:latest` — so every 2.0 node showed "3.0.3 available", and
  pressing Update would have rebuilt a working 2.0 container on a different
  protocol's image. Version comparison and the update itself now stay on the 2.x
  line (newest by date, since tag `2.0.0` is older than `0.2.19`), and an update
  never resolves to `:latest`. AmneziaWG 3.0 remains a separate protocol with its
  own container, deployed from its own tab.
- **The 3.0 tab showed the 2.0 server's data.** Switching protocol tabs kept the
  previous protocol's state on screen, so when 3.0 wasn't deployed the tab
  displayed 2.0's endpoint, subnet and client list next to the error "3.0 is not
  deployed" — it looked as if 3.0 were installed and owned those clients. State
  is now cleared before each load.

## [0.47.3] — 2026-07-31

### Fixed
- **The port-collision guard missed UDP ports — that is, every AmneziaWG port.**
  `docker ps --filter publish=NNN` does not match a UDP publication without an
  explicit protocol, so a port held by a running 2.0 server looked free and the
  guard waved the deploy through. Caught on a live node. The check now asks for
  both `NNN/udp` and `NNN/tcp`, and refuses with a clear 409 either way.

### Added
- **Documented, verified rollback for 3.0** in both READMEs: what the pre-deploy
  backup covers, why installing 3.0 cannot disturb a running 2.0, and the exact
  commands to remove 3.0 entirely. Verified on a production node — after install
  and rollback the 2.0 container was byte-identical (same container ID, config
  hash, clients and handshakes).

## [0.47.2] — 2026-07-31

### Fixed
- **v0.47.1 was broken and must not be used: `app/config.py` shipped empty**, so
  the backend failed to import and the container wouldn't start. A bad in-place
  edit truncated the file before reading it. Restored, with the release pipeline
  otherwise unchanged. Anyone on 0.47.1 should move to 0.47.2.

### Added
- **A full pre-deploy backup is now taken before installing AmneziaWG 3.0 on a
  node that already runs 2.0.** Previously the pre-op snapshot covered only the
  3.0 container — which does not exist on a first install, so the operation ran
  with no backup of the working 2.0 next to it. Snapshots stay namespaced per
  protocol (restore unpacks into its own container, so mixing them would corrupt
  the wrong one), and the 3.0 deploy now snapshots both.
- **Port-collision guard.** The deploy script removes whatever container holds
  the target port (that is how it replaces its own on a rebuild), so pointing a
  3.0 deploy at a port already used by another protocol would have destroyed a
  working container together with its clients. The panel now refuses with a clear
  409 instead.

## [0.47.1] — 2026-07-31 — WITHDRAWN

> This release shipped an empty `app/config.py`: the backend could not import and
> the container refused to start. The GitHub release and its tag have been
> removed, which is why the version is missing from the release list. Everything
> below landed in **0.47.2** — use that or later. Do not pin `0.47.1`.

### Added
- **Config snapshots and one-click rollback for AmneziaWG 3.0.** Snapshots were
  already being taken before every 3.0 rebuild, but there was no way to list or
  restore them — 2.0 had the endpoints and 3.0 didn't. Found during a clean-install
  test round; the panel now exposes `config-backups` / `config-restore` for 3.0
  and shows the rollback menu (plus a rebuild button) on the 3.0 tab, at parity
  with 2.0. Verified end to end: restoring a snapshot brought a revoked client back.

## [0.47.0] — 2026-07-31

### Added
- **AmneziaWG 3.0 support — deploy and manage it as its own protocol**, next to
  2.0 and legacy, exactly as those two coexist. A 3.0 server gets its own
  container (`amnezia-awg3`), port, subnet (`10.8.3.0/24`) and config directory,
  so both versions run on one node without touching each other's clients. All the
  usual client operations are there: issue (`.conf` plus a `vpn://` link with
  `protocol_version = 3`), fetch a stored config, reissue, pause/resume, revoke,
  expiry auto-revoke, snapshots and rollback.
- **3.0 protocol parameters**, taken from upstream sources rather than guessed
  (`amneziawg-tools v3.0.20260730`, `amneziawg-go v3.0.2`): `HeaderProtectionKey`
  (a 32-byte shared secret that encrypts packet headers), `ContentPaddingAddition`,
  and the randomizable timing ranges `RekeyAfterTime`, `RekeyTimeout`,
  `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`. Clients mirror
  them from the server, as they already do for `H1`–`H4`.
- **3.0 is built from source on the node** at pinned tags. The published
  `amneziavpn/amneziawg-go` image — even tagged `3.0.2` — still ships
  `amneziawg-tools v1.0.20210914` and an engine without the 3.0 UAPI keys, so
  `awg setconf` rejects `HeaderProtectionKey` outright (verified on a live node).
  Building the engine and tools ourselves is the only way to get a working 3.0
  today, and it removes the dependency on when upstream refreshes that image.

### Fixed
- **A 3.0 container is no longer mistaken for a 2.0 one.** Both use `awg0.conf`,
  so the 2.0 detector happily picked up `amnezia-awg3` — on a node running both,
  2.0 operations would have landed on the 3.0 server (a client issued in the
  wrong place). Detection now excludes 3.0, which has its own `/awg3` path.
  Conversely, the panel's own 3.0 image counts as ours, so its presence no longer
  blocks deploying or updating 2.0 on the same node with a 409.

## [0.46.1] — 2026-07-21

### Fixed
- **The API docs page at `/api/docs` opened blank.** FastAPI's stock Swagger page
  pulls its JS/CSS from an external CDN and boots them with an *inline* script;
  the panel's strict Content-Security-Policy (`script-src 'self'`, no
  `'unsafe-inline'`) blocked both, so only an empty page loaded. Rather than
  weakening the policy, the panel now serves Swagger UI from its own origin: the
  assets are copied from the `swagger-ui-dist` package at build time and the
  initialization lives in a separate file instead of inline. The CSP is unchanged,
  and the docs now also work on networks where the CDN is unreachable — which
  matters for a tool that often runs in exactly those networks.

## [0.46.0] — 2026-07-17

### Added
- **Integration API `/api/v1` — a stable contract for external systems.** Lets
  another panel or billing system manage AmneziaWG clients over HTTP: list
  servers, list clients, issue a client (returns both the `.conf` text and the
  `vpn://` link), fetch a previously issued config, revoke, pause and resume.
  It's deliberately separate from the endpoints that serve the web UI — those
  follow the frontend and change with it, while `/api/v1` is versioned and kept
  compatible. Client identity is the WireGuard public key, passed as a
  url-encoded query parameter (it's base64 and contains `/`, which would break a
  path segment).
- **API keys with narrow, fixed permissions.** Authentication is a key in the
  `X-API-Key` header, not a user JWT — a machine has no business logging in as a
  person. A key may only touch clients and read the server list: it **cannot**
  deploy or delete servers, change settings, export full access, or mint further
  keys. Keys are stored as bcrypt hashes (the full key is shown exactly once on
  creation and is unrecoverable), carry an open `prefix` for lookup and
  identification, record `last_used_at`, and can be revoked. Every action a key
  takes is written to the audit log as `apikey:<name>`, so integration activity
  is distinguishable from a human's. Managed from a new **API keys** page in the
  panel; minting a key still requires a logged-in admin. Migration `0022`.
- **Swagger/OpenAPI at `/api/docs`** so integrators can read the contract instead
  of guessing. Previously the schema was exposed only in debug mode; it is now on
  by default (`VPNPANEL_API_DOCS=0` disables it). The endpoints stay protected —
  the docs reveal only the shape of requests — and both auth schemes (bearer JWT
  and `X-API-Key`) are declared, so the key can be tried straight from Swagger.

## [0.45.0] — 2026-07-17

### Changed
- **A server is only reported down after sustained unavailability (30 min by
  default), so flapping nodes stop paging you.** A node that blinked offline for
  two minutes and came back used to fire a "server is down" alert followed by a
  "back online" one — pure noise from transient network latency, at 3 AM. The
  threshold is now measured in **time**, not in collection cycles: the new
  `server_down_minutes` setting (`VPNPANEL_SERVER_DOWN_MINUTES`, default `30`,
  `0` disables the debounce) replaces `server_down_misses`, so it no longer
  drifts when `stats_interval` changes. Any successful poll resets the timer, so
  only *continuous* downtime counts — and because a recovery alert is only sent
  if a down alert was, flapping now produces complete silence. The countdown is
  persisted (`server_status.down_since`, migration `0021`) rather than kept in
  memory, so restarting the panel mid-outage doesn't restart the clock.
  The alert text states the duration ("недоступен больше 30 мин") to make clear
  it's a real outage, not a blip. Guiding rule: an alert means a duty engineer
  actually has to intervene.

### Added
- **Alerts link to the panel.** The server name is a clickable link in Telegram
  (HTML, with the name escaped so `<`/`&` can't break parsing); webhooks get the
  URL on its own line since they don't render markup. The link comes from
  `panel_url`, so when several panels report into one chat it's obvious which one
  is paging and you can jump straight to it.

## [0.44.1] — 2026-07-16

### Fixed
- **No more false "alert channel is broken" pages from a single transient.** The
  heartbeat's channel self-test (`getMe`) now retries once, and the channel is
  only marked down after `CHANNEL_FAIL_STRIKES` (3) consecutive failures — a brief
  network/DNS blip or the restart during a deploy no longer trips it, while a real
  outage (revoked token, Telegram blocked) still persists past the streak and
  alerts. An invalid-token response (401/404) fails fast without waiting out the
  retry. The host watchdog (`ops/panel-watchdog.sh`) gained the same defense: it
  pages only after 2 consecutive problem detections (streak debounce, state file
  stays backward-compatible), and `HB`/`MAX_AGE`/`STRIKES` are now env-tunable.

### Added
- **Watchdog alerts name the specific panel with a link.** The heartbeat now
  records the panel's public URL (`panel=…`, from the new `panel_url` setting /
  `VPNPANEL_PANEL_URL`, derived from `ACONTROL_DOMAIN` by default), and the
  watchdog puts it in the alert — so when several panels report to one Telegram
  chat, it's immediately clear which one is alerting.

## [0.44.0] — 2026-07-16

### Changed
- **New AmneziaWG deployments now pin the base image to a known-good digest**
  instead of pulling `amneziavpn/amneziawg-go:latest` blindly. A broken upstream
  `:latest` can no longer break fresh installs. Upgrading the base image is now an
  explicit action — the "Update" button (`mode="update"`) deliberately pulls
  `:latest`. The exact base digest a node was built on is recorded on the node
  (`/opt/acontrol/base-digest`) and used for version detection, so it stays
  accurate regardless of how the image was pulled.

### Added
- **Post-deploy readback check.** A deploy now verifies the `awg0` interface
  actually came up and is listening before reporting success; if `awg-quick up`
  silently failed (e.g. an upstream image changed behavior), the deploy reports an
  error instead of marking a broken node "ready".
- **Golden-master format contract tests.** The AmneziaVPN app's `vpn://` format
  (full-access and client link) is now pinned in a fixture derived from real app
  exports, with tests asserting the panel's output matches it key-for-key. If the
  undocumented format drifts — on our side or upstream — the tests point at exactly
  which key set diverged, instead of configs silently failing in the field.

### Fixed
- **Redeploy never overwrites a config it doesn't recognize.** The "recreate a
  clientless legacy config as 2.0" path now fires only for a genuinely-recognized
  AmneziaWG 1.0 config (single-value `H1`, no `I1`). An unfamiliar future format
  (e.g. a hypothetical AWG 3.0) is preserved and logged rather than rewritten,
  guarding against upstream-format-driven config loss.

## [0.43.5] — 2026-07-15

### Fixed
- **Client configs ("For the AmneziaVPN app" / `.conf`) for a 2.0 server now
  connect instead of hanging on "Connecting…".** The panel collapsed the server's
  `H1`–`H4` header **ranges** into a single value inside each range for the client
  config. But AmneziaWG 2.0 varies the message-type header per packet within the
  range: the server sends its handshake response with a random header in its `H2`
  range, and a client pinned to one exact value rejects it — so the handshake
  never completes. The client now mirrors the server's `H1`–`H4` ranges verbatim
  (identical ranges on both ends), exactly like the AmneziaVPN app's own client
  config. Re-issue client configs after upgrading.

## [0.43.4] — 2026-07-15

### Fixed
- **Full access to a panel-deployed AmneziaWG 2.0 finally connects from the
  AmneziaVPN app as "AmneziaWG (version 2)".** This was the real root cause behind
  the whole "shows as Legacy over full access" saga: the panel's full-access
  `vpn://` link carried only the bare container marker
  (`{"container": "amnezia-awg2"}`) with **no embedded protocol config**, so the
  app never saw `protocol_version = "2"` and fell back to treating the server as
  legacy — regardless of how correct the on-server config was. The panel now reads
  the node's `awg0.conf` over SSH and embeds the full `awg` object into the link
  (H1–H4 ranges, `I1`–`I5`, `Jc`/`S…`, port, `subnet_address`,
  `transport_proto`, `protocol_version = "2"`), exactly matching the AmneziaVPN
  app's own full-access export — verified key-for-key against a link the app
  itself produced. Re-export full access after upgrading.

## [0.43.3] — 2026-07-15

### Fixed
- **Full access to a panel-deployed AmneziaWG now connects from the AmneziaVPN
  app as "AmneziaWG (version 2)".** The panel wrote the magic headers `H1`–`H4`
  as single values (the AmneziaWG 1.x format), so the app read a panel server
  over full access as legacy and its client's obfuscation didn't match the server
  (peer added, no handshake). The panel now generates the 2.0 config exactly like
  the AmneziaVPN app: `H1`–`H4` as ascending non-overlapping **ranges**
  (`low-high` — the 2.0 marker), the default CPS `I1` with `I2`–`I5` empty, and
  `Jmin`/`Jmax`/`S4` in the app's ranges. Client configs pick a single header
  value inside each server range. Verified byte-for-byte against an
  app-deployed 2.0 server. Redeploy a server to move it to this format.

## [0.43.2] — 2026-07-15

### Fixed
- **Full access to a 2.0 server now connects from the AmneziaVPN app.** The panel
  wrote the AmneziaWG `I1`–`I5` (CPS) parameters as active lines in the server
  config, but the AmneziaVPN app keeps them **commented** (`# I1 = …`) and reads
  them from there when it builds a client over full access. So the app's client
  came up without CPS while the server had it applied, and the 2.0 handshake never
  completed (the peer was added, but no handshake). The panel now writes `I1`–`I5`
  commented — exactly matching Amnezia's own server layout (awg-quick doesn't apply
  them to the server anyway) — and reads them back from the commented lines for
  client configs. Redeploy an existing server to move it to this format.

## [0.43.1] — 2026-07-15

### Fixed
- **Full-access link mislabeled the new AmneziaWG as Legacy.** The export
  collapsed the modern `amnezia-awg2` container into the legacy `amnezia-awg`
  type (a `startswith` ordering bug), so the AmneziaVPN app showed the server as
  "AmneziaWG Legacy" and failed to connect with ErrorCode 202 ("missing Docker
  container" — it looked for a non-existent `amnezia-awg`). The link now emits
  `amnezia-awg2` for the new protocol, and keeps both types when a server runs
  legacy + new side by side.

## [0.43.0] — 2026-07-15

### Fixed
- **The panel now notices when a protocol's container is removed outside the
  panel.** The background collector (every few minutes, over the SSH connection it
  already opens) refreshes the live container list per server, so a protocol
  deleted via the AmneziaVPN desktop app — or by hand — disappears from the panel
  automatically, without a manual **Check**. The list is only updated when Docker
  actually answered; a transient SSH failure or a Docker restart never hides a
  protocol tab.
- **Redeploying a client-less legacy AmneziaWG server now upgrades it to 2.0.**
  When a reused config is legacy (no `I1` parameter) and the server has no peers,
  redeploy regenerates it as AmneziaWG 2.0 — so **Full access** and issued client
  configs come up as **AmneziaWG**, not **AmneziaWG Legacy**. Servers that already
  have clients are left untouched (changing obfuscation would break their
  handshake — redeploy such a server deliberately to move it to 2.0).

## [0.42.0] — 2026-07-14

### Fixed
- **AmneziaWG deploys now generate the AmneziaWG 2.0 obfuscation set.** New
  deploys add `S3`/`S4` and the `I1`–`I5` CPS junk-packet parameters, so the
  AmneziaVPN app recognizes issued clients as **AmneziaWG** instead of
  **AmneziaWG Legacy**. Previously only the 1.0/legacy params (`Jc`/`Jmin`/`Jmax`
  /`S1`/`S2`/`H1`–`H4`) were generated. CPS tags (`<b>`/`<r>`/`<rd>`/`<rc>`/`<t>`)
  were validated end-to-end against `amneziawg-go 0.0.20250522`.
  Existing servers keep their current config — **redeploy** one (fresh keys, so
  re-issue its clients) to move it to 2.0.

## [0.41.2] — 2026-07-14

### Changed (UI — Servers)
- **Unreachable servers stand out.** A server that failed its last check now has
  a red-tinted card and a **Check** button right on it (online servers keep Check
  in the "More" menu), so you can spot a down node and re-probe it at a glance.

## [0.41.1] — 2026-07-14

### Changed (UI — Servers)
- **Clearer group headers.** Folder headers are now a bolder, brighter title with
  a divider line under them and more space between groups, so groups no longer
  blend into the stream of cards.

## [0.41.0] — 2026-07-14

### Added (UI — Servers)
- **Drag-and-drop ordering.** Grab the ⠿ handle on a server card to reorder it
  within its group or move it into another group, and drag a group header to
  reorder whole groups — so your most-used servers and groups sit at the top.
  The order is persisted (new `position` column) and restored on reload; group
  order follows the servers' positions. New servers land at the end.

## [0.40.3] — 2026-07-14

### Fixed
- After a protocol deploy succeeds, the panel re-checks the node right away.
  Previously the server card kept its pre-deploy snapshot (docker unavailable,
  no protocol badge) until a manual "Check" or the next collection cycle, so a
  just-deployed node looked like the deploy had failed even though the container
  was already up.

## [0.40.2] — 2026-07-14

### Added
- **Prebuilt Docker images on GHCR.** Every release publishes multi-arch
  (amd64/arm64) backend and frontend images, so you can install with
  `docker compose pull` instead of building locally. Pin a version via
  `ACONTROL_VERSION` in `.env`.

### Fixed
- The default range tab on the Overview reads "24 h" instead of "1 d" (the
  preset boundary was `< 24`, so 24 hours fell into the days branch).

## [0.40.1] — 2026-07-13

### Added (UI — Overview)
- **Sortable tables.** Click a column header to sort the servers table (name /
  status / clients / traffic) and the "Top clients by traffic" table (client /
  server / protocol / traffic / total); click again to flip the direction.

### Changed
- The "total traffic" tile is now labelled "since node start" with a tooltip:
  it sums every node's counters since it last started (reset on container
  restart), not a fixed period — it equals the sum of the "Traffic" column in
  the table below.

## [0.40.0] — 2026-07-13

### Added (UI — Overview charts)
- **Time-range picker.** Preset buttons 3h / 6h / 12h / 24h / 7d / 30d / 90d
  instead of a hard-wired "last 24h". The title and interval label are dynamic.
- **Drag-to-zoom, Grafana-style.** Select a span on either chart and both zoom
  to that window; the "✕ zoom" button resets.

### Changed
- The backend `/api/stats/history` accepts an arbitrary window
  (`from_ms`/`to_ms`) and picks a "nice" bucket step sized to the range
  (5 min … 12 h), so even 90 days fits in a few hundred points instead of tens
  of thousands.
- Traffic-sample retention raised from 30 to 90 days (matches the max chart
  range; that's ~1 row per server per interval — negligible).

## [0.39.4] — 2026-07-12

### Fixed (UI — charts)
- **Chart text is no longer stretched.** The charts used `preserveAspectRatio=
  "none"` on a narrow (640-unit) viewBox, so the whole SVG — including the axis
  labels — was squashed horizontally to fill the width, which looked cheap. Charts
  now measure their real pixel width (ResizeObserver) and draw in true pixel
  coordinates, so labels and the line are crisp. Added a dot at the latest value.

## [0.39.3] — 2026-07-12

### Changed (UI — Overview page)
- **Charts got a gradient fill** (colour fading to transparent under the line)
  instead of the old flat translucent area — they look far less dull.
- **The "total traffic" stat tile** value was much smaller than the other two
  tiles (mono 1.15rem vs 1.9rem), which read as misaligned; bumped it to 1.5rem
  bold so the three tiles balance.

## [0.39.2] — 2026-07-12

### Changed (UI)
- **Server metrics redesigned.** Uptime now sits on the left (bigger, with a clock
  icon), and CPU / RAM / Disk moved to the right as boxed chips with icons and
  labels (like the info chips in the clients dialog) — far more readable than the
  old flat inline line. Warn/critical still tints the value and chip border.

## [0.39.1] — 2026-07-12

### Changed (UI)
- **Server cards, round 2:** bigger server name and country flag, and the note
  moved below the address line (was above it) for a cleaner top-to-bottom read.

## [0.39.0] — 2026-07-12

### Added (UI)
- **Country flag per server.** The panel geolocates each server's IP (once, via
  ipwho.is, cached in a new `country` column) and shows the country flag next to
  the address, so it's obvious where a VPN exits. Flags render even on Windows
  (which drops flag emojis) via a bundled ~78 KB Twemoji flags web font.
- **Bigger, less cramped server cards** — larger name and address, more padding.

## [0.38.4] — 2026-07-12

### Changed (UI)
- **The clients dialog header is less dull.** The flat "iface · endpoint · subnet"
  muted line is now a row of labelled info chips, and the version/adopt line sits
  in its own subtle boxed strip — the area between the tabs and the client list
  reads as structured info instead of grey text.

## [0.38.3] — 2026-07-12

### Changed (UI)
- **Client/data tables are easier to read.** Rows were blending into the flat dark
  background; added zebra striping, a hover highlight, more row padding, and a
  slightly stronger header divider so rows are cleanly separated at a glance.

## [0.38.2] — 2026-07-12

### Changed (UX)
- **Wider content on large screens.** The main column max-width went from 1080px
  to 1440px, so the panel uses more of a big/4K display instead of a narrow strip
  (still capped so lines stay readable).

## [0.38.1] — 2026-07-12

### Changed (UX)
- **The client config dialog opens on the "For the AmneziaVPN app" (vpn://) tab by
  default**, with the AmneziaWG `.conf` tab second — the app link is what's needed
  most often, so it's no longer a second click away.

## [0.38.0] — 2026-07-12

### Added (self-monitoring — dead-man's-switch)
- **The panel can no longer die silently.** A watchman can't watch itself, so the
  panel now writes a heartbeat every minute to `data/heartbeat` (timestamp +
  alert-channel health + the Telegram/webhook creds), and a tiny host-side cron
  (`ops/panel-watchdog.sh`, runs outside Docker) reads it and **independently**
  alerts you if:
  - the heartbeat goes stale (>10 min) — the container/DB is dead or hung, or
  - `alerts_ok=0` — the panel's own alert channel self-test failed (Telegram
    unreachable / bad token), so normal alerts wouldn't get through either.
  The watchdog sends via the creds from the heartbeat (so it works even when the
  panel and DB are down) and only alerts on state changes — no noise. The panel
  self-tests the alert channel with a Telegram `getMe` through the configured API
  base each cycle. Install steps are documented at the top of the watchdog script.

## [0.37.0] — 2026-07-12

### Changed (backup — lighter + self-tested)
- **Backups no longer carry traffic history by default, so they're tiny.** The
  `client_traffic_samples`/`traffic_samples` tables were ~99% of the archive
  (hundreds of MB) and are non-critical (they regenerate). A backup is now a few
  KB — practical to download from the ⚙ menu as your off-site copy. Set
  `ACONTROL_BACKUP_INCLUDE_TRAFFIC=1` to include the history. Restore only touches
  tables present in the archive, so restoring a light backup never wipes traffic.
- **Every auto-backup is self-tested right after it's written** (re-read from
  disk): the archive must open, `db.json`/manifest must parse, row counts must
  match the manifest, and the admin user + panel SSH key must be present. If the
  self-test fails, you get an alert — a backup you can't restore no longer passes
  silently.

## [0.36.1] — 2026-07-12

### Fixed (UX)
- **Modals no longer close when you click just outside them.** Clicking the
  backdrop used to dismiss the dialog, which fired accidentally on a near-miss
  click and was easy to trigger by mistake (even mid-drag). Dialogs now close only
  via their Close/Cancel button or Escape. Applies to every modal (clients,
  alerts, import, deploy, backups, 2FA, password, full-access, delete-confirm,
  setup-script, config view, client stats).

## [0.36.0] — 2026-07-12

### Added (alerts)
- **The Telegram Bot API address is now configurable** in the alert settings
  (defaults to `https://api.telegram.org`). Point it at a mirror/reverse proxy
  (e.g. `https://api-tg.example.com`) when Telegram is blocked in the server's
  region, so alerts still get through. Empty = the default.

## [0.35.2] — 2026-07-12

### Added (UI)
- **Server cards now show a green "AmneziaWG Legacy" badge** when a legacy
  AmneziaWG runs alongside the new one (both `amnezia-awg` and `amnezia-awg2`
  containers present), so the second protocol is visible at a glance. The same
  detection drives the "AmneziaWG Legacy" tab in the clients dialog.

## [0.35.1] — 2026-07-12

### Changed (UI)
- **Server cards are less cluttered.** The SSH connection line
  (`SSH user@host:port`) is gone from the card — it's rarely needed and still
  lives in the server's Edit form. The **Check** button moved into the "More" (⋯)
  menu, since checks are run only occasionally.

## [0.35.0] — 2026-07-12

### Added (two AmneziaWG protocols per server — UI)
- **The clients dialog now shows a separate "AmneziaWG Legacy" tab** whenever a
  legacy AmneziaWG (wg0) runs alongside the new one. Selecting it lists the legacy
  clients and supports issue / reissue / revoke / pause / resume / config download
  against `/awg-legacy`. The legacy tab intentionally has **no** version/update/
  adopt controls — the panel never rebuilds the legacy engine.
- Completes the two-protocol feature started in 0.34.0.

## [0.34.0] — 2026-07-12

### Added (two AmneziaWG protocols per server — backend)
- **A server can now run both AmneziaWG "new" (awg0) and "Legacy" (wg0) side by
  side, managed as separate protocols.** The panel detects the two by their
  runtime config (awg0.conf vs wg0.conf), not by container name (Amnezia and the
  panel both use `amnezia-awg2`). The AWG state now reports a `legacy_container`
  when a legacy AmneziaWG runs alongside the new one.
- **New read-only-ish `/awg-legacy` API** for the legacy protocol: list clients,
  issue / reissue / revoke / pause / resume, download configs — but **no rebuild
  or version control** (the panel never touches the legacy container's engine, per
  design). Legacy client metadata is stored under `protocol="awglegacy"`.
- Validated on a live server (tw-kz) with 29 legacy + 7 new clients.
- UI (a second "AmneziaWG Legacy" tab) lands next.

## [0.33.0] — 2026-07-12

### Added (data-safety — pre-op backup)
- **Every container-level operation now snapshots first, so it can be rolled back.**
  New `snapshot_all` takes a config snapshot of *every* protocol container on the
  node before deploy / rebuild / adopt / config-restore — for AmneziaWG that means
  **both** `amnezia-awg` (legacy) and `amnezia-awg2` are backed up, not just one.
  Snapshots land in "config backups" and are restorable from the UI. Snapshot
  timestamps are now collision-proof (a burst of snapshots in the same second no
  longer overwrites each other). XRay deploy also snapshots first now (it didn't).

## [0.32.0] — 2026-07-12

### Fixed (data-safety — AmneziaWG adopt)
- **Adopting a server that runs two AmneziaWG protocols no longer destroys one of
  them.** Amnezia names its newer AWG container `amnezia-awg2` — the same name the
  panel uses for its own container — so the panel mistook an active foreign
  `amnezia-awg2` for its own: it snapshotted only the *other* container and then
  `docker rm -f`'d the whole `amnezia-awg*` family, wiping the un-snapshotted one
  (a server with both AmneziaWG **Legacy** and **awg2** lost awg2). Now:
  - The panel's own container is identified by **image** (`acontrol-awg`), not by
    name, so a foreign `amnezia-awg2` is correctly seen as foreign.
  - On adopt, **every** foreign AWG container is snapshotted to "config backups"
    *before* anything is touched — nothing is removed without a recovery point.
  - If a server has **two** AWG containers, adopt now **refuses** (409) with both
    configs safely snapshotted, instead of silently taking one and killing the
    other. (Managing two AWG protocols on one server is a follow-up.)
  - The deploy script removes only the container on the **target port** and the
    panel's own container — an AWG sibling on a *different* port (a second
    protocol) is left running instead of being force-removed.

## [0.31.2] — 2026-07-12

### Fixed
- **Import dialog now has a clear "done" state.** After importing servers the form
  (and the "Import" button) collapse to just the result list plus a primary
  **Done** button (and a "Import more" reset), so it's obvious the import finished
  and the dialog can be closed — previously the "Import" button lingered and the
  end state was ambiguous.

## [0.31.1] — 2026-07-12

### Fixed
- **Client IP behind the reverse proxy.** The panel runs behind caddy → nginx, so
  the backend saw the proxy's internal Docker address (172.20.0.x) instead of the
  real user. That wrong address was written to the audit log ("logged in from
  172.20.0.4"), used as the security-alert IP, and — worst — used as the
  **rate-limit key**, so every client shared one bucket. The real client is now
  taken from `X-Forwarded-For` (first public address from the right, internal
  proxies skipped, so a spoofed header can't win).
- **Backups no longer swallow the Postgres rollback directory.** The archive
  excluded `postgres`/`pgdata`/`backups`, but a post-upgrade rollback dir like
  `postgres.v17` slipped through, bloating a download by hundreds of MB of raw
  cluster files. Exclusion now matches any `postgres*`/`pgdata*` directory (and
  restore skips them symmetrically).

## [0.31.0] — 2026-07-12

### Infrastructure
- **Default PostgreSQL bumped to 18** (from 17). Note for existing installs:
  PostgreSQL 18's Docker image stores data in a **version subdirectory**, so the
  volume mount moved from `/var/lib/postgresql/data` to `/var/lib/postgresql`, and
  a major-version data directory is **not** read in place. Upgrade by dumping from
  17 (`pg_dump`) and restoring into a fresh 18 (or keep pinning
  `postgres:17-alpine`). Minor 17.x → 18.x is a major upgrade — take a backup first.

### Added (security)
- **Exporting a server's "full access" link now requires re-entering your panel
  password** (step-up auth). That link embeds a root-equivalent SSH key, so it
  shouldn't be one click away from a hijacked session. Wrong-password attempts are
  rate-limited and a denial is written to the audit log.
- **The password-change endpoint is now rate-limited** — repeated wrong
  current-password attempts are throttled (shared lockout with the step-up), so a
  stolen session can't brute-force the password to escalate.

## [0.30.1] — 2026-07-12

### Fixed (UX)
- **Focus stays inside an open dialog.** Tab (and Shift+Tab) now cycle within the
  modal instead of falling through to the page behind it; focus moves into the
  dialog when it opens and returns to where it was when it closes.
- **Mobile layout.** Wide client tables now scroll horizontally *inside their
  card* instead of stretching the whole page sideways (the root cause was a
  flex child that wouldn't shrink). The header also adapts on narrow screens —
  logo only, the nav drops to its own row — and the clients dialog is responsive.

## [0.30.0] — 2026-07-12

### Fixed (UX)
- **Copy-to-clipboard now works over plain HTTP.** The panel is often opened at
  `http://IP:8080`, where the browser Clipboard API is unavailable, so "Copy"
  buttons silently did nothing. Added an `execCommand` fallback, so copying a
  config, the setup script and the full-access link works everywhere.
- **Backup download no longer fails silently** — an error is now shown, and a
  transient error while downloading a saved backup no longer logs you out (only a
  real 401 does).
- **Modals close on Escape and on clicking outside** — across the whole panel
  (clients, deploy log, backups, alerts, 2FA, password, import, per-client stats,
  and the add/edit/delete/full-access/script dialogs). Nested dialogs close
  top-first.

## [0.29.3] — 2026-07-12

### Fixed
- **English translations for the strings added this session.** Pause/resume, "take
  under management", XRay reissue and the related audit-log entries were showing in
  Russian when the UI language was English. Added all missing keys to the EN
  dictionary (verified: 0 untranslated `t()` strings and audit labels remain).

## [0.29.2] — 2026-07-12

### Fixed
- **Client action buttons no longer overflow the table.** After the Pause button
  (and the traffic column) were added, the row of buttons became too wide and got
  cut off behind a horizontal scrollbar. Each row now shows one primary button
  plus a compact **"⋯" menu** with the rest (reissue, traffic, pause, revoke). The
  menu uses fixed positioning so it isn't clipped by the scrolling client list,
  and the clients dialog is now a bit wider and responsive (also fixes it
  overflowing on narrow screens).

## [0.29.1] — 2026-07-12

### Fixed (security / data hygiene)
- **Deleting a server now removes *all* of its panel-side data.** It previously
  left behind `OvpnConfig` — which stores the client's `vpn://` link **including a
  private key** — plus the client-name cache, node traffic history and
  paused-client records. The cleanup now iterates every table with a `server_id`,
  so a leaked secret can't linger after a server is removed, and any table added
  in the future is covered automatically.

## [0.29.0] — 2026-07-12

### Added
- **Pause / resume now covers OpenVPN too** — the feature is complete across all
  three protocols. OpenVPN is certificate-based, so instead of removing the client
  it uses `client-config-dir`: pausing drops a `disable` file for the client's
  certificate (the cert is **not** revoked), resuming removes it. New OpenVPN
  deploys enable `client-config-dir`; existing servers get it automatically on the
  first pause. Verified on a test node: openvpn starts and stays up with the
  config, and the disable file is written correctly.

## [0.28.0] — 2026-07-12

### Added
- **Pause / resume a client without revoking** (AmneziaWG and XRay). "Pause" takes
  the client off the server so they can't connect, but remembers their
  credentials; "Resume" puts them back with the **same key and IP** (AmneziaWG) or
  the same UUID (XRay) — the client's existing config just works again, no
  reissue. Paused clients stay in the list with a ⏸ badge. Useful to freeze a
  client for a while (non-payment, travel) without losing their config.
  (OpenVPN pause is next — it's certificate-based and needs a different mechanism.)

## [0.27.0] — 2026-07-12

### Added (protocol parity)
- **XRay now has per-client traffic and a per-client traffic graph**, like
  AmneziaWG and OpenVPN. The deploy config now enables XRay's `StatsService`
  (a local-only API inbound + per-user policy), each client gets a stable stats
  key, and the panel reads usage via `xray api statsquery`. Existing XRay servers
  turn this on automatically the next time you **"Update core"** or issue/revoke a
  client (the config self-heals). New deploys have it from the start. Verified on
  a test node: xray starts with the stats config and the API returns live
  counters.

## [0.26.0] — 2026-07-12

### Added (protocol parity)
- **Per-client notes now work for XRay and OpenVPN too** (previously AmneziaWG
  only) — the same inline ✎ editor, and the note is carried over on reissue. The
  notes table is now shared across protocols.
- **The OpenVPN client list shows online status and per-client traffic** (↓ / ↑),
  read live from `openvpn-status.log` — just like AmneziaWG's handshake/traffic
  columns. (The collector's status-log parsing was extracted into a shared,
  now-tested helper.)

## [0.25.0] — 2026-07-12

### Added (protocol parity)
- **OpenVPN/Cloak can now be rebuilt from the UI** ("Reinstall") — previously
  it could only be *deployed* (never rebuilt/updated once installed). The rebuild
  preserves the PKI, the container's real port and every client (verified
  end-to-end: the CA is byte-identical after a rebuild).
- **XRay clients can be reissued** — rotate the UUID while keeping the same name and
  expiry, like AmneziaWG and OpenVPN already could.
- **AmneziaWG "Reissue" now works for panel-created clients too**, not only for
  clients created outside the panel — so you can rotate any client's key from the
  UI without deleting and recreating it.

## [0.24.0] — 2026-07-12

### Added (alerting coverage)
- **Deploy/update/adopt failure now alerts you** even if you closed the log window
  — a background watcher waits for the result and pings your Telegram/webhook on
  `DEPLOY_ERROR`.
- **Auto-backup failure (and recovery) now alerts.** A silently failing backup was
  the worst kind — you'd find out only when you needed the backup.
- **A client that expired but couldn't be revoked** (node unreachable) now alerts
  once a day, instead of silently keeping access.
- **"Client expires in ~N days" heads-up** before the auto-revoke, so you can renew
  in time (`VPNPANEL_EXPIRY_WARN_DAYS`, default 3; 0 disables).

### Changed
- **Server-down alerts are debounced** — a node must miss several collection cycles
  in a row before it's reported down (`VPNPANEL_SERVER_DOWN_MISSES`, default 2), so
  a single transient blip no longer pages you. Recovery still alerts immediately.

## [0.23.0] — 2026-07-12

### Fixed (resilience)
- **One hung node no longer freezes monitoring/auto-revoke for all of them.** The
  metrics collector and the expiry auto-revoke now wrap the whole per-node work in
  a hard timeout — previously only the TCP handshake was bounded, so a stalled
  `docker exec`/`wg show` on a single node blocked the entire cycle.
- **Server cards show live online/offline** without a manual "Check". The collector
  now updates each server's status every cycle (the protocol tabs / last check
  details are preserved), so a node that goes down turns red on its own.
- **A failed image build no longer takes the VPN down.** `docker build … | tail`
  masked the build's exit code, so a broken build proceeded to remove and re-run
  the container anyway. All three deploys (AmneziaWG/XRay/OpenVPN) now check the
  build result and abort *before* touching the running container.

### Added / Changed (ops)
- **`/api/health` now checks the database** (returns 503 if it can't reach it), and
  the backend has a Docker healthcheck so a dead DB actually restarts the backend
  instead of the panel reporting healthy. The frontend now waits for the backend to
  be healthy before starting.
- **Docker log rotation** (`max-size`/`max-file`) on all services, so the panel
  can't fill its own disk with unbounded container logs.

## [0.22.0] — 2026-07-10

### Fixed (data-safety)
- **OpenVPN (re)deploy could wipe every client.** The deploy checked only the
  *host* for `ca.crt`; a server built by the Amnezia app keeps its PKI inside the
  container, so a redeploy regenerated a new CA and invalidated every client
  certificate — the same class as the AmneziaWG incidents, unfixed for OpenVPN.
  Deploy now reads the PKI/config out of the *live* container onto the host
  first, keeps the container's real published port, and removes any parallel
  openvpn/cloak container instead of leaving a second one.
- **Backup silently dropped 7 of 13 tables** — including client expiry dates
  (`client_limits`), the alert Telegram token/webhook (`app_settings`), the audit
  log, and the client-name cache. A restore looked successful while silently
  losing all expiry (paid clients became permanent) and disabling alerting. The
  backup now contains every table, and restore resets PostgreSQL id-sequences so
  the first post-restore create no longer fails with a duplicate-key error.
- **Snapshot rollback no longer reports false success.** `restore_snapshot`
  printed `RESTORE_OK` unconditionally; a truncated/corrupt snapshot (or ENOSPC
  mid-extract) "restored" with an error yet the API said success. It now checks
  the `tar` exit code, and a snapshot of the current state is taken *before* a
  rollback so the rollback itself can be undone.

## [0.21.2] — 2026-07-10

### Fixed
- **Legacy `wg0`-layout AmneziaWG servers are recognized and adoptable.** Some
  servers the Amnezia app deployed keep their config in `wg0.conf` on interface
  `wg0` (not the panel's `awg0.conf`/`awg0`) — they are still genuine AmneziaWG
  (obfuscation params present), but the panel mislabeled them "not AmneziaWG" and
  refused to manage them. Compatibility is now judged by the presence of the
  AmneziaWG obfuscation params (`Jc`/`H1`…), not the file name: such a server can
  now be taken under management (the panel normalizes `wg0.conf → awg0.conf`,
  preserving the obfuscation, port and every client), while a genuine plain
  WireGuard server (no obfuscation) is still correctly refused.

## [0.21.1] — 2026-07-10

### Fixed
- **Adopt now refuses containers that aren't panel-compatible AmneziaWG.** A
  server built by the Amnezia app as *plain WireGuard* keeps its config in
  `wg0.conf` (not `awg0.conf`); adopting it would have regenerated a blank
  AmneziaWG config and lost every client. "Take under management" is now only
  offered/allowed when the container really is AmneziaWG (`awg0.conf` present).
  The adopt also falls back to the live container's published port if the config
  has no readable `ListenPort`.

## [0.21.0] — 2026-07-10

### Added
- **Take a client-built AmneziaWG under panel management** ("Take under
  management"). If a server's AmneziaWG container was built by the AmneziaVPN
  app (not the panel), the client list now offers a one-click adopt: the panel
  reads the current config out of the *live* container, keeps its listen port
  and keys, and replaces it with its own container — so existing clients keep
  working (same keys, same port) and version/update/rebuild become available. A
  config snapshot is taken first, so it can be rolled back.

### Fixed
- **"Rebuild" is no longer hidden when the panel can't read the base-image
  digest.** On some panel-built servers the base image isn't tagged, so the
  panel couldn't tell its version and hid the rebuild button (showing "built
  outside the panel"). Rebuild is offered again — it's safe: the config is
  preserved out of the live container regardless of where it lives, and the
  container's real listen port is kept (not reset to the default).

## [0.20.1] — 2026-07-10

### Fixed
- **Login screen no longer shows the logo twice** — the small header logo is
  hidden on the login page, leaving just the large one in the login card.

## [0.20.0] — 2026-07-10

### Added
- **Config snapshots & rollback now cover XRay and OpenVPN too** (not just
  AmneziaWG). Before every rebuild each protocol's config is snapshotted on the
  node (now a tar of the whole config, so OpenVPN's PKI is included), and a
  **Roll back** menu appears in each client list. XRay's "Update core" also
  preserves the config out of the live container, like AmneziaWG.

## [0.19.0] — 2026-07-10

### Added
- **Config snapshots & one-click rollback for AmneziaWG.** Before every rebuild
  the panel now snapshots the current config (peers + keys) on the node. If a
  rebuild goes wrong, use **Roll back** in the client list to restore any recent
  snapshot — clients and keys come back. Snapshots rotate (last 10 kept).

## [0.18.5] — 2026-07-10

### Fixed
- **AmneziaWG "Rebuild" could wipe clients even for a panel-built image.** The
  config-preserve check looked for `awg0.conf` on the host bind-mount; if the
  running container kept its config internally, the check thought there was no
  config, regenerated a blank one (new keys) and dropped all peers. Rebuild now
  first **reads the current config out of the running container** and writes it
  to the host, so it is preserved regardless of where it lived. The rebuild
  button also asks for confirmation.

## [0.18.4] — 2026-07-10

### Changed
- **Tidier header.** The row of icon buttons (alerts, 2FA, change-password, the
  wide Backup dropdown, Sign out) is consolidated into a single **⚙ menu** with
  grouped items; only the version, theme and language toggles stay inline. Less
  clutter, especially on narrower screens. Refreshed the README hero screenshot.

## [0.18.3] — 2026-07-10

### Fixed
- **"Top clients" stats showed raw public keys** instead of names for clients
  that weren't issued through the panel (bulk-imported or created on the node).
  The collector now caches each client's name from the node's `clientsTable`, so
  the traffic stats show the same names as the client list. (Names appear after
  the next metrics-collection cycle.)

## [0.18.2] — 2026-07-10

### Fixed
- **AmneziaWG "Rebuild" on an externally-built image no longer spins up a
  parallel empty container.** The panel deploys AmneziaWG as `amnezia-awg2`; on a
  server whose original container is `amnezia-awg` (built outside the panel),
  "Rebuild" created a *second*, empty container on a different port and the panel
  then displayed that one — looking like all clients had vanished (they were
  safe on the original). The rebuild button is now hidden for images not built by
  the panel, and the deploy/update endpoints refuse (409) when a non-panel
  AmneziaWG container is present.

## [0.18.1] — 2026-07-10

### Fixed
- **Deploy/rebuild showed the wrong protocol's log.** On a server running more
  than one protocol (e.g. AmneziaWG + XRay), clicking "Rebuild" on one tab could
  display the other protocol's leftover deploy log — all protocols shared a single
  `/tmp/acontrol/deploy.log`. Each protocol now uses its own directory under
  `$HOME/.acontrol/<protocol>/` (also owned by the SSH user, avoiding a silent
  no-op when the shared `/tmp` path was owned by a different user).

## [0.18.0] — 2026-07-09

### Security (detection & recovery follow-up to 0.17.0)

- **Security-event alerts** — brute-force lockout, a node's **host key changing**
  (possible MITM), and admin password change are now sent to your configured
  Telegram/webhook alerts.
- **Auth events in the audit log** — successful/failed logins, lockouts, host-key
  changes, and password changes are recorded (forensics after an incident).
- **Break-glass recovery** — `ACONTROL_ADMIN_PASSWORD_RESET=1` resets the admin
  password and disables 2FA on next start, for when both are lost.
- **Panel SSH key hardened on nodes** — new-node setup installs the key with
  `restrict` (command-execution only, no tunneling/pivoting) and
  `from="<panel_ip>"` (bound to the panel's IP), shrinking the blast radius if the
  key ever leaks. Existing nodes: re-run the setup script or add the options by
  hand.
- **CI & supply-chain** — GitHub Actions run the test suite plus `pip-audit`,
  `npm audit`, and a Trivy image scan; Dependabot watches pip/npm/Docker/Actions.
  Added a `SECURITY.md` disclosure policy.

## [0.17.0] — 2026-07-09

### Security

A full security audit and hardening pass. No exploited vulnerability in a
correctly-configured deployment was found, but several defense-in-depth gaps and
one latent bug were fixed:

- **Restore RCE fixed** — a crafted backup archive with an absolute-path member
  could write files outside the data directory (arbitrary file write → RCE). The
  restore endpoint now rejects absolute paths and verifies every member stays
  inside the data dir, and caps the upload size.
- **SSH host-key pinning (TOFU)** — the panel used to disable host-key
  verification entirely. It now records each node's host key on first connect and
  verifies it thereafter, so a man-in-the-middle between panel and node is
  detected. If you rebuild a node, remove its line from `data/ssh/known_hosts`.
- **Refuses to start on default/weak secrets** — an empty/default `JWT_SECRET`
  (`< 32` chars) or a default admin password now aborts startup instead of
  running with a forgeable token. `.env.example` no longer ships working
  placeholders.
- **Change the admin password in the UI** (🔑) — changing it invalidates all
  existing sessions (JWT token-version). The password is no longer re-synced from
  `.env` on every restart.
- **Login brute-force protection** — per-IP throttling with a temporary lockout;
  timing-equalised login (no username enumeration); TOTP codes can't be replayed.
- **Security headers** — CSP, `X-Frame-Options: DENY` (anti-clickjacking),
  `nosniff`, `Referrer-Policy`, HSTS; `server_tokens off`; API docs disabled in
  production.
- **Hardening** — node-supplied interface/IP names are validated before use in
  shell commands; the panel SSH key is written atomically as `0600`; backups dir
  is `0700`; `ssh_user` restricted to a safe charset; import decompression is
  size-capped; containers get `no-new-privileges`.

## [0.16.0] — 2026-07-09

### Added
- **Deploy OpenVPN-over-Cloak to a clean server** — the "More" menu on an online
  server without OpenVPN now has "Deploy OpenVPN / Cloak". It builds an
  Alpine image (openvpn + [Cloak](https://github.com/cbeuw/Cloak) + shadowsocks),
  generates the easy-rsa PKI, Cloak keys and shadowsocks config, and starts the
  container with a live log — same build-on-target, config-preserving model as the
  AmneziaWG and XRay deploys. Previously OpenVPN/Cloak servers could only be
  managed (issue/revoke) if the container already existed; now the panel can stand
  one up from scratch.

## [0.15.3] — 2026-07-09

### Fixed
- Fresh **XRay deploy now installs the latest xray-core** (fetched from GitHub)
  instead of a pinned older version — no need to click "Update core" right after.
  Falls back to a bundled version if GitHub is unreachable.

## [0.15.2] — 2026-07-09

### Fixed
- After deploying a protocol (e.g. XRay) the server is now **re-checked
  automatically**, so the new protocol shows up immediately — previously you had
  to click "Check" by hand for the badge and clients tab to appear.

## [0.15.1] — 2026-07-09

### Changed
- Clearer "add server" flow: the setup method is now an explicit choice between
  **auto-setup by SSH password** and **run a script yourself**. The script path
  creates the SSH user, installs the key and opens the firewall on its own — no
  need to prepare the user by hand first.

## [0.15.0] — 2026-07-08

### Added
- **Server groups (folders)** — organize servers into collapsible groups by
  company, location, or anything else. Ungrouped servers stay at the bottom;
  the collapsed/expanded state is remembered.

### Changed
- The base `compose.yml` is now **standalone**: it publishes the panel on a host
  port (`ACONTROL_BIND`, default `127.0.0.1:8080`), so a fresh clone runs without
  any extra proxy. The caddy-docker-proxy setup moved to an optional
  `compose.caddy.yml` override.
- Renamed the compose files to `compose.yml` / `compose.caddy.yml` (modern Docker
  Compose naming — auto-discovered without `-f`).
- caddy override: publishes no host port, the network name is configurable via
  `ACONTROL_CADDY_NETWORK`, and an empty `ACONTROL_ALLOW_IPS` now means "allow
  from any IP".
- Cleaner transparent logo (smooth edges, no dark fringe).

### Removed
- The redundant HTTP basic auth in front of the panel — the single login is the
  panel's own JWT + optional 2FA, with network access gated by the reverse proxy.

## [0.14.0] — 2026-07-07

Initial public release.

### Added
- Manage **AmneziaWG**, **OpenVPN-over-Cloak** and **XRay/REALITY** servers over
  plain SSH (no agent on the nodes).
- Issue / revoke / reissue client configs — animated QR in the AmneziaVPN format
  plus a plain `.conf`; per-client **expiry** with auto-revoke; per-client traffic
  history; **top clients** by traffic.
- **Deploy** AmneziaWG / XRay to a clean server (build-on-target, config-preserving);
  one-click core update with a live log.
- **Node resource monitoring** (CPU, RAM, disk, uptime); **server-down** and
  **low-disk alerts** to Telegram and/or a webhook.
- **Two-factor auth** (TOTP), an action **audit log**, DB **backup & restore** plus
  scheduled auto-backups.
- Dark / light theme and English / Russian UI.

[0.31.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.31.0
[0.30.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.30.1
[0.30.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.30.0
[0.29.3]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.29.3
[0.29.2]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.29.2
[0.29.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.29.1
[0.29.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.29.0
[0.28.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.28.0
[0.27.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.27.0
[0.26.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.26.0
[0.25.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.25.0
[0.24.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.24.0
[0.23.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.23.0
[0.22.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.22.0
[0.21.2]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.21.2
[0.21.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.21.1
[0.21.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.21.0
[0.20.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.20.1
[0.20.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.20.0
[0.19.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.19.0
[0.18.5]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.5
[0.18.4]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.4
[0.18.3]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.3
[0.18.2]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.2
[0.18.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.1
[0.18.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.18.0
[0.17.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.17.0
[0.16.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.16.0
[0.15.3]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.15.3
[0.15.2]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.15.2
[0.15.1]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.15.1
[0.15.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.15.0
[0.14.0]: https://github.com/mihsergeev/amnezia-control/releases/tag/v0.14.0
