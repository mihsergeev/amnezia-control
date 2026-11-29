"""Bounded, read-only observations for a single VPN profile."""

import asyncio
import ipaddress
import json
import re
import shlex
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

import asyncssh
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import awg, deploy, nodelock, openvpn, sshops, xray
from app.config import get_settings
from app.metadata_schemas import metadata_identity
from app.models import Cascade, PausedClient, Server
from app.native_deploy import LABEL, SPECS
from app.sshkeys import key_paths

WG_PROTOCOLS = frozenset({"awg", "awg3", "awglegacy", "wireguard"})
OVPN_PROTOCOLS = frozenset({"openvpn", "openvpn-native"})
PROTOCOLS = WG_PROTOCOLS | OVPN_PROTOCOLS | {"xray"}
_NODE_COOLDOWN = 2.0
_NODE_SLOTS = asyncio.Semaphore(4)
_busy_nodes: set[int] = set()
_recent_reads: dict[int, float] = {}
_ROUTE_MAX_AGE = 300
_PEER_MAX_AGE = 180
_CLOCK_TOLERANCE = 5
_MAX_SAMPLE_AGE = 90
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")


class TargetNotFound(Exception):
    """The selected client or server is absent."""


class TargetUnavailable(Exception):
    """A trustworthy observation could not be collected."""


@dataclass(frozen=True)
class Identity:
    server_id: int
    protocol: str
    client_id: str = field(repr=False)
    container: str = field(repr=False)
    node: tuple = field(repr=False)


@dataclass(frozen=True)
class Sample:
    protocol: str
    monotonic_at: float = field(default_factory=time.monotonic)
    generation: tuple = field(default=(), repr=False)
    node_at: int | None = None
    handshake: int | None = None
    counters: tuple[int, int] | None = field(default=None, repr=False)
    source: str | None = field(default=None, repr=False)
    status_at: int | None = None
    connection: str = field(default="", repr=False)
    connected_at: int | None = None
    egress: str | None = field(default=None, repr=False)
    route: tuple | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _Container:
    generation: tuple[str, str]
    pid: int
    network: str


def _node_identity(server, options: dict) -> tuple:
    return server.host, server.ssh_port, server.ssh_user, options.get("jump")


@asynccontextmanager
async def _connection(server, protocol: str, options: dict):
    now = time.monotonic()
    for server_id, until in list(_recent_reads.items()):
        if until <= now:
            del _recent_reads[server_id]
    if server.id in _busy_nodes or server.id in _recent_reads or _NODE_SLOTS.locked():
        raise TargetUnavailable()
    _busy_nodes.add(server.id)
    try:
        async with _NODE_SLOTS, nodelock.hold(protocol, server.id, wait=1):
            settings = get_settings()
            key_path, _ = key_paths(settings.data_dir)
            async with sshops.connect(
                server.host, server.ssh_port, server.ssh_user, key_path,
                min(settings.ssh_connect_timeout, 6), require_known=True, **options,
            ) as conn:
                yield conn
    finally:
        _busy_nodes.remove(server.id)
        _recent_reads[server.id] = now + _NODE_COOLDOWN


async def _run(conn, command: str) -> str:
    result = await conn.run(command, check=False)
    if result.exit_status != 0 or not isinstance(result.stdout, str):
        raise TargetUnavailable()
    return result.stdout


async def _container_name(conn, protocol: str) -> str:
    if protocol in SPECS:
        return SPECS[protocol].container
    if protocol == "xray":
        return await xray.detect_container(conn)
    if protocol == "openvpn":
        return await openvpn.detect_container(conn)
    if protocol == "awg3":
        names = await deploy.awg3_containers(conn)
        if not names:
            raise TargetNotFound()
        # The AWG 3.x client dialog uses this same container.
        return names[0]
    names = await awg.detect_awg_containers(conn)
    # The default dialog also lists legacy peers when there is no newer container.
    name = names["legacy"] if protocol == "awglegacy" else names["new"] or names["legacy"]
    if not name:
        if protocol == "awg":
            return await awg.detect_container(conn)
        raise TargetNotFound()
    return name


async def _inspect(conn, name: str, protocol: str) -> _Container:
    template = (
        "{{.Id}}|{{.State.StartedAt}}|{{.State.Pid}}|{{.HostConfig.NetworkMode}}|"
        '{{index .Config.Labels "' + LABEL + '"}}'
    )
    output = await _run(
        conn, awg._DOCKER + f"$DOCKER container inspect -f {shlex.quote(template)} {shlex.quote(name)}",
    )
    values = output.strip().split("|")
    if len(values) != 5:
        raise TargetUnavailable()
    generation, started, pid, network, label = values
    if (not _CONTAINER_ID.fullmatch(generation) or not started or not pid.isdecimal() or int(pid) <= 0
            or (protocol in SPECS and label != protocol)):
        raise TargetUnavailable()
    return _Container((generation, started), int(pid), network)


def _public_ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or not value or "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip if ip.is_global and not ip.is_multicast and not ip.is_reserved else None


def _peer_source(endpoint: str) -> str | None:
    addr, separator, port = endpoint.rpartition(":")
    ip = _public_ip(addr.strip("[]")) if separator and port.isdecimal() else None
    return str(ip) if ip else None


def _numbers(value: str, size: int) -> tuple[int, ...]:
    parts = value.split()
    if len(parts) != size or any(not re.fullmatch(r"[0-9]{1,20}", part) for part in parts):
        raise TargetUnavailable()
    return tuple(map(int, parts))


async def _wireguard(conn, identity: Identity, container: _Container) -> Sample:
    # Scalar wg queries keep server private keys, preshared keys and other peers
    # out of the observation. The selected peer's ID is a public key.
    if identity.protocol == "wireguard":
        iface = "i=wg0; "
    else:
        iface = (
            f'for f in {awg.AWG_DIR}/*.conf; do [ -f "$f" ] || exit 1; '
            'i=${f##*/}; i=${i%.conf}; break; done; '
        )
    script = (
        "set -e; " + iface
        + 'case "$i" in ""|*[!a-zA-Z0-9_-]*) exit 1;; esac; '
        + f"key={shlex.quote(identity.client_id)}; "
        + 'idx=$(cat "/sys/class/net/$i/ifindex"); '
        + 'h=$(wg show "$i" latest-handshakes); '
        + 'h=$(printf "%s\\n" "$h" | awk -v k="$key" \'$1 == k {print $2}\'); '
        + '[ -n "$h" ] || { echo missing; exit 0; }; '
        + 'bytes=$(wg show "$i" transfer); '
        + 'bytes=$(printf "%s\\n" "$bytes" | awk -v k="$key" \'$1 == k {print $2, $3}\'); '
        + 'e=$(wg show "$i" endpoints); '
        + 'e=$(printf "%s\\n" "$e" | awk -v k="$key" \'$1 == k {print $2}\'); '
        + 'test "$idx" = "$(cat "/sys/class/net/$i/ifindex")"; '
        + 'printf "%s\\n" "$i" "$idx" "$h" "$bytes" "${e:-(none)}"; date +%s'
    )
    output = (await _run(conn, awg._docker_exec(container.generation[0], script))).strip()
    if output == "missing":
        raise TargetNotFound()
    lines = output.splitlines()
    if len(lines) != 6 or not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", lines[0]):
        raise TargetUnavailable()
    interface, index, handshake, counters, endpoint, stamp = lines
    index, handshake, stamp = (_numbers(v, 1)[0] for v in (index, handshake, stamp))
    rx, tx = _numbers(counters, 2)
    source = _peer_source(endpoint) if 0 <= stamp - handshake <= _PEER_MAX_AGE else None
    return Sample(identity.protocol, generation=(*container.generation, interface, index),
                  node_at=stamp, handshake=handshake, counters=(rx, tx), source=source)


async def _table_has_client(conn, identity: Identity, container_id: str) -> bool:
    path = {
        "xray": xray.CLIENTS_TABLE,
        "openvpn": f"{openvpn.OVPN_DIR}/clientsTable",
        "openvpn-native": f"{SPECS['openvpn-native'].data_path}/clientsTable",
    }[identity.protocol]
    command = awg._docker_exec(container_id, f"head -c {openvpn.STATUS_LOG_LIMIT} {shlex.quote(path)}")
    values = json.loads(await _run(conn, command))
    if not isinstance(values, list):
        raise TargetUnavailable()
    return any(isinstance(entry, dict)
               and metadata_identity(identity.protocol, entry.get("clientId")) == identity.client_id
               for entry in values)


async def _openvpn(conn, identity: Identity, container: _Container) -> Sample:
    # Status is refreshed periodically and duplicate common names are allowed.
    # Read one complete snapshot and keep a row only if its session is unique.
    status_file = "/openvpn-status.log"
    script = (
        f"set -e; s={status_file}; key={shlex.quote(identity.client_id)}; "
        'test -f "$s"; before=$(stat -Lc "%Y %s" "$s"); '
        f'test "${{before#* }}" -le {openvpn.STATUS_LOG_LIMIT}; '
        'row=$(awk -F, -v k="$key" \''
        '/^Common Name,/ {header=1; active=1; next} '
        '/^ROUTING TABLE/ {active=0} '
        'active && (" " $1) == (" " k) {n++; data=$3 "|" $4 "|" $2 "|" $5} '
        '/^END\\r?$/ {end=1} '
        'END {if (!header || !end) exit 1; if (n == 1) print data}\' "$s"); '
        'test "$before" = "$(stat -Lc "%Y %s" "$s")"; '
        'since=${row##*|}; '
        'epoch=$(LC_ALL=C date -D "%a %b %e %T %Y" -d "$since" +%s 2>/dev/null || '
        'LC_ALL=C date -d "$since" +%s 2>/dev/null || true); '
        'printf "%s\\n" "${before%% *}" "$row" "${epoch:-0}"; date +%s'
    )
    result = await conn.run(openvpn._docker_exec(container.generation[0], script), check=False)
    generation = container.generation
    if result.exit_status != 0 or not isinstance(result.stdout, str):
        return Sample(identity.protocol, generation=generation)
    lines = result.stdout.splitlines()
    if len(lines) != 4:
        return Sample(identity.protocol, generation=generation)
    status_at, connected_at, stamp = (_numbers(lines[i], 1)[0] for i in (0, 2, 3))
    row = lines[1].split("|")
    if len(row) != 4 or not row[3] or status_at > stamp:
        return Sample(identity.protocol, generation=generation, node_at=stamp)
    rx, tx = _numbers(f"{row[0]} {row[1]}", 2)
    source = _peer_source(row[2]) if stamp - status_at <= _PEER_MAX_AGE else None
    return Sample(identity.protocol, generation=generation, node_at=stamp, counters=(rx, tx),
                  source=source, status_at=status_at, connection=f"{row[2]}|{row[3]}",
                  connected_at=connected_at if 0 < connected_at <= status_at else None)


async def _sample(conn, identity: Identity, container: _Container) -> Sample:
    if identity.protocol in WG_PROTOCOLS:
        return await _wireguard(conn, identity, container)
    if not await _table_has_client(conn, identity, container.generation[0]):
        raise TargetNotFound()
    if identity.protocol in OVPN_PROTOCOLS:
        return await _openvpn(conn, identity, container)
    # Xray counters are keyed by email rather than UUID and have no handshake
    # timestamp. Reading full server/client configs to infer an alias is avoided.
    return Sample(identity.protocol)


async def _route(session: AsyncSession, server_id: int) -> tuple | None:
    row = (await session.execute(
        select(Cascade.id, Cascade.exit_server_id, Cascade.created_at, Cascade.status, Cascade.result)
        .where(Cascade.entry_server_id == server_id)
    )).one_or_none()
    if row is None:
        return ()
    if row.status != "ready":
        return None
    try:
        result = json.loads(row.result)
        checked = datetime.fromisoformat(result["checked_at"])
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - checked).total_seconds()
        direct, client, egress = (_public_ip(result[key]) for key in ("direct", "client", "egress"))
    except (TypeError, KeyError, AttributeError, ValueError):
        return None
    if (not 0 <= age <= _ROUTE_MAX_AGE or not direct or not egress
            or direct.version != egress.version or direct == egress or client != egress):
        return None
    return row.id, row.exit_server_id, row.created_at, str(egress)


async def _observe_egress(conn, container: _Container, route: tuple | None) -> str | None:
    if route is None or container.network in ("", "host", "none") or container.network.startswith("container:"):
        return None
    # This is a comparison address from the selected VPN network. The browser
    # may route to the panel differently from this fixed HTTPS destination.
    command = (
        'if [ "$(id -u)" = 0 ]; then S=; else S="sudo -n"; fi; '
        f'$S nsenter -t {container.pid} -n curl -q -4 -fsS --noproxy "*" '
        '--proto "=https" --connect-timeout 2 --max-time 4 --max-filesize 64 https://api.ipify.org'
    )
    try:
        async with asyncio.timeout(5):
            ip = _public_ip(await _run(conn, command))
    except (TargetUnavailable, OSError, asyncssh.Error, TimeoutError):
        return None
    if not ip or ip.version != 4 or (route and str(ip) != route[-1]):
        return None
    return str(ip)


async def _load_target(session: AsyncSession, server_id: int, protocol: str, client_id: str) -> Server:
    if protocol not in PROTOCOLS or not isinstance(client_id, str) or not 1 <= len(client_id) <= 128:
        raise TargetNotFound()
    if protocol in WG_PROTOCOLS:
        try:
            awg._safe_key(client_id, "public key")
        except awg.AwgError:
            raise TargetNotFound() from None
    if protocol in OVPN_PROTOCOLS and not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", client_id):
        raise TargetNotFound()
    server = await session.get(Server, server_id)
    paused = await session.scalar(select(PausedClient.id).where(
        PausedClient.server_id == server_id, PausedClient.protocol == protocol,
        PausedClient.client_id == client_id,
    ))
    if server is None or paused is not None:
        raise TargetNotFound()
    return server


async def capture_baseline(
    session: AsyncSession, server_id: int, protocol: str, client_id: str,
) -> tuple[Identity, Sample]:
    client_id = metadata_identity(protocol, client_id)
    server = await _load_target(session, server_id, protocol, client_id)
    route = await _route(session, server_id)
    try:
        async with asyncio.timeout(14):
            options = sshops.route_options(server)
            async with _connection(server, protocol, options) as conn:
                name = await _container_name(conn, protocol)
                identity = Identity(server_id, protocol, client_id, name, _node_identity(server, options))
                container = await _inspect(conn, name, protocol)
                ip = await _observe_egress(conn, container, route) if protocol != "xray" else None
                sample = await _sample(conn, identity, container)
                return identity, replace(sample, route=route, egress=ip)
    except (TimeoutError, ValueError, OSError, asyncssh.Error, HTTPException,
            awg.AwgError, openvpn.OpenVpnError, xray.XrayError):
        raise TargetUnavailable() from None


async def capture_current(session: AsyncSession, identity: Identity) -> Sample:
    server = await _load_target(session, identity.server_id, identity.protocol, identity.client_id)
    if identity.protocol == "xray":
        return Sample(identity.protocol)
    route = await _route(session, identity.server_id)
    try:
        async with asyncio.timeout(9):
            options = sshops.route_options(server)
            if _node_identity(server, options) != identity.node:
                raise TargetUnavailable()
            async with _connection(server, identity.protocol, options) as conn:
                container = await _inspect(conn, identity.container, identity.protocol)
                return replace(await _sample(conn, identity, container), route=route)
    except (TimeoutError, ValueError, OSError, asyncssh.Error, HTTPException,
            awg.AwgError, openvpn.OpenVpnError, xray.XrayError):
        raise TargetUnavailable() from None


def _comparable(initial: Sample, final: Sample) -> bool:
    elapsed = final.monotonic_at - initial.monotonic_at
    return (
        initial.protocol == final.protocol and 0 < elapsed <= _MAX_SAMPLE_AGE
        and bool(initial.generation) and initial.generation == final.generation
        and initial.node_at is not None and final.node_at is not None
        and final.node_at >= initial.node_at
        and abs(final.node_at - initial.node_at - elapsed) <= _CLOCK_TOLERANCE
    )


def assess(initial: Sample, final: Sample | None) -> dict[str, str | int | None]:
    result = {
        "handshake": "unknown" if initial.protocol in WG_PROTOCOLS else "unsupported",
        "traffic": "unsupported" if initial.protocol == "xray" else "unknown",
        "rx_bytes": None,
        "tx_bytes": None,
    }
    if final is None or not _comparable(initial, final):
        return result
    if initial.handshake is not None and final.handshake is not None:
        if (initial.handshake <= initial.node_at and final.handshake <= final.node_at
                and final.handshake >= initial.handshake):
            if final.handshake > max(initial.node_at, initial.handshake):
                result["handshake"] = "observed"
            elif final.handshake == initial.handshake:
                result["handshake"] = "not_observed"
    counters = initial.counters
    if initial.protocol in OVPN_PROTOCOLS:
        if final.status_at is None or final.status_at <= initial.node_at:
            return result
        if (final.connection != initial.connection and final.connected_at is not None
                and initial.node_at < final.connected_at <= final.status_at):
            # These counters belong to an authenticated session that began
            # during the test. The previous connection's counters are unrelated.
            counters = (0, 0)
        elif not initial.connection or initial.connection != final.connection:
            return result
    if counters is not None and final.counters is not None:
        rx, tx = (after - before for before, after in zip(counters, final.counters))
        if rx >= 0 and tx >= 0:
            result.update(traffic="observed" if rx or tx else "not_observed", rx_bytes=rx, tx_bytes=tx)
    return result


def assess_egress(identity: Identity, initial: Sample, final: Sample | None,
                  client_ip: str | None, initial_client_ip: str | None = None) -> str:
    expected, received = _public_ip(initial.egress), _public_ip(client_ip)
    if (not expected or not received or expected.version != received.version
            or final is None or identity.protocol != initial.protocol or not _comparable(initial, final)
            or initial.route is None or final.route != initial.route):
        return "unknown"
    if expected in (_public_ip(initial.source), _public_ip(final.source), _public_ip(initial_client_ip)):
        return "unknown"
    return "matches" if received == expected else "different"
