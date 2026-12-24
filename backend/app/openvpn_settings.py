"""OpenVPN over Cloak: server settings, client profile, router files, diagnostics.

Server settings (subnet, OpenVPN port inside the container, published Cloak
port) change through the regular update of the container: PKI, Cloak keys and
clients stay. The client profile (DNS, cipher, routes, extra directives, local
Cloak port for a router) is a file next to the OpenVPN config; client files are
rebuilt from the stored keys, so a profile change reissues nothing.
"""

import asyncio
import base64
import io
import ipaddress
import json
import logging
import re
import ssl
import zipfile
import zlib

from fastapi import HTTPException

from app import awg_settings, openvpn

log = logging.getLogger("acontrol.openvpn_settings")

DEFAULT_SUBNET = "10.8.0.0/24"
DEFAULT_OVPN_PORT = 1194
DEFAULT_LOCAL_PORT = 1194
MAX_ROUTES = 64
MAX_EXTRA_LINES = 40
MAX_EXTRA_CHARS = 4000

DEFAULT_PROFILE = {
    "dns1": "", "dns2": "", "cipher": "", "full_tunnel": True, "routes": [],
    "extra": "", "local_port": DEFAULT_LOCAL_PORT,
}

# Directives a client profile may carry: buffers, MTU, timers, logging, routes
# and DNS. Anything else is refused, unknown and future OpenVPN options included:
# a blocklist missed options that run programs, load modules or providers
# (win-sys, providers, engine, iproute, setenv...), replace the connection, the
# keys or the device, or read files on the client.
_NO_ARGS = frozenset({
    "nobind", "persist-key", "persist-tun", "persist-remote-ip", "persist-local-ip",
    "float", "block-outside-dns", "block-ipv6", "register-dns", "mute-replay-warnings",
    "auth-nocache", "tcp-nodelay", "fast-io", "push-peer-info", "suppress-timestamps",
    "ping-timer-rem", "pull", "mtu-test", "allow-recursive-routing", "disable-dco",
})
# name: (min, max) count of integer arguments
_NUMBERS = {
    "sndbuf": (1, 1), "rcvbuf": (1, 1), "tun-mtu": (1, 1), "tun-mtu-extra": (1, 1),
    "link-mtu": (1, 1), "txqueuelen": (1, 1), "route-metric": (1, 1), "verb": (1, 1),
    "mute": (1, 1), "connect-retry": (1, 2), "connect-retry-max": (1, 1),
    "connect-timeout": (1, 1), "server-poll-timeout": (1, 1), "keepalive": (2, 2),
    "ping": (1, 1), "ping-restart": (1, 1), "ping-exit": (1, 1), "inactive": (1, 2),
    "hand-window": (1, 1), "tran-window": (1, 1), "reneg-sec": (1, 2), "reneg-bytes": (1, 1),
    "reneg-pkts": (1, 1), "route-delay": (0, 2), "explicit-exit-notify": (0, 1),
    "replay-window": (1, 2), "shaper": (1, 1),
}
# name: allowed words, each argument is one of them
_WORDS = {
    "remap-usr1": {"SIGHUP", "SIGTERM"},
    "mtu-disc": {"no", "maybe", "yes"},
    "socket-flags": {"TCP_NODELAY"},
    "topology": {"subnet", "net30", "p2p"},
    "redirect-gateway": {"local", "autolocal", "def1", "bypass-dhcp", "bypass-dns", "block-local",
                         "ipv6", "!ipv4"},
}
_ROUTE_GATEWAYS = {"vpn_gateway", "net_gateway", "remote_host", "default"}
_DOMAIN = re.compile(r"(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?")
_LINE = re.compile(r"[\x20-\x7e\t]+")


def _int(value: str) -> bool:
    return value.isdigit() and len(value) <= 10 and int(value) <= 2**31 - 1


def _ip(value: str, version: int | None = None) -> bool:
    if "%" in value:  # an IPv6 zone is not an address a client can use
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return version is None or address.version == version


def _route(args: list[str]) -> bool:
    # route network [netmask [gateway [metric]]]; network can be a DNS name, a
    # single host then
    if not 1 <= len(args) <= 4:
        return False
    if not _ip(args[0], 4):
        if (re.fullmatch(r"[0-9.]+", args[0]) or not _DOMAIN.fullmatch(args[0])
                or len(args) > 1 and args[1] != "255.255.255.255"):
            return False
    elif len(args) > 1:
        try:
            ipaddress.IPv4Network(f"{args[0]}/{args[1]}", strict=False)
        except ValueError:
            return False
        if not _ip(args[1], 4):  # a dotted netmask, not a prefix length
            return False
    if len(args) > 2 and args[2] not in _ROUTE_GATEWAYS and not _ip(args[2], 4):
        return False
    return len(args) < 4 or _int(args[3]) or args[3] == "default"


def _route_ipv6(args: list[str]) -> bool:
    # route-ipv6 network/bits [gateway [metric]]
    if not 1 <= len(args) <= 3 or "%" in args[0]:
        return False
    try:
        ipaddress.IPv6Network(args[0], strict=False)
    except ValueError:
        return False
    if len(args) > 1 and not _ip(args[1], 6):
        return False
    return len(args) < 3 or _int(args[2])


def _dhcp_option(args: list[str]) -> bool:
    kind, values = (args[0], args[1:]) if args else ("", [])
    if kind == "DISABLE-NBT":
        return not values
    if len(values) != 1:
        return False
    value = values[0]
    if kind in ("DNS", "DNS6"):
        return _ip(value)
    if kind in ("WINS", "NTP", "NBDD"):
        return _ip(value, 4)
    if kind == "DOMAIN-ROUTE" and value == ".":  # systemd-resolved: all names go to this DNS
        return True
    if kind in ("DOMAIN", "DOMAIN-SEARCH", "DOMAIN-ROUTE", "ADAPTER_DOMAIN_SUFFIX"):
        return bool(_DOMAIN.fullmatch(value))
    return False


def _allowed(line: str) -> bool:
    if not _LINE.fullmatch(line) or "<" in line or ">" in line or "\\" in line:
        return False
    name, *args = line.split()
    # in a config file the leading "--" of an option is optional
    name = name.removeprefix("--")
    if name in _NO_ARGS:
        return not args
    if name in _NUMBERS:
        low, high = _NUMBERS[name]
        return low <= len(args) <= high and all(_int(arg) for arg in args)
    if name in _WORDS:
        return (bool(args) or name == "redirect-gateway") and all(arg in _WORDS[name] for arg in args)
    if name in ("mssfix", "fragment"):
        extra = {"mtu", "fixed"} if name == "mssfix" else {"mtu"}
        return 1 <= len(args) <= 2 and _int(args[0]) and all(arg in extra for arg in args[1:])
    if name == "resolv-retry":
        return len(args) == 1 and (args[0] == "infinite" or _int(args[0]))
    if name == "pull-filter":
        # only filters options the server pushes
        return len(args) >= 2 and args[0] in ("accept", "ignore", "reject")
    if name == "route":
        return _route(args)
    if name == "route-ipv6":
        return _route_ipv6(args)
    if name == "dhcp-option":
        return _dhcp_option(args)
    return False


def invalid(message: str):
    raise HTTPException(422, message)


# ---------- server.conf / ck-config ----------

def parse_server_conf(text: str) -> dict:
    port, subnet, ciphers, cipher, auth = DEFAULT_OVPN_PORT, DEFAULT_SUBNET, [], "", "SHA512"
    for raw in text.splitlines():
        parts = raw.split()
        if not parts:
            continue
        name, args = parts[0], parts[1:]
        try:
            if name == "port" and args:
                port = int(args[0])
            elif name == "server" and len(args) >= 2:
                subnet = str(ipaddress.IPv4Network(f"{args[0]}/{args[1]}", strict=False))
            elif name in ("data-ciphers", "ncp-ciphers") and args:
                ciphers = [c for c in args[0].split(":") if c]
            elif name == "cipher" and args:
                cipher = args[0]
            elif name == "auth" and args:
                auth = args[0]
        except ValueError:
            continue
    if not ciphers:
        # OpenVPN 2.5+ without data-ciphers negotiates AES-256-GCM:AES-128-GCM
        ciphers = ["AES-256-GCM", "AES-128-GCM"]
        if cipher and cipher not in ciphers:
            ciphers.append(cipher)
    return {"ovpn_port": port, "subnet": subnet, "ciphers": ciphers, "auth": auth}


def proxybook_port(ck: dict) -> int | None:
    try:
        target = ck["ProxyBook"]["openvpn"][1]
        return int(str(target).rsplit(":", 1)[1])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def bind_ports(ck: dict) -> set[int]:
    ports = set()
    for value in ck.get("BindAddr") or [":443"]:
        try:
            ports.add(int(str(value).rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    return ports


# ---------- client profile ----------

def _dns(value, field: str, strict: bool) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        if strict:
            invalid(f"{field}: ожидается IPv4-адрес DNS-сервера")
        return ""


def _extra_lines(text: str, strict: bool, rejected: list[str] | None = None) -> list[str]:
    """strict=True refuses the whole text (422); strict=False (a file read from the
    node) drops only the lines that do not pass and lists them in `rejected`."""
    rejected = [] if rejected is None else rejected
    text = str(text or "").replace("\r\n", "\n")
    if len(text) > MAX_EXTRA_CHARS:
        if strict:
            invalid("Дополнительные директивы: не больше 4000 символов")
        rejected.append(f"{len(text)} символов")
        return []
    lines = []
    for raw in text.split("\n"):
        # OpenVPN treats "#" and ";" after a space as a comment
        line = re.split(r"(?:^|\s)[#;]", raw.strip(), maxsplit=1)[0].strip()
        if not line:
            continue
        if not _allowed(line):
            if strict:
                invalid(f"Директива не разрешена в клиентском профиле: {line[:60]}")
            rejected.append(line[:60])
            continue
        lines.append(line)
    if len(lines) > MAX_EXTRA_LINES:
        if strict:
            invalid("Дополнительные директивы: не больше 40 строк")
        rejected.extend(lines[MAX_EXTRA_LINES:])
        lines = lines[:MAX_EXTRA_LINES]
    return lines


def rejected_extra(bits: dict) -> list[str]:
    """Lines of the extra directives in the node's profile file that are not sent
    to clients (the file is changed outside the panel or by an older version)."""
    try:
        raw = json.loads((bits.get("profile") or "").strip() or "{}")
    except ValueError:
        return []
    rejected: list[str] = []
    if isinstance(raw, dict):
        _extra_lines(raw.get("extra", ""), False, rejected)
    return rejected


def normalize_profile(raw, *, strict: bool, ciphers: list[str] | None = None) -> dict:
    """strict=True validates input from the panel (422 on errors); strict=False
    reads a file from the node and falls back to defaults field by field."""
    if not isinstance(raw, dict):
        if strict:
            invalid("Профиль клиента должен быть объектом")
        raw = {}
    profile = dict(DEFAULT_PROFILE)
    profile["dns1"] = _dns(raw.get("dns1"), "DNS 1", strict)
    profile["dns2"] = _dns(raw.get("dns2"), "DNS 2", strict)
    cipher = str(raw.get("cipher") or "").strip().upper()
    allowed = ciphers if ciphers is not None else list(openvpn.SERVER_CIPHERS)
    if cipher and cipher not in allowed:
        if strict:
            invalid(f"Шифр {cipher} сервер не принимает. Доступно: {', '.join(allowed)}")
        cipher = ""
    profile["cipher"] = cipher
    profile["full_tunnel"] = bool(raw.get("full_tunnel", True))
    routes = []
    values = raw.get("routes") or []
    if not isinstance(values, list) or len(values) > MAX_ROUTES:
        if strict:
            invalid("Маршруты: список не длиннее 64 сетей")
        values = []
    for value in values:
        try:
            net = ipaddress.IPv4Network(str(value).strip(), strict=False)
        except ValueError:
            if strict:
                invalid(f"Маршрут {str(value)[:40]}: ожидается IPv4-сеть CIDR")
            continue
        if str(net) not in routes:
            routes.append(str(net))
    if not profile["full_tunnel"] and not routes:
        if strict:
            invalid("Для выборочной маршрутизации укажите хотя бы одну сеть")
        profile["full_tunnel"] = True
    profile["routes"] = routes
    rejected: list[str] = []
    profile["extra"] = "\n".join(_extra_lines(raw.get("extra", ""), strict, rejected))
    if rejected:
        log.warning("OpenVPN client profile: %d extra directive(s) dropped: %s",
                    len(rejected), "; ".join(rejected)[:300])
    value = raw.get("local_port")
    try:
        local_port = DEFAULT_LOCAL_PORT if value in (None, "") else int(value)
    except (TypeError, ValueError):
        local_port = 0
    if not 1 <= local_port <= 65535:
        if strict:
            invalid("Локальный порт Cloak: 1..65535")
        local_port = DEFAULT_LOCAL_PORT
    profile["local_port"] = local_port
    return profile


def profile_from_bits(bits: dict) -> dict:
    text = (bits.get("profile") or "").strip()
    try:
        raw = json.loads(text) if text else {}
    except ValueError:
        raw = {}
    conf = parse_server_conf(bits.get("server_conf") or "")
    return normalize_profile(raw, strict=False, ciphers=conf["ciphers"])


# ---------- client files ----------

def decode_link(link: str) -> dict:
    if not link.startswith("vpn://"):
        raise ValueError("not a vpn:// link")
    data = link.removeprefix("vpn://")
    try:
        raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        payload = json.loads(zlib.decompress(raw[4:]))
    except (ValueError, zlib.error) as exc:
        raise ValueError("damaged vpn:// link") from exc
    if not isinstance(payload, dict):
        raise ValueError("damaged vpn:// link")
    return payload


def _block(text: str, tag: str) -> str:
    match = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.S)
    if not match:
        raise ValueError(f"no <{tag}> in the stored config")
    return match.group(1).strip()


def credentials(link: str) -> dict:
    """Keys and certificates of a stored client (the private key lives only in
    the panel database)."""
    payload = decode_link(link)
    container = next(c for c in payload["containers"] if "openvpn" in c)
    last = json.loads(container["openvpn"]["last_config"])
    text = last["config"]
    return {
        "client_id": last.get("clientId", ""), "ca": _block(text, "ca"),
        "cert": _block(text, "cert"), "key": _block(text, "key"), "ta": _block(text, "tls-auth"),
    }


def _ovpn(creds: dict, *, host: str, bits: dict, profile: dict, router: bool,
          dns_default: tuple[str, str]) -> str:
    conf = parse_server_conf(bits.get("server_conf") or "")
    routes = None if profile["full_tunnel"] else [ipaddress.IPv4Network(r) for r in profile["routes"]]
    explicit = [d for d in (profile["dns1"], profile["dns2"]) if d]
    if router:
        # A stock OpenVPN client gets real addresses instead of the app placeholders.
        # Selective routing keeps the router's own DNS unless the profile names one.
        dns = explicit or ([d for d in dns_default if d] if profile["full_tunnel"] else [])
    else:
        dns = None
    return openvpn.render_ovpn(
        host=host, ca=creds["ca"], cert=creds["cert"], key=creds["key"], ta=creds["ta"],
        cipher=profile["cipher"], auth=conf["auth"], routes=routes, dns=dns,
        windows_dns=not router,
        remote_port=profile["local_port"] if router else 1194,
        extra=profile["extra"].splitlines() if profile["extra"] else (),
    )


def render_link(creds: dict, *, host: str, description: str, bits: dict,
                dns_default: tuple[str, str], profile: dict | None = None) -> str:
    profile = profile or profile_from_bits(bits)
    dns1 = profile["dns1"] or dns_default[0]
    dns2 = profile["dns2"] or dns_default[1]
    return openvpn.assemble_ovpn_link(
        host=host, description=description, dns1=dns1, dns2=dns2,
        client_id=creds["client_id"], ca=creds["ca"], cert=creds["cert"], key=creds["key"],
        ta=creds["ta"], cloak_pub=bits["cloak_pub"], cloak_uid=bits["cloak_uid"],
        redir=bits["redir"], cloak_port=bits["cloak_port"], ss_method=bits["ss_method"],
        ss_password=bits["ss_password"], ss_server_port=bits["ss_server_port"],
        ovpn_config=_ovpn(creds, host=host, bits=bits, profile=profile, router=False,
                          dns_default=dns_default),
    )


def cloak_client(*, host: str, bits: dict, profile: dict) -> dict:
    """ck-client.json for Cloak 2.x. RemoteHost/RemotePort/LocalPort are set
    too, the command line in README repeats them for older builds."""
    return {
        "Transport": "direct",
        "ProxyMethod": "openvpn",
        "EncryptionMethod": "aes-gcm",
        "UID": bits["cloak_uid"],
        "PublicKey": bits["cloak_pub"],
        "ServerName": bits["redir"],
        "NumConn": 1,
        "BrowserSig": "chrome",
        "StreamTimeout": 300,
        "RemoteHost": host,
        "RemotePort": str(bits["cloak_port"]),
        "LocalHost": "127.0.0.1",
        "LocalPort": str(profile["local_port"]),
    }


def safe_name(name: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")[:60]
    return value or "client"


def router_bundle(link: str, *, name: str, host: str, bits: dict,
                  dns_default: tuple[str, str]) -> tuple[str, bytes]:
    """(zip name, zip bytes): <name>.ovpn, ck-client.json and README.txt."""
    creds = credentials(link)
    profile = profile_from_bits(bits)
    base = safe_name(name)
    ovpn = _ovpn(creds, host=host, bits=bits, profile=profile, router=True, dns_default=dns_default)
    ck = json.dumps(cloak_client(host=host, bits=bits, profile=profile), indent=4) + "\n"
    port, local = bits["cloak_port"], profile["local_port"]
    readme = (
        f"OpenVPN over Cloak: {name}\n\n"
        f"1. Cloak client (Cloak 2.x, ck-client):\n"
        f"   ck-client -c ck-client.json -s {host} -p {port} -i 127.0.0.1 -l {local}\n"
        f"2. OpenVPN: import {base}.ovpn. It connects to 127.0.0.1:{local},\n"
        f"   the Cloak client forwards it to {host}:{port}.\n"
        f"   The route to {host} goes around the tunnel (net_gateway).\n\n"
        f"1. Клиент Cloak (Cloak 2.x, ck-client):\n"
        f"   ck-client -c ck-client.json -s {host} -p {port} -i 127.0.0.1 -l {local}\n"
        f"2. OpenVPN: импортируйте {base}.ovpn. Он подключается к 127.0.0.1:{local},\n"
        f"   клиент Cloak передает соединение на {host}:{port}.\n"
        f"   Маршрут к {host} идет мимо туннеля (net_gateway).\n"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{base}.ovpn", ovpn)
        archive.writestr("ck-client.json", ck)
        archive.writestr("README.txt", readme)
    return f"{base}-openvpn-cloak.zip", buffer.getvalue()


# ---------- node side ----------

async def read_settings(conn, container: str) -> dict:
    bits = await openvpn.read_server_bits(conn, container)
    conf = parse_server_conf(bits.get("server_conf") or "")
    ck = bits.get("cloak_config") or {}
    try:
        ss_port = int(bits.get("ss_server_port") or 0) or None
    except ValueError:
        ss_port = None
    return {
        "subnet": conf["subnet"], "ovpn_port": conf["ovpn_port"],
        "port": openvpn.published_port(bits["cloak_port"]), "ciphers": conf["ciphers"], "auth": conf["auth"],
        "proxybook_port": proxybook_port(ck), "ss_port": ss_port, "redir": bits["redir"],
        "profile": profile_from_bits(bits), "bits": bits,
    }


async def check_server_settings(conn, current: dict, *, subnet: str | None,
                                ovpn_port: int | None) -> tuple[str | None, int | None]:
    """Validates a new subnet/OpenVPN port against the node; returns the values
    to apply (None = unchanged)."""
    new_subnet = None
    if subnet and subnet.strip():
        try:
            net = ipaddress.IPv4Network(subnet.strip(), strict=True)
        except ValueError:
            raise HTTPException(422, "Укажите IPv4-подсеть CIDR, например 10.8.0.0/24") from None
        net, _address = awg_settings.network(str(net))
        if str(net) != current.get("subnet"):
            result = await conn.run("bash -s", input=awg_settings.DISCOVER, check=False)
            if result.exit_status != 0:
                raise HTTPException(409, "Не удалось проверить сети сервера до изменения")
            occupied = awg_settings.discovered_networks(result.stdout or "", openvpn.CONTAINER_NAME)
            if any(net.overlaps(n) for n in occupied):
                raise HTTPException(409, "Подсеть пересекается с сетью сервера, Docker или другого VPN")
            new_subnet = str(net)
    new_port = None
    if ovpn_port and ovpn_port != current.get("ovpn_port"):
        taken = {443} | ({current["ss_port"]} if current.get("ss_port") else set())
        taken |= bind_ports((current.get("bits") or {}).get("cloak_config") or {})
        if ovpn_port in taken:
            raise HTTPException(
                409, f"Порт {ovpn_port} внутри контейнера занят Cloak или Shadowsocks")
        new_port = ovpn_port
    return new_subnet, new_port


async def write_profile(conn, container: str, profile: dict) -> None:
    payload = json.dumps(profile, indent=4, ensure_ascii=False) + "\n"
    await openvpn._write_file(conn, container, openvpn.CLIENT_PROFILE, payload)


async def refresh_links(session, conn, container: str, server, dns_default) -> int:
    """Rebuilds stored vpn:// of the server with the live Cloak data and the
    profile. Returns how many links changed."""
    from sqlalchemy import select  # noqa: PLC0415

    from app.models import OvpnConfig  # noqa: PLC0415

    bits = await openvpn.read_server_bits(conn, container)
    profile = profile_from_bits(bits)
    changed = 0
    rows = (await session.scalars(select(OvpnConfig).where(OvpnConfig.server_id == server.id))).all()
    for row in rows:
        try:
            link = render_link(credentials(row.config_amnezia), host=server.host,
                               description=server.name, bits=bits, dns_default=dns_default,
                               profile=profile)
        except (ValueError, KeyError, StopIteration, TypeError):
            log.warning("stored OpenVPN config of %s on server %s is not readable", row.client_id, server.id)
            continue
        if link != row.config_amnezia:
            row.config_amnezia = link
            changed += 1
    await session.commit()
    return changed


# ---------- diagnostics ----------

_DIAG = r'''O=/opt/amnezia/openvpn
echo "OVPN_PID=$(pidof openvpn | cut -d' ' -f1)"
echo "CK_PID=$(pidof ck-server | cut -d' ' -f1)"
echo "SS_PID=$(pidof ssserver | cut -d' ' -f1)"
echo ===LISTEN===
(netstat -tln 2>/dev/null || ss -tln 2>/dev/null) | awk 'NR > 1 {print $4}'
echo ===TUN===
ifconfig tun0 2>/dev/null | grep -o 'inet [a-z:]*[0-9.]*' | grep -o '[0-9.]*$'
echo ===NAT===
iptables -t nat -S 2>/dev/null | grep -- '-j MASQUERADE'
echo ===FWD===
iptables -S 2>/dev/null | grep -- '-i tun0' | grep -- '-j ACCEPT'
echo ===EGRESS===
if ping -c 1 -W 3 1.1.1.1 >/dev/null 2>&1; then echo ok
elif curl -s -m 5 -o /dev/null http://1.1.1.1 2>/dev/null; then echo ok
else echo fail; fi
echo ===END==='''


def _sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"HEAD": []}
    current = "HEAD"
    for line in text.splitlines():
        if line.startswith("===") and line.endswith("==="):
            current = line.strip("=")
            out.setdefault(current, [])
            continue
        out.setdefault(current, []).append(line.strip())
    return out


def evaluate(text: str, settings: dict, reachable: tuple[bool | None, str], online: int | None) -> list[dict]:
    sec = _sections(text)
    head = dict(line.split("=", 1) for line in sec["HEAD"] if "=" in line)
    listen = set()
    for value in sec.get("LISTEN", []):
        try:
            listen.add(int(value.rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    port = settings["ovpn_port"]
    ck_ports = bind_ports((settings.get("bits") or {}).get("cloak_config") or {})
    net = ipaddress.IPv4Network(settings["subnet"])
    tun = [v for v in sec.get("TUN", []) if v]
    tun_ok = any(ipaddress.IPv4Address(v) in net for v in tun if re.fullmatch(r"[0-9.]+", v))
    nat = [line for line in sec.get("NAT", []) if f"-s {net}" in line]
    # the profile file on the node is read leniently: refused lines are dropped
    # from client files, here they are shown
    rejected = rejected_extra(settings.get("bits") or {})
    checks = [
        {"id": "openvpn_running", "ok": bool(head.get("OVPN_PID")), "detail": head.get("OVPN_PID", "")},
        {"id": "cloak_running", "ok": bool(head.get("CK_PID")), "detail": head.get("CK_PID", "")},
        {"id": "openvpn_listen", "ok": port in listen, "detail": f"tcp {port}"},
        {"id": "cloak_listen", "ok": bool(ck_ports) and ck_ports <= listen,
         "detail": "tcp " + ", ".join(map(str, sorted(ck_ports)))},
        {"id": "proxybook", "ok": settings.get("proxybook_port") == port,
         "detail": f"ProxyBook {settings.get('proxybook_port')} / OpenVPN {port}"},
        {"id": "published_port", "ok": bool(settings.get("port")), "detail": f"tcp {settings.get('port')} -> 443"},
        {"id": "tun", "ok": tun_ok, "detail": ", ".join(tun) or "-"},
        {"id": "nat", "ok": bool(nat), "detail": str(net)},
        {"id": "forward", "ok": bool(sec.get("FWD")), "detail": "tun0"},
        {"id": "egress", "ok": (sec.get("EGRESS") or [""])[0] == "ok", "detail": "1.1.1.1"},
        {"id": "profile_extra", "ok": not rejected, "detail": "; ".join(rejected)[:200] or "-"},
        {"id": "reachable", "ok": reachable[0], "detail": reachable[1], "optional": True},
        {"id": "clients_online", "ok": None, "detail": "-" if online is None else str(online)},
    ]
    return checks


async def probe_cloak(host: str, port: int, server_name: str, timeout: float = 6.0) -> tuple[bool | None, str]:
    """TLS handshake with the published Cloak port from the panel. A Cloak
    server without a client key answers as the site it masks."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=server_name)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - the handshake is what matters
            pass
        return True, f"{host}:{port} TLS ok"
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return False, f"{host}:{port}: {type(exc).__name__}"


async def diagnose(conn, container: str, host: str) -> dict:
    settings = await read_settings(conn, container)
    result = await conn.run(openvpn._docker_exec(container, _DIAG), check=False)
    try:
        online = len(await openvpn.read_status_map(conn, container))
    except Exception:  # noqa: BLE001 - the status log is optional
        online = None
    reachable = await probe_cloak(host, settings["port"], settings["redir"])
    checks = evaluate(result.stdout or "", settings, reachable, online)
    return {"ok": all(c["ok"] is not False for c in checks if not c.get("optional")), "checks": checks}

