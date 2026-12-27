"""Чтение и управление AmneziaWG на ноде через SSH + docker exec.

Модель Amnezia: интерфейс awg0, конфиг /opt/amnezia/awg/awg0.conf
([Interface] с обфускация-параметрами + [Peer]-блоки), имена клиентов
в clientsTable (JSON), общий PSK на всех пиров.

Клиентские ключи генерируются на панели (X25519); на ноду уходит только
публичный ключ клиента — приватный кладётся лишь в скачиваемый конфиг.
"""

import asyncio
import base64
import ipaddress
import json
import re
import shlex
import struct
import zlib
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import asyncssh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app import nodejson, ssh_host

AWG_DIR = "/opt/amnezia/awg"
# Параметры, добавленные AmneziaWG 3.0. Клиент обязан повторять их за сервером
# (как и H1–H4): HeaderProtectionKey — общий секрет защиты заголовков, остальные
# — диапазоны, из которых обе стороны выбирают значения. На серверах 2.0 их
# просто нет, поэтому список общий: чего нет в конфиге — то не попадёт и клиенту.
AWG3_PARAM_KEYS = [
    "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts",
    # добавлены в 3.1 (булевы, значения «on»/«off»)
    "RandomTrailers", "DisableCookies",
]

AWG_PARAM_KEYS = [
    "Jc", "Jmin", "Jmax",
    "S1", "S2", "S3", "S4",
    "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5",
    *AWG3_PARAM_KEYS,
]
# выбирает docker или sudo docker в зависимости от прав ssh-пользователя: по
# правам на сокет, а не через docker info - тот идет к демону перед каждой
# командой панели и на ноде с 1 vCPU заметно грузит dockerd
_DOCKER = 'DOCKER=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '


class AwgError(Exception):
    pass


@dataclass
class AwgClient:
    name: str
    public_key: str
    address: str
    latest_handshake: int | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    endpoint: str = ""


@dataclass
class AwgState:
    container: str
    interface: str
    listen_port: int
    server_public_key: str
    endpoint: str
    address: str
    params: dict[str, str] = field(default_factory=dict)
    clients: list[AwgClient] = field(default_factory=list)


def generate_keypair() -> tuple[str, str]:
    """Возвращает (private_b64, public_b64) в формате WireGuard."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(priv_raw).decode(), base64.b64encode(pub_raw).decode()


def derive_public_key(private_b64: str) -> str:
    """Публичный ключ WireGuard из приватного."""
    priv = X25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(pub_raw).decode()


# порядок ключей параметров как у Amnezia (для совместимости формата)
_AMNEZIA_PARAM_KEYS = [
    "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5",
    "Jc", "Jmax", "Jmin",
    "S1", "S2", "S3", "S4",
]
# ключи 3.0 в vpn://-ссылке называются так же, как в .conf (сверено с
# configKeys.h клиента 5.0.0.5): HeaderProtectionKey, ContentPaddingAddition, …
_AMNEZIA_PARAM_KEYS_V3 = _AMNEZIA_PARAM_KEYS + AWG3_PARAM_KEYS
_CONF_KEYS = {
    key.lower(): key
    for key in (*AWG_PARAM_KEYS, "PrivateKey", "Address", "DNS", "MTU", "ListenPort",
                "Endpoint", "PublicKey", "PresharedKey", "AllowedIPs", "PersistentKeepalive")
}


def dns_pair(dns: str) -> tuple[str, str]:
    parts = [p.strip() for p in dns.split(",") if p.strip()]
    dns1 = parts[0] if parts else "1.1.1.1"
    dns2 = parts[1] if len(parts) > 1 else dns1
    return dns1, dns2


def build_amnezia_link(
    conf_text: str,
    host: str,
    description: str,
    dns1: str,
    dns2: str,
    container: str = "amnezia-awg2",
    protocol_version: str = "2",
) -> str:
    """Строит vpn://-ссылку формата «Для приложения AmneziaVPN» из .conf.

    protocol_version: "2" — AmneziaWG 2.0, "3.1" — третья версия. Строку берём
    ровно как у приложения (protocolConstants.h: awgV2="2", awgV3="3.1"): по ней
    оно подписывает протокол «(version 3.1)» и считает контейнер актуальным.
    Любое другое значение приложение метит устаревшим и просит обновить протокол.
    """
    interface, peers = parse_conf(conf_text)
    peer = peers[0] if peers else {}
    client_priv = interface.get("PrivateKey", "")
    client_pub = derive_public_key(client_priv) if client_priv else ""
    client_ip = interface.get("Address", "").partition(",")[0].partition("/")[0].strip()
    subnet_hint = re.search(r"(?m)^# ac-subnet = ([0-9./]+)$", conf_text)
    subnet = (
        str(ipaddress.ip_network(subnet_hint[1] if subnet_hint else f"{client_ip}/24", strict=False).network_address)
        if client_ip
        else ""
    )
    endpoint = peer.get("Endpoint", "").partition(";")[0]
    endpoint_host, _, endpoint_port = endpoint.rpartition(":")
    endpoint_host, endpoint_port = endpoint_host.strip(), endpoint_port.strip()
    port = int(endpoint_port) if endpoint_host and endpoint_port.isdecimal() else 0
    if port:
        host = endpoint_host.removeprefix("[").removesuffix("]")
    # набор ключей зависит от версии; пустые значения СОХРАНЯЕМ (у 2.0 приложение
    # всегда пишет I1–I5, в том числе пустые — от этого зависит совместимость)
    keys = _AMNEZIA_PARAM_KEYS if protocol_version == "2" else _AMNEZIA_PARAM_KEYS_V3
    params = {k: interface.get(k, "") for k in keys}

    # Подстановки Amnezia вмещают два адреса. Остальные варианты DNS
    # сохраняем дословно, включая дополнительные серверы и домены поиска.
    profile_dns = []
    for value in interface.get("DNS", "").split(","):
        value = value.strip()
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        profile_dns.append(value)
    if profile_dns:
        dns1, dns2 = dns_pair(",".join(profile_dns))
    config_str = re.sub(
        rf"^DNS = {re.escape(f'{dns1}, {dns2}')}(?=\r?$)",
        "DNS = $PRIMARY_DNS, $SECONDARY_DNS", conf_text, flags=re.M,
    )

    allowed_ips = peer.get("AllowedIPs", "0.0.0.0/0, ::/0").split(",")
    last_config = {
        **params,
        "allowed_ips": [ip.strip() for ip in allowed_ips if ip.strip()],
        "clientId": client_pub,
        "client_ip": client_ip,
        "client_priv_key": client_priv,
        "client_pub_key": client_pub,
        "config": config_str,
        "hostName": host,
        "mtu": interface.get("MTU") or "1376",
        "persistent_keep_alive": peer.get("PersistentKeepalive") or "25",
        "port": port,
        "psk_key": peer.get("PresharedKey", ""),
        "server_pub_key": peer.get("PublicKey", ""),
    }
    awg_obj = {
        **params,
        "last_config": json.dumps(
            last_config, indent=4, ensure_ascii=False, sort_keys=True
        )
        + "\n",
        "port": str(port),
        "protocol_version": protocol_version,
        "subnet_address": subnet,
        "transport_proto": "udp",
    }
    top = {
        "containers": [{"awg": awg_obj, "container": container}],
        "defaultContainer": container,
        "description": description,
        "dns1": dns1,
        "dns2": dns2,
        "hostName": host,
    }
    payload = json.dumps(top, ensure_ascii=False, sort_keys=True).encode()
    compressed = struct.pack(">I", len(payload)) + zlib.compress(payload)
    return "vpn://" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")


def build_fullaccess_awg_object(conf_text: str) -> dict:
    """Собирает `awg`-объект контейнера для full-access ссылки приложения.

    В отличие от клиентской ссылки (build_amnezia_link) full-access НЕ содержит
    last_config — только параметры протокола (H1-H4 диапазонами, I1-I5, Jc/S…),
    порт, subnet и, главное, protocol_version. Без этого объекта приложение
    AmneziaVPN не распознаёт версию и помечает сервер как «AmneziaWG Legacy».
    Формат сверен байт-в-байт с экспортом самого приложения.

    Версию берём из САМОГО конфига: контейнер amnezia-awg2 может нести и 2.0, и
    обновлённый на месте протокол 3.1 (у Amnezia третья версия живёт в том же
    контейнере, отличаясь только protocol_version).
    """
    interface, _peers = parse_conf(conf_text)
    is31 = all(interface.get(k) for k in ("RandomTrailers", "DisableCookies"))
    keys = _AMNEZIA_PARAM_KEYS_V3 if is31 else _AMNEZIA_PARAM_KEYS
    params = {k: interface.get(k, "") for k in keys}
    listen_port = int(interface.get("ListenPort", "0") or 0)
    server_ip = interface.get("Address", "").split("/")[0]
    subnet = (
        str(ipaddress.ip_network(interface.get("Address", ""), strict=False).network_address)
        if server_ip
        else ""
    )
    return {
        **params,
        "port": str(listen_port),
        "protocol_version": "3.1" if is31 else "2",
        "subnet_address": subnet,
        "transport_proto": "udp",
    }


async def read_awg_conf(
    conn: asyncssh.SSHClientConnection,
    container: str,
    interface_name: str = "awg0",
) -> str:
    """Читает текст awg0.conf из контейнера (для сборки full-access объекта)."""
    interface_name = _safe_interface(interface_name)
    command = _docker_exec(container, f"cat {AWG_DIR}/{interface_name}.conf")
    return await _run(conn, command, sensitive_output=True)


def _conf_header(line: str) -> str:
    return line.partition("#")[0].partition(";")[0].strip().lower()


def parse_conf(text: str) -> tuple[dict[str, str], list[dict[str, str]]]:
    interface: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    section: str | None = None
    cur: dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        header = _conf_header(s)
        if header == "[interface]":
            section = "iface"
            continue
        if header == "[peer]":
            if cur:
                peers.append(cur)
            cur = {}
            section = "peer"
            continue
        if s.startswith("#"):
            # I1–I5 (CPS) у Amnezia в СЕРВЕРНОМ конфиге закомментированы
            # (# I1 = ...): awg-quick их не применяет к интерфейсу, они хранятся
            # лишь чтобы раздать клиентам. Вычитываем их как обычные параметры,
            # иначе клиентские конфиги (и приложение по full-access) остались бы
            # без CPS и рукопожатие с 2.0-клиентом не сошлось бы.
            k, _, v = s.lstrip("#").strip().partition("=")
            k, v = k.strip(), v.strip()
            if section == "iface" and v and k in ("I1", "I2", "I3", "I4", "I5"):
                interface[k] = v
            continue
        if not s or "=" not in s:
            continue
        key, _, value = s.partition("=")
        key, value = key.strip(), value.strip()
        if canonical := _CONF_KEYS.get(key.lower()):
            key = canonical
            value = value.partition("#")[0].rstrip()
        if section == "iface":
            interface[key] = value
        elif section == "peer":
            cur[key] = value
    if cur:
        peers.append(cur)
    return interface, peers


def _counter(text: str) -> int:
    """Число из вывода ноды: isdigit() пропустил бы и степени, на которых int() падает."""
    return int(text) if text.isdecimal() and len(text) <= 20 else 0


def _parse_dump(text: str) -> dict[str, dict]:
    """wg dump: первая строка — интерфейс, дальше пиры (8 полей)."""
    stats: dict[str, dict] = {}
    lines = [ln for ln in text.splitlines() if ln.strip()]
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        pub, _psk, endpoint, _allowed, handshake, rx, tx, _keep = parts[:8]
        stats[pub] = {
            "endpoint": "" if endpoint == "(none)" else endpoint,
            "latest_handshake": _counter(handshake),
            "rx_bytes": _counter(rx),
            "tx_bytes": _counter(tx),
        }
    return stats


def _split_sections(text: str) -> list[list[str]]:
    sections: list[list[str]] = []
    cur: list[str] = []
    for line in text.splitlines():
        if _conf_header(line) in ("[interface]", "[peer]"):
            if cur:
                sections.append(cur)
            cur = [line]
        else:
            cur.append(line)
    if cur:
        sections.append(cur)
    return sections


def remove_peer_from_conf(conf_text: str, public_key: str) -> str:
    kept = []
    for section in _split_sections(conf_text):
        if _conf_header(section[0]) == "[peer]":
            _, peers = parse_conf("\n".join(section))
            if any(peer.get("PublicKey") == public_key for peer in peers):
                continue
        kept.append(section)
    lines = [ln for section in kept for ln in section]
    return "\n".join(lines).rstrip("\n") + "\n"


def allocate_ip(address_cidr: str, used: set[str]) -> str:
    network = ipaddress.ip_network(address_cidr, strict=False)
    server_ip = ipaddress.ip_interface(address_cidr).ip
    taken = set(used) | {str(server_ip)}
    for host in network.hosts():
        if str(host) not in taken:
            return str(host)
    raise AwgError("В подсети не осталось свободных адресов")


def _docker_exec(container: str, inner: str, interactive: bool = False) -> str:
    flag = "-i " if interactive else ""
    return _DOCKER + f"$DOCKER exec {flag}{shlex.quote(container)} sh -c {shlex.quote(inner)}"


async def _run(
    conn: asyncssh.SSHClientConnection,
    cmd: str,
    *,
    stdin: str | None = None,
    sensitive_output: bool = False,
):
    result = await conn.run(cmd, input=stdin, check=False)
    if result.exit_status != 0:
        if sensitive_output:
            raise AwgError(f"Не удалось прочитать данные AmneziaWG (код {result.exit_status})")
        err = (result.stderr or "").strip() or (result.stdout or "").strip()
        raise AwgError(err or f"команда завершилась с кодом {result.exit_status}")
    return result.stdout or ""


_IFACE_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _safe_interface(name: str) -> str:
    if not _IFACE_RE.fullmatch(name):
        raise AwgError("Недопустимое имя интерфейса от ноды")
    return name


def _safe_ip(ip: str) -> str:
    try:
        return ssh_host.ip_literal(ip)
    except ValueError as exc:
        raise AwgError("Недопустимый IP-адрес клиента") from exc


async def detect_container(conn: asyncssh.SSHClientConnection) -> str:
    """Основной awg-контейнер: предпочитаем «новый» (awg0), иначе legacy (wg0),
    иначе любой awg-контейнер по имени (свежий, ещё без конфига)."""
    conts = await detect_awg_containers(conn)
    if conts["new"]:
        return conts["new"]
    if conts["legacy"]:
        return conts["legacy"]
    # ВАЖНО: исключаем контейнер 3.0 — у него тоже awg0.conf, и без фильтра на
    # ноде с обеими версиями операции 2.0 уехали бы на сервер 3.0 (клиент 2.0
    # оказался бы заведён не там). 3.0 живёт под своим роутером /awg3.
    cmd = _DOCKER + (
        "$DOCKER ps --format '{{.Names}}' | grep amnezia-awg | grep -v awg3 | head -1"
    )
    out = (await _run(conn, cmd)).strip()
    if not out:
        raise AwgError("Контейнер amnezia-awg на сервере не найден")
    return out.splitlines()[0].strip()


async def detect_awg_containers(
    conn: asyncssh.SSHClientConnection,
) -> dict[str, str | None]:
    """Разделяет awg-контейнеры ноды на «новый» (AmneziaWG, awg0.conf) и «legacy»
    (старый AmneziaWG, только wg0.conf). Возвращает {"new": имя|None, "legacy": имя|None}.
    Различаем по РАНТАЙМ-конфигу внутри контейнера, а не по имени — имена
    (amnezia-awg2) у Amnezia и панели совпадают.

    Контейнеры AmneziaWG 3.0 (amnezia-awg3) СЮДА НЕ ПОПАДАЮТ: у них тот же
    awg0.conf, и без фильтра они определялись бы как «новый» контейнер 2.0 —
    на ноде с обеими версиями операции 2.0 ушли бы на сервер 3.0. У 3.0 своя
    ветка управления (/awg3, deploy.awg3_containers)."""
    cmd = _DOCKER + (
        "for c in $($DOCKER ps --format '{{.Names}}' "
        "| grep -iE 'amnezia-awg|acontrol-awg' | grep -iv awg3); do "
        "if $DOCKER exec \"$c\" test -f /opt/amnezia/awg/awg0.conf 2>/dev/null; then echo \"$c new\"; "
        "elif $DOCKER exec \"$c\" test -f /opt/amnezia/awg/wg0.conf 2>/dev/null; then echo \"$c legacy\"; fi; "
        "done"
    )
    out = await _run(conn, cmd)
    result: dict[str, str | None] = {"new": None, "legacy": None}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] in result and result[parts[1]] is None:
            result[parts[1]] = parts[0]
    return result


async def read_state(
    conn: asyncssh.SSHClientConnection,
    endpoint_host: str,
    container: str | None = None,
) -> AwgState:
    if container is None:
        container = await detect_container(conn)
    iface_path = (
        await _run(conn, _docker_exec(container, f"ls {AWG_DIR}/*.conf 2>/dev/null | head -1"))
    ).strip()
    if not iface_path:
        raise AwgError("Конфиг awg0.conf не найден в контейнере")
    interface_name = iface_path.rsplit("/", 1)[-1].removesuffix(".conf")
    # имя интерфейса приходит от ноды и подставляется в команды — валидируем,
    # чтобы враждебная нода не могла внедрить shell-метасимволы
    interface_name = _safe_interface(interface_name)

    # printf с ведущим \n гарантирует перевод строки перед каждым маркером,
    # даже если предыдущий файл не заканчивается на \n (иначе разбор секций рвётся)
    bundle = await _run(
        conn,
        _docker_exec(
            container,
            f"printf '===CONF===\\n'; cat {AWG_DIR}/{interface_name}.conf; "
            f"printf '\\n===PUB===\\n'; cat {AWG_DIR}/wireguard_server_public_key.key; "
            f"printf '\\n===TABLE===\\n'; cat {AWG_DIR}/clientsTable; "
            f"printf '\\n===DUMP===\\n'; wg show {interface_name} dump",
        ),
        sensitive_output=True,
    )
    conf_text = _section(bundle, "CONF")
    server_pub = _section(bundle, "PUB").strip()
    table_text = _section(bundle, "TABLE")
    dump_text = _section(bundle, "DUMP")

    interface, peers = parse_conf(conf_text)
    stats = _parse_dump(dump_text)
    names = _names_from_table(table_text)
    params = {k: interface[k] for k in AWG_PARAM_KEYS if k in interface}
    listen_port = int(interface.get("ListenPort", "0") or 0)

    clients = []
    for peer in peers:
        pub = peer.get("PublicKey", "")
        allowed = peer.get("AllowedIPs", "")
        st = stats.get(pub, {})
        clients.append(
            AwgClient(
                name=names.get(pub, "—"),
                public_key=pub,
                address=allowed,
                latest_handshake=(st.get("latest_handshake") or None),
                rx_bytes=st.get("rx_bytes", 0),
                tx_bytes=st.get("tx_bytes", 0),
                endpoint=st.get("endpoint", ""),
            )
        )

    return AwgState(
        container=container,
        interface=interface_name,
        listen_port=listen_port,
        server_public_key=server_pub,
        endpoint=f"{endpoint_host}:{listen_port}",
        address=interface.get("Address", ""),
        params=params,
        clients=clients,
    )


def _section(bundle: str, name: str) -> str:
    marker = f"==={name}==="
    start = bundle.find(marker)
    if start == -1:
        return ""
    start += len(marker)
    rest = bundle[start:]
    next_marker = rest.find("\n===")
    return (rest[:next_marker] if next_marker != -1 else rest).strip("\n")


def _names_from_table(table_text: str) -> dict[str, str]:
    try:
        data = nodejson.loads(table_text)
    except (json.JSONDecodeError, ValueError):
        return {}
    names = {}
    for entry in data if isinstance(data, list) else ():
        if not isinstance(entry, dict):
            continue
        cid, user = entry.get("clientId"), entry.get("userData")
        name = user.get("clientName") if isinstance(user, dict) else None
        if isinstance(cid, str) and isinstance(name, str) and cid and name:
            names[cid] = name
    return names


def _safe_key(value: str, what: str) -> str:
    """Ключ WireGuard с ноды: base64 ровно на 32 байта. Ключ сервера и PSK
    читаются из файлов ноды и вставляются в конфиг клиента как есть - враждебная
    нода дописала бы туда переводы строк и секцию [Interface] с PostUp, то есть
    выполнение команд на устройстве клиента."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raw = b""
    if len(raw) != 32 or len(value) != 44:
        raise AwgError(f"Недопустимый {what} от ноды")
    return value


def build_client_config(
    *,
    client_private: str,
    address: str,
    server_public: str,
    preshared: str,
    endpoint: str,
    params: dict[str, str],
    dns: str,
    server_subnet: str | None = None,
) -> str:
    server_public = _safe_key(server_public, "публичный ключ сервера")
    preshared = _safe_key(preshared, "PSK")
    lines = [
        "[Interface]",
        f"Address = {address}/32",
        f"DNS = {dns}",
        f"PrivateKey = {client_private}",
    ]
    for key in AWG_PARAM_KEYS:
        v = params.get(key)
        if not v:  # пропускаем пустые (I2–I5 у 2.0 пустые)
            continue
        # H1–H4 у 2.0-сервера — диапазон «low-high»; клиент держит ТЕ ЖЕ
        # диапазоны verbatim. В 2.0 заголовки варьируются в пределах диапазона:
        # сервер шлёт ответ рукопожатия со случайным H из своего диапазона, и
        # клиент с одиночным значением отверг бы ответ (ждёт точного) — коннект
        # висел бы вечно. Так же строит клиента и само приложение Amnezia.
        lines.append(f"{key} = {v}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {server_public}",
        f"PresharedKey = {preshared}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
    ]
    hint = f"# ac-subnet = {ipaddress.ip_interface(server_subnet).network}\n" if server_subnet else ""
    return hint + "\n".join(lines) + "\n"


async def create_client(
    conn: asyncssh.SSHClientConnection,
    state: AwgState,
    name: str,
    dns: str,
    fixed_ip: str | None = None,
    reserved: set[str] | None = None,
) -> tuple[AwgClient, str]:
    """reserved - адреса, занятые не живыми пирами (клиенты на паузе): их нет
    в awg show, и без этого адрес клиента на паузе уходил новому, а при
    возобновлении wg set забирал его обратно."""
    if fixed_ip:
        ip = _safe_ip(fixed_ip)
    else:
        used = {c.address.split("/")[0] for c in state.clients if c.address}
        ip = allocate_ip(state.address, used | (reserved or set()))
    client_priv, client_pub = generate_keypair()
    # таблицу читаем ДО изменений на ноде: неразбираемая остановит выдачу раньше,
    # чем пир попадет в конфиг без строки в таблице
    table = await _read_table(conn, state.container)

    # Проверяем данные ноды до добавления пира: ошибка конфига не должна
    # оставлять на сервере клиента, который не получил свой приватный ключ.
    psk_command = _docker_exec(state.container, f"cat {AWG_DIR}/wireguard_psk.key")
    psk = (await _run(conn, psk_command, sensitive_output=True)).strip()
    config = build_client_config(
        client_private=client_priv,
        address=ip,
        server_public=state.server_public_key,
        preshared=psk,
        endpoint=state.endpoint,
        params=state.params,
        dns=dns,
        server_subnet=state.address,
    )

    # Скрываем PSK от аргументов команды и вывода SSH.
    inner = (
        f'PSK=$(cat {AWG_DIR}/wireguard_psk.key); '
        f"wg set {state.interface} peer {shlex.quote(client_pub)} "
        f"preshared-key {AWG_DIR}/wireguard_psk.key allowed-ips {ip}/32 && "
        f"printf '\\n[Peer]\\nPublicKey = %s\\nPresharedKey = %s\\nAllowedIPs = %s/32\\n' "
        f'{shlex.quote(client_pub)} "$PSK" {ip} >> {AWG_DIR}/{state.interface}.conf'
    )
    await _run(conn, _docker_exec(state.container, inner), sensitive_output=True)

    await _append_to_table(conn, state, client_pub, name, ip, table)

    client = AwgClient(name=name, public_key=client_pub, address=f"{ip}/32")
    return client, config


async def _read_table(conn, container) -> list:
    """Пустая или отсутствующая таблица - []. Непустая, но неразбираемая -
    AwgError: [] здесь значил бы, что следующая запись оставит в таблице одного
    клиента и имена остальных пропадут."""
    path = f"{AWG_DIR}/clientsTable"
    text = await _run(conn, _docker_exec(container, f"if [ -e {path} ]; then cat {path}; fi"))
    if not text.strip():
        return []
    try:
        data = nodejson.loads(text)
    except (json.JSONDecodeError, ValueError):
        data = None
    if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
        raise AwgError("clientsTable на ноде не разбирается - запись отменена, "
                       "чтобы не потерять имена клиентов")
    return data


async def _write_file(conn, container: str, path: str, payload: str) -> None:
    """Пишет файл в контейнер через временный и mv (как xray._write_file): при
    ошибке (полный диск) старый файл остается целым, а не 0 байт. Если файл
    смонтирован отдельно и mv на него нельзя, запись отменяется.
    umask 077: в awg0.conf приватный ключ и PSK."""
    tmp = f"{path}.acontrol-tmp"
    inner = (
        f"umask 077; cat > {tmp} && {{ mv -f {tmp} {path} 2>/dev/null; }} "
        f"|| {{ rm -f {tmp}; exit 1; }}"
    )
    result = await conn.run(
        _docker_exec(container, inner, interactive=True), input=payload, check=False
    )
    if result.exit_status != 0:
        err = (result.stderr or "").strip() or f"код {result.exit_status}"
        raise AwgError(f"не удалось записать {path}: {err}")


async def _write_table(conn, container, data: list) -> None:
    # завершающий \n обязателен: без него разбор секций при следующем чтении рвётся
    payload = json.dumps(data, indent=4, ensure_ascii=False) + "\n"
    await _write_file(conn, container, f"{AWG_DIR}/clientsTable", payload)


async def _read_client_file(conn, container: str, path: str, *, optional: bool) -> str | None:
    command = f"cat {path}"
    if optional:
        command = f"if [ -e {path} ]; then printf '1'; {command}; fi"
    content = await _run(conn, _docker_exec(container, command))
    if optional:
        return content[1:] if content else None
    return content


def _restore_live_profile(before: str, after: str) -> str | None:
    original_interface, original = parse_conf(before)
    interface, current = parse_conf(after)
    if not original_interface.get("PrivateKey") or original_interface != interface:
        raise AwgError("Работающий интерфейс изменился во время операции")
    current_peers = {p["PublicKey"]: p for p in current}
    restored_peers = {p["PublicKey"]: p for p in original}
    for key in restored_peers.keys() & current_peers.keys():
        # A peer may have roamed while the operation was running.
        peer = restored_peers[key]
        peer.pop("Endpoint", None)
        if "Endpoint" in current_peers[key]:
            peer["Endpoint"] = current_peers[key]["Endpoint"]
    if restored_peers == current_peers:
        return None
    sections = [("Interface", interface)]
    sections.extend(("Peer", peer) for peer in restored_peers.values())
    return "\n".join(
        f"[{section}]\n" + "".join(f"{key} = {value}\n" for key, value in params.items())
        for section, params in sections
    )


@asynccontextmanager
async def client_changes(conn: asyncssh.SSHClientConnection, state: AwgState):
    """Restore the AWG client files and live peers if the operation fails."""
    container, interface = state.container, _safe_interface(state.interface)
    files = ((f"{AWG_DIR}/{interface}.conf", False), (f"{AWG_DIR}/clientsTable", True))
    show = _docker_exec(container, f"wg showconf {interface}")
    try:
        snapshots = [
            await _read_client_file(conn, container, path, optional=optional)
            for path, optional in files
        ]
        runtime = await _run(conn, show)
        if not parse_conf(runtime)[0].get("PrivateKey"):
            raise AwgError("Не удалось прочитать живой конфиг")
    except Exception:
        # A failed remote read can contain partial output with private keys.
        raise AwgError("Не удалось сохранить исходное состояние клиентов AmneziaWG") from None
    try:
        yield
    except BaseException:
        try:
            async with asyncio.timeout(15):
                await _rollback_client_changes(conn, container, interface, files, snapshots, runtime, show)
        except Exception:
            raise AwgError("Не удалось подтвердить откат изменения клиента AmneziaWG") from None
        raise


async def _rollback_client_changes(conn, container, interface, files, snapshots, runtime, show):
    # A failure restoring one file must not prevent restoring the other and live peers.
    failed = False
    for (path, optional), previous in zip(files, snapshots, strict=True):
        try:
            current = await _read_client_file(conn, container, path, optional=optional)
            if current == previous:
                continue
            if previous is None:
                await _run(conn, _docker_exec(container, f"rm -f {path}"))
            else:
                await _write_file(conn, container, path, previous)
        except Exception:
            failed = True
    profile = _restore_live_profile(runtime, await _run(conn, show))
    if profile is not None:
        await _run(conn, _docker_exec(
            container, f"wg syncconf {interface} /dev/stdin", interactive=True
        ), stdin=profile)
        if _restore_live_profile(runtime, await _run(conn, show)) is not None:
            raise AwgError("Не удалось восстановить живой профиль AmneziaWG")
    if failed:
        raise AwgError("Не удалось восстановить файлы клиентов AmneziaWG")


async def _append_to_table(conn, state, pub, name, ip, data: list | None = None) -> None:
    if data is None:
        data = await _read_table(conn, state.container)
    date = (await _run(conn, 'date "+%a %b %e %H:%M:%S %Y"')).strip()
    data.append(
        {
            "clientId": pub,
            "userData": {
                "allowedIps": f"{ip}/32",
                "clientName": name,
                "creationDate": date,
            },
        }
    )
    await _write_table(conn, state.container, data)


async def pause_client(
    conn: asyncssh.SSHClientConnection, state: "AwgState", public_key: str
) -> dict:
    """Ставит клиента на паузу: снимает пира (как revoke), но возвращает его IP —
    чтобы resume вернул того же пира с тем же адресом (клиентский конфиг не
    меняется). PSK общий (в wireguard_psk.key), перечитывается при resume."""
    target = next(
        (c for c in state.clients if c.public_key == public_key), None
    )
    if target is None:
        raise AwgError("Клиент не найден")
    ip = target.address.split("/")[0] if target.address else ""
    await revoke_client(conn, state.container, state.interface, public_key)
    # с ноды клиент уходит вместе со счетчиками: на паузе список показывает эти
    return {"ip": ip, "rx": target.rx_bytes, "tx": target.tx_bytes,
            "handshake": target.latest_handshake}


async def resume_client(
    conn: asyncssh.SSHClientConnection, state: "AwgState",
    public_key: str, name: str, ip: str,
) -> None:
    """Возобновляет клиента: возвращает пира с прежним pubkey/IP/PSK.

    Повторно не добавляет (двойной resume или пир, оживший после отката снимка,
    дублировал [Peer] и строку clientsTable) и не отбирает адрес у живого клиента.
    """
    ip = _safe_ip(ip)
    if any(c.public_key == public_key for c in state.clients):
        return
    holder = next(
        (c for c in state.clients if c.address and c.address.split("/")[0] == ip),
        None,
    )
    if holder is not None:
        raise AwgError(
            f"адрес {ip} занят клиентом «{holder.name or holder.public_key[:8]}», "
            "возобновить нельзя: перевыпустите конфиг"
        )
    table = await _read_table(conn, state.container)
    inner = (
        f'PSK=$(cat {AWG_DIR}/wireguard_psk.key); '
        f"wg set {state.interface} peer {shlex.quote(public_key)} "
        f"preshared-key {AWG_DIR}/wireguard_psk.key allowed-ips {ip}/32 && "
        f"printf '\\n[Peer]\\nPublicKey = %s\\nPresharedKey = %s\\nAllowedIPs = %s/32\\n' "
        f'{shlex.quote(public_key)} "$PSK" {ip} >> {AWG_DIR}/{state.interface}.conf'
    )
    await _run(conn, _docker_exec(state.container, inner))
    await _append_to_table(conn, state, public_key, name, ip, table)


async def revoke_client(
    conn: asyncssh.SSHClientConnection, container: str, interface: str, public_key: str
) -> None:
    interface = _safe_interface(interface)
    # таблицу читаем до изменений: неразбираемая остановит отзыв целиком
    data = await _read_table(conn, container)
    # снимаем пира вживую
    await _run(
        conn,
        _docker_exec(container, f"wg set {interface} peer {shlex.quote(public_key)} remove"),
    )
    # убираем из конфига
    conf = await read_awg_conf(conn, container, interface)
    new_conf = remove_peer_from_conf(conf, public_key)
    await _write_file(conn, container, f"{AWG_DIR}/{interface}.conf", new_conf)
    # убираем из clientsTable
    data = [e for e in data if e.get("clientId") != public_key]
    await _write_table(conn, container, data)
