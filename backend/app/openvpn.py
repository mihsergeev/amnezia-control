"""Чтение OpenVPN(+Cloak) с ноды: список клиентов из clientsTable.

Модель Amnezia: контейнер amnezia-openvpn-cloak, easy-rsa PKI в
/opt/amnezia/openvpn/pki, клиенты — сертификаты (clientId = CN), имена в
/opt/amnezia/openvpn/clientsTable. Выдача/отзыв (PKI + Cloak) — отдельно.
"""

import base64
import ipaddress
import json
import re
import secrets
import shlex
import string
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import asyncssh
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import container_swap, docker_install, firewall, image_build, nodejson

OVPN_DIR = "/opt/amnezia/openvpn"
CCD_DIR = f"{OVPN_DIR}/ccd"  # client-config-dir: файл ccd/<CN> с `disable` = пауза
# openvpn reads client-config-dir and reloads the CRL after it drops to nobody,
# while /opt/amnezia on the host is 0700 (and crl.pem 0600): start.sh serves
# openvpn readable copies of both from here
OVPN_RUN = "/run/acontrol-ovpn"
CCD_RUN = f"{OVPN_RUN}/ccd"
CRL_RUN = f"{OVPN_RUN}/crl.pem"
CLOAK_DIR = "/opt/amnezia/cloak"
SS_DIR = "/opt/amnezia/shadowsocks"
PKI = f"{OVPN_DIR}/pki"
# easy-rsa по умолчанию дает CRL 180 дней, а сертификатам 825: оба срока
# заканчивались молча, и клиенты переставали подключаться
PKI_DAYS = "EASYRSA_CRL_DAYS=3650 EASYRSA_CERT_EXPIRE=3650"
EASYRSA = "/usr/share/easy-rsa"
CONTAINER_NAME = "amnezia-openvpn-cloak"
# Client profile of the panel (DNS, routes, extra directives) lives next to the
# OpenVPN config, so updates, reinstalls and config snapshots keep it.
CLIENT_PROFILE = f"{OVPN_DIR}/acontrol-client.json"
_DOCKER = 'DOCKER=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '

# Шаблон .ovpn (формат «Для приложения AmneziaVPN»): DNS шаблонизирован,
# remote — на локальный Cloak-клиент (127.0.0.1:1194), сертификаты встроены.
OVPN_TEMPLATE = """client
dev tun
proto tcp
resolv-retry infinite
nobind
persist-key
persist-tun

cipher AES-256-GCM
auth SHA512
verb 3
tls-client
tls-version-min 1.2
key-direction 1
remote-cert-tls server
redirect-gateway def1 bypass-dhcp

dhcp-option DNS $PRIMARY_DNS
dhcp-option DNS $SECONDARY_DNS
block-outside-dns

route {host} 255.255.255.255 net_gateway
remote 127.0.0.1 1194



<ca>
{ca}

</ca>
<cert>
{cert}

</cert>
<key>
{key}

</key>
<tls-auth>
{ta}

</tls-auth>
"""


def render_ovpn(
    *, host: str, ca: str, cert: str, key: str, ta: str, cipher: str = "",
    auth: str = "SHA512", routes=None, dns=None, windows_dns: bool = True,
    remote_port: int = 1194, extra=(),
) -> str:
    """Client .ovpn. The defaults give exactly OVPN_TEMPLATE.

    routes=None is the full tunnel, otherwise a list of IPv4Network to route.
    dns=None keeps the $PRIMARY_DNS placeholders the AmneziaVPN app fills in;
    a list writes the addresses (a profile for a stock OpenVPN client)."""
    lines = ["client", "dev tun", "proto tcp", "resolv-retry infinite", "nobind",
             "persist-key", "persist-tun", "", f"cipher {cipher or 'AES-256-GCM'}"]
    if cipher:
        lines.append(f"data-ciphers {cipher}")
    lines += [f"auth {auth}", "verb 3", "tls-client", "tls-version-min 1.2",
              "key-direction 1", "remote-cert-tls server"]
    if routes is None:
        lines.append("redirect-gateway def1 bypass-dhcp")
    else:
        lines += [f"route {net.network_address} {net.netmask}" for net in routes]
    lines.append("")
    if dns is None:
        lines += ["dhcp-option DNS $PRIMARY_DNS", "dhcp-option DNS $SECONDARY_DNS"]
    else:
        lines += [f"dhcp-option DNS {address}" for address in dns]
    if windows_dns:
        lines.append("block-outside-dns")
    lines += ["", f"route {host} 255.255.255.255 net_gateway", f"remote 127.0.0.1 {int(remote_port)}"]
    lines += list(extra)
    lines += ["", "", ""]
    blocks = "".join(
        f"<{tag}>\n{value.strip()}\n\n</{tag}>\n"
        for tag, value in (("ca", ca), ("cert", cert), ("key", key), ("tls-auth", ta))
    )
    return "\n".join(lines) + "\n" + blocks


def _new_client_id() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(32))


class OpenVpnError(Exception):
    pass


def published_port(value: object) -> int:
    """Порт Cloak, прочитанный с ноды: строго целое 1..65535. Он попадает в JSON
    клиента и в README для роутера, поэтому мусор с ноды - понятная ошибка."""
    text = str(value).strip()
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 65535):
        raise OpenVpnError(f"Нода вернула неверный порт Cloak: {text[:20]!r}")
    return int(text)


class OpenVpnNotDeployed(OpenVpnError):
    """Контейнера OpenVPN на ноде нет (API отвечает 409, как AWG 3.1)."""


@dataclass
class OvpnClient:
    client_id: str
    name: str
    creation_date: str


async def _run(conn: asyncssh.SSHClientConnection, cmd: str) -> str:
    result = await conn.run(cmd, check=False)
    if result.exit_status != 0:
        err = (result.stderr or "").strip() or (result.stdout or "").strip()
        raise OpenVpnError(err or f"код {result.exit_status}")
    return result.stdout or ""


def _docker_exec(container: str, inner: str) -> str:
    return _DOCKER + f"$DOCKER exec {shlex.quote(container)} sh -c {shlex.quote(inner)}"


async def detect_container(conn: asyncssh.SSHClientConnection) -> str:
    # || true: без контейнера grep отдает 1, и наружу уходило голое "код 1"
    cmd = _DOCKER + "$DOCKER ps --format '{{.Names}}' | grep -m1 amnezia-openvpn || true"
    out = (await _run(conn, cmd)).strip()
    if not out:
        raise OpenVpnNotDeployed(
            "OpenVPN на сервере не развернут - сначала разверните его."
        )
    return out.splitlines()[0].strip()


def parse_clients(text: str) -> list[OvpnClient]:
    try:
        data = nodejson.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    clients = []
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        ud = entry.get("userData")
        ud = ud if isinstance(ud, dict) else {}
        clients.append(
            OvpnClient(
                client_id=entry.get("clientId", ""),
                name=ud.get("clientName", "—") or "—",
                creation_date=ud.get("creationDate", ""),
            )
        )
    return clients


async def read_clients(conn: asyncssh.SSHClientConnection) -> list[OvpnClient]:
    container = await detect_container(conn)
    text = await _run(conn, _docker_exec(container, f"cat {OVPN_DIR}/clientsTable"))
    return parse_clients(text)


def parse_status_log(text: str) -> dict[str, dict]:
    """openvpn-status.log (v1 CSV) → {common_name: {rx, tx, since, sessions}}.

    The server allows several devices with one profile (duplicate-cn), and each
    has its own line and counters: the totals are summed, the sessions stay apart
    so the collector can tell a device that left from a counter reset.

    common_name в статус-логе совпадает с clientId из clientsTable, так что по нему
    доклеиваем к клиентам онлайн и трафик."""
    out: dict[str, dict] = {}
    in_list = False
    for line in text.splitlines():
        if line.startswith("Common Name"):
            in_list = True
            continue
        if line.startswith(("ROUTING TABLE", "GLOBAL STATS", "END")):
            in_list = False
        if in_list and "," in line:
            parts = line.split(",")
            if len(parts) >= 4:
                try:
                    rx, tx = int(parts[2]), int(parts[3])
                except ValueError:
                    continue
                since = parts[4].strip() if len(parts) >= 5 else ""
                entry = out.setdefault(parts[0], {"rx": 0, "tx": 0, "since": since, "sessions": {}})
                entry["rx"] += rx
                entry["tx"] += tx
                entry["since"] = since
                entry["sessions"][f"{parts[1]} {since}"] = (rx, tx)
    return out


# предел на статус-лог: его читает сборщик каждый цикл, и разросшийся файл
# (зависший openvpn, мусор) не должен целиком тянуться в память панели
STATUS_LOG_LIMIT = 4 * 1024 * 1024


async def read_status_text(conn: asyncssh.SSHClientConnection, container: str) -> str:
    return await _run(
        conn,
        _docker_exec(
            container, f"cat /openvpn-status.log 2>/dev/null | head -c {STATUS_LOG_LIMIT}"
        ),
    )


async def read_status_map(
    conn: asyncssh.SSHClientConnection, container: str
) -> dict[str, dict]:
    return parse_status_log(await read_status_text(conn, container))


def _docker_exec_i(container: str, inner: str) -> str:
    return _DOCKER + f"$DOCKER exec -i {shlex.quote(container)} sh -c {shlex.quote(inner)}"


async def _write_file(conn, container: str, path: str, payload: str) -> None:
    """Пишет файл в контейнер через временный и mv: при ошибке (например, диск
    полон) старый файл остается целым, а ошибка доходит до вызывающего. Если
    файл смонтирован и mv на него нельзя, переписываем содержимым временного."""
    tmp = f"{path}.acontrol-tmp"
    inner = (
        f"cat > {tmp} && {{ mv -f {tmp} {path} 2>/dev/null || "
        f"{{ cat {tmp} > {path} && rm -f {tmp}; }}; }}"
    )
    result = await conn.run(_docker_exec_i(container, inner), input=payload, check=False)
    if result.exit_status != 0:
        err = (result.stderr or "").strip() or f"код {result.exit_status}"
        raise OpenVpnError(f"не удалось записать {path}: {err}")


async def _read_table(conn, container) -> list:
    """Empty or missing table is []. A non-empty one that does not parse is an
    error: [] here would make the next write keep one client and drop the
    names of all others."""
    path = f"{OVPN_DIR}/clientsTable"
    text = await _run(conn, _docker_exec(container, f"if [ -e {path} ]; then cat {path}; fi"))
    if not text.strip():
        return []
    try:
        data = nodejson.loads(text)
    except (json.JSONDecodeError, ValueError):
        data = None
    if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
        raise OpenVpnError("clientsTable на ноде не разбирается - запись отменена, "
                           "чтобы не потерять имена клиентов")
    return data


async def _write_table(conn, container, data: list) -> None:
    payload = json.dumps(data, indent=4, ensure_ascii=False) + "\n"
    await _write_file(conn, container, f"{OVPN_DIR}/clientsTable", payload)


def _section(bundle: str, name: str) -> str:
    marker = f"==={name}==="
    start = bundle.find(marker)
    if start == -1:
        return ""
    rest = bundle[start + len(marker):]
    nxt = rest.find("\n===")
    return (rest[:nxt] if nxt != -1 else rest).strip("\n")


# CA, tls-auth key and the signed certificate come from node files and are
# inlined into the client profile. Text around them would become profile
# directives (script-security, up, route) on the user's device, so only the
# parsed material goes in, never the node's text as is.
_TA_KEY = re.compile(
    r"-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-f]{32}\n){16}-----END OpenVPN Static key V1-----"
)


def node_ca(text: str) -> str:
    try:
        certs = x509.load_pem_x509_certificates(text.encode())
    except ValueError:
        certs = []
    if not certs:
        raise OpenVpnError("Недопустимый CA OpenVPN от ноды")
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs).strip()


def node_ta(text: str) -> str:
    match = _TA_KEY.search(text.replace("\r\n", "\n"))
    if match is None:
        raise OpenVpnError("Недопустимый ключ tls-auth OpenVPN от ноды")
    return match.group(0)


def node_certificate(text: str, csr_pem: str) -> str:
    """The certificate easy-rsa signed for this CSR, re-encoded."""
    try:
        cert = x509.load_pem_x509_certificate(text.encode())
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except ValueError:
        raise OpenVpnError("Недопустимый сертификат клиента OpenVPN от ноды") from None
    raw = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    cn = NameOID.COMMON_NAME
    if (cert.public_key().public_bytes(*raw) != csr.public_key().public_bytes(*raw)
            or cert.subject.get_attributes_for_oid(cn) != csr.subject.get_attributes_for_oid(cn)):
        raise OpenVpnError("Нода вернула чужой сертификат клиента OpenVPN")
    return cert.public_bytes(serialization.Encoding.PEM).decode().strip()


def _gen_key_csr(cid: str) -> tuple[str, str]:
    """Генерит на панели клиентскую пару RSA-2048 + CSR (CN=clientId).

    Как в Amnezia: приватный ключ создаётся на стороне клиента (у нас — панели)
    и на ноду не попадает; на ноду уходит только CSR для подписи.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cid)]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode().strip()
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    return key_pem, csr_pem


async def _sign_csr(
    conn: asyncssh.SSHClientConnection, container: str, cid: str, csr_pem: str
) -> str:
    """Импортирует CSR на ноду и подписывает его CA (easy-rsa), возвращает cert."""
    csr_b64 = base64.b64encode(csr_pem.encode()).decode()
    pki_env = f"EASYRSA_PKI={PKI} EASYRSA_BATCH=1 {PKI_DAYS}"
    inner = (
        f"echo {csr_b64} | base64 -d > /tmp/{cid}.req && "
        f"cd {EASYRSA} && "
        f"{pki_env} ./easyrsa import-req /tmp/{cid}.req {cid} >/dev/null 2>&1 && "
        f"{pki_env} ./easyrsa sign-req client {cid} >/dev/null 2>&1; "
        f"rm -f /tmp/{cid}.req; "
        f"test -f {PKI}/issued/{cid}.crt && echo SIGNED_OK && cat {PKI}/issued/{cid}.crt"
    )
    out = await _run(conn, _docker_exec_i(container, inner))
    if "SIGNED_OK" not in out:
        raise OpenVpnError("не удалось подписать сертификат easy-rsa")
    return node_certificate(out.split("SIGNED_OK\n", 1)[1], csr_pem)


async def read_server_bits(
    conn: asyncssh.SSHClientConnection, container: str
) -> dict:
    """Читает статичные per-server данные (CA/TA/Cloak/Shadowsocks/порт)."""
    port_out = await _run(
        conn, _DOCKER + f"$DOCKER port {shlex.quote(container)} 443/tcp 2>/dev/null | head -1"
    )
    cloak_port = str(published_port(port_out.strip().rsplit(":", 1)[-1].strip() or "8080"))
    inner = (
        f"echo ===CA===; cat {OVPN_DIR}/ca.crt; "
        f"echo ===TA===; cat {OVPN_DIR}/ta.key; "
        f"echo ===CKPUB===; cat {CLOAK_DIR}/cloak_public.key; "
        f"echo ===CKUID===; cat {CLOAK_DIR}/cloak_bypass_uid.key; "
        f"echo ===CKCFG===; cat {CLOAK_DIR}/ck-config.json; "
        f"echo ===SSCFG===; cat {SS_DIR}/ss-config.json 2>/dev/null; "
        f"echo ===CONF===; cat {OVPN_DIR}/server.conf 2>/dev/null; "
        f"echo ===PROFILE===; cat {CLIENT_PROFILE} 2>/dev/null; echo ===END==="
    )
    bundle = await _run(conn, _docker_exec(container, inner))
    try:
        ck = json.loads(_section(bundle, "CKCFG"))
    except (json.JSONDecodeError, ValueError):
        ck = {}
    try:
        ss = json.loads(_section(bundle, "SSCFG"))
    except (json.JSONDecodeError, ValueError):
        ss = {}
    return {
        "ca": node_ca(_section(bundle, "CA")),
        "ta": node_ta(_section(bundle, "TA")),
        "cloak_pub": _section(bundle, "CKPUB").strip(),
        "cloak_uid": _section(bundle, "CKUID").strip(),
        "redir": ck.get("RedirAddr", "tile.openstreetmap.org"),
        "cloak_port": cloak_port,
        "ss_method": ss.get("method", "chacha20-ietf-poly1305"),
        "ss_password": ss.get("password", ""),
        "ss_server_port": str(ss.get("server_port", "6789")),
        "cloak_config": ck,
        "server_conf": _section(bundle, "CONF"),
        "profile": _section(bundle, "PROFILE"),
    }


async def issue_client(
    conn: asyncssh.SSHClientConnection,
    container: str,
    name: str,
    host: str,
    description: str,
    dns1: str,
    dns2: str,
) -> tuple[OvpnClient, str]:
    """Выдаёт клиента и возвращает (клиент, vpn://).

    Пара ключей генерится на панели, CSR подписывается CA на ноде, приватный
    ключ вшивается только в возвращаемый конфиг (на ноде его нет).
    """
    cid = _new_client_id()
    key_pem, csr_pem = _gen_key_csr(cid)
    cert = await _sign_csr(conn, container, cid, csr_pem)
    bits = await read_server_bits(conn, container)
    from app import openvpn_settings  # noqa: PLC0415 - the module builds on this one

    link = openvpn_settings.render_link(
        {"client_id": cid, "ca": bits["ca"], "cert": cert, "key": key_pem, "ta": bits["ta"]},
        host=host, description=description, bits=bits, dns_default=(dns1, dns2),
    )
    date = (await _run(conn, 'date "+%a %b %e %H:%M:%S %Y"')).strip()
    data = await _read_table(conn, container)
    data.append(
        {"clientId": cid, "userData": {"clientName": name, "creationDate": date}}
    )
    await _write_table(conn, container, data)
    return OvpnClient(client_id=cid, name=name, creation_date=date), link


async def revoke_client(
    conn: asyncssh.SSHClientConnection, container: str, client_id: str
) -> bool:
    """Отзывает клиента: easy-rsa revoke + gen-crl + CRL + чистка файлов + table.
    True - контейнер перезапускался (клиент был онлайн)."""
    if not client_id or "/" in client_id or ".." in client_id:
        raise OpenVpnError("некорректный clientId")
    cid = shlex.quote(client_id)
    pki_env = f"EASYRSA_PKI={PKI} EASYRSA_BATCH=1 {PKI_DAYS}"
    inner = (
        f"cd {EASYRSA} && "
        f"STATUS=$(ACONTROL_CN={cid} awk -F '\\t' "
        f"'$NF == \"/CN=\" ENVIRON[\"ACONTROL_CN\"] {{status=$1}} END {{print status}}' {PKI}/index.txt) && "
        f'{{ [ "$STATUS" = R ] || {pki_env} ./easyrsa revoke {cid} >/dev/null 2>&1; }} && '
        f"{pki_env} ./easyrsa gen-crl >/dev/null 2>&1 && "
        f"cp {PKI}/crl.pem {OVPN_DIR}/crl.pem.new && "
        f"mv -f {OVPN_DIR}/crl.pem.new {OVPN_DIR}/crl.pem && "
        f"{{ [ ! -d {OVPN_RUN} ] || {{ cp {OVPN_DIR}/crl.pem {CRL_RUN}.new && "
        f"chmod 644 {CRL_RUN}.new && mv -f {CRL_RUN}.new {CRL_RUN}; }}; }} && "
        f"rm -f {PKI}/issued/{cid}.crt {PKI}/reqs/{cid}.req "
        f"{OVPN_DIR}/clients/{cid}.req && echo REVOKED_OK"
    )
    out = await _run(conn, _docker_exec(container, inner))
    if "REVOKED_OK" not in out:
        raise OpenVpnError("не удалось отозвать сертификат / обновить CRL")

    data = await _read_table(conn, container)
    data = [e for e in data if e.get("clientId") != client_id]
    await _write_table(conn, container, data)

    # CRL проверяется только на новом TLS-рукопожатии, и подключенный клиент
    # работал бы после отзыва еще до часа. Management-интерфейса в контейнере
    # нет, поэтому рвем сессию рестартом, и только если клиент сейчас онлайн:
    # остальные переподключатся сами, а отозванного уже не пустит CRL.
    try:
        online = client_id in await read_status_map(conn, container)
    except Exception:  # noqa: BLE001 - статус не прочитался, рестарт не обязателен
        online = False
    # An openvpn started without the readable CRL copy cannot reload the CRL
    # (it runs as nobody): only a restart makes it refuse the revoked client.
    if online or "CRL_LIVE" not in await _run(conn, _docker_exec(container, _CRL_CHECK)):
        await _restart_ovpn(conn, container)
    return online


# с каким запасом перевыпускаем CRL; openvpn, который не перечитывает CRL сам,
# придется перезапустить, поэтому его трогаем только перед самым сроком
CRL_RENEW_DAYS = 60
CRL_RESTART_DAYS = 14


async def server_cert_expiry(conn, container: str, directory: str = OVPN_DIR) -> datetime:
    """When the server certificate or its CA expires, whichever is first. Servers
    set up by the Amnezia application have 825 days, then nobody can connect."""
    script = (
        f"cd {directory} && for k in cert ca; do "
        "f=$(sed -n \"s/^[[:space:]]*$k[[:space:]][[:space:]]*//p\" server.conf | head -n1 | tr -d '\"\\r'); "
        '[ -n "$f" ] && openssl x509 -in "$f" -noout -enddate; done'
    )
    out = await _run(conn, _docker_exec(container, script))
    found = re.findall(r"^notAfter=(\w{3} +\d{1,2} [\d:]{8} \d{4}) GMT", out, re.M)
    if not found:
        raise OpenVpnError("не удалось прочитать срок сертификата сервера")
    return min(datetime.strptime(" ".join(d.split()), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
               for d in found)


async def renew_crl(conn, container: str, directory: str = OVPN_DIR, *, native: bool = False) -> bool:
    """Перевыпускает CRL, если срок подходит. easy-rsa дает ему 180 дней, а с
    просроченным CRL openvpn отклоняет всех клиентов: сервер, где полгода никого
    не отзывали, переставал работать. True - перевыпущен."""
    crl, pki = f"{directory}/crl.pem", f"{directory}/pki"
    # новый CRL уже на диске, а перезапуск сорвался: openvpn держит старый
    pending = f"{crl}.restart"
    out = await _run(conn, _docker_exec(
        container, f"openssl crl -in {crl} -noout -nextupdate"
        + ("" if native else f"; [ ! -f {pending} ] || echo CRL_PENDING; {_CRL_CHECK}")))
    match = re.search(r"nextUpdate=(.+)", out)
    if not match:
        raise OpenVpnError("не удалось прочитать срок CRL")
    expires = datetime.strptime(" ".join(match.group(1).split()), "%b %d %H:%M:%S %Y GMT")
    left = expires.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
    live = native or "CRL_LIVE" in out
    if left > timedelta(days=CRL_RENEW_DAYS if live else CRL_RESTART_DAYS):
        if live or "CRL_PENDING" not in out:
            return False
        await _restart_ovpn(conn, container)
        await _run(conn, _docker_exec(container, f"rm -f {pending}"))
        return True
    done = await _run(conn, _docker_exec(
        container,
        f"cd {EASYRSA} && EASYRSA_PKI={pki} EASYRSA_BATCH=1 {PKI_DAYS} ./easyrsa gen-crl >/dev/null 2>&1 && "
        f"cp {pki}/crl.pem {crl}.new && chmod 644 {crl}.new && {'true' if live else 'touch ' + pending} && mv -f {crl}.new {crl} && "
        f"{{ [ ! -d {OVPN_RUN} ] || {{ cp {crl} {CRL_RUN}.new && chmod 644 {CRL_RUN}.new && "
        f"mv -f {CRL_RUN}.new {CRL_RUN}; }}; }} && echo CRL_RENEWED",
    ))
    if "CRL_RENEWED" not in done:
        raise OpenVpnError("не удалось перевыпустить CRL")
    if not live:
        await _restart_ovpn(conn, container)
        await _run(conn, _docker_exec(container, f"rm -f {pending}"))
    return True


async def _restart_ovpn(conn, container) -> None:
    await _run(conn, _DOCKER + f"$DOCKER restart {shlex.quote(container)} >/dev/null")
    out = await _run(
        conn,
        _DOCKER + f"$DOCKER ps --format '{{{{.Names}}}}' | grep -Fx {shlex.quote(container)} || true",
    )
    if container not in out:
        raise OpenVpnError("контейнер openvpn не поднялся после рестарта")


class OpenVpnNeedsUpdate(OpenVpnError):
    """The running container cannot apply a pause: it needs a rebuild."""


# Prints CRL_LIVE when the running openvpn reloads the CRL from the readable copy.
_CRL_CHECK = f"""PID=$(pidof openvpn | cut -d' ' -f1)
if [ -n "$PID" ] && tr '\\0' '\\n' < /proc/$PID/cmdline | grep -qx {CRL_RUN}; then echo CRL_LIVE; fi; true"""


# Prints CCD_OK when the running openvpn can read pause files: it was started
# with the readable copy, does not drop privileges, or nobody can reach CCD_DIR.
_CCD_CHECK = f"""PID=$(pidof openvpn | cut -d' ' -f1)
if [ -n "$PID" ] && tr '\\0' '\\n' < /proc/$PID/cmdline | grep -qx {CCD_RUN}; then echo CCD_OK
elif ! grep -q '^user ' {OVPN_DIR}/server.conf; then echo CCD_OK
elif su -s /bin/sh nobody -c 'test -x {CCD_DIR}' 2>/dev/null; then echo CCD_OK
else echo CCD_BLOCKED; fi"""


async def _ensure_ccd(conn, container) -> None:
    """Включает client-config-dir в server.conf (если ещё нет) и создаёт каталог
    ccd. Нужен для паузы: файл ccd/<CN> с `disable` блокирует клиента."""
    conf = await _run(
        conn, _docker_exec(container, f"cat {OVPN_DIR}/server.conf 2>/dev/null")
    )
    await _run(conn, _docker_exec(container, f"mkdir -p {CCD_DIR}"))
    if "client-config-dir" in conf:
        return
    new_conf = conf.rstrip("\n") + f"\nclient-config-dir {CCD_DIR}\n"
    await _write_file(conn, container, f"{OVPN_DIR}/server.conf", new_conf)


async def pause_client(conn, container, client_id: str) -> None:
    """Пауза: ccd/<clientId> с `disable` — клиент не подключится. Сертификат цел,
    resume просто удаляет файл. Рестарт применяет ccd и отключает подключённого."""
    if not client_id or "/" in client_id or ".." in client_id:
        raise OpenVpnError("некорректный clientId")
    cid = shlex.quote(client_id)
    await _ensure_ccd(conn, container)
    if "CCD_OK" not in await _run(conn, _docker_exec(container, _CCD_CHECK)):
        raise OpenVpnNeedsUpdate(
            "Пауза не сработает: OpenVPN в этом контейнере не может прочитать файлы паузы. "
            "Нажмите «Переустановить» на вкладке OpenVPN + Cloak (клиенты и ключи сохранятся) "
            "и повторите паузу"
        )
    await _run(
        conn,
        _docker_exec(container, f"printf 'disable\\n' > {CCD_DIR}/{cid}"),
    )
    await _restart_ovpn(conn, container)


async def resume_client(conn, container, client_id: str) -> None:
    """Возобновление: убирает ccd/<clientId> (disable) → клиент снова подключается."""
    if not client_id or "/" in client_id or ".." in client_id:
        raise OpenVpnError("некорректный clientId")
    cid = shlex.quote(client_id)
    await _run(conn, _docker_exec(container, f"rm -f {CCD_DIR}/{cid}"))
    await _restart_ovpn(conn, container)


# --- Разворачивание OpenVPN/Cloak на чистой ноде (build-on-target) ------------

# Свой Alpine-образ: openvpn + easy-rsa + shadowsocks-rust(ssserver) + ck-server
# (Cloak). ifconfig — из net-tools, killall — из psmisc.
_OVPN_DOCKERFILE = f"""FROM alpine:3.25
LABEL maintainer="AmneziaVPN"
RUN {image_build.apk_add("openvpn easy-rsa iptables ip6tables net-tools psmisc "
                         "dumb-init shadowsocks-rust openssl bash curl ca-certificates jq")}
RUN curl -fsSL --retry 3 --connect-timeout 15 --max-time 180 -o /usr/local/bin/ck-server \\
  https://github.com/cbeuw/Cloak/releases/download/v2.12.0/ck-server-linux-amd64-v2.12.0 \\
  && echo 'f2bea92c99195ac26cd5749e80d07339d5582c103f73934b414150c6070dae4e  /usr/local/bin/ck-server' | sha256sum -c - \\
  && chmod +x /usr/local/bin/ck-server
ENTRYPOINT ["dumb-init","/opt/amnezia/start.sh"]
"""

# Скрипт генерации PKI + Cloak-ключей + shadowsocks; запускается ВНУТРИ образа
# (одноразовый контейнер с монтированием /opt/amnezia). RedirAddr берётся из
# $AMNEZIA_SITE. Идемпотентность обеспечивает вызывающий (проверка ca.crt).
_OVPN_GEN = """#!/bin/sh
set -e
O=/opt/amnezia/openvpn
K=/opt/amnezia/cloak
S=/opt/amnezia/shadowsocks
mkdir -p "$O" "$K" "$S"

export EASYRSA_PKI="$O/pki" EASYRSA_BATCH=1 EASYRSA_CRL_DAYS=3650 EASYRSA_CERT_EXPIRE=3650
cd /usr/share/easy-rsa
./easyrsa init-pki
EASYRSA_REQ_CN=AmneziaVPN ./easyrsa build-ca nopass
./easyrsa build-server-full AmneziaReq nopass
./easyrsa gen-dh
./easyrsa gen-crl
cp "$EASYRSA_PKI/ca.crt" "$O/ca.crt"
cp "$EASYRSA_PKI/issued/AmneziaReq.crt" "$O/AmneziaReq.crt"
cp "$EASYRSA_PKI/private/AmneziaReq.key" "$O/AmneziaReq.key"
cp "$EASYRSA_PKI/dh.pem" "$O/dh.pem"
cp "$EASYRSA_PKI/crl.pem" "$O/crl.pem"
openvpn --genkey --secret "$O/ta.key"
printf '[]\\n' > "$O/clientsTable"

cat > "$O/server.conf" <<'EOF'
port 1194
proto tcp
dev tun
ca /opt/amnezia/openvpn/ca.crt
cert /opt/amnezia/openvpn/AmneziaReq.crt
key /opt/amnezia/openvpn/AmneziaReq.key
dh /opt/amnezia/openvpn/dh.pem
server 10.8.0.0 255.255.255.0
ifconfig-pool-persist ipp.txt
duplicate-cn
keepalive 10 120
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth SHA512
user nobody
group nobody
persist-key
persist-tun
crl-verify /opt/amnezia/openvpn/crl.pem
client-config-dir /opt/amnezia/openvpn/ccd
status openvpn-status.log
verb 1
tls-server
tls-version-min 1.2
tls-auth /opt/amnezia/openvpn/ta.key 0
EOF
mkdir -p "$O/ccd"

KP=$(ck-server -k)
PUB=$(printf '%s' "$KP" | cut -d, -f1 | tr -d ' \\r\\n')
PRIV=$(printf '%s' "$KP" | cut -d, -f2 | tr -d ' \\r\\n')
AUID=$(ck-server -u | tr -d ' \\r\\n')
BUID=$(ck-server -u | tr -d ' \\r\\n')
printf '%s\\n' "$PUB"  > "$K/cloak_public.key"
printf '%s\\n' "$PRIV" > "$K/cloak_private.key"
printf '%s\\n' "$AUID" > "$K/cloak_admin_uid.key"
printf '%s\\n' "$BUID" > "$K/cloak_bypass_uid.key"
SITE="${AMNEZIA_SITE:-tile.openstreetmap.org}"
cat > "$K/ck-config.json" <<EOF
{
    "ProxyBook": { "openvpn": ["tcp", "localhost:1194"], "shadowsocks": ["tcp", "localhost:6789"] },
    "BypassUID": ["$BUID"],
    "BindAddr": [":443"],
    "RedirAddr": "$SITE",
    "PrivateKey": "$PRIV",
    "AdminUID": "$AUID",
    "DatabasePath": "userinfo.db",
    "StreamTimeout": 300
}
EOF

SSPW=$(openssl rand -base64 32 | tr -d '\\r\\n')
printf '%s\\n' "$SSPW" > "$S/shadowsocks.key"
cat > "$S/ss-config.json" <<EOF
{
    "local_port": 8585,
    "method": "chacha20-ietf-poly1305",
    "password": "$SSPW",
    "server": "0.0.0.0",
    "server_port": 6789,
    "timeout": 60
}
EOF
echo GEN_OK
"""


# Ciphers the server accepts. AES-256-GCM stays first: old clients without
# cipher negotiation keep it, and the client profile may pick any of them.
SERVER_CIPHERS = ("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")

# Server settings run INSIDE the image (jq is there), with /opt/amnezia mounted,
# before the container is recreated. Empty OVPN_PORT/OVPN_NET keep the current
# values. ProxyBook always follows the OpenVPN port, so Cloak and OpenVPN cannot
# drift apart. Other keys of the files are kept as they are.
_OVPN_SETTINGS = """#!/bin/sh
set -e
O=/opt/amnezia/openvpn
K=/opt/amnezia/cloak
S=/opt/amnezia/shadowsocks
C="$O/server.conf"
[ -s "$C" ] || { echo "SETTINGS_ERROR no server.conf"; exit 1; }
T=$(mktemp)
# never truncate the live file: a full disk left an empty server.conf
put() { cp -p "$C" "$C.new"; cat "$T" > "$C.new"; mv -f "$C.new" "$C"; }
if [ -n "$OVPN_PORT" ]; then
  if grep -q '^port ' "$C"; then sed "s/^port .*/port $OVPN_PORT/" "$C" > "$T"
  else { echo "port $OVPN_PORT"; cat "$C"; } > "$T"; fi
  put
fi
P=$(awk '$1 == "port" {print $2; exit}' "$C"); P=${P:-1194}
SSP=""
[ -f "$S/ss-config.json" ] && SSP=$(jq -r '.server_port // empty' "$S/ss-config.json")
if [ "$P" = 443 ] || [ "$P" = "$SSP" ]; then echo "SETTINGS_ERROR port $P is taken in the container"; exit 1; fi
if [ -n "$OVPN_NET" ]; then
  grep -q '^server ' "$C" || { echo "SETTINGS_ERROR no server line"; exit 1; }
  sed "s/^server .*/server $OVPN_NET/" "$C" > "$T"
  put
fi
if [ -n "$CIPHERS" ]; then
  if grep -q '^data-ciphers ' "$C"; then sed "s/^data-ciphers .*/data-ciphers $CIPHERS/" "$C" > "$T"
  else { cat "$C"; echo "data-ciphers $CIPHERS"; } > "$T"; fi
  put
fi
rm -f "$T"
if [ -f "$K/ck-config.json" ]; then
  jq --arg p "localhost:$P" '.ProxyBook.openvpn = ["tcp", $p]' "$K/ck-config.json" > "$K/ck-config.json.new"
  mv -f "$K/ck-config.json.new" "$K/ck-config.json"
fi
echo "SETTINGS_OK port=$P $(awk '$1 == "server" {print $2"/"$3; exit}' "$C")"
"""

# start.sh reads the subnet from server.conf on every start, so a new subnet
# needs no new script. Rules live in own chains that are flushed first: a
# repeated start replaces them instead of adding duplicates, and the jumps are
# appended once (the torrent block keeps its place before them).
_OVPN_START = """#!/bin/bash
echo "Container startup"
SRVIP=@SRVIP@
[ -n "$SRVIP" ] && ifconfig eth0:0 "$SRVIP" netmask 255.255.255.255 up
if [ ! -c /dev/net/tun ]; then mkdir -p /dev/net; mknod /dev/net/tun c 10 200; fi
CONF=/opt/amnezia/openvpn/server.conf
NET=$(awk '$1 == "server" {print $2"/"$3; exit}' "$CONF" 2>/dev/null)
NET=${NET:-10.8.0.0/255.255.255.0}
chain() {
  iptables -t "$1" -N "$2" 2>/dev/null || iptables -t "$1" -F "$2"
  iptables -t "$1" -C "$3" -j "$2" 2>/dev/null || iptables -t "$1" -A "$3" -j "$2"
}
chain filter ACONTROL_OVPN_IN INPUT
chain filter ACONTROL_OVPN_OUT OUTPUT
chain filter ACONTROL_OVPN_FWD FORWARD
chain nat ACONTROL_OVPN_NAT POSTROUTING
iptables -A ACONTROL_OVPN_IN -i tun0 -j ACCEPT
iptables -A ACONTROL_OVPN_OUT -o tun0 -j ACCEPT
iptables -A ACONTROL_OVPN_FWD -i tun0 -j ACCEPT
iptables -A ACONTROL_OVPN_FWD -m state --state ESTABLISHED,RELATED -j ACCEPT
# The Docker uplink name changes with several networks, so match "not tun0".
iptables -t nat -A ACONTROL_OVPN_NAT -s "$NET" ! -o tun0 -j MASQUERADE
killall -KILL openvpn 2>/dev/null
killall -KILL ck-server 2>/dev/null
killall -KILL ssserver 2>/dev/null
# without the ccd directory openvpn with client-config-dir does not start
mkdir -p /opt/amnezia/openvpn/ccd
# openvpn reads ccd files (pause) and reloads the CRL (revoke) as nobody, and
# /opt/amnezia is 0700 on the host: give it readable copies
RUN=/run/acontrol-ovpn
rm -rf "$RUN" && mkdir -p "$RUN/ccd"
for f in /opt/amnezia/openvpn/ccd/*; do [ -f "$f" ] && cp "$f" "$RUN/ccd/"; done
CRL=""
if [ -f /opt/amnezia/openvpn/crl.pem ]; then cp /opt/amnezia/openvpn/crl.pem "$RUN/crl.pem" && CRL="--crl-verify $RUN/crl.pem"; fi
chmod 755 "$RUN" "$RUN/ccd"; chmod 644 "$RUN"/ccd/* "$RUN/crl.pem" 2>/dev/null
# status every 10 s: revoke kicks a client only when the status shows it online
if [ -f /opt/amnezia/openvpn/ca.crt ]; then (openvpn --config "$CONF" --client-config-dir "$RUN/ccd" $CRL --status /openvpn-status.log 10 --daemon); fi
if [ -f /opt/amnezia/shadowsocks/ss-config.json ]; then (ssserver -c /opt/amnezia/shadowsocks/ss-config.json &); fi
if [ -f /opt/amnezia/cloak/ck-config.json ]; then (ck-server -c /opt/amnezia/cloak/ck-config.json &); fi
tail -f /dev/null
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def build_deploy_script(
    port: int, site: str, server_ip: str = "", *, update: bool = False,
    subnet: str | None = None, ovpn_port: int | None = None, new_port: int | None = None,
) -> str:
    """Скрипт build-on-target для OpenVPN/Cloak: собирает образ, генерит PKI +
    Cloak + shadowsocks, поднимает контейнер. Запускается от ssh_user через sudo,
    файлы в /opt пишутся через `base64 -d | sudo tee`. Маркеры DEPLOY_DONE /
    DEPLOY_ERROR (их читает deploy.read_status).

    server_ip — публичный IP ноды для `ifconfig eth0:0` внутри контейнера; если
    пусто или это хостнейм, определяется на ноде (`ip route get`).

    subnet/ovpn_port: new OpenVPN subnet (CIDR) and port inside the container;
    None keeps the current ones. new_port: new published Cloak port for an
    update (by default an update keeps the port of the live container).
    """
    port = int(port)
    ovpn_net = ""
    if subnet:
        net = ipaddress.IPv4Network(subnet, strict=True)
        ovpn_net = f"{net.network_address} {net.netmask}"
    ovpn_port_value = str(int(ovpn_port)) if ovpn_port else ""
    if not site or any(ch in site for ch in " \t\n'\"$`\\;&|<>()"):
        site = "tile.openstreetmap.org"
    if any(ch in server_ip for ch in " \t\n'\"$`\\;&|<>()"):
        server_ip = ""
    df_b64 = _b64(_OVPN_DOCKERFILE)
    gen_b64 = _b64(_OVPN_GEN)
    settings_b64 = _b64(_OVPN_SETTINGS)
    start_b64 = _b64(_OVPN_START)
    lines = [
        "set +e",
        'fail(){ echo "DEPLOY_ERROR: $1"; exit 1; }',
        'log(){ echo "[$(date +%H:%M:%S)] $*"; }',
        container_swap.SHELL,
        f"PORT={port}",
        f"SITE={site}",
        f"SRVIP={server_ip}",
        # если IP не задан или это хостнейм — определяем основной IP ноды
        "case \"$SRVIP\" in \"\"|*[!0-9.]*) "
        "SRVIP=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \\([0-9.]*\\).*/\\1/p' | head -1) ;; esac",
        "IMG=amnezia-openvpn-cloak",
        f"OVPN_PORT={ovpn_port_value}",
        f"OVPN_NET='{ovpn_net}'",
        f"CIPHERS={':'.join(SERVER_CIPHERS)}",
        f"C={CONTAINER_NAME}",
        "BUILD=/opt/amnezia-build/ovpn",
        "D=/opt/amnezia",
        "",
        'log "[1/6] docker"',
        docker_install.command() + ' || fail "docker install"',
        'ac_swap_begin "$C" "$IMG"',
        'NAMES=$(sudo docker ps -a --format "{{.Names}}") || fail "docker inventory"',
        'SRC=""',
        'if printf "%s\\n" "$NAMES" | grep -Fxq "$C"; then',
        '  [ "$(sudo docker inspect --format "{{.State.Running}}" "$C")" = true ] '
        '|| fail "existing Cloak container is stopped"',
        '  SRC="$C"',
        'fi',
        *(['[ -n "$SRC" ] || fail "Cloak container not found"'] if update else []),
        "",
        'log "[2/6] Dockerfile + gen.sh"',
        'sudo mkdir -p "$BUILD" "$D" || fail mkdir',
        f'echo {df_b64} | base64 -d | sudo tee "$BUILD/Dockerfile" >/dev/null || fail dockerfile',
        f'echo {gen_b64} | base64 -d | sudo tee "$BUILD/gen.sh" >/dev/null || fail genwrite',
        f'echo {settings_b64} | base64 -d | sudo tee "$BUILD/settings.sh" >/dev/null || fail settingswrite',
        "",
        'log "[3/6] docker build"',
        # `| tail` маскирует код build → проверяем PIPESTATUS, иначе битая сборка
        # прошла бы к rm+run (снос рабочего контейнера ради несобравшегося образа)
        f'{image_build.DOCKER_BUILD} -t "$IMG" "$BUILD" 2>&1 | tail -3',
        f'case ${{PIPESTATUS[0]}} in 0) ;; 124|137) fail "{image_build.TIMED_OUT}" ;; *) fail build ;; esac',
        "",
        'log "[4/6] конфиг (PKI + Cloak + shadowsocks)"',
        # КРИТИЧНО: вытащить PKI/конфиг из ЖИВОГО контейнера на хост ДО guard.
        # У родного Amnezia OpenVPN/Cloak конфиг лежит ВНУТРИ контейнера (не на хост-
        # маунте) — иначе guard ниже сгенерил бы новый CA и существующие
        # клиентские сертификаты стали бы невалидны.
        # Каталог на хосте бывает и чужим: от прежней установки или от копии, после
        # которой клиентов выдавали и отзывали. Поэтому контейнер без маунта
        # читаем всегда, а каталоги хоста меняем целиком, прежние отодвигаем.
        'put_config() {',
        '  sudo test -s "$1/openvpn/ca.crt" || return 1',
        '  for part in openvpn cloak shadowsocks; do',
        '    sudo test -d "$1/$part" || continue',
        '    if sudo test -e "$D/$part"; then sudo mv -- "$D/$part" "$D/.$part-previous-$$" || return 1; fi',
        '    sudo mv -- "$1/$part" "$D/$part" || return 1',
        '  done',
        '  case "$STAGE" in "$D"/.import.*|"$D"/.initial.*) sudo rm -rf -- "$STAGE" ;; esac',
        '}',
        'if [ -n "$SRC" ]; then',
        '  MNT=$(sudo docker container inspect -f '
        '\'{{range .Mounts}}{{if eq .Destination "/opt/amnezia"}}{{.Source}}{{end}}{{end}}\' "$SRC") '
        '|| fail "inspect Cloak"',
        '  if [ "$MNT" != "$D" ]; then',
        '    STAGE=$(sudo mktemp -d "$D/.import.XXXXXX") || fail mktemp',
        '    (set -o pipefail; sudo docker exec "$SRC" tar -czf - -C / opt/amnezia/openvpn '
        'opt/amnezia/cloak opt/amnezia/shadowsocks 2>/dev/null '
        '| sudo tar -xzf - -C "$STAGE" 2>/dev/null) || fail "copy existing Cloak configuration"',
        '    put_config "$STAGE/opt/amnezia" || fail "save existing Cloak configuration"',
        '    log "конфиг перечитан из контейнера $SRC"',
        '  fi',
        '  sudo test -s "$D/openvpn/ca.crt" || fail "existing Cloak CA not found"',
        # порт клиента может отличаться от переданного — берём опубликованный порт
        # живого контейнера, иначе у клиентов (endpoint зашит) отвалится коннект
        '  DPORT=$(sudo docker inspect "$SRC" --format '
        '"{{range \\$p,\\$c := .NetworkSettings.Ports}}{{range \\$c}}{{.HostPort}} {{end}}{{end}}" '
        '2>/dev/null | grep -o "[0-9]*" | head -1 || true); [ -n "$DPORT" ] && PORT=$DPORT;',
        *([f"  PORT={int(new_port)}"] if new_port else []),
        '  log "порт контейнера: $PORT"',
        'fi',
        # ключи сервера пишутся последними: без них это обрывок прерванной установки
        'if ! sudo test -f "$D/openvpn/ca.crt" || { [ -z "$SRC" ] '
        '&& ! sudo test -s "$D/openvpn/server.conf"; }; then',
        '  log "генерация нового конфига (новый сервер)"',
        '  STAGE=$(sudo mktemp -d "$D/.initial.XXXXXX") || fail mktemp',
        '  sudo docker run --rm -e AMNEZIA_SITE="$SITE" -v "$STAGE":/opt/amnezia '
        '-v "$BUILD/gen.sh":/gen.sh --entrypoint sh "$IMG" /gen.sh 2>&1 '
        '| sudo tee "$BUILD/gen.out" | tail -4',
        '  sudo grep -q "^GEN_OK" "$BUILD/gen.out" || fail gen',
        '  put_config "$STAGE" || fail gen',
        "else",
        '  log "конфиг уже есть — сохранён, клиенты не тронуты"',
        "fi",
        "",
        'log "[5/6] настройки, start.sh"',
        'for file in openvpn/server.conf cloak/ck-config.json start.sh; do '
        'ac_keep "$D/$file" || fail "keep the current configuration"; done',
        # same validation as on the panel: only digits and dots reach the script
        'case "$SRVIP" in *[!0-9.]*) SRVIP="" ;; esac',
        'sudo docker run --rm -e OVPN_PORT="$OVPN_PORT" -e OVPN_NET="$OVPN_NET" -e CIPHERS="$CIPHERS" '
        '-v "$D":/opt/amnezia -v "$BUILD/settings.sh":/settings.sh --entrypoint sh "$IMG" /settings.sh '
        '2>&1 | sudo tee "$BUILD/settings.out" | tail -2',
        'sudo grep -q "^SETTINGS_OK" "$BUILD/settings.out" || fail "OpenVPN settings"',
        f'echo {start_b64} | base64 -d | sed "s/@SRVIP@/$SRVIP/" | sudo tee "$D/start.sh" >/dev/null || fail startwrite',
        'sudo chmod +x "$D/start.sh"',
        "",
        'log "[6/6] контейнер"',
        'RUN_DIR=$(mktemp -d) || fail "mktemp"',
        'trap \'rc=$?; rm -f -- "$RUN_DIR/container.id"; rmdir -- "$RUN_DIR"; (exit $rc); ac_swap_exit\' EXIT',
        # адрес публикации прежнего контейнера остается (Cloak за прокси слушает 127.0.0.1)
        f'ac_publish "$SRC" 443 tcp "$PORT"{" move" if new_port else ""}',
        'OTHER=$(ac_port_taken tcp "$C")',
        '[ -z "$OTHER" ] || fail "port $PORT/tcp busy: $OTHER"',
        'if [ -n "$SRC" ]; then ac_set_aside "$SRC" || fail "stop existing Cloak"; AC_NEW=1; fi',
        'sudo docker run -d --name "$C" --cidfile "$RUN_DIR/container.id" '
        '--restart always --privileged --cap-add=NET_ADMIN \\',
        '  "${AC_PUB[@]}" -v "$D":/opt/amnezia "$IMG" >/dev/null '
        # не запустился - убираем созданный контейнер, чтобы не висел в "created"
        '|| { if [ -s "$RUN_DIR/container.id" ]; then '
        'sudo docker rm -f "$(cat "$RUN_DIR/container.id")" >/dev/null 2>&1; fi; fail run; }',
        'ac_dns || fail "amnezia-dns-net"',
        "sleep 6",
        "sudo docker ps --format '{{.Names}}' | grep -Fx \"$C\" >/dev/null || "
        '{ sudo docker logs "$C" 2>&1 | tail -20; fail notrunning; }',
        # контейнер держит tail -f: живой контейнер еще не значит живой VPN
        "sudo docker exec \"$C\" sh -c 'pidof openvpn >/dev/null && pidof ck-server >/dev/null' || "
        '{ sudo docker logs "$C" 2>&1 | tail -20; fail "openvpn or cloak is not running"; }',
        # после проверки: неудачная смена порта не оставляет новый порт открытым
        "ac_open tcp",
        "ac_done",
        # прежний порт больше никто не слушает
        *([firewall.close_replaced_port("$DPORT", "$PORT", "tcp")] if new_port else []),
        'log "openvpn-cloak запущен, Cloak на хост-порту $PORT"',
        "echo DEPLOY_DONE",
    ]
    return "\n".join(lines) + "\n"


def assemble_ovpn_link(
    *, host, description, dns1, dns2, client_id, ca, cert, key, ta,
    cloak_pub, cloak_uid, redir, cloak_port, ss_method, ss_password, ss_server_port,
    ovpn_config: str | None = None,
) -> str:
    """Чистая сборка vpn:// из готовых материалов (тестируется без SSH)."""
    cloak_port = str(published_port(cloak_port))
    if ovpn_config is None:
        ovpn_config = OVPN_TEMPLATE.format(
            host=host, ca=ca.strip(), cert=cert.strip(), key=key.strip(), ta=ta.strip()
        )

    def dump(obj: dict) -> str:
        return json.dumps(obj, indent=4, ensure_ascii=False, sort_keys=True) + "\n"

    container_obj = {
        "cloak": {
            "last_config": dump({
                "BrowserSig": "chrome",
                "EncryptionMethod": "aes-gcm",
                "NumConn": 1,
                "ProxyMethod": "openvpn",
                "PublicKey": cloak_pub,
                "RemoteHost": host,
                "RemotePort": cloak_port,
                "ServerName": redir,
                "StreamTimeout": 300,
                "Transport": "direct",
                "UID": cloak_uid,
            }),
            "port": cloak_port,
            "subnet_address": "10.8.1.0",
            "transport_proto": "tcp",
        },
        "container": "amnezia-openvpn-cloak",
        "openvpn": {"last_config": dump({"clientId": client_id, "config": ovpn_config})},
        "shadowsocks": {"last_config": dump({
            "local_port": "8585",
            "method": ss_method,
            "password": ss_password,
            "server": host,
            "server_port": ss_server_port,
            "timeout": 60,
        })},
    }
    top = {
        "containers": [container_obj],
        "defaultContainer": "amnezia-openvpn-cloak",
        "description": description,
        "dns1": dns1,
        "dns2": dns2,
        "hostName": host,
    }
    payload = json.dumps(top, ensure_ascii=False, sort_keys=True).encode()
    compressed = struct.pack(">I", len(payload)) + zlib.compress(payload)
    return "vpn://" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")
