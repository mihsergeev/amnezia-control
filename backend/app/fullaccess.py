"""Экспорт «полного доступа» — full-access vpn:// для десктоп-клиента AmneziaVPN.

Клиент распознаёт админский конфиг по hostName+userName+password (SSH-доступ) и
до-сканирует контейнеры сам. Панель генерит ВЫДЕЛЕННЫЙ SSH-ключ (тег
acontrol-desktop), кладёт его публичную часть в authorized_keys ssh_user
(заменяя прошлый desktop-ключ), приватную вкладывает в конфиг как password.
Если ключ утечёт — отзывается только он, ключ панели не затрагивается.
"""

import base64
import json
import shlex
import struct
import zlib

import asyncssh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DESKTOP_KEY_TAG = "acontrol-desktop"
_DOCKER = 'DOCKER=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '


class FullAccessError(Exception):
    pass


def generate_keypair() -> tuple[str, str]:
    """RSA-2048 (максимальная совместимость с SSH-клиентом Amnezia).

    Возвращает (приватный PEM 'BEGIN RSA PRIVATE KEY', публичный 'ssh-rsa ... tag').
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    pub = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    return priv, f"{pub} {DESKTOP_KEY_TAG}"


def install_command(pubkey: str) -> str:
    # Новый файл собираем целиком во временном и подменяем через mv только при
    # успехе каждого шага: на полном диске authorized_keys иначе становился 0 байт
    # и админ терял вход. Заменяется только строка с комментарием ровно метки
    # desktop-ключа (как в REVOKE_COMMAND), под тем же flock, что и смена ключа
    # панели: grep -v по подстроке снимал и чужие ключи с этим словом.
    return (
        'D="$HOME/.ssh"; f="$D/authorized_keys"; '
        'mkdir -p "$D" && chmod 700 "$D" && touch "$f" || exit 1; '
        'if command -v flock >/dev/null 2>&1; then L="$D/.acontrol-key.lock"; [ ! -L "$L" ] || exit 1; '
        'exec 9>"$L"; flock -w 5 9 || { echo "Другая операция меняет SSH-ключ" >&2; exit 1; }; fi; '
        't=$(mktemp "$D/.acontrol-desktop.XXXXXX") || exit 1; '
        f'if awk \'$NF != "{DESKTOP_KEY_TAG}"\' "$f" > "$t" && '
        f"printf '%s\\n' {shlex.quote(pubkey)} >> \"$t\" && "
        'chmod 600 "$t" && mv -f "$t" "$f"; then echo KEY_OK; else rm -f "$t"; exit 1; fi'
    )


async def install_desktop_key(
    conn: asyncssh.SSHClientConnection, pubkey: str
) -> None:
    """Кладёт desktop-ключ в authorized_keys ssh_user, заменяя прошлый."""
    result = await conn.run(install_command(pubkey), check=False)
    if "KEY_OK" not in (result.stdout or ""):
        err = (result.stderr or "").strip() or "не удалось установить ключ"
        raise FullAccessError(err)


# Только строки, у которых комментарий ровно метка desktop-ключа: чужой ключ,
# где это слово лишь упомянуто, остается. Под тем же flock, что и смена ключа
# панели (ssh_access.write_key), чтобы не перезаписать ее подготовку.
REVOKE_COMMAND = (
    'D="$HOME/.ssh"; f="$D/authorized_keys"; '
    '[ -f "$f" ] || { echo REVOKED=0; exit 0; }; '
    '[ ! -L "$D" ] && [ ! -L "$f" ] || { echo "authorized_keys: символическая ссылка не поддерживается" >&2; exit 1; }; '
    'if command -v flock >/dev/null 2>&1; then L="$D/.acontrol-key.lock"; [ ! -L "$L" ] || exit 1; '
    'exec 9>"$L"; flock -w 5 9 || { echo "Другая операция меняет SSH-ключ" >&2; exit 1; }; fi; '
    f'n=$(awk \'$NF == "{DESKTOP_KEY_TAG}"\' "$f" | wc -l); '
    '[ "$n" -gt 0 ] || { echo REVOKED=0; exit 0; }; '
    't=$(mktemp "$D/.acontrol-desktop.XXXXXX") || exit 1; '
    f'if awk \'$NF != "{DESKTOP_KEY_TAG}"\' "$f" > "$t" && chmod 600 "$t" && mv -f "$t" "$f"; '
    'then echo "REVOKED=$n"; else rm -f "$t"; exit 1; fi'
)


async def revoke_desktop_key(conn: asyncssh.SSHClientConnection) -> int:
    """Убирает desktop-ключ полного доступа из authorized_keys ssh_user.

    Возвращает число снятых строк (0 - ключа не было)."""
    result = await conn.run(REVOKE_COMMAND, check=False)
    for line in (result.stdout or "").splitlines():
        if line.startswith("REVOKED=") and result.exit_status == 0:
            return int(line.removeprefix("REVOKED=").strip() or 0)
    raise FullAccessError((result.stderr or "").strip()[:300] or "не удалось отозвать ключ полного доступа")


async def detect_containers(conn: asyncssh.SSHClientConnection) -> list[str]:
    cmd = _DOCKER + "$DOCKER ps --format '{{.Names}}' | grep -i amnezia"
    result = await conn.run(cmd, check=False)
    return [
        line.strip()
        for line in (result.stdout or "").splitlines()
        if line.strip()
    ]


def _canonical(name: str) -> str | None:
    # ВАЖНО: amnezia-awg2 (новый AmneziaWG 2.0) проверяем ДО amnezia-awg —
    # иначе startswith("amnezia-awg") схлопнул бы новый контейнер в legacy, и
    # приложение AmneziaVPN пометило бы протокол «AmneziaWG Legacy» и полезло
    # искать несуществующий контейнер amnezia-awg (ErrorCode 202).
    # AmneziaWG 3.0 в полный доступ НЕ отдаём. Приложение 5.0.0.5 знает только
    # amnezia-awg, amnezia-awg2 и amnezia-openvpn-cloak, а незнакомое имя
    # превращает в DockerContainer::None (containerUtils.cpp) — управлять таким
    # контейнером оно не умеет. Раньше awg3 попадал под условие ниже и уезжал в
    # ссылку как «amnezia-awg», из-за чего приложение показывало третью версию
    # как «AmneziaWG Legacy» на сервере, где legacy вообще нет.
    if name.startswith("amnezia-awg3"):
        return None
    if name.startswith("amnezia-awg2"):
        return "amnezia-awg2"
    if name.startswith("amnezia-awg"):
        return "amnezia-awg"
    if name.startswith("amnezia-openvpn"):
        return "amnezia-openvpn-cloak"
    if name.startswith("amnezia-xray"):
        return "amnezia-xray"
    if name.startswith("amnezia-wireguard"):
        return "amnezia-wireguard"
    return None


def build_full_access_link(
    *,
    host: str,
    ssh_user: str,
    ssh_port: int,
    private_key: str,
    description: str,
    dns1: str,
    dns2: str,
    container_names: list[str],
    awg2_config: dict | None = None,
) -> str:
    types: list[str] = []
    for name in container_names:
        canon = _canonical(name)
        if canon and canon not in types:
            types.append(canon)
    if not types:
        types = ["amnezia-awg"]
    containers: list[dict] = []
    for t in types:
        entry: dict = {"container": t}
        # Для нового AmneziaWG 2.0 вкладываем полный конфиг протокола: без него
        # приложение не видит protocol_version="2" и лечит сервер как legacy.
        if t == "amnezia-awg2" and awg2_config:
            entry["awg"] = awg2_config
        containers.append(entry)
    top = {
        "containers": containers,
        "defaultContainer": types[0],
        "description": description,
        "dns1": dns1,
        "dns2": dns2,
        "hostName": host,
        "userName": ssh_user,
        "password": private_key,
        "port": ssh_port,
    }
    payload = json.dumps(top, ensure_ascii=False, sort_keys=True).encode()
    compressed = struct.pack(">I", len(payload)) + zlib.compress(payload)
    return "vpn://" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")
