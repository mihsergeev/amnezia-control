"""Разворачивание и обновление AmneziaWG на ноде (build-on-target).

Стратегия: собираем образ прямо на сервере из официального базового образа
Amnezia `amneziavpn/amneziawg-go:latest` (Docker Hub) + наш start.sh. По SSH
уходит только маленький скрипт; тяжёлый базовый образ сервер тянет сам.

Версии сравниваются по digest базового образа: локальный (на ноде) против
текущего `:latest` на Docker Hub.
"""

import base64
import hashlib
import ipaddress
import random
import re
import secrets
import shlex

import asyncssh
import httpx

from app import awg, container_swap, docker_install, image_build, registry_pull

BASE_REPO = "amneziavpn/amneziawg-go"
# Известный рабочий digest базового образа. НОВЫЕ развёртывания (deploy/adopt)
# пинятся на него — чтобы внезапно сломанный `:latest` на Docker Hub не поломал
# установку на свежих нодах. Обновление образа — ЯВНОЕ действие (mode="update",
# кнопка «Обновить» в UI), оно намеренно тянет `:latest`. Порядок обновления пина:
# дождаться нового latest → проверить его canary/тестом → вписать сюда новый digest.
PINNED_BASE_DIGEST = (
    "sha256:acef5ae84808a9568448e9d8c7a96f640a5ccc590b0f8dfbc2df9f9dc0e848c9"
)  # latest на 2026-06-17
BASE_IMAGE_LATEST = f"{BASE_REPO}:latest"
BASE_IMAGE_PINNED = f"{BASE_REPO}@{PINNED_BASE_DIGEST}"
# файл-маркер на ноде: точный digest базового образа, на котором собран текущий
# контейнер (пишется деплоем). Детект версий читает его — не зависит от того,
# каким рефом (пин/тег) тянули, и переживает уход `:latest` вперёд.
BASE_DIGEST_MARKER = "/opt/acontrol/base-digest"
IMAGE = "acontrol-awg"
CONTAINER = "amnezia-awg2"
SUBNET = "10.8.1.0/24"

# --- AmneziaWG 3.0 ----------------------------------------------------------
# Третья версия протокола — ОТДЕЛЬНЫЙ протокол рядом с 2.0 и legacy: свой
# контейнер, порт, подсеть и каталог конфига, поэтому обе версии спокойно живут
# на одной ноде и клиенты одной не задеваются операциями над другой.
# ВАЖНО про образ: официальный amneziavpn/amneziawg-go даже с тегом 3.0.2
# (latest на 28.07.2026) содержит СТАРЫЕ бинари — amneziawg-tools v1.0.20210914 и
# go-движок без UAPI-ключей третьей версии. Проверено на ноде: `awg setconf`
# отвечает «Line unrecognized: HeaderProtectionKey». Поэтому 3.0 собираем ИЗ
# ИСХОДНИКОВ по закреплённым тегам — это единственный способ получить рабочий
# AmneziaWG 3.0 сегодня и заодно независимость от сроков обновления их образа.
# v3.1.20260828: при DisableCookies = on сервер под нагрузкой молча терял
# рукопожатия (проверял MAC2 и не мог ответить cookie), а случайный padding
# мог раздуть пакет больше UDP-окна. v3.1.20261116: I1-I5 и S4 безопасно меняются
# на ходу, jmin > jmax и отрицательная длина тегов отвергаются, а не переполняются.
# v3.1.20261221: добавлен только необязательный relay_key/relay_path, панель его не задает
AWG3_GO_TAG = "v3.1.20261221"  # amneziawg-go (движок)
AWG3_TOOLS_TAG = "v3.1.20260812"  # amneziawg-tools (awg / awg-quick)
# Коммиты этих тегов: тег в git можно переставить, поэтому после clone сверяем
# HEAD (код собирается и запускается в privileged-контейнере)
AWG3_GO_COMMIT = "1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11"
AWG3_TOOLS_COMMIT = "ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
# Версия протокола в vpn://-ссылке. У приложения это СТРОКА «3.1»
# (protocolConstants.h: awgV3[] = "3.1"), а не «3»: наши прежние ссылки с "3"
# приложение не распознавало и рисовало сервер без номера версии. Более того,
# любой awg-контейнер с protocol_version != "3.1" оно метит устаревшим
# (serversUiController.cpp) и показывает баннер «обновите протокол».
AWG3_PROTOCOL_VERSION = "3.1"
AWG3_VERSION_MARKER = "/opt/acontrol/awg3-version"
IMAGE_V3 = "acontrol-awg3"
MANAGED_LOCAL_IMAGE_V3 = f"{IMAGE_V3}:managed-local"
CONTAINER_V3 = "amnezia-awg3"
SUBNET_V3 = "10.8.3.0/24"  # НЕ пересекается с 2.0 (10.8.1.0/24) на той же ноде
# конфиг 3.0 живёт в отдельном каталоге хоста, а внутрь контейнера монтируется на
# штатный путь — иначе два контейнера делили бы один awg0.conf и затирали друг друга
HOST_DIR_V3 = "/opt/amnezia/awg3"
# образы, которые собирает САМА панель (для отличия своих контейнеров от чужих)
# образ amnezia-awg2, обновленного панелью с 2.0 до 3.1 на месте. Без него в списке
# своих панель считала такой контейнер чужим: "Переустановить" отвечала 409, а
# "взять под управление" поставила бы на конфиг 3.1 движок 2.x
IMAGE_INPLACE_31 = "acontrol-awg31"
_PANEL_AWG_IMAGES = {IMAGE, IMAGE_V3, IMAGE_INPLACE_31}
# Каталог рабочих файлов деплоя — в $HOME текущего ssh-пользователя (всегда наш,
# без коллизий владельца в общем /tmp) и СВОЙ у каждого протокола (tag), чтобы
# лог одного деплоя не подменял другой на сервере с несколькими протоколами.
WORK_ROOT = "$HOME/.acontrol"
HUB_TAGS_URL = "https://hub.docker.com/v2/repositories/amneziavpn/amneziawg-go/tags?page_size=50"


def _client_nat(subnet: str) -> str:
    """Выходной Docker-интерфейс меняется при подключении второй сети.

    Маскируем только выход из VPN-подсети, сохраняя адреса при обмене между
    клиентами на awg0. Заодно снимаем старое правило с привязкой к eth0.
    """
    return (
        "VPN_SUBNET=$(ip -4 route show dev awg0 proto kernel scope link | head -1); VPN_SUBNET=${VPN_SUBNET%% *}; "
        f"[ -n \"$VPN_SUBNET\" ] || VPN_SUBNET={subnet}; "
        f"while iptables -t nat -D POSTROUTING -s {subnet} -o eth0 "
        "-j MASQUERADE 2>/dev/null; do :; done; "
        "iptables -t nat -C POSTROUTING -s \"$VPN_SUBNET\" ! -o awg0 "
        "-j MASQUERADE 2>/dev/null "
        "|| iptables -t nat -A POSTROUTING -s \"$VPN_SUBNET\" ! -o awg0 -j MASQUERADE"
    )


def _start_sh(subnet: str = SUBNET) -> str:
    """Точка входа контейнера. Параметр - подсеть клиентов: у 3.0 она своя, у 2.0
    прежняя."""
    return f"""#!/bin/sh
# Amnezia Control: точка входа контейнера AmneziaWG
awg-quick down /opt/amnezia/awg/awg0.conf >/dev/null 2>&1
# Пакеты с внутренними адресами клиентов не должны выходить из контейнера: на входе
# каскада их ответы ушли бы через внешний интерфейс ноды. Поэтому NAT ставим до
# туннеля (после - еще раз, вдруг подсеть в конфиге другая), пока туннеля нет, ответы
# клиентам отбрасывает blackhole, а хвосты прошлых соединений (INVALID) NAT не берет
{_client_nat(subnet)}
ip route replace blackhole {subnet} metric 4096
iptables -C FORWARD -i awg0 -m conntrack --ctstate INVALID -j DROP 2>/dev/null \\
  || iptables -I FORWARD 1 -i awg0 -m conntrack --ctstate INVALID -j DROP
awg-quick up /opt/amnezia/awg/awg0.conf 2>/dev/null || true
{_client_nat(subnet)}
iptables -C FORWARD -i awg0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i awg0 -j ACCEPT
iptables -C FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \\
  || iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
# PID 1 контейнера: ждет и собирает осиротевшие процессы (от docker exec
# панели оставались зомби, `tail -f /dev/null` их не собирал) и сразу выходит
# по docker stop
trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
"""


START_SH = _start_sh()

def _dockerfile(base_ref: str) -> str:
    """Dockerfile надстройки над базовым образом. base_ref — пин (repo@sha256:…)
    для обычного деплоя или repo:latest для явного обновления."""
    return (
        f"FROM {base_ref}\n"
        "RUN apk add --no-cache bash iptables iproute2 2>/dev/null \\\n"
        "  || (apt-get update && apt-get install -y --no-install-recommends bash iptables iproute2) \\\n"
        "  || true\n"
        "COPY start.sh /opt/amnezia/start.sh\n"
        "RUN chmod +x /opt/amnezia/start.sh\n"
        'ENTRYPOINT ["/opt/amnezia/start.sh"]\n'
    )

# Официальные multi-arch образы Docker. Индексы в Hub, ECR Public и зеркале Google совпадают.
# public.ecr.aws — IPv4 endpoint. mirror.gcr.io — кэш Docker Hub.
_V3_GO_DIGEST = "sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa"  # golang:1.27-alpine
_V3_ALPINE_DIGEST = "sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"  # alpine:3.25
_V3_GO_IMAGE = f"docker.io/library/golang@{_V3_GO_DIGEST}"
_V3_GO_IMAGE_IPV4 = f"public.ecr.aws/docker/library/golang@{_V3_GO_DIGEST}"
_V3_GO_IMAGE_MIRROR = f"mirror.gcr.io/library/golang@{_V3_GO_DIGEST}"
_V3_TOOLS_IMAGE = f"docker.io/library/alpine@{_V3_ALPINE_DIGEST}"
_V3_TOOLS_IMAGE_IPV4 = f"public.ecr.aws/docker/library/alpine@{_V3_ALPINE_DIGEST}"
_V3_TOOLS_IMAGE_MIRROR = f"mirror.gcr.io/library/alpine@{_V3_ALPINE_DIGEST}"
_V3_GO_PKGS = "git make"
_V3_TOOLS_PKGS = "git make build-base linux-headers bash"
_V3_GO_MAKE = (
    f"git clone --depth 1 --branch {AWG3_GO_TAG} "
    "https://github.com/amnezia-vpn/amneziawg-go /src && "
    f'test "$(git -C /src rev-parse HEAD)" = {AWG3_GO_COMMIT} && make -C /src'
)
_V3_TOOLS_MAKE = (
    f"git clone --depth 1 --branch {AWG3_TOOLS_TAG} "
    "https://github.com/amnezia-vpn/amneziawg-tools /src && "
    f'test "$(git -C /src rev-parse HEAD)" = {AWG3_TOOLS_COMMIT} && '
    "make -C /src/src install DESTDIR=/out PREFIX=/usr WITH_WGQUICK=yes"
)


def _dockerfile_v3() -> str:
    """Образ AmneziaWG 3.0: движок и тулзы собираются из исходников по
    закреплённым тегам (готового образа с бинарями 3.0 в природе пока нет).
    Многостадийная сборка — в финальном образе только бинари, без тулчейнов."""
    return (
        f"ARG AWG_GO_IMAGE={_V3_GO_IMAGE}\n"
        f"ARG AWG_ALPINE_IMAGE={_V3_TOOLS_IMAGE}\n"
        "FROM ${AWG_GO_IMAGE} AS go-build\n"
        f"RUN {image_build.apk_add(_V3_GO_PKGS)}\n"
        f"RUN {_V3_GO_MAKE}\n"
        "\n"
        "FROM ${AWG_ALPINE_IMAGE} AS tools-build\n"
        f"RUN {image_build.apk_add(_V3_TOOLS_PKGS)}\n"
        f"RUN {_V3_TOOLS_MAKE}\n"
        "\n"
        + _dockerfile_v3_final(
            "--from=go-build /src/amneziawg-go",
            "--from=tools-build /out/usr/bin/awg",
            "--from=tools-build /out/usr/bin/awg-quick",
        )
    )


def _dockerfile_v3_prebuilt() -> str:
    """Тот же финальный образ, но над бинарями, уже лежащими в контексте сборки
    (bin/). Нужен для Docker до 20.10, см. _v3_build_lines."""
    return f"ARG AWG_ALPINE_IMAGE={_V3_TOOLS_IMAGE}\n" + _dockerfile_v3_final(
        "bin/amneziawg-go", "bin/awg", "bin/awg-quick",
    )


def _dockerfile_v3_final(go_src: str, awg_src: str, quick_src: str) -> str:
    return (
        "FROM ${AWG_ALPINE_IMAGE}\n"
        f"RUN {image_build.apk_add('bash iptables iproute2 openresolv')}\n"
        f"COPY {go_src} /usr/bin/amneziawg-go\n"
        f"COPY {awg_src} /usr/bin/awg\n"
        f"COPY {quick_src} /usr/bin/awg-quick\n"
        # amneziawg-tools — форк wireguard-tools, и панель читает состояние нод
        # командами `wg show/set`. В базовом образе Amnezia `wg` есть, в собранном
        # из исходников — нет, поэтому даём алиасы: иначе все клиентские операции
        # 3.0 падали бы с 502 (проверено на ноде).
        "RUN ln -sf /usr/bin/awg /usr/bin/wg "
        "&& ln -sf /usr/bin/awg-quick /usr/bin/wg-quick\n"
        "COPY start.sh /opt/amnezia/start.sh\n"
        "RUN chmod +x /opt/amnezia/start.sh\n"
        'ENTRYPOINT ["/opt/amnezia/start.sh"]\n'
    )


def _v3_build_lines(tail: int, *, probe: bool = False) -> list[str]:
    """Сборка образа 3.x в $IMG из $BUILD (Dockerfile и start.sh уже там).

    При probe рабочий контейнер не читаем, временные контейнеры помечаем
    $BUILDER и $BUILDER_LABEL для очистки при отмене проверки.

    Старый seccomp отвечает на незнакомые ему системные вызовы EPERM вместо
    ENOSYS. musl в Alpine 3.14+ пробует faccessat2 и откатывается на старый
    вызов только по ENOSYS, поэтому make в сборке падает с "/bin/sh: Operation
    not permitted". Флага, отключающего seccomp для RUN, у docker build нет, а у
    docker run есть: на таком Docker компилируем бинари в разовых контейнерах
    без seccomp, а образ собираем поверх готовых бинарей. Скомпилированное
    хранится в $BUILD/bin с тегами исходников, повторная установка не
    компилирует заново.

    По номеру версии Docker это не определить: ENOSYS появился в Docker 20.10,
    но работает только с runc от 1.0.0-rc93, а ранние 20.10.x шли с rc92
    (поймано на Ubuntu 20.04 с Docker 19.03 и с 20.10.1). Поэтому проба: make в
    Alpine под обычным seccomp, секунды две.
    """
    check = (
        "case ${PIPESTATUS[0]} in 0) ;; "
        f'124|137) echo "DEPLOY_ERROR: {image_build.TIMED_OUT}"; exit 1 ;; '
        "*) echo DEPLOY_ERROR; exit 1 ;; esac"
    )
    seccomp_test = (
        f"{image_build.apk_add('make')} >/dev/null 2>&1 || exit 70; "
        'printf "all:\\n\\t@true && true\\n" > /tmp/m || exit 72; '
        'if output=$(LC_ALL=C make -s -f /tmp/m 2>&1); then exit 0; fi; '
        'case "$output" in *"/bin/sh: Operation not permitted"*) exit 71;; esac; '
        "exit 72"
    )
    # bin/ хоста монтируется в /res: /out у тулзов занят под DESTDIR их make install
    docker_run = 'sudo docker run --rm'
    if probe:
        docker_run += ' --name "$BUILDER" --label "$BUILDER_LABEL"'
    # The limit stops the docker client, it passes TERM on to the container. PID 1
    # ignores TERM without a trap, so the commands run as its child.
    run = f'sudo timeout --kill-after=10s {image_build.BUILD_MINUTES * 60}s ' + docker_run.removeprefix("sudo ") + (
        ' --security-opt seccomp=unconfined -v "$BIN":/res')
    limited = "trap \"exit 143\" TERM; ( {} ) & wait $!"
    # the probe worker already has a deadline of its own
    build = 'sudo docker build --force-rm' if probe else image_build.DOCKER_BUILD
    # The probe worker has a separate overall deadline for downloading and building.
    pull = "ac_image_pull 45 45 0" if probe else "ac_image_pull 120 45 40"
    registries = "Docker Hub, Amazon ECR Public (IPv4) или mirror.gcr.io"
    resolve_go = (
        f'GO_IMAGE=$({pull} {_V3_GO_IMAGE} {_V3_GO_IMAGE_IPV4} {_V3_GO_IMAGE_MIRROR}) '
        f'|| v3_pull_fail "$?" "не удалось загрузить Go для AWG 3.x через {registries}"'
    )
    want = f"go={AWG3_GO_TAG} tools={AWG3_TOOLS_TAG}"
    go = (
        f"{image_build.apk_add(_V3_GO_PKGS)} >/dev/null && {_V3_GO_MAKE} "
        "&& cp /src/amneziawg-go /res/"
    )
    tools = (
        f"{image_build.apk_add(_V3_TOOLS_PKGS)} >/dev/null && {_V3_TOOLS_MAKE} "
        "&& cp /out/usr/bin/awg /out/usr/bin/awg-quick /res/"
    )
    preserve_previous = [] if probe else [
        # образ, на котором контейнер работал до пересборки, держим под тегом
        # :prev - иначе после сборки он становится безымянным и уходит при чистке,
        # а откатить движок, если новый не понравится клиентам, уже не на что
        "PREV=$(sudo docker inspect -f '{{.Image}}' \"$CONT\" 2>/dev/null || true)",
        'if [ -n "$PREV" ]; then sudo docker tag "$PREV" "$IMG:prev" '
        '&& log "прежний образ сохранен как $IMG:prev"; fi',
    ]
    return preserve_previous + [
        'v3_fail() { printf "DEPLOY_ERROR: %s\\n" "$1" >&2; exit "${2:-1}"; }',
        *registry_pull.SHELL.strip().splitlines(),
        'v3_pull_fail() { v3_fail "$2. $(ac_image_pull_error "$1")" "$1"; }',
        f'ALPINE_IMAGE=$({pull} {_V3_TOOLS_IMAGE} {_V3_TOOLS_IMAGE_IPV4} {_V3_TOOLS_IMAGE_MIRROR}) '
        f'|| v3_pull_fail "$?" "не удалось загрузить Alpine для AWG 3.x через {registries}"',
        f'if {docker_run} "$ALPINE_IMAGE" sh -c \'{seccomp_test}\' >/dev/null 2>&1; then OLDSC=0',
        'else',
        '  case $? in',
        '    70) v3_fail "apk не смог установить make для проверки seccomp в Alpine" ;;',
        '    71) OLDSC=1 ;;',
        '    72) v3_fail "не прошла проверка make в Alpine" ;;',
        '    *) v3_fail "Docker не смог запустить проверку seccomp в Alpine" ;;',
        '  esac',
        'fi',
        'if [ "$OLDSC" = 1 ]; then',
        "  DV=$(sudo docker version --format '{{.Server.Version}}' 2>/dev/null || true)",
        '  log "Docker $DV: старый seccomp не дает собрать на Alpine, '
        'компилирую в отдельных контейнерах без seccomp"',
        '  BIN="$BUILD/bin"; sudo mkdir -p "$BIN"',
        f'  if [ "$(cat "$BIN/.tags" 2>/dev/null)" != "{want}" ] '
        '|| [ ! -s "$BIN/amneziawg-go" ] || [ ! -s "$BIN/awg" ] '
        '|| [ ! -s "$BIN/awg-quick" ]; then',
        f'    {resolve_go}',
        '    sudo rm -rf "$BIN"; sudo mkdir -p "$BIN"',
        f'    {run} "$GO_IMAGE" sh -c \'{limited.format(go)}\' 2>&1 | tail -{tail}; {check}',
        f'    {run} "$ALPINE_IMAGE" sh -c \'{limited.format(tools)}\' 2>&1 | tail -{tail}; {check}',
        f'    echo "{want}" | sudo tee "$BIN/.tags" >/dev/null',
        "  fi",
        f'  echo {_b64(_dockerfile_v3_prebuilt())} | base64 -d '
        '| sudo tee "$BUILD/Dockerfile.prebuilt" >/dev/null',
        f'  {image_build.DOCKER_BUILD} --force-rm --build-arg AWG_ALPINE_IMAGE="$ALPINE_IMAGE" '
        '-f "$BUILD/Dockerfile.prebuilt" -t "$IMG" "$BUILD" '
        f"2>&1 | tail -{tail}; {check}",
        "else",
        # без --pull: тулчейн-образы кешируются, повторная сборка быстрая
        f'  {resolve_go}',
        f'  {build} --build-arg AWG_GO_IMAGE="$GO_IMAGE" --build-arg AWG_ALPINE_IMAGE="$ALPINE_IMAGE" '
        f'-t "$IMG" "$BUILD" 2>&1 | tail -{tail}; {check}',
        "fi",
    ]


def _forward_awg(subnet: str) -> str:
    return (
        f"{_client_nat(subnet)}; "
        "iptables -C FORWARD -i awg0 -j ACCEPT 2>/dev/null "
        "|| iptables -A FORWARD -i awg0 -j ACCEPT; "
        "iptables -C FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null "
        "|| iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT"
    )


def _bringup(subnet: str = SUBNET) -> str:
    """Explicit reload for deployment and configuration changes."""
    return (
        "awg-quick down /opt/amnezia/awg/awg0.conf >/dev/null 2>&1; "
        "awg-quick up /opt/amnezia/awg/awg0.conf; "
        + _forward_awg(subnet)
    )


def _boot_bringup_v3() -> str:
    # Docker already starts the interface. Reloading a live link here drops
    # peer sessions which were established before systemd reached this unit.
    return (
        'set -e; ready() { '
        'port=$(awg show awg0 listen-port 2>/dev/null) && [ "${port:-0}" -gt 0 ] '
        '&& ip -o -4 addr show up dev awg0 scope global | grep -q .; }; '
        'if ! ready; then '
        'if ip link show dev awg0 >/dev/null 2>&1 && ! ready; then '
        'awg-quick down /opt/amnezia/awg/awg0.conf >/dev/null 2>&1 || true; fi; '
        'awg-quick up /opt/amnezia/awg/awg0.conf || ready; fi; '
        + _forward_awg(SUBNET_V3)
    )


_BRINGUP = _bringup()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# I1 по умолчанию как у самого приложения Amnezia (CPS-пакет, мимикрирующий под
# DNS-ответ icloud.com); I2–I5 приложение оставляет ПУСТЫМИ. Берём тот же дефолт —
# так конфиг байт-в-байт совместим с деплоем приложения (full-access видит 2.0).
_DEFAULT_SPECIAL_JUNK_1 = (
    "<r 2><b 0x858000010001000000000669636c6f756403636f6d"
    "0000010001c00c000100010000105a00044d583737>"
)


def generate_awg_params() -> dict[str, object]:
    """Параметры обфускации AmneziaWG 2.0 — точно как генерит приложение Amnezia:
    H1–H4 в формате ДИАПАЗОНОВ «low-high» (это и есть признак 2.0; одиночные
    значения приложение считает 1.0/Legacy), I1 = дефолтный CPS, I2–I5 пустые."""
    jc = random.randint(4, 6)  # у приложения bounded(4, 7)
    jmin = 10  # у приложения фиксировано
    jmax = 50
    while True:
        s1 = random.randint(15, 150)
        s2 = random.randint(15, 150)
        if s1 != s2 and s1 + 56 != s2 and s2 + 56 != s1:
            break
    s3 = random.randint(0, 64)
    s4 = random.randint(0, 20)  # у приложения bounded(0, 20)
    # H1-H4: восходящие непересекающиеся диапазоны, как у приложения. Границы
    # берем восемью разными случайными числами и сортируем. Раньше каждый
    # диапазон начинался с верхней границы предыдущего: соседние иногда делили
    # одно значение (заголовок подходил под два типа), а если граница упиралась
    # в 2^31-1, следующий randint получал пустой диапазон и деплой падал с
    # ValueError (примерно раз на 50 тысяч вызовов).
    bounds = sorted(random.sample(range(5, 2**31), 8))
    headers = [f"{bounds[i]}-{bounds[i + 1]}" for i in range(0, 8, 2)]
    return {
        "Jc": jc, "Jmin": jmin, "Jmax": jmax,
        "S1": s1, "S2": s2, "S3": s3, "S4": s4,
        "H1": headers[0], "H2": headers[1], "H3": headers[2], "H4": headers[3],
        "I1": _DEFAULT_SPECIAL_JUNK_1, "I2": "", "I3": "", "I4": "", "I5": "",
    }


# Активные параметры (применяются awg-quick к серверному интерфейсу) и порядок.
# I1–I5 (CPS) в СЕРВЕРНОМ конфиге хранятся ЗАКОММЕНТИРОВАННЫМИ (как у Amnezia):
# awg-quick их не применяет (это клиентский джанк, сервер входящий CPS игнорит),
# они нужны лишь чтобы раздавать клиентам — и чтобы приложение AmneziaVPN по
# full-access прочитало их из «# I1 = …» (иначе клиент выходит без CPS и
# рукопожатие с 2.0-сервером не сходится).
_AWG_ACTIVE_ORDER = [
    "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
]
_AWG_CPS_KEYS = ["I1", "I2", "I3", "I4", "I5"]


def generate_server_config(port: int, address: str = SUBNET, params: dict | None = None) -> dict[str, str]:
    priv, pub = awg.generate_keypair()
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    p = params if params is not None else generate_awg_params()
    conf = (
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        f"Address = {address}\n"
        f"ListenPort = {port}\n"
        + "".join(f"{k} = {p[k]}\n" for k in _AWG_ACTIVE_ORDER)
        + "".join(f"# {k} = {p[k]}\n" for k in _AWG_CPS_KEYS)
    )
    return {"priv": priv, "pub": pub, "psk": psk, "conf": conf}


# --- параметры AmneziaWG 3.0 ------------------------------------------------
# Что 3.0 добавляет к 2.0 (сверено с исходниками amneziawg-tools v3.0.20260730 и
# amneziawg-go v3.0.2, ключи .conf — src/config.c):
#   HeaderProtectionKey    — 32-байтный ключ (как PSK): защита заголовков пакетов
#   ContentPaddingAddition — добавочный паддинг содержимого, ДИАПАЗОН uint16
#   Rekey/Reject/Keepalive/MaxHandshakeAttempts — тайминги протокола, тоже
#   диапазоны uint16: значение выбирается в пределах диапазона, что размывает
#   характерный временной «отпечаток» WireGuard.
# H1–H4 в 3.0 остались диапазонами uint32, как в 2.0 (u32_range_from_string).
_AWG3_TIMING_DEFAULTS = {
    # Диапазоны вокруг штатных таймингов WireGuard: рандомизация ломает
    # тайминг-фингерпринт, но остаётся в проверенных пределах. Инвариант
    # RejectAfterTime > RekeyAfterTime соблюдён с запасом (180-200 > 120-140).
    "RekeyAfterTime": (120, 140),      # WG: 120
    "RekeyTimeout": (5, 7),            # WG: 5
    "RejectAfterTime": (180, 200),     # WG: 180
    "KeepaliveTimeout": (10, 12),      # WG: 10
    "MaxHandshakeAttempts": (18, 20),  # WG: 18
}



# Минимальный размер джанка при включённой защите заголовков. Движок 3.0
# требует, чтобы КАЖДЫЙ из S1–S4 был >= HeaderCipherNonceSize (12): под nonce
# шифра заголовка нужно место. Иначе setconf падает с «Invalid argument».
# ОСТОРОЖНО с текстом ошибки движка: «S3 must be more then 8 to use
# headerProtection» врёт дважды — порог на самом деле 12, а индекс в сообщении
# нумеруется с нуля, поэтому «S3» означает S4 (проверено на живой ноде).
_AWG3_MIN_JUNK = 12


def generate_awg3_params() -> dict[str, object]:
    """Параметры AmneziaWG 3.1 = параметры 2.0 + ключи третьей версии.

    3.1 к 3.0 добавила ровно два булевых ключа (RandomTrailers, DisableCookies)
    и ничего не убрала — сверено дифом amneziawg-tools v3.0→v3.1. Значения у
    приложения строковые «on»/«off» (awgBoolOn/awgBoolOff), оба по умолчанию
    включены (defaultRandomTrailers / defaultDisableCookies).
    """
    p = dict(generate_awg_params())
    # S1-S4 одинаковые. С RandomTrailers приемник проверяет размер рукопожатия
    # как "больше", а не "равно", и полный пакет данных проходит эту проверку;
    # тип он читает по смещению S своего кандидата. При разных S там случайные
    # байты, и пакет данных с вероятностью (ширина H1+H2+H3)/2^32 уходит в
    # рукопожатия и выбрасывается молча (amneziawg-go PR #183). С широкими
    # диапазонами H, как у приложения, это 10-20% потерь и TCP почти стоит.
    # При равных S читается настоящее поле типа из H4, а H4 с H1-H3 не
    # пересекается. Так же советует документация Amnezia. Порог 12 нужен защите
    # заголовков, верх 20 держит накладные расходы на пакет данных как у S4 в 2.0.
    s = random.randint(_AWG3_MIN_JUNK, 20)
    p["S1"] = p["S2"] = p["S3"] = p["S4"] = s
    # ключ защиты заголовков — общий секрет сервера и клиента (как PSK), 32 байта
    p["HeaderProtectionKey"] = base64.b64encode(secrets.token_bytes(32)).decode()
    # добавочный паддинг держим скромным: конверт не должен упереться в MTU
    lo = random.randint(0, 8)
    p["ContentPaddingAddition"] = f"{lo}-{lo + random.randint(4, 16)}"
    for key, (low, high) in _AWG3_TIMING_DEFAULTS.items():
        start = random.randint(low, high - 1)
        p[key] = f"{start}-{random.randint(start + 1, high)}"
    # ключи 3.1: включены, как и у приложения (оба дефолта — «on»)
    p["RandomTrailers"] = "on"
    p["DisableCookies"] = "on"
    return p


_AWG3_ACTIVE_ORDER = _AWG_ACTIVE_ORDER + [
    "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts",
    # порядок как в template.conf приложения: новые ключи 3.1 идут последними
    "RandomTrailers", "DisableCookies",
]


def generate_server_config_v3(port: int, address: str = SUBNET_V3, params: dict | None = None) -> dict[str, str]:
    """Серверный awg0.conf для AmneziaWG 3.0. I1–I5, как и в 2.0, пишем
    ЗАКОММЕНТИРОВАННЫМИ: awg-quick их к серверу не применяет (это клиентский
    джанк), но они нужны, чтобы раздать их клиентам."""
    priv, pub = awg.generate_keypair()
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    p = params if params is not None else generate_awg3_params()
    conf = (
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        f"Address = {address}\n"
        f"ListenPort = {port}\n"
        + "".join(f"{k} = {p[k]}\n" for k in _AWG3_ACTIVE_ORDER)
        + "".join(f"# {k} = {p[k]}\n" for k in _AWG_CPS_KEYS)
    )
    return {"priv": priv, "pub": pub, "psk": psk, "conf": conf}


_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def build_script(
    mode: str, port: int, cfg: dict[str, str], base_ref: str | None = None
) -> str:
    """mode: 'deploy' | 'adopt' | 'update'. base_ref — конкретный образ для
    режима update (см. ниже); по умолчанию берётся ветка 2.x, а НЕ `:latest`.

    deploy/adopt пинятся на PINNED_BASE_DIGEST (известный рабочий образ) — так
    сломанный `:latest` не ломает новые установки. update ТЯНЕТ `:latest`
    намеренно (явное обновление образа кнопкой). Точный digest собранного образа
    пишется в BASE_DIGEST_MARKER на ноде для детекта версий.

    Явный `docker pull` обязателен: без него buildkit не оставляет базовый
    образ тегированным, и версию (digest) потом не прочитать.
    """
    # ВАЖНО: `:latest` с 31.07.2026 указывает на 3.0.x — а это ДРУГОЙ протокол,
    # живущий у нас в своём контейнере. Обновление AmneziaWG 2.0 обязано
    # оставаться в своей ветке, иначе кнопка «Обновить» пересобрала бы рабочий
    # 2.0 на образе третьей версии. Конкретный образ ветки передаёт вызывающий
    # (он знает теги с Docker Hub); без него безопасный дефолт — известный пин.
    if mode == "update":
        base_ref = base_ref or BASE_IMAGE_PINNED
    else:
        base_ref = BASE_IMAGE_PINNED
    # base_ref reaches `docker pull` and `docker inspect` unquoted: only this
    # repository pinned by a digest is accepted.
    if not (base_ref.startswith(BASE_REPO + "@") and _DIGEST_RE.fullmatch(base_ref[len(BASE_REPO) + 1:])):
        raise ValueError("Неверная ссылка на базовый образ AmneziaWG")
    parts = [
        "#!/bin/bash",
        "set -e",
        "trap 'echo DEPLOY_ERROR' ERR",
        f"D=/opt/amnezia/awg; BUILD=/opt/acontrol/build; IMG={IMAGE}; CONT={CONTAINER}; PORT={port}",
        'log(){ echo "[$(date +%H:%M:%S)] $*"; }',
        container_swap.SHELL,
        "",
        'log "[1/6] docker"',
        docker_install.command(),
        'ac_swap_begin "$CONT" "$IMG"',
        "",
        'log "[2/6] tun + ip_forward"',
        "sudo modprobe tun || true",
        "echo tun | sudo tee /etc/modules-load.d/tun.conf >/dev/null",
        'echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-acontrol.conf >/dev/null',
        "sudo sysctl -p /etc/sysctl.d/99-acontrol.conf >/dev/null",
        "",
        'log "[3/6] Dockerfile + start.sh"',
        'sudo mkdir -p "$BUILD" "$D" /opt/acontrol',
        f'echo {_b64(_dockerfile(base_ref))} | base64 -d | sudo tee "$BUILD/Dockerfile" >/dev/null',
        f'echo {_b64(START_SH)} | base64 -d | sudo tee "$BUILD/start.sh" >/dev/null',
        "",
        f'log "[4/6] базовый образ {base_ref} + сборка"',
        f'sudo timeout --kill-after=10s 600s docker pull {base_ref} 2>&1 | tail -1',
        # `| tail` маскирует код возврата build → без проверки PIPESTATUS битая
        # сборка прошла бы дальше к rm+run (снос рабочего контейнера ради
        # несобравшегося образа). Прерываемся ДО удаления контейнера.
        f'{image_build.DOCKER_BUILD} -t $IMG "$BUILD" 2>&1 | tail -3; '
        '[ ${PIPESTATUS[0]} -eq 0 ] || { echo DEPLOY_ERROR; exit 1; }',
        f'ac_keep {BASE_DIGEST_MARKER}',
        # запоминаем точный digest базового образа, на котором собрались, — детект
        # версий читает этот маркер (не зависит от того, пином или тегом тянули).
        f'sudo docker inspect --format "{{{{index .RepoDigests 0}}}}" {base_ref} 2>/dev/null '
        f'| sed "s/.*@//" | sudo tee {BASE_DIGEST_MARKER} >/dev/null || true',
        "",
        'log "[5/6] конфиг + контейнер"',
        # КРИТИЧНО: перед пересборкой вытаскиваем текущий конфиг из ЖИВОГО
        # контейнера на хост-маунт. Конфиг мог лежать ВНУТРИ контейнера (не на
        # хосте) — тогда guard ниже решил бы, что конфига нет, сгенерил пустой и
        # затёр клиентов (инцидент de-hz 10.07). Читаем через docker exec, что
        # покрывает оба случая (внутри контейнера / на маунте). base64 —
        # побайтовое сохранение (важен завершающий \n у clientsTable).
        # Источник конфига: клиентский amnezia-awg (взятие под управление) в
        # приоритете, иначе панельный amnezia-awg2 (обычная пересборка). Читаем
        # из ЖИВОГО контейнера — конфиг мог лежать ВНУТРИ него, не на хост-маунте.
        'SRC=$(sudo docker ps --format "{{.Names}}" | grep -ix "amnezia-awg" || true)',
        '[ -z "$SRC" ] && SRC=$(sudo docker ps --format "{{.Names}}" | grep -ix "amnezia-awg2" || true)',
        'if [ -n "$SRC" ]; then',
        '  for f in awg0.conf clientsTable wireguard_server_private_key.key '
        'wireguard_server_public_key.key wireguard_psk.key; do',
        '    B=$(sudo docker exec "$SRC" cat "/opt/amnezia/awg/$f" 2>/dev/null '
        '| base64 -w0 2>/dev/null || true);',
        # через временный файл: полный диск не должен обнулить рабочий конфиг
        '    [ -z "$B" ] || { echo "$B" | base64 -d | sudo tee "$D/$f.new" >/dev/null '
        '&& sudo mv -f "$D/$f.new" "$D/$f"; } || { sudo rm -f "$D/$f.new"; '
        'echo "DEPLOY_ERROR: не удалось сохранить $f на диск"; exit 1; }',
        '  done',
        # Старые сборки Amnezia держат конфиг в wg0.conf (интерфейс wg0), а не
        # awg0.conf — это тот же AmneziaWG. Нормализуем имя в awg0.conf (панель
        # поднимает awg0). Содержимое и обфускация сохраняются побайтово.
        '  if ! sudo test -s "$D/awg0.conf"; then',
        '    B=$(sudo docker exec "$SRC" cat "/opt/amnezia/awg/wg0.conf" 2>/dev/null '
        '| base64 -w0 2>/dev/null || true);',
        '    [ -n "$B" ] && echo "$B" | base64 -d | sudo tee "$D/awg0.conf" >/dev/null '
        '&& log "wg0.conf нормализован в awg0.conf" || true;',
        '  fi',
        '  log "конфиг перечитан из контейнера $SRC"',
        'fi',
        # Пересоздаём как 2.0 ТОЛЬКО распознанный legacy AmneziaWG 1.0 без клиентов
        # (иначе приложение метит его «Legacy» и им нельзя нормально пользоваться).
        # Признак 1.0: нет I1 (ни активного, ни `# I1`) И H1 — ОДИНОЧНОЕ число (у 2.0
        # H1 — диапазон «low-high»). Если пиры есть — НЕ трогаем (смена обфускации
        # разорвёт хендшейк). Если формат НЕ распознан (нет I1, но H1 не одиночный —
        # напр. будущий AWG 3.0) — НИЧЕГО не переписываем: сохраняем и логируем,
        # чтобы неизвестный апстрим-формат не был затёрт нашим (защита от потери).
        'if sudo test -f "$D/awg0.conf" && ! sudo grep -qE "^#? *I1" "$D/awg0.conf"; then',
        '  if sudo grep -qE "^H1 *= *[0-9]+ *$" "$D/awg0.conf"; then',
        '    PEERS=$(sudo grep -c "^\\[Peer\\]" "$D/awg0.conf" 2>/dev/null || true)',
        '    if [ "$PEERS" = "0" ]; then',
        '      sudo rm -f "$D/awg0.conf"',
        '      log "legacy 1.0 без клиентов — пересоздаю как AmneziaWG 2.0"',
        '    else',
        '      log "legacy 1.0 с клиентами — сохранён, не трогаю"',
        '    fi',
        '  else',
        '    log "конфиг без I1 и не legacy 1.0 — формат не распознан, НЕ переписываю"',
        '  fi',
        'fi',
        # только через sudo: у пользователя без прав на /opt/amnezia (0700) простая
        # проверка не видела конфиг, и обновление писало новый поверх клиентов
        'if ! sudo test -f "$D/awg0.conf"; then',
        f'  echo {_b64(cfg["conf"])} | base64 -d | sudo tee "$D/awg0.conf" >/dev/null',
        f'  echo {_b64(cfg["pub"])} | base64 -d | sudo tee "$D/wireguard_server_public_key.key" >/dev/null',
        f'  echo {_b64(cfg["priv"])} | base64 -d | sudo tee "$D/wireguard_server_private_key.key" >/dev/null',
        f'  echo {_b64(cfg["psk"])} | base64 -d | sudo tee "$D/wireguard_psk.key" >/dev/null',
        '  printf "[]\\n" | sudo tee "$D/clientsTable" >/dev/null',
        '  log "конфиг создан (новый сервер)"',
        "else",
        '  log "конфиг уже есть — сохранён, клиенты не тронуты"',
        "fi",
        # порт берём из самого конфига: у взятого под управление сервера порт
        # клиента может отличаться от переданного — сохраняем его, иначе клиенты
        # перестанут подключаться (endpoint у них зашит на старый порт). Если в
        # конфиге порта нет — берём опубликованный порт живого контейнера.
        'DPORT=$(sudo grep -iE "^ *ListenPort" "$D/awg0.conf" 2>/dev/null '
        '| head -1 | tr -dc "0-9" || true)',
        'if [ -z "$DPORT" ] && [ -n "$SRC" ]; then DPORT=$(sudo docker inspect "$SRC" '
        '--format "{{range \\$p,\\$c := .NetworkSettings.Ports}}{{\\$p}} {{end}}" '
        '2>/dev/null | grep -o "[0-9]*" | head -1 || true); fi',
        # deploy на другой порт поверх готового конфига: скрипт сохранил бы
        # старый порт молча, а проверка занятости и ufw шли по новому
        *([
            'if [ -n "$DPORT" ] && [ "$DPORT" != "$PORT" ]; then '
            'echo "DEPLOY_ERROR: протокол уже стоит на порту $DPORT"; exit 1; fi',
        ] if mode == "deploy" else []),
        '[ -n "$DPORT" ] && PORT=$DPORT',
        'log "порт контейнера: $PORT"',
        # движок 2.x конфиг 3.1 не поднимет, и отвалились бы все клиенты
        'if sudo grep -qE "^ *(RandomTrailers|DisableCookies) *=" "$D/awg0.conf"; then '
        'echo "DEPLOY_ERROR: конфиг AmneziaWG 3.1, движок 2.0 его не запустит. Контейнер не тронут"; exit 1; fi',
        # Заменяем только свой контейнер ($CONT) и тот AWG, из которого взят конфиг,
        # если он на том же порту. AWG на других портах (legacy рядом с awg2) и чужие
        # программы на этом порту не трогаем: их снос убил бы клиентов или чужие данные.
        *_replace_lines(adopt=mode == "adopt"),
        # не удаляем, а откладываем: при любом сбое ниже прежний вернется
        'ac_set_aside $RM || { echo "DEPLOY_ERROR: не удалось остановить прежний контейнер"; exit 1; }',
        "AC_NEW=1",
        "sudo docker run -d --name $CONT --restart always --privileged \\",
        "  --cap-add NET_ADMIN --cap-add SYS_MODULE \\",
        "  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\",
        '  -v "$D":/opt/amnezia/awg "${AC_PUB[@]}" $IMG >/dev/null '
        # не запустился - убираем созданный контейнер: иначе он висит в "created"
        # с ошибкой (мониторинг алертит, а повтор упирается в занятое имя)
        '|| { sudo docker rm -f $CONT >/dev/null 2>&1; echo "DEPLOY_ERROR: run"; exit 1; }',
        'ac_dns || { echo "DEPLOY_ERROR: amnezia-dns-net"; exit 1; }',
        "sleep 5",
        "",
        'log "[6/6] подъём awg0 + NAT + systemd"',
        f'sudo docker exec $CONT sh -c {_shell_quote(_BRINGUP)}',
        f'echo {_b64(_systemd_unit())} | base64 -d | sudo tee /etc/systemd/system/awg-up.service >/dev/null',
        "sudo systemctl daemon-reload && sudo systemctl enable awg-up.service >/dev/null 2>&1",
        *_heal_lines("awg2"),
        # READBACK-проверка: убеждаемся, что интерфейс РЕАЛЬНО поднялся и слушает,
        # а не молча провалился (awg-quick up мог упасть — напр. новый базовый образ
        # сменил поведение). Раньше здесь стоял `|| true` и DEPLOY_DONE печатался
        # всегда — битая нода помечалась «готова». Теперь при неуспехе — DEPLOY_ERROR.
        'AWGSHOW=$(sudo docker exec $CONT wg show awg0 2>/dev/null || true)',
        'if ! printf "%s" "$AWGSHOW" | grep -qE "listening port"; then '
        'echo "READBACK: интерфейс awg0 не поднялся (awg-quick up не сработал)"; '
        'echo DEPLOY_ERROR; exit 1; fi',
        'printf "%s" "$AWGSHOW" | grep -E "interface|listening" || true',
        'log "readback: awg0 поднят и слушает — ok"',
        "ac_open udp",
        "ac_done",
        "echo DEPLOY_DONE",
    ]
    return "\n".join(parts) + "\n"


def build_script_v3(mode: str, port: int, cfg: dict[str, str]) -> str:
    """Развёртывание AmneziaWG 3.0 (mode: 'deploy' | 'update').

    Скрипт СВОЙ, а не общий с 2.0, намеренно: у 2.0 он оброс историей — апгрейд
    legacy-конфига, «усыновление» чужого контейнера, спасение конфига из живого
    контейнера. Для 3.0 всё это лишнее (развёрнутых кем-то ещё amnezia-awg3 в
    природе нет), а общий скрипт пришлось бы ветвить и рисковать боевым 2.0.

    Как и у 2.0: deploy пинится на известный рабочий образ, update тянет :latest.
    Существующий конфиг НЕ перезаписывается — клиенты переживают пересборку.
    """
    bringup = _bringup(SUBNET_V3)
    parts = [
        "#!/bin/bash",
        "set -e",
        "trap 'echo DEPLOY_ERROR' ERR",
        f"D={HOST_DIR_V3}; BUILD=/opt/acontrol/build-awg3; IMG={IMAGE_V3}; "
        f"CONT={CONTAINER_V3}; PORT={port}",
        'log(){ echo "[$(date +%H:%M:%S)] $*"; }',
        container_swap.SHELL,
        "",
        'log "[1/6] docker"',
        docker_install.command(),
        'ac_swap_begin "$CONT" "$IMG"',
        "",
        'log "[2/6] tun + ip_forward"',
        "sudo modprobe tun || true",
        "echo tun | sudo tee /etc/modules-load.d/tun.conf >/dev/null",
        'echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-acontrol.conf >/dev/null',
        "sudo sysctl -p /etc/sysctl.d/99-acontrol.conf >/dev/null",
        "",
        'log "[3/6] Dockerfile + start.sh"',
        'sudo mkdir -p "$BUILD" "$D" /opt/acontrol',
        f'echo {_b64(_dockerfile_v3())} | base64 -d | sudo tee "$BUILD/Dockerfile" >/dev/null',
        f'echo {_b64(_start_sh(SUBNET_V3))} | base64 -d | sudo tee "$BUILD/start.sh" >/dev/null',
        "",
        f'log "[4/6] сборка из исходников: go {AWG3_GO_TAG} + tools {AWG3_TOOLS_TAG}"',
        'log "(первая сборка тянет тулчейны и компилирует — это несколько минут)"',
        *_v3_build_lines(5),
        f'ac_keep {AWG3_VERSION_MARKER}',
        f'printf "go={AWG3_GO_TAG}\\ntools={AWG3_TOOLS_TAG}\\n" '
        f'| sudo tee {AWG3_VERSION_MARKER} >/dev/null || true',
        "",
        'log "[5/6] конфиг + контейнер"',
        # конфиг 3.0 живёт в своём каталоге, поэтому спасать его из контейнера
        # (как у 2.0) не требуется — он и так на хост-маунте и переживает пересборку
        # только через sudo: у пользователя без прав на /opt/amnezia (0700) простая
        # проверка не видела конфиг, и обновление писало новый поверх клиентов
        'if ! sudo test -f "$D/awg0.conf"; then',
        f'  echo {_b64(cfg["conf"])} | base64 -d | sudo tee "$D/awg0.conf" >/dev/null',
        f'  echo {_b64(cfg["pub"])} | base64 -d | sudo tee "$D/wireguard_server_public_key.key" >/dev/null',
        f'  echo {_b64(cfg["priv"])} | base64 -d | sudo tee "$D/wireguard_server_private_key.key" >/dev/null',
        f'  echo {_b64(cfg["psk"])} | base64 -d | sudo tee "$D/wireguard_psk.key" >/dev/null',
        '  printf "[]\\n" | sudo tee "$D/clientsTable" >/dev/null',
        '  log "конфиг создан (новый сервер AmneziaWG 3.1)"',
        "else",
        '  log "конфиг уже есть — сохранён, клиенты не тронуты"',
        "fi",
        'ac_keep "$D/awg0.conf" || { echo "DEPLOY_ERROR: не удалось сохранить прежний конфиг"; exit 1; }',
        # Миграция 3.0 -> 3.1. Пересборка намеренно СОХРАНЯЕТ конфиг (иначе
        # потерялись бы клиенты), поэтому после обновления бинарей сервер остался
        # бы на конфиге 3.0 — без ключей третьей-с-половиной версии, хотя ссылки
        # уже помечены protocol_version=3.1. Дописываем недостающие ключи в
        # секцию [Interface] (перед первым [Peer], либо в конец, если пиров нет).
        # S1-S3 приравниваем к S4: с RandomTrailers при разных S теряются пакеты
        # данных (см. generate_awg3_params). S4 у 3.0 уже не меньше 12. Клиентам
        # перевыпуск нужен в любом случае, так что смена S ничего не ломает.
        'if sudo test -f "$D/awg0.conf" && ! sudo grep -qE '
        '"^(RandomTrailers|DisableCookies)" "$D/awg0.conf"; then',
        '  S4V=$(sudo grep -E "^ *S4 *=" "$D/awg0.conf" | head -1 | cut -d= -f2 | tr -dc "0-9")',
        # В конфиге приватный ключ сервера: черновик - не в общем /tmp с
        # постоянным именем, а файл root 0600 рядом с конфигом (mktemp). Пишет
        # его tee от root, pipefail не дает подменить конфиг обрывком при сбое awk.
        '  MIG=$(sudo mktemp "$D/.awg0.mig.XXXXXX")',
        '  if (set -o pipefail; sudo awk -v s="$S4V" \'BEGIN{d=0} /^\\[Peer\\]/ && !d {print "RandomTrailers = on"; '
        'print "DisableCookies = on"; d=1} '
        '/^ *S[123] *=/ && s != "" && !d {sub(/=.*/, "= " s)} {print} '
        'END{if(!d){print "RandomTrailers = on"; print "DisableCookies = on"}}\' '
        '"$D/awg0.conf" | sudo tee "$MIG" >/dev/null); then sudo cp "$MIG" "$D/awg0.conf"; fi',
        '  sudo rm -f "$MIG"',
        '  log "конфиг 3.0 дополнен ключами 3.1, S1-S3 = S4 (клиентам нужен перевыпуск)"',
        "fi",
        # порт берём из конфига: при пересборке он должен остаться прежним, иначе
        # у выданных клиентов протухнет endpoint
        'DPORT=$(sudo grep -iE "^ *ListenPort" "$D/awg0.conf" 2>/dev/null '
        '| head -1 | tr -dc "0-9" || true)',
        # deploy на другой порт поверх готового конфига: скрипт сохранил бы
        # старый порт молча, а проверка занятости и ufw шли по новому
        *([
            'if [ -n "$DPORT" ] && [ "$DPORT" != "$PORT" ]; then '
            'echo "DEPLOY_ERROR: протокол уже стоит на порту $DPORT"; exit 1; fi',
        ] if mode == "deploy" else []),
        '[ -n "$DPORT" ] && PORT=$DPORT',
        'log "порт контейнера: $PORT"',
        # заменяем только свой контейнер 3.0, остальные на этой ноде не трогаем
        *_replace_lines(),
        # не удаляем, а откладываем: при любом сбое ниже прежний вернется
        'ac_set_aside $RM || { echo "DEPLOY_ERROR: не удалось остановить прежний контейнер"; exit 1; }',
        "AC_NEW=1",
        "sudo docker run -d --name $CONT --restart always --privileged \\",
        "  --cap-add NET_ADMIN --cap-add SYS_MODULE \\",
        "  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\",
        '  -v "$D":/opt/amnezia/awg "${AC_PUB[@]}" $IMG >/dev/null '
        # не запустился - убираем созданный контейнер: иначе он висит в "created"
        # с ошибкой (мониторинг алертит, а повтор упирается в занятое имя)
        '|| { sudo docker rm -f $CONT >/dev/null 2>&1; echo "DEPLOY_ERROR: run"; exit 1; }',
        'ac_dns || { echo "DEPLOY_ERROR: amnezia-dns-net"; exit 1; }',
        "sleep 5",
        "",
        'log "[6/6] подъём awg0 + NAT + systemd"',
        f'sudo docker exec $CONT sh -c {_shell_quote(bringup)}',
        f'echo {_b64(_systemd_unit_v3())} | base64 -d | sudo tee '
        "/etc/systemd/system/awg3-up.service >/dev/null",
        "sudo systemctl daemon-reload && sudo systemctl enable awg3-up.service >/dev/null 2>&1",
        *_heal_lines("awg3"),
        # readback: убеждаемся, что интерфейс реально поднялся (иначе битую ноду
        # пометили бы «готова» — та же защита, что у 2.0)
        # В образе 3.0 (собран из исходников amneziawg-tools) бинарь называется
        # `awg`; `wg` из базового образа Amnezia тут отсутствует, поэтому читаем
        # состояние именно им, иначе readback ложно сочтёт ноду битой.
        'AWGSHOW=$(sudo docker exec $CONT awg show awg0 2>/dev/null || true)',
        'if ! printf "%s" "$AWGSHOW" | grep -qE "listening port"; then '
        'echo "READBACK: интерфейс awg0 не поднялся (awg-quick up не сработал)"; '
        'echo DEPLOY_ERROR; exit 1; fi',
        'printf "%s" "$AWGSHOW" | grep -E "interface|listening" || true',
        'log "readback: awg0 (3.1) поднят и слушает — ok"',
        "ac_open udp",
        "ac_done",
        "echo DEPLOY_DONE",
    ]
    return "\n".join(parts) + "\n"


def _replace_lines(*, adopt: bool = False) -> list[str]:
    """Кого заменить ($RM) и с какого адреса публиковать."""
    return [
        'RM=$(sudo docker ps -a --filter "name=^${CONT}$" --format "{{.Names}}")',
        *([
            # клиентский AWG под любым именем на том же порту (инцидент uz)
            'RM="$RM $(sudo docker ps -a --filter "publish=$PORT/udp" --filter "name=awg" --format "{{.Names}}")"',
            'RM=$(printf "%s\\n" $RM | sort -u)',
        ] if adopt else []),
        'ac_publish "${SRC:-$CONT}" "$PORT" udp "$PORT"',
        'OTHER=$(ac_port_taken udp $CONT $RM)',
        '[ -z "$OTHER" ] || { echo "DEPLOY_ERROR: порт занят контейнером $OTHER, он не тронут"; exit 1; }',
    ]


def _heal_lines(instance: str) -> list[str]:
    from app import awg_heal  # awg_heal imports this module

    return awg_heal.deploy_lines(instance)


def _shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _systemd_unit() -> str:
    return (
        "[Unit]\n"
        "Description=Bring up AmneziaWG interface + NAT inside container\n"
        "After=docker.service\nRequires=docker.service\n\n"
        "[Service]\nType=oneshot\nExecStartPre=/bin/sleep 8\n"
        f"ExecStart=/usr/bin/docker exec {CONTAINER} sh -c '{_BRINGUP.replace('$', '$$').replace('%', '%%')}'\n"
        "RemainAfterExit=yes\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )


def _systemd_unit_v3(*, legacy: bool = False) -> str:
    """Юнит подъёма 3.0 — отдельный от awg-up.service, чтобы версии протокола
    не мешали друг другу при перезагрузке ноды."""
    bringup = _bringup(SUBNET_V3) if legacy else _boot_bringup_v3()
    return (
        "[Unit]\n"
        "Description=Bring up AmneziaWG 3.0 interface + NAT inside container\n"
        "After=docker.service\nRequires=docker.service\n\n"
        "[Service]\nType=oneshot\nExecStartPre=/bin/sleep 8\n"
        f"ExecStart=/usr/bin/docker exec {CONTAINER_V3} sh -c '{bringup.replace('$', '$$').replace('%', '%%')}'\n"
        "RemainAfterExit=yes\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )


def _paths(tag: str) -> tuple[str, str, str]:
    d = f"{WORK_ROOT}/{tag}"
    return d, f"{d}/run.sh", f"{d}/deploy.log"


# --- снимки конфигов протоколов для отката пересборки -----------------------
# $HOME/.acontrol/snapshots/<tag>/<ts>.tar.gz — tar конфига из ЖИВОГО контейнера.
SNAP_ROOT = f"{WORK_ROOT}/snapshots"
_SNAP_ID_RE = re.compile(r"\d{8}-\d{6}")

# спецификация снимка на протокол: контейнер, пути внутри контейнера для tar,
# clientsTable для подсчёта клиентов, команда применения восстановленного конфига
_SNAP_SPECS: dict[str, dict] = {
    "awg": {
        "container": CONTAINER,  # amnezia-awg2
        "paths": "/opt/amnezia/awg",
        "table": "/opt/amnezia/awg/clientsTable",
        "reload": (
            "sudo docker exec %C sh -c "
            "'[ -s /opt/amnezia/awg/awg0.conf ] || cp /opt/amnezia/awg/wg0.conf "
            "/opt/amnezia/awg/awg0.conf 2>/dev/null; "
            "awg-quick down /opt/amnezia/awg/awg0.conf >/dev/null 2>&1; "
            "awg-quick up /opt/amnezia/awg/awg0.conf'"
        ),
    },
    "awg3": {
        "container": CONTAINER_V3,  # amnezia-awg3
        # внутри контейнера путь штатный — свой каталог 3.0 монтируется именно сюда
        "paths": "/opt/amnezia/awg",
        "table": "/opt/amnezia/awg/clientsTable",
        "reload": (
            "sudo docker exec %C sh -c "
            "'awg-quick down /opt/amnezia/awg/awg0.conf >/dev/null 2>&1; "
            "awg-quick up /opt/amnezia/awg/awg0.conf'"
        ),
    },
    "xray": {
        "container": "amnezia-xray",
        "paths": "/opt/amnezia/xray",
        "table": "/opt/amnezia/xray/clientsTable",
        "reload": "sudo docker restart %C",
    },
    "openvpn": {
        "container": "amnezia-openvpn-cloak",
        "paths": "/opt/amnezia/openvpn /opt/amnezia/cloak /opt/amnezia/shadowsocks",
        "table": "/opt/amnezia/openvpn/clientsTable",
        "reload": "sudo docker restart %C",
    },
    "wireguard": {
        "container": "acontrol-wireguard", "paths": "/opt/amnezia/awg",
        "table": "/opt/amnezia/awg/clientsTable", "reload": "sudo docker restart %C",
    },
    "openvpn-native": {
        "container": "acontrol-openvpn-native", "paths": "/opt/amnezia/openvpn",
        "table": "/opt/amnezia/openvpn/clientsTable", "reload": "sudo docker restart %C",
    },
}


async def snapshot_config(
    conn: asyncssh.SSHClientConnection,
    tag: str,
    keep: int = 10,
    container: str | None = None,
) -> str | None:
    """Снимок конфига протокола (tar из ЖИВОГО контейнера) в
    $HOME/.acontrol/snapshots/<tag>/<ts>.tar.gz. Возвращает id снимка или None.

    container переопределяет контейнер из спецификации — нужно, чтобы снять
    снимок клиентского amnezia-awg перед взятием его под управление панелью."""
    spec = _SNAP_SPECS[tag]
    cont = container or spec["container"]
    cmd = (
        f'umask 077; C={shlex.quote(cont)}; R={SNAP_ROOT}/{tag}; '
        f'sudo docker ps --format "{{{{.Names}}}}" | grep -qx "$C" || {{ echo NO_CONT; exit 0; }}; '
        # TS уникален посекундно; при снимке нескольких контейнеров подряд
        # (пре-оп бэкап) ждём смены секунды, иначе второй снимок затёр бы первый.
        f'mkdir -p "$R" && chmod 700 "$R" || exit 1; TS=$(date +%Y%m%d-%H%M%S); '
        f'while [ -e "$R/$TS.tar.gz" ]; do sleep 1; TS=$(date +%Y%m%d-%H%M%S); done; '
        f'F="$R/$TS.tar.gz"; '
        f'if sudo docker exec "$C" tar -czf - {spec["paths"]} 2>/dev/null > "$F" && [ -s "$F" ]; then '
        f'n=$(sudo docker exec "$C" grep -c "clientId" "{spec["table"]}" 2>/dev/null || echo 0); '
        # .c - из какого контейнера снимок: под тегом awg лежат и 2.0, и Legacy,
        # под openvpn - и чистый OpenVPN, и с Cloak, откат должен попасть туда же
        f'echo "$n" > "$R/$TS.n"; echo "$C" > "$R/$TS.c"; echo "SNAP $TS"; else rm -f "$F"; fi; '
        f'ls -1t "$R"/*.tar.gz 2>/dev/null | tail -n +{keep + 1} | while read f; do '
        f'rm -f "$f" "${{f%.tar.gz}}.n" "${{f%.tar.gz}}.c"; done'
    )
    out = await conn.run(cmd, check=False)
    for line in (out.stdout or "").splitlines():
        if line.startswith("SNAP "):
            return line.split()[1]
    return None


async def list_snapshots(conn: asyncssh.SSHClientConnection, tag: str) -> list[dict]:
    """Список снимков конфига: [{id, clients}], новые первыми."""
    cmd = (
        f'R={SNAP_ROOT}/{tag}; ls -1t "$R"/*.tar.gz 2>/dev/null | while read f; do '
        'ts=$(basename "$f" .tar.gz); n=$(cat "${f%.tar.gz}.n" 2>/dev/null || echo 0); '
        'echo "$ts|$n"; done'
    )
    out = await conn.run(cmd, check=False)
    res: list[dict] = []
    for line in (out.stdout or "").splitlines():
        line = line.strip()
        if "|" not in line:
            continue
        ts, n = line.rsplit("|", 1)
        if _SNAP_ID_RE.fullmatch(ts):
            res.append({"id": ts, "clients": int(n) if n.strip().isdigit() else 0})
    return res


# Порт публикует сам контейнер, и конфиг с другим портом или подсетью в нем не заработает
_SAME_NETWORK = (
    'net() { grep -iE "^[[:space:]]*(ListenPort|Address)[[:space:]]*=" | tr -d "[:blank:]\\r" '
    '| tr "A-Z" "a-z" | sort; }; '
    'for N in awg0 wg0; do P=opt/amnezia/awg/$N.conf; WAS=$(tar -xzOf "$F" "$P" 2>/dev/null | net); '
    '[ -n "$WAS" ] || continue; NOW=$(sudo docker exec "$C" cat "/$P" 2>/dev/null | net); '
    '[ -z "$NOW" ] || [ "$NOW" = "$WAS" ] || { echo OTHER_NETWORK; exit 0; }; done; '
)


async def restore_snapshot(
    conn: asyncssh.SSHClientConnection, tag: str, snap_id: str
) -> bool:
    """Восстанавливает конфиг из снимка (распаковка tar В живой контейнер + reload)."""
    if not _SNAP_ID_RE.fullmatch(snap_id or ""):
        raise ValueError("некорректный id снимка")
    spec = _SNAP_SPECS[tag]
    default = spec["container"]
    reload_cmd = spec["reload"].replace("%C", '"$C"')
    # A restore succeeds only when both extraction and reload succeed.
    # Контейнер берем из .c рядом со снимком (старые снимки без него - штатный).
    # Если того контейнера уже нет, не откатываем в чужой: это сломало бы его.
    # Не штатный контейнер (Legacy, OpenVPN без Cloak) просто перезапускаем,
    # его start.sh сам поднимет интерфейс из восстановленного конфига.
    cmd = (
        f'F={SNAP_ROOT}/{tag}/{snap_id}.tar.gz; '
        f'[ -f "$F" ] || {{ echo NO_SNAP; exit 0; }}; '
        f'C=$(head -n1 "${{F%.tar.gz}}.c" 2>/dev/null); C=${{C:-{default}}}; '
        f'sudo docker ps --format "{{{{.Names}}}}" | grep -qxF -- "$C" || {{ echo NO_CONT; exit 0; }}; '
        + (_SAME_NETWORK if tag in ("awg", "awg3") else "") +
        f'if ! sudo docker exec -i "$C" tar -xzf - -C / < "$F"; then echo RESTORE_FAIL; exit 0; fi; '
        f'if [ "$C" = "{default}" ]; then {reload_cmd} >/dev/null 2>&1; '
        f'else sudo docker restart "$C" >/dev/null 2>&1; fi '
        f'&& echo RESTORE_OK || echo RESTORE_FAIL'
    )
    out = await conn.run(cmd, check=False)
    last = (out.stdout or "").splitlines()[-1:]
    if last == ["OTHER_NETWORK"]:
        raise ValueError(
            "Снимок сделан при другом порте или подсети AmneziaWG. Сначала верните их в настройках протокола, "
            "потом повторите откат"
        )
    return last == ["RESTORE_OK"]


async def launch(
    conn: asyncssh.SSHClientConnection, script: str, *, tag: str = "awg"
) -> None:
    """Кладёт скрипт в $HOME/.acontrol/<tag> (свой каталог протокола) и запускает
    детачед. Отдельный каталог на протокол не даёт логам деплоя перемешиваться."""
    d, run, log = _paths(tag)
    await conn.run(f'umask 077; mkdir -p "{d}" && chmod 700 "{d}"', check=True)
    # Пишем во временный файл и подменяем через mv (новый inode): bash читает
    # скрипт по ходу выполнения, и `cat >` поверх живого run.sh подсунул бы ему
    # новый текст со старого смещения.
    # The script carries keys and client configs: it unlinks itself as soon as bash
    # has it open. ensure_idle looks for the process, not for the file.
    await conn.run(
        f'umask 077; cat > "{run}.tmp" && chmod 600 "{run}.tmp" '
        f'&& mv -f "{run}.tmp" "{run}" && rm -f "{log}"',
        input='rm -f -- "$0"\n' + script, check=True,
    )
    await conn.run(
        f'umask 077; nohup setsid bash "{run}" > "{log}" 2>&1 </dev/null & disown',
        check=False,
    )


# Scripts left by panels before 0.84.117 (or by a write that failed halfway).
# A running one is not harmed: bash keeps the file open. The slash: ~/.acontrol may
# be a symlink to another directory.
CLEAN_OLD_SCRIPTS = (
    'find "$HOME/.acontrol/" -mindepth 2 -maxdepth 2 -type f '
    "\\( -name run.sh -o -name run.sh.tmp \\) -mmin +60 -delete 2>/dev/null || true"
)


# `docker ps` вместо имени образа показывает его ID, если тег уже переехал на
# новый образ (сборка прошла, а замены не было): свой контейнер выглядел чужим
_NAMES_IMAGES = (
    "{ ids=$($D ps -q); [ -z \"$ids\" ] || $D container inspect "
    "-f '{{.Name}}\t{{.Config.Image}}' $ids 2>/dev/null | sed 's#^/##'; }"
)


def _parse_foreign_awg(stdout: str) -> list[str]:
    """Из вывода _NAMES_IMAGES — имена ЧУЖИХ (не
    панельных) AWG-контейнеров. Свой определяем по ОБРАЗУ ({IMAGE}), а НЕ по имени:
    у Amnezia активный «новый» протокол называется amnezia-awg2 — как и панельный
    CONTAINER. Определение по имени принимало чужой awg2 за свой, поэтому его конфиг
    не снимался в снимок, а deploy сносил его без страховки (инцидент ru-be 12.07:
    снесли и legacy, и awg2, сохранив конфиг только одного)."""
    foreign: list[str] = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        name, image = parts[0].strip(), parts[1].strip()
        if not name:
            continue
        # свои контейнеры — образы панели (acontrol-awg для 2.0, acontrol-awg3
        # для 3.0, acontrol-awg31 для 3.1 на месте) с любым тегом; всё прочее чужое. ВАЖНО: 3.0 обязан быть в
        # этом списке — иначе панельный amnezia-awg3 считался бы чужим и
        # блокировал бы deploy/update AmneziaWG 2.0 на той же ноде (409).
        if image.split(":", 1)[0] not in _PANEL_AWG_IMAGES:
            foreign.append(name)
    return foreign


async def foreign_awg_containers(
    conn: asyncssh.SSHClientConnection,
) -> list[str]:
    """Имена ВСЕХ AWG-контейнеров на ноде, собранных НЕ панелью (образ != {IMAGE}).

    На таком сервере пересборка панелью создала бы ПАРАЛЛЕЛЬНЫЙ пустой контейнер
    (конфиг оригинала живёт внутри его контейнера, панель его не переносит), а
    клиенты остались бы на старом — поэтому deploy/update надо запрещать, а при
    adopt — снять снимок КАЖДОГО из них до замены."""
    cmd = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
        + _NAMES_IMAGES + ' | grep -iE "amnezia-awg|acontrol-awg" || true'
    )
    result = await conn.run(cmd, check=False)
    return _parse_foreign_awg(result.stdout or "")


async def foreign_awg_container(conn: asyncssh.SSHClientConnection) -> str | None:
    """Первый чужой AWG-контейнер, если есть (одиночный случай)."""
    names = await foreign_awg_containers(conn)
    return names[0] if names else None


# адреса, которые в колонке Ports у `docker ps` значат "на всех адресах"
_ANY_IP = {"", "0.0.0.0", "::"}
_PORTS_RE = re.compile(r"^(.*):(\d+)(?:-(\d+))?->\d+(?:-\d+)?/(\w+)$")


def _bound_ips(ports: str, port: int, protos: list[str]) -> set[str]:
    """Адреса хоста, на которых контейнер публикует порт (колонка Ports у
    `docker ps`). Не разобрали - считаем, что на всех."""
    ips: set[str] = set()
    for item in ports.split(","):
        m = _PORTS_RE.match(item.strip())
        if not m or m.group(4) not in protos:
            continue
        lo = int(m.group(2))
        if lo <= port <= int(m.group(3) or lo):
            ips.add(m.group(1).strip("[]"))
    return ips or {""}


async def _publishers(
    conn: asyncssh.SSHClientConnection, port: int, proto: str | None
) -> list[tuple[str, set[str]]]:
    """Контейнеры, публикующие порт, и адреса хоста, на которых они его держат."""
    # ВАЖНО: `--filter publish=NNN` без протокола НЕ находит контейнеры с
    # UDP-публикацией (проверено на ноде: awg2 на 47180/udp так не виден), а у
    # AmneziaWG порт как раз UDP. Поэтому спрашиваем оба протокола явно.
    # proto сужает проверку до одного протокола: AmneziaWG на 443/udp и веб-сервер
    # на 443/tcp друг другу не мешают, и такой порт ложно считался бы занятым
    protos = [proto] if proto in ("tcp", "udp") else ["udp", "tcp"]
    filters = " ".join(f'--filter "publish={port}/{x}"' for x in protos)
    cmd = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
        f'$D ps {filters} --format "{{{{.Names}}}}|{{{{.Ports}}}}"'
    )
    result = await conn.run(cmd, check=False)
    rows = []
    for line in (result.stdout or "").splitlines():
        name, _, ports = line.strip().partition("|")
        if name:
            rows.append((name, _bound_ips(ports, port, protos)))
    return rows


def _conflict(rows: list[tuple[str, set[str]]], own: str, bind_ip: str | None = None) -> str | None:
    """Кто из публикующих порт мешает контейнеру `own`. Свой контейнер,
    привязанный к одному адресу, не мешает соседу на другом адресе того же
    порта (так на ноде со вторым адресом рядом с XRay живет сама панель):
    при пересборке скрипты сохраняют адрес публикации."""
    mine = {bind_ip} if bind_ip is not None else next(
        (ips for name, ips in rows if name == own), None,
    )
    for name, ips in rows:
        if name == own:
            continue
        if mine is None or (mine | ips) & _ANY_IP or mine & ips:
            return name
    return None


async def container_on_port(
    conn: asyncssh.SSHClientConnection, port: int, exclude: str = "",
    proto: str | None = None,
) -> str | None:
    """Имя контейнера, который уже публикует этот порт (кроме `exclude`).

    Нужна ПЕРЕД развёртыванием нового протокола: скрипт деплоя сносит контейнер,
    занимающий целевой порт (так заменяется свой же при пересборке). Если порт
    по ошибке указан чужой — снесётся рабочий контейнер другого протокола со
    всеми клиентами. Поэтому такой случай ловим заранее и операцию не начинаем.
    """
    return _conflict(await _publishers(conn, int(port), proto), exclude)


async def port_owner(
    conn: asyncssh.SSHClientConnection, port: int, proto: str, own: str = "",
    *, bind_ip: str | None = None,
) -> str | None:
    """Кто держит порт на ноде: контейнер или обычный процесс хоста. None - порт
    свободен или его держит наш же контейнер `own` (переустановка поверх себя).

    Без этой проверки установка упиралась в занятый порт только на последнем
    шаге: образ собран, ключи сгенерированы, фаервол открыт, а `docker run`
    падает с "port is already allocated" (так XRay на 443 налетел на caddy, через
    который открывается сама панель). Процессы хоста тоже важны: nginx или
    Caddy не в Docker держат 443 точно так же.
    """
    p = int(port)
    rows = await _publishers(conn, p, proto)
    name = _conflict(rows, own, bind_ip)
    if name:
        return f"контейнер «{name}»"
    if rows and (bind_ip is None or any(name == own for name, _ in rows)):
        # порт публикует наш контейнер, а соседи на других адресах не мешают;
        # их docker-proxy в ss ниже был бы ложной находкой
        return None
    flag = "-lntpH" if proto == "tcp" else "-lnupH"
    res = await conn.run(
        f"sudo -n ss {flag} 'sport = :{p}' 2>/dev/null || ss {flag} 'sport = :{p}'",
        check=False,
    )
    for line in (res.stdout or "").splitlines():
        fields = line.split()
        if not fields:
            continue
        if bind_ip and bind_ip not in _ANY_IP and len(fields) > 3:
            local_ip = fields[3].rpartition(":")[0].strip("[]").split("%", 1)[0]
            if local_ip not in {bind_ip, "*", *_ANY_IP}:
                continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        return f"процесс «{m.group(1)}»" if m else "другой процесс"
    return None


def port_busy_detail(port: int, proto: str, owner: str, what: str) -> str:
    """Текст ответа 409 при занятом порте. Окно установки по 409 показывает поле
    выбора другого порта и сразу подставляет вариант."""
    hint = ""
    if int(port) == 443 and proto == "tcp":
        hint = (" На 443 обычно работает веб-сервер, на этом же сервере может "
                "жить и сама панель.")
    return f"Порт {port}/{proto} уже занят: {owner}. Выберите для {what} другой порт.{hint}"


async def awg3_containers(conn: asyncssh.SSHClientConnection) -> list[str]:
    """Find running AWG 3.x containers by their panel image or an approved local image."""
    docker = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
    )
    result = await conn.run(
        docker + _NAMES_IMAGES + ' | grep -iE "awg3" || true',
        check=False,
    )
    names: list[str] = []
    local_candidate = False
    for line in (result.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        name, image = parts[0].strip(), parts[1].strip()
        if name and image.split(":", 1)[0] == IMAGE_V3:
            names.append(name)
        elif name == CONTAINER_V3:
            local_candidate = True
    if not names and local_candidate:
        # A tag added after container creation does not replace the original
        # image reference in its configuration. Compare the Docker image IDs.
        result = await conn.run(
            docker
            + f'$D image inspect --format "{{{{.Id}}}}" {MANAGED_LOCAL_IMAGE_V3}'
            + f' && $D container inspect --format "{{{{.State.Running}}}} {{{{.Image}}}}" {CONTAINER_V3}',
            check=False,
        )
        image_ids = re.fullmatch(
            r"(sha256:[0-9a-f]{64})\ntrue (sha256:[0-9a-f]{64})",
            (result.stdout or "").strip(),
        )
        if result.exit_status == 0 and image_ids and image_ids[1] == image_ids[2]:
            names.append(CONTAINER_V3)
    return names


async def all_awg_containers(conn: asyncssh.SSHClientConnection) -> list[str]:
    """Имена ВСЕХ awg-контейнеров на ноде — и панельных, и чужих. Для пре-оп
    бэкапа (снимок каждого перед операцией)."""
    cmd = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
        '$D ps --format "{{.Names}}\t{{.Image}}" | grep -iE "amnezia-awg|acontrol-awg" || true'
    )
    result = await conn.run(cmd, check=False)
    names: list[str] = []
    for line in (result.stdout or "").splitlines():
        name = line.split("\t")[0].strip()
        if name:
            names.append(name)
    return names


async def snapshot_all(conn: asyncssh.SSHClientConnection, tag: str) -> int:
    """Пре-оп бэкап: снимок КАЖДОГО контейнера протокола ДО мутирующей операции —
    чтобы её можно было откатить (config-restore/ручная пересборка). Для awg
    снимает и legacy (amnezia-awg), и awg2, и панельный контейнер; для остальных —
    контейнер из спецификации. Возвращает число сделанных снимков."""
    # Снимки строго разведены по тегам: restore_snapshot распаковывает архив в
    # контейнер СВОЕГО тега, поэтому конфиг 2.0, попавший в снимки 3.0, при
    # откате уехал бы в чужой контейнер и сломал его. Отсюда фильтры ниже.
    if tag == "awg":
        conts = [c for c in await all_awg_containers(conn) if "awg3" not in c.lower()]
    elif tag == "awg3":
        conts = await awg3_containers(conn)
    else:
        spec = _SNAP_SPECS.get(tag)
        conts = [spec["container"]] if spec else []
    made = 0
    for cont in conts:
        if await snapshot_config(conn, tag, container=cont):
            made += 1
    return made


_CONT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


async def awg_adoptable(
    conn: asyncssh.SSHClientConnection, container: str
) -> bool:
    """Можно ли безопасно взять контейнер под управление панелью.

    Переносим только настоящий AmneziaWG — его конфиг (awg0.conf ИЛИ старый
    wg0.conf) содержит параметры обфускации (Jc/H1...). Обычный WireGuard их не
    имеет: перенос в AmneziaWG-контейнер сломал бы клиентов (у них нет обфускации).
    Поэтому признак совместимости — наличие Jc/H1 в конфиге, а не имя файла."""
    # fullmatch: with match() "$" also accepts a trailing newline, which splits the command
    if not container or not _CONT_NAME_RE.fullmatch(container):
        return False
    cmd = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
        "$D exec " + shlex.quote(container) + " sh -c '"
        "for f in awg0.conf wg0.conf; do "
        'grep -qiE "^(Jc|H1) *=" "/opt/amnezia/awg/$f" 2>/dev/null '
        "&& { echo YES; exit 0; }; done; echo NO' 2>/dev/null || echo NO"
    )
    result = await conn.run(cmd, check=False)
    return "YES" in (result.stdout or "")


async def read_status(
    conn: asyncssh.SSHClientConnection, *, tag: str = "awg"
) -> dict:
    _d, _run, log = _paths(tag)
    result = await conn.run(f'cat "{log}" 2>/dev/null', check=False)
    log = result.stdout if isinstance(result.stdout, str) else ""
    if "DEPLOY_DONE" in log:
        state = "done"
    elif "DEPLOY_ERROR" in log:
        state = "error"
    elif log.strip():
        state = "running"
    else:
        state = "unknown"
    tail = "\n".join(log.strip().splitlines()[-15:])
    return {"state": state, "log": tail}


async def existing_port(conn: asyncssh.SSHClientConnection, *, v3: bool = False) -> int | None:
    """ListenPort уже стоящего AWG 2.0 (v3=False) или 3.1: тот порт, который
    скрипт деплоя сохранит вместо запрошенного. None - конфига нет."""
    if v3:
        src = f"sudo -n cat {HOST_DIR_V3}/awg0.conf 2>/dev/null"
    else:
        # как в build_script: сначала живой контейнер, потом хост-маунт
        src = (
            f"{{ $DOCKER exec {CONTAINER} cat /opt/amnezia/awg/awg0.conf 2>/dev/null "
            "|| sudo -n cat /opt/amnezia/awg/awg0.conf 2>/dev/null; }"
        )
    out = await conn.run(
        awg._DOCKER + src + " | grep -iE '^ *ListenPort' | head -1 | tr -dc 0-9",
        check=False,
    )
    text = (out.stdout if isinstance(out.stdout, str) else "").strip()
    return int(text) if text.isdigit() else None


def port_mismatch_detail(current: int, port: int) -> str:
    return (
        f"Протокол уже стоит на порту {current}, а не {port}: повторная установка "
        "сохраняет конфиг и клиентов вместе с портом. Укажите порт "
        f"{current} или сначала удалите протокол."
    )


class DeployBusy(Exception):
    """Установка этого протокола на ноде еще идет - вторую поверх не запускаем."""


async def ensure_idle(conn: asyncssh.SSHClientConnection, *, tag: str) -> None:
    """DeployBusy, если прежний run.sh этого протокола еще выполняется.

    Лог без DONE/ERROR остается и от убитого скрипта (ребут ноды посреди
    установки), поэтому при running проверяем еще и живой процесс - иначе
    протокол навсегда залип бы в "уже идет". Скобки в шаблоне не дают pgrep
    найти собственную командную строку."""
    st = await read_status(conn, tag=tag)
    # Пустой лог бывает и у уже запущенного bash до первой строки вывода.
    # После ошибки скрипт еще может возвращать прежний контейнер.
    if st["state"] == "done":
        return
    out = await conn.run(
        f"pgrep -f '[.]acontrol/{tag}/run[.]sh' >/dev/null && echo BUSY",
        check=False,
    )
    if "BUSY" in (out.stdout if isinstance(out.stdout, str) else ""):
        raise DeployBusy(
            "Установка уже идет - дождитесь ее окончания и повторите."
        )


async def node_base_digest(conn: asyncssh.SSHClientConnection) -> str | None:
    # 1) маркер, записанный деплоем — точный digest собранного образа (не зависит
    # от того, пином или тегом тянули; переживает уход :latest вперёд).
    marker = await conn.run(
        f"cat {BASE_DIGEST_MARKER} 2>/dev/null || sudo -n cat {BASE_DIGEST_MARKER} 2>/dev/null",
        check=False,
    )
    mout = (marker.stdout or "").strip()
    if mout.startswith("sha256:"):
        return mout
    # 2) фолбэк для нод, развёрнутых до появления маркера: inspect пина, затем тега.
    for ref in (BASE_IMAGE_PINNED, BASE_IMAGE_LATEST):
        cmd = (
            f"docker inspect --format '{{{{index .RepoDigests 0}}}}' {ref} 2>/dev/null "
            f"|| sudo docker inspect --format '{{{{index .RepoDigests 0}}}}' {ref} 2>/dev/null"
        )
        result = await conn.run(cmd, check=False)
        out = (result.stdout or "").strip()
        if "@sha256:" in out:
            return out.split("@", 1)[1]
    return None


async def node_awg_go_version(conn: asyncssh.SSHClientConnection) -> str | None:
    """Версия бинаря amneziawg-go из работающего контейнера (напр. 0.0.20250522)."""
    cmd = (
        'D=$({ [ -w /var/run/docker.sock ] || [ -w /run/docker.sock ]; } && echo docker || echo "sudo -n docker"); '
        'C=$($D ps --format "{{.Names}}" | grep -m1 amnezia-awg); '
        '[ -n "$C" ] && $D exec "$C" amneziawg-go --version 2>/dev/null'
    )
    result = await conn.run(cmd, check=False)
    out = (result.stdout or "").strip()
    # "amneziawg-go 0.0.20250522 - https://amnezia.org" → 0.0.20250522
    match = re.search(r"\d+\.\d+[\d.]*", out)
    return match.group(0) if match else None


def _is_version_tag(name: str) -> bool:
    return bool(re.match(r"^\d+\.\d+", name))


async def hub_info() -> dict:
    """Тянет теги с Docker Hub, строит digest→версия и находит latest."""
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(HUB_TAGS_URL)
        resp.raise_for_status()
        data = resp.json()
    latest_digest = ""
    latest_updated = ""
    digest_to_version: dict[str, str] = {}
    # Новейший тег ВЕТКИ 2.x (major < 3). С 31.07.2026 `:latest` указывает на
    # 3.0.x, а у нас 3.0 — ОТДЕЛЬНЫЙ протокол со своим контейнером. Сравнивать
    # 2.0-ноду с `:latest` значит предлагать «обновиться» на чужую ветку: кнопка
    # пересобрала бы рабочий 2.0 на образе 3.0. Поэтому для 2.0 держим свою линию.
    # Берём самый свежий ПО ДАТЕ, а не по номеру: тег 2.0.0 старше 0.2.19.
    line_latest: tuple[str, str, str] | None = None
    for tag in data.get("results", []):
        name = tag.get("name", "")
        digest = tag.get("digest", "")
        # The update script pulls this digest on every node as root: a value
        # from a third-party API is never a shell token unless it is a digest.
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            digest = ""
        if name == "latest":
            latest_digest = digest
            latest_updated = tag.get("last_updated", "")
        elif digest and _is_version_tag(name):
            digest_to_version.setdefault(digest, name)
            if not name.startswith("3."):
                upd = tag.get("last_updated", "")
                if line_latest is None or upd > line_latest[0]:
                    line_latest = (upd, name, digest)
    return {
        "latest_digest": latest_digest,
        "latest_version": digest_to_version.get(latest_digest),
        "latest_updated": latest_updated,
        "digest_to_version": digest_to_version,
        # ветка 2.x — с ней сравнивается версия протокола AmneziaWG 2.0
        "line_latest_digest": line_latest[2] if line_latest else "",
        "line_latest_version": line_latest[1] if line_latest else None,
        "line_latest_updated": line_latest[0] if line_latest else "",
    }


# --- обновление AmneziaWG 2.0 -> 3.1 «на месте» -----------------------------
# Приложение AmneziaVPN знает только контейнеры amnezia-awg / amnezia-awg2 /
# amnezia-openvpn-cloak; третья версия у него — это ТОТ ЖЕ amnezia-awg2, но с
# protocol_version="3.1". Наш отдельный amnezia-awg3 приложение не видит вовсе,
# поэтому в полном доступе оно показывает старую 2.0 и просит переустановить
# контейнер. Обновление «на месте» приводит ноду к модели Amnezia: тот же
# контейнер и порт, но протокол 3.1.
#
# Клиенты СОХРАНЯЮТСЯ в конфиге и clientsTable (имена и адреса на месте), но
# подключаться перестают: обфускация сменилась. Их нужно перевыпустить — зато
# перевыпуск сохраняет имя и IP, а не заводит всё заново.


def upgrade_conf_to_31(conf_text: str, params: dict[str, object]) -> str:
    """Собирает конфиг 3.1 на месте старого: новые параметры обфускации, но
    ПРЕЖНИЕ PrivateKey, Address, ListenPort и все [Peer]-блоки."""
    keep_keys = ("PrivateKey", "Address", "ListenPort")
    kept: dict[str, str] = {}
    peers_part = ""
    idx = conf_text.find("[Peer]")
    iface_text = conf_text if idx == -1 else conf_text[:idx]
    if idx != -1:
        peers_part = conf_text[idx:]
    for line in iface_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip()
        if k in keep_keys:
            kept[k] = v
    missing = [k for k in keep_keys if k not in kept]
    if missing:
        raise ValueError(f"в конфиге нет обязательных полей: {', '.join(missing)}")

    lines = ["[Interface]", f"PrivateKey = {kept['PrivateKey']}",
             f"Address = {kept['Address']}", f"ListenPort = {kept['ListenPort']}"]
    lines += [f"{k} = {params[k]}" for k in _AWG3_ACTIVE_ORDER]
    lines += [f"# {k} = {params[k]}" for k in _AWG_CPS_KEYS]
    conf = "\n".join(lines) + "\n"
    if peers_part:
        conf += "\n" + peers_part.lstrip("\n")
    return conf


def subnet_from_conf(conf_text: str, default: str = SUBNET) -> str:
    """Подсеть туннеля из Address в конфиге.

    Правила NAT нельзя зашивать константой: обновляем в том числе контейнер,
    который панель взяла под управление у Amnezia или у прошлого админа, а там
    подсеть может быть любой. Промахнись — трафик клиентов не выйдет в интернет
    (туннель поднимется, но «интернета нет»).
    """
    m = re.search(r"^Address\s*=\s*([^,\s]+)", conf_text, re.M)
    if not m:
        return default
    try:
        return str(ipaddress.ip_interface(m.group(1)).network)
    except ValueError:
        return default


def build_script_upgrade31(conf_text: str, *, rebuild: bool = False, source: str | None = None) -> str:
    """Скрипт обновления контейнера amnezia-awg2 до протокола 3.1 на месте.

    Образ собирается из исходников 3.1 (в готовом образе Amnezia бинарей 3.1
    нет), конфиг подставляется уже готовым — его собрал upgrade_conf_to_31,
    сохранив ключ сервера, порт и всех пиров.

    rebuild=True - контейнер уже на 3.1, conf_text - его текущий конфиг как
    есть: пересобираем движок, клиенты остаются рабочими.

    source - конфиг, из которого собран conf_text. Сборка идет минуты, и клиента
    за это время могли выдать или отозвать: если конфиг в контейнере уже другой,
    замена отменяется, иначе вернулись бы отозванные и пропали новые.
    """
    source = conf_text if source is None else source
    digest = hashlib.sha256(source.strip().encode()).hexdigest()
    if rebuild:
        done = [
            'log "готово: amnezia-awg2 пересобран, конфиг 3.1 прежний"',
            'log "клиенты остаются рабочими; если висит без интернета - переподключиться"',
        ]
    else:
        done = [
            'log "готово: контейнер amnezia-awg2 теперь на протоколе 3.1"',
            'log "ВНИМАНИЕ: клиентам нужен перевыпуск — старые конфиги не подключатся"',
        ]
    subnet = subnet_from_conf(conf_text)
    bringup = _bringup(subnet)
    return "\n".join([
        "#!/bin/bash",
        "set -e",
        "trap 'echo DEPLOY_ERROR' ERR",
        f"D=/opt/amnezia/awg; BUILD=/opt/acontrol/build-awg31; "
        f"IMG={IMAGE_INPLACE_31}; CONT={CONTAINER}",
        'log(){ echo "[$(date +%H:%M:%S)] $*"; }',
        container_swap.SHELL,
        'ac_swap_begin "$CONT" "$IMG"',
        "",
        'log "[1/5] проверка: контейнер на месте"',
        'LIVE=$(sudo docker ps --format "{{.Names}}" | grep -x "$CONT" || true)',
        *([
            # контейнера нет, а конфиг 3.1 на хосте цел: собираем контейнер заново
            'if [ -z "$LIVE" ]; then PORT=$(sudo grep -iE "^ *ListenPort" "$D/awg0.conf" '
            '| head -1 | tr -dc "0-9"); fi',
        ] if rebuild else [
            '[ -n "$LIVE" ] || { echo "DEPLOY_ERROR: контейнер $CONT не найден"; exit 1; }',
        ]),
        # порт берём из живого контейнера — он должен остаться прежним, иначе
        # у существующих клиентов протухнет endpoint
        # без Go-шаблона: экранирование $p/$c через python-f-string и одинарные
        # кавычки bash ломает шаблон («unexpected \ in range» — поймано на ноде).
        # `docker port` печатает «47180/udp -> 0.0.0.0:47180» — берём первое число.
        '''[ -z "$LIVE" ] || PORT=$(sudo docker port "$CONT" | head -1 | grep -o "^[0-9]*")''',
        '[ -n "$PORT" ] || { echo "DEPLOY_ERROR: не определил порт"; exit 1; }',
        'log "порт сохраняем: $PORT"',
        "",
        'log "[2/5] сборка образа 3.1 из исходников"',
        'sudo mkdir -p "$BUILD" "$D"',
        f'echo {_b64(_dockerfile_v3())} | base64 -d | sudo tee "$BUILD/Dockerfile" >/dev/null',
        f'echo {_b64(_start_sh(subnet))} | base64 -d | sudo tee "$BUILD/start.sh" >/dev/null',
        *_v3_build_lines(3),
        "",
        'read_conf() { if [ -n "$LIVE" ]; then sudo docker exec "$CONT" sh -c '
        '"cat /opt/amnezia/awg/awg0.conf 2>/dev/null || cat /opt/amnezia/awg/wg0.conf"; '
        'else sudo cat "$D/awg0.conf"; fi; }',
        'NOW=$(read_conf) '
        '|| { echo "DEPLOY_ERROR: не прочитал конфиг контейнера"; exit 1; }',
        # как strip() на панели: края без пробельных символов
        'NOW=$(printf "%s" "$NOW" | sed -e "1s/^[[:space:]]*//" -e "\\$s/[[:space:]]*$//")',
        f'[ "$(printf "%s" "$NOW" | sha256sum | cut -d" " -f1)" = {digest} ] '
        '|| { echo "DEPLOY_ERROR: клиенты изменились во время сборки, повторите обновление"; exit 1; }',
        "",
        'log "[3/5] вытаскиваю ключи и таблицу клиентов из живого контейнера"',
        # конфиг мог лежать ВНУТРИ контейнера, а не на хост-маунте — забираем
        # оттуда, иначе после пересоздания потеряли бы ключ сервера и клиентов
        '  [ -z "$LIVE" ] || for f in clientsTable wireguard_server_private_key.key '
        'wireguard_server_public_key.key wireguard_psk.key; do',
        '    B=$(sudo docker exec "$CONT" cat "/opt/amnezia/awg/$f" 2>/dev/null '
        '| base64 -w0 2>/dev/null || true);',
        '    [ -z "$B" ] || { echo "$B" | base64 -d | sudo tee "$D/$f.new" >/dev/null '
        '&& sudo mv -f "$D/$f.new" "$D/$f"; } || { sudo rm -f "$D/$f.new"; '
        'echo "DEPLOY_ERROR: не удалось сохранить $f на диск"; exit 1; }',
        '  done',
        "",
        'log "[4/5] ставлю конфиг 3.1 (ключ сервера, порт и клиенты сохранены)"',
        'ac_keep "$D/awg0.conf" || { echo "DEPLOY_ERROR: не удалось сохранить прежний конфиг"; exit 1; }',
        # сбой не последней команды в && не останавливает set -e: полный диск
        # приводил к замене контейнера со старым конфигом
        f'{{ echo {_b64(conf_text)} | base64 -d | sudo tee "$D/awg0.conf.new" >/dev/null '
        '&& sudo mv -f "$D/awg0.conf.new" "$D/awg0.conf"; } || { sudo rm -f "$D/awg0.conf.new"; '
        'echo "DEPLOY_ERROR: не удалось записать конфиг 3.1 на диск"; exit 1; }',
        *_replace_lines(),
        'ac_set_aside $RM || { echo "DEPLOY_ERROR: не удалось остановить прежний контейнер"; exit 1; }',
        "AC_NEW=1",
        "sudo docker run -d --name $CONT --restart always --privileged \\",
        "  --cap-add NET_ADMIN --cap-add SYS_MODULE \\",
        "  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\",
        '  -v "$D":/opt/amnezia/awg "${AC_PUB[@]}" $IMG >/dev/null '
        # не запустился - убираем созданный контейнер: иначе он висит в "created"
        # с ошибкой (мониторинг алертит, а повтор упирается в занятое имя)
        '|| { sudo docker rm -f $CONT >/dev/null 2>&1; echo "DEPLOY_ERROR: run"; exit 1; }',
        'ac_dns || { echo "DEPLOY_ERROR: amnezia-dns-net"; exit 1; }',
        "sleep 5",
        "",
        'log "[5/5] подъём awg0 + NAT"',
        f'sudo docker exec $CONT sh -c {_shell_quote(bringup)}',
        'AWGSHOW=$(sudo docker exec $CONT awg show awg0 2>/dev/null || true)',
        'if ! printf "%s" "$AWGSHOW" | grep -qE "listening port"; then '
        'echo "READBACK: awg0 не поднялся"; echo DEPLOY_ERROR; exit 1; fi',
        'printf "%s" "$AWGSHOW" | grep -E "interface|listening" || true',
        "ac_open udp",
        "ac_done",
        *done,
        "echo DEPLOY_DONE",
    ]) + "\n"
