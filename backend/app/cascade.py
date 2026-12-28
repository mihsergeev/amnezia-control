"""Каскад из двух серверов: клиенты подключаются ко входу, в интернет выходят
с адреса выхода. Адреса и домены страны входа вход выпускает напрямую.

Устройство на нодах (все в /opt/acontrol/cascade, службы systemd):
- вход: шлюз acontrol-cascade (xray-core в сети хоста). Исходящий трафик
  VPN-контейнеров с docker0 и amnezia-dns-net заворачивается в него через tproxy
  (cascade-tproxy.sh), он раскладывает по геобазам runetfreedom: сайты страны
  входа напрямую, остальное на выход. Если шлюз лежит, трафик клиентов не уходит
  никуда, утечки мимо выхода нет;
- связь вход -> выход одна из двух:
  vless - VLESS Reality до контейнера acontrol-cascade-exit на выходе. Снаружи
          похоже на HTTPS, но бывают провайдеры, где TCP в сеть выхода
          замерзает после нескольких десятков килобайт отправки;
  gre   - голый GRE-туннель acgre (gre-tun.sh), выход маскарадит сеть туннеля.
          IP-протокол 47 такие фильтры не трогают, но шифрования нет.

Сначала ставится выход, потом вход; tproxy на входе включается последним,
после проверки, что через шлюз открывается интернет. До этого клиенты входа
ходят напрямую, как раньше.
"""

import asyncio
import base64
import ipaddress
import json
import os
import random
import re
import shlex
import uuid

import asyncssh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app import cascade_awg, cascade_exit, cascade_gateway, cascade_routes, docker_install, registry_pull, ssh_host
from app.cascade_underlay import CASCADE_PROBE_COMMAND
from app.config import get_settings

# Оба конца каскада обновляются вместе; наш chrome-профиль поддерживает
# X25519MLKEM768. UUID и ключи каскада при обновлении сохраняются.
# Tag plus digest: a tag on GHCR can be moved, the digest cannot. The digest is the
# one already running on production cascades (checked 2026-12-26).
XRAY_VERSION = "26.12.22"
XRAY_DIGEST = "sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7"
XRAY_IMAGE = f"ghcr.io/xtls/xray-core:{XRAY_VERSION}@{XRAY_DIGEST}"
XRAY_PULL_SECONDS = (55, 45, 35)


def xray_image_refs() -> tuple[str, ...]:
    mirror = get_settings().xray_registry_mirror
    if not mirror or mirror == "ghcr.io/xtls/xray-core":
        return (XRAY_IMAGE,)
    return XRAY_IMAGE, f"{mirror}@{XRAY_DIGEST}"


def xray_pull_command(refs: tuple[str, ...]) -> str:
    primary, fallback, retry = XRAY_PULL_SECONDS
    return f"ac_image_pull {primary} {fallback} {retry} {shlex.join(refs)}"


def xray_install_image() -> str:
    return (
        f'XRAY_REF=$({xray_pull_command(xray_image_refs())}) '
        '|| fail "$(ac_image_pull_error "$?")"'
    )


def xray_cached_image() -> str:
    """Prefer a local pinned image while preserving the daemon's cold-start pull."""
    return (
        registry_pull.CACHE_SHELL
        + f'\nXRAY_REF=$(ac_image_cached {shlex.join(xray_image_refs())})'
        + f' || XRAY_REF={shlex.quote(XRAY_IMAGE)}'
    )


DIR = "/opt/acontrol/cascade"
EXIT_DIR = "/opt/acontrol/cascade-exit"
GATEWAY = "acontrol-cascade"
EXIT_CONTAINER = "acontrol-cascade-exit"
GRE_IF = "acgre"
GRE_DEFAULTS = "/etc/default/acontrol-gre"
TPROXY_PORT = 12350
SOCKS_PORT = 10818
DOMAIN_STRATEGY = "AsIs"
# Installed gateways still on the old strategy are moved by cascadewatch.
_STRATEGY_PY = "import json,sys;print(json.load(open(sys.argv[1])).get('routing',{}).get('domainStrategy','AsIs'))"
# Addresses the gateway never forwards (the entry's own LAN, loopback, link-local
# and cloud metadata, carrier NAT, multicast, reserved). Listed explicitly instead
# of geoip:private: the gateway's geo databases are a third-party download, and an
# altered "private" list would open the entry's internal networks to VPN clients.
PRIVATE_NETS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
]
PRIVATE_RULE = {"ip": PRIVATE_NETS, "outboundTag": "block"}
LEGACY_PRIVATE_RULE = {"ip": ["geoip:private"], "outboundTag": "block"}
# Installed gateways still on geoip:private are moved by cascadewatch.
_PRIVATE_PY = ("import json,sys;r=json.load(open(sys.argv[1])).get('routing',{}).get('rules',[]);"
               "print('geoip' if r and r[0].get('ip')==['geoip:private'] else 'explicit')")
# метки и таблицы маршрутизации - свои, чтобы не задеть чужие правила на ноде
TPROXY_MARK = "0x100"
TPROXY_TABLE = 241
GRE_MARK = 0x200
GRE_TABLE = 242
REALITY_SITE = "www.googletagmanager.com"
# порты VLESS на выходе по порядку предпочтения: 443 похож на обычный HTTPS
VLESS_PORTS = (443, 8443, 2083, 2096)
TAG = "cascade"  # каталог деплоя на нодах ($HOME/.acontrol/cascade)
TRANSPORTS = ("vless", "gre", "awg")
# ревизия скриптов входа: проверка видит старую и обновляет их на месте
# (upgrade_entry), без переустановки каскада
SCRIPTS_REV = "17"

# проверка канала: сколько отправляем со входа на выход и сколько ждем
PROBE_BYTES = 20 * 1024 * 1024
PROBE_SECONDS = 15
# меньше этого дошло - канал замерзает (у таких фильтров обрыв на десятках кб)
PROBE_OK_BYTES = 2 * 1024 * 1024
PROBE_GRE_IF = "acgretst"


class CascadeError(Exception):
    pass


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def inner_net(cascade_id: int) -> tuple[str, str, str]:
    """(сеть, адрес входа, адрес выхода) внутри GRE: своя /30 на каждый каскад."""
    n = cascade_id % 254 + 1
    return f"10.99.{n}.0/30", f"10.99.{n}.1/30", f"10.99.{n}.2/30"


def new_vless_params() -> dict[str, str]:
    key = X25519PrivateKey.generate()

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    priv = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {
        "uuid": str(uuid.uuid4()),
        "private_key": b64(priv),
        "public_key": b64(pub),
        "short_id": os.urandom(8).hex(),
        "sni": REALITY_SITE,
    }


# --- скрипты на нодах --------------------------------------------------------

_GRE_TUN_SH = r"""#!/bin/sh
# rev @REV@
# Amnezia Control: GRE-туннель каскада. Параметры в @DEFAULTS@:
#   IF, LOCAL, REMOTE, INNER (адрес/30 внутри туннеля), ROLE=entry|exit
#   entry: трафик с меткой MARK уходит в туннель (таблица TABLE), без туннеля никуда
#   exit:  выпускает сеть туннеля NET в интернет через EGRESS
#   gre-tun.sh up|down|status
set -u
. @DEFAULTS@
case "$REMOTE" in *:*) PEER_IPTABLES=ip6tables;; *) PEER_IPTABLES=iptables;; esac
# The optional GRE key adds four bytes to the outer IP + GRE header.
MTU=1476
[ "$PEER_IPTABLES" != ip6tables ] || MTU=1456
[ -z "${KEY:-}" ] || MTU=$((MTU-4))

rule() { t=$1; shift; iptables -t "$t" -C "$@" 2>/dev/null || iptables -t "$t" -I "$@"; }
unrule() { t=$1; shift; while iptables -t "$t" -D "$@" 2>/dev/null; do :; done; }
peer_rule() { "$PEER_IPTABLES" -C INPUT "$@" 2>/dev/null || "$PEER_IPTABLES" -I INPUT "$@"; }
peer_unrule() { while "$PEER_IPTABLES" -D INPUT "$@" 2>/dev/null; do :; done; }

up() {
  if [ "$PEER_IPTABLES" = ip6tables ]; then modprobe ip6_gre 2>/dev/null || true
  else modprobe ip_gre 2>/dev/null || true; fi
  if ! ip link show "$IF" >/dev/null 2>&1; then
    if [ "$PEER_IPTABLES" = ip6tables ]; then
      if [ -n "${KEY:-}" ]; then ip link add "$IF" type ip6gre local "$LOCAL" remote "$REMOTE" key "$KEY" hoplimit 64 encaplimit none || exit 1
      else ip link add "$IF" type ip6gre local "$LOCAL" remote "$REMOTE" hoplimit 64 encaplimit none || exit 1; fi
    elif [ -n "${KEY:-}" ]; then ip tunnel add "$IF" mode gre local "$LOCAL" remote "$REMOTE" key "$KEY" ttl 64 || exit 1
    else ip tunnel add "$IF" mode gre local "$LOCAL" remote "$REMOTE" ttl 64 || exit 1; fi
  fi
  ip addr replace "$INNER" dev "$IF"
  ip link set "$IF" mtu "$MTU" up
  # ответы из туннеля приходят с внешних адресов, строгий rp_filter их бы выкинул
  sysctl -qw "net.ipv4.conf.$IF.rp_filter=2"
  peer_rule -p gre -s "$REMOTE" -j ACCEPT
  rule mangle FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  rule mangle FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  if [ "$ROLE" = exit ]; then
    sysctl -qw net.ipv4.ip_forward=1
    rule filter FORWARD -i "$IF" -o "$EGRESS" -j ACCEPT
    rule filter FORWARD -i "$EGRESS" -o "$IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    rule nat POSTROUTING -s "$NET" -o "$EGRESS" -j MASQUERADE
  else
    ip route replace default dev "$IF" table "$TABLE"
    # туннеля нет - таблица пустая, помеченный трафик упирается в unreachable
    ip rule show | grep -q "fwmark $MARK lookup $TABLE" || ip rule add fwmark "$MARK" lookup "$TABLE" pref 1010
    ip rule show | grep -q "fwmark $MARK unreachable" || ip rule add fwmark "$MARK" unreachable pref 1011
    # обе ip rule networkd снимает на networkctl reconfigure и netplan apply,
    # тогда помеченное ушло бы напрямую с адреса входа. Пока heal не вернет,
    # выбрасываем. Сам GRE не трогаем: внешний пакет может унаследовать метку
    rule filter OUTPUT -m mark --mark "$MARK" ! -o "$IF" ! -p gre -j DROP
  fi
}

# вызывается таймером: все на месте - ничего не трогаем, иначе ставим заново
heal() {
  if ip link show "$IF" >/dev/null 2>&1; then
    # Repair only the old keyed IPv4 default. Lower/custom MTUs may be needed
    # by an existing underlay and must not be raised by the periodic check.
    if [ "$PEER_IPTABLES" = iptables ] && [ -n "${KEY:-}" ] \
       && ip -o link show "$IF" 2>/dev/null | grep -q ' mtu 1476 '; then
      ip link set "$IF" mtu "$MTU" || return 1
    fi
    [ "$ROLE" = exit ] && return 0
    ip rule show | grep -q "fwmark $MARK lookup $TABLE" \
      && ip rule show | grep -q "fwmark $MARK unreachable" \
      && ip route show table "$TABLE" | grep -q "^default dev $IF" \
      && iptables -C OUTPUT -m mark --mark "$MARK" ! -o "$IF" ! -p gre -j DROP 2>/dev/null \
      && return 0
  fi
  up
  logger -t acontrol-cascade "GRE tunnel rules restored"
}

down() {
  if [ "$ROLE" = exit ]; then
    unrule filter FORWARD -i "$IF" -o "$EGRESS" -j ACCEPT
    unrule filter FORWARD -i "$EGRESS" -o "$IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    unrule nat POSTROUTING -s "$NET" -o "$EGRESS" -j MASQUERADE
  else
    unrule filter OUTPUT -m mark --mark "$MARK" ! -o "$IF" ! -p gre -j DROP
    while ip rule del fwmark "$MARK" lookup "$TABLE" 2>/dev/null; do :; done
    while ip rule del fwmark "$MARK" unreachable 2>/dev/null; do :; done
    ip route flush table "$TABLE" 2>/dev/null || true
  fi
  peer_unrule -p gre -s "$REMOTE" -j ACCEPT
  unrule mangle FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  unrule mangle FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  ip link del "$IF" 2>/dev/null || true
}

status() {
  ip -br a show "$IF" 2>/dev/null || echo "no $IF"
  [ "$ROLE" = exit ] || ip rule show | grep "fwmark $MARK" || echo "no ip rule"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  heal) heal ;;
  status) status ;;
  *) echo "usage: $0 up|down|heal|status" >&2; exit 2 ;;
esac
"""

_GRE_UNIT = """[Unit]
Description=Amnezia Control: cascade GRE tunnel
After=network-online.target systemd-networkd.service
Wants=network-online.target
# без PartOf=systemd-networkd: остановка юнита снимала и запрет прямого выхода, а
# пропавшие после рестарта networkd ip rule возвращает служба heal

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=@DIR@/gre-tun.sh up
ExecStop=@DIR@/gre-tun.sh down

[Install]
WantedBy=multi-user.target
"""

_TPROXY_SH = r"""#!/bin/sh
# rev @REV@
# Amnezia Control: заворачивает исходящий трафик VPN-контейнеров в шлюз каскада
# (tproxy на 127.0.0.1:@PORT@). Дальше шлюз решает, куда выпустить.
#   cascade-tproxy.sh up|guard|down|preflight|heal|status
set -u
SAVED=@DIR@/bridges
PORT=@PORT@
MARK=@MARK@
TABLE=@TABLE@
CHAIN=ACONTROL_CASCADE
CHAIN6=ACONTROL_CASCADE6
NFT=acontrol_cascade
# не трогаем локальные и служебные сети (в т.ч. docker) и адреса самой ноды
SKIP="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4"
SKIP6="fe80::/10 fc00::/7 ff00::/8"

# мосты, через которые VPN-контейнеры выходят в интернет. Приложение Amnezia
# подключает их еще и к amnezia-dns-net, и тогда docker ведет маршрут по
# умолчанию через нее (первая сеть по алфавиту), а не через docker0
bridges() {
  # до запуска Docker спрашивать его нельзя: guard идет раньше docker.service
  if [ -n "${GUARD:-}" ]; then { echo docker0; cat "$SAVED" 2>/dev/null; } | sort -u; return 0; fi
  echo docker0
  if ! l=$(docker network inspect -f '{{.Id}}|{{index .Options "com.docker.network.bridge.name"}}' amnezia-dns-net 2>/dev/null); then
    # сети нет или Docker не ответил. Во втором случае список прежний: сокращенный
    # guard после перезагрузки пропустил бы клиентов этой сети мимо каскада
    docker network ls -q >/dev/null 2>&1 || grep -vx docker0 "$SAVED" 2>/dev/null
    return 0
  fi
  name=${l#*|}
  # имя моста не задано - docker печатает "<no value>", мост тогда br-<начало id>
  case "$name" in ""|"<no value>") name="br-$(echo "${l%%|*}" | cut -c1-12)" ;; esac
  ip link show "$name" >/dev/null 2>&1 && echo "$name"
}

up() {
  nft_ok || nft_up || logger -t acontrol-cascade "no nftables guard: clients may bypass the cascade while firewalld reloads"
  modprobe xt_TPROXY 2>/dev/null || true
  policy_ok || policy || return 1
  ip route replace local 0.0.0.0/0 dev lo table $TABLE || return 1
  failed=0
  chain_ok || chain || failed=1
  jumps || failed=1
  v6_ok || v6_up || ! v6_used || failed=1
  return $failed
}

# Шлюз берет только IPv4. Если в сети Docker включен IPv6, Xray в контейнере выходил бы
# по нему с адреса входа, мимо каскада: наружу его не пускаем, клиенты идут по IPv4.
# FORWARD, а не PREROUTING: обмен с самой нодой и между контейнерами не задет.
# Ответы на входящие по IPv6 к опубликованным портам проходят
v6_on() { [ -e /proc/net/if_inet6 ] && command -v ip6tables >/dev/null 2>&1; }

v6_used() {
  for IF in $(bridges); do
    ip -6 -o addr show dev "$IF" scope global 2>/dev/null | grep -q inet6 && return 0
  done
  return 1
}

v6_rules() {
  for net in $SKIP6; do echo "-A $CHAIN6 -d $net -j RETURN"; done
  echo "-A $CHAIN6 -m conntrack --ctdir REPLY -j RETURN"
  echo "-A $CHAIN6 -j DROP"
}

v6_ok() {
  v6_on || return 0
  ip6tables -w -t mangle -C $CHAIN6 -j DROP 2>/dev/null || return 1
  for IF in $(bridges); do
    ip6tables -w -t mangle -C FORWARD -i $IF ! -o $IF -j $CHAIN6 2>/dev/null || return 1
  done
}

v6_table() { echo "*mangle"; echo ":$CHAIN6 - [0:0]"; v6_rules; echo COMMIT; }

v6_up() {
  v6_table | ip6tables-restore -w 5 -n 2>/dev/null || v6_table | ip6tables-restore -n 2>/dev/null || return 1
  for IF in $(bridges); do
    ip6tables -w -t mangle -C FORWARD -i $IF ! -o $IF -j $CHAIN6 2>/dev/null ||
      ip6tables -w -t mangle -A FORWARD -i $IF ! -o $IF -j $CHAIN6 2>/dev/null || return 1
  done
}

# firewalld при запуске, а с direct-правилами или FirewallBackend=iptables и при
# каждом --reload стирает чужие таблицы iptables. Наши вернет heal, но до него
# клиенты выходили бы с адреса входа. Повторяем запрет в своей таблице nftables, ее
# firewalld не трогает. Список мостов - в комментарии к последнему правилу
nft_list() { nft list table inet $NFT 2>/dev/null; }

nft_names() { echo "acontrol" $(bridges); }

nft_ok() {
  command -v nft >/dev/null 2>&1 || return 0
  if table=$(nft_list); then
    printf '%s\n' "$table" | grep -qF "comment \"$(nft_names)\""
  else
    ! systemctl is-active -q firewalld 2>/dev/null && ! systemctl is-enabled -q firewalld 2>/dev/null
  fi
}

commas() { echo "$@" | sed 's/ /, /g'; }

nft_up() {
  nft_preflight || return 1
  nft -f - 2>/dev/null <<EOF
table inet $NFT
delete table inet $NFT
table inet $NFT {
  chain forward {
    type filter hook forward priority -150; policy accept;
    iifname != { $(commas $(bridges)) } accept
    ip daddr { $(commas $SKIP) } accept
    ct status dnat accept
    ip6 daddr { $(commas $SKIP6) } accept
    meta nfproto ipv6 ct direction reply accept
    counter drop comment "$(nft_names)"
  }
}
EOF
}

# a table with the reserved name but without our comment belongs to somebody else
nft_preflight() {
  command -v nft >/dev/null 2>&1 || return 0
  table=$(nft_list) || return 0
  printf '%s\n' "$table" | grep -qF 'comment "acontrol '
}

nft_down() {
  command -v nft >/dev/null 2>&1 && nft_list >/dev/null || return 0
  nft delete table inet $NFT
}

# Docker поднимает VPN-контейнеры раньше, чем стартует основной юнит. Правила
# ставим до него: пока шлюза нет, пакеты клиентов отбрасываются, а не идут мимо
guard() {
  systemctl is-enabled -q acontrol-cascade-tproxy.service 2>/dev/null || return 0
  GUARD=1
  # Шлюз Docker поднимет раньше, чем появится туннель. Его помеченный трафик ушел бы
  # напрямую: ставим тот же запрет, что и сам туннель, он же его потом и снимет
  if grep -qsx 'ROLE=entry' @AWG_ENV@; then
    link_only -o @AWG_IF@ || return 1
  elif grep -qsx 'ROLE=entry' @DEFAULTS@; then
    link_only -o @GRE_IF@ ! -p gre || return 1
  fi
  up
}

link_only() {
  iptables -w -C OUTPUT -m mark --mark @LINK_MARK@ ! "$@" -j DROP 2>/dev/null ||
    iptables -w -I OUTPUT 1 -m mark --mark @LINK_MARK@ ! "$@" -j DROP
}

# Метка ведет пакет клиента в шлюз (таблица $TABLE). wg-quick и Tailscale включают на
# хосте src_valid_mark=1: ядро ищет с этой меткой и обратный путь к клиенту, видит
# вместо моста lo и молча отбрасывает пакет. Обратный поиск ядро делает с iif lo,
# его и отправляем в main. Правило без pref встает перед остальными, порядок важен
policy_ok() {
  ip rule show | awk -v m="$MARK" -v t="$TABLE" '
    $0 ~ "fwmark " m " iif lo lookup (main|254)" && !gw { src=1 }
    $0 ~ "fwmark " m " lookup " t "([^0-9]|$)" { gw=1 }
    END { exit !(src && gw) }'
}

policy() {
  ip rule show | grep -q "fwmark $MARK lookup $TABLE" || ip rule add fwmark $MARK lookup $TABLE || return 1
  ip rule del fwmark $MARK iif lo lookup main 2>/dev/null
  ip rule add fwmark $MARK iif lo lookup main
}

chain_rules() {
  echo "*mangle"
  echo ":$CHAIN - [0:0]"
  for net in $SKIP; do echo "-A $CHAIN -d $net -j RETURN"; done
  # адреса самой ноды: LOCAL верен и до настройки сети, и после смены адреса
  echo "-A $CHAIN -m addrtype --dst-type LOCAL -j RETURN"
  # ответы контейнеров на входящие к опубликованным портам
  echo "-A $CHAIN -m conntrack --ctstate DNAT -j RETURN"
  if [ "$1" = full ]; then
    for proto in tcp udp; do
      echo "-A $CHAIN -p $proto -j TPROXY --on-ip 127.0.0.1 --on-port $PORT --tproxy-mark $MARK/$MARK"
    done
  fi
  # tproxy принимает только TCP и UDP: остальной трафик клиентов (ping, ESP, GRE)
  # ушел бы мимо шлюза с адреса входа. Локальные и служебные сети пропущены раньше,
  # поэтому ping шлюза туннеля и docker работает
  echo "-A $CHAIN -j DROP"
  echo COMMIT
}

restore_chain() {
  chain_rules "$1" | iptables-restore -w 5 -n 2>/dev/null || chain_rules "$1" | iptables-restore -n
}

# цепочка с нуля, одной подменой: по правилу ее заполнять нельзя, в это окно
# клиенты выходили мимо каскада
chain() {
  restore_chain full && return 0
  # ядро без TPROXY (бывает после его обновления): клиенты остаются без интернета,
  # но не выходят мимо каскада
  restore_chain drop
  return 1
}

chain_ok() {
  [ "$(iptables -t mangle -S $CHAIN 2>/dev/null | grep -c -- '-j TPROXY')" = 2 ] || return 1
  # цепочка прошлой ревизии без общего запрета: дописываем его в конец
  iptables -t mangle -C $CHAIN -j DROP 2>/dev/null || iptables -t mangle -A $CHAIN -j DROP
}

# переходы в цепочку с мостов: только недостающие (-C || -A/-I)
jumps() {
  names=$(bridges)
  if [ -z "${GUARD:-}" ] && [ "$(cat "$SAVED" 2>/dev/null)" != "$names" ]; then
    echo "$names" > "$SAVED.new" && mv -f "$SAVED.new" "$SAVED"
  fi
  for IF in $names; do
    iptables -t mangle -C PREROUTING -i $IF -j $CHAIN 2>/dev/null || iptables -t mangle -A PREROUTING -i $IF -j $CHAIN || return 1
    # INPUT бывает по умолчанию DROP (ufw): пропускаем то, что завернули в шлюз
    iptables -C INPUT -i $IF -m mark --mark $MARK/$MARK -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i $IF -m mark --mark $MARK/$MARK -j ACCEPT || return 1
  done
}

# heal зовет служба раз в 20 секунд: все на месте - ничего не трогаем. networkd
# снимает чужие ip rule на networkctl reconfigure и netplan apply, сам при этом не
# перезапускаясь. Утечки тогда нет (ядро не пересылает пакеты, уже отданные
# сокету шлюза), но у клиентов пропадает интернет
heal() {
  nft_ok || { nft_up && logger -t acontrol-cascade "nftables guard restored"; }
  if ! v6_ok; then
    if v6_up; then logger -t acontrol-cascade "IPv6 rules restored"; elif v6_used; then v6_failed=1; fi
  fi
  heal_v4 || return 1
  [ -z "${v6_failed:-}" ]
}

heal_v4() {
  ok=1
  policy_ok || { ok=0; policy || return 1; }
  ip route show table $TABLE | grep -q "^local default" || { ok=0; ip route replace local 0.0.0.0/0 dev lo table $TABLE || return 1; }
  # цепочку собираем заново, только если в ней нет заворота в шлюз (пропала или
  # чужой iptables-restore)
  if ! chain_ok; then
    ok=0
    chain || { jumps; return 1; }
  fi
  [ "$(cat "$SAVED" 2>/dev/null)" = "$(bridges)" ] || ok=0
  for IF in $(bridges); do
    iptables -t mangle -C PREROUTING -i $IF -j $CHAIN 2>/dev/null || ok=0
    iptables -C INPUT -i $IF -m mark --mark $MARK/$MARK -j ACCEPT 2>/dev/null || ok=0
  done
  [ $ok = 1 ] && return 0
  jumps || return 1
  logger -t acontrol-cascade "tproxy rules restored"
}

tproxy_preflight() {
  mangle_rules=$(iptables -w -t mangle -S) || return 1
  # A reserved name can still contain operator-owned rules. Accept only the
  # rules our setup emits, including an incomplete chain from a failed setup.
  printf '%s\n' "$mangle_rules" | awk -v chain="$CHAIN" -v skip="$SKIP" -v port="$PORT" -v mark="$MARK/$MARK" '
    BEGIN { split(skip, nets, " "); for (i in nets) allowed[nets[i]]=1 }
    $1 != "-A" || $2 != chain { next }
    NF == 6 && $3 == "-d" && $5 == "-j" && $6 == "RETURN" &&
      ($4 in allowed || $4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/32$/) { next }
    $0 == "-A " chain " -m conntrack --ctstate DNAT -j RETURN" { next }
    $0 == "-A " chain " -m addrtype --dst-type LOCAL -j RETURN" { next }
    $0 == "-A " chain " -p icmp -j DROP" || $0 == "-A " chain " -j DROP" { next }
    NF == 12 && $3 == "-p" && ($4 == "tcp" || $4 == "udp") && $5 == "-j" && $6 == "TPROXY" {
      for (i=7; i<=NF; i+=2) options[$i]=$(i+1)
      if (options["--on-port"] == port && options["--on-ip"] == "127.0.0.1" && options["--tproxy-mark"] == mark) {
        for (i in options) delete options[i]
        next
      }
    }
    { exit 1 }
  ' || return 1
  jump_pattern="^-A PREROUTING -i \([a-zA-Z0-9_.:-][a-zA-Z0-9_.:-]*\) -j $CHAIN$"
  foreign_refs=$(printf '%s\n' "$mangle_rules" | grep -E " -[jg] $CHAIN( |$)" | sed "/$jump_pattern/d")
  [ -z "$foreign_refs" ] || return 1
  jump_ifaces=$(printf '%s\n' "$mangle_rules" | sed -n "s/$jump_pattern/\1/p")
  [ -n "$jump_ifaces" ] || return 0
  known_bridges=$(bridges)
  links=''
  for iface in $jump_ifaces; do
    printf '%s\n' "$known_bridges" | grep -Fxq -- "$iface" && continue
    # Only absent default Docker bridges can be stale Amnezia networks.
    printf '%s\n' "$iface" | grep -Eq '^br-[0-9a-f]{12}$' || return 1
    [ -n "$links" ] || links=$(ip -o link show) || return 1
    if printf '%s\n' "$links" | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -Fxq -- "$iface"; then
      return 1
    fi
  done
}

policy_preflight() {
  policy_rules=$(ip -N -4 rule show) || return 1
  policy_pattern="^\([0-9][0-9]*\):[[:space:]]*from all fwmark $MARK lookup $TABLE[[:space:]]*$"
  routes=$(ip -N -4 route show table all type local) || return 1
  # Numeric output prints RTN_LOCAL as 2 and keeps table IDs independent of rt_tables.
  local_route_pattern="^2 default dev lo table $TABLE scope 254[[:space:]]*$"
  if printf '%s\n' "$routes" | grep -Eq "$local_route_pattern"; then
    foreign_policy=$(printf '%s\n' "$policy_rules" | grep -E " lookup $TABLE([[:space:]]|$)" | sed "/$policy_pattern/d")
    [ -z "$foreign_policy" ] || return 1
  fi
}

# Like the IPv4 chain: only the rules our setup emits may be in it.
v6_preflight() {
  rules6=''
  v6_on || return 0
  # no mangle table for IPv6 in this kernel: there is nothing of ours either
  rules6=$(ip6tables -w -t mangle -S 2>/dev/null) || { rules6=''; return 0; }
  jump6="^-A FORWARD -i \([a-zA-Z0-9_.:-][a-zA-Z0-9_.:-]*\) ! -o \1 -j $CHAIN6$"
  foreign6=$(printf '%s\n' "$rules6" | grep -E "^-A $CHAIN6 | -[jg] $CHAIN6( |$)" |
    grep -vxF -- "$(v6_rules)" | sed "/$jump6/d")
  [ -z "$foreign6" ]
}

v6_down() {
  [ -n "$rules6" ] || return 0
  for iface in $(printf '%s\n' "$rules6" | sed -n "s/$jump6/\1/p"); do
    ip6tables -w -t mangle -D FORWARD -i "$iface" ! -o "$iface" -j "$CHAIN6" || return 1
  done
  printf '%s\n' "$rules6" | grep -Fxq -- "-N $CHAIN6" || return 0
  printf '%s\n' "$rules6" | sed -n "s/^-A $CHAIN6 //p" | while IFS= read -r spec; do
    set -- $spec
    ip6tables -w -t mangle -D "$CHAIN6" "$@" || exit 1
  done || return 1
  ip6tables -w -t mangle -X "$CHAIN6"
}

preflight() {
  if command -v iptables >/dev/null; then tproxy_preflight || return 1; fi
  v6_preflight || return 1
  nft_preflight || return 1
  policy_preflight
}

down() {
  preflight || return 1
  v6_down || return 1
  nft_down || return 1
  if command -v iptables >/dev/null; then
    rules=$(iptables -w -S INPUT) || return 1
    # The cascade jump is the ownership evidence for an unlabelled INPUT rule.
    printf '%s\n' "$rules" | sed -n "s/^-A INPUT -i \([^ ]*\) -m mark --mark $MARK\/$MARK -j ACCEPT$/\1/p" | while read -r iface; do
      printf '%s\n' "$jump_ifaces" | grep -Fxq -- "$iface" || continue
      iptables -w -D INPUT -i "$iface" -m mark --mark "$MARK/$MARK" -j ACCEPT || exit 1
    done || return 1
    for iface in $jump_ifaces; do
      iptables -w -t mangle -D PREROUTING -i "$iface" -j "$CHAIN" || return 1
    done
    rules=$(iptables -w -t mangle -S) || return 1
    if printf '%s\n' "$rules" | grep -Eq " -[jg] $CHAIN( |$)"; then return 1; fi
    if printf '%s\n' "$rules" | grep -Fxq -- "-N $CHAIN"; then
      # Delete the checked rules by spec. A rule added after preflight must
      # leave the chain busy rather than being flushed with our rules.
      printf '%s\n' "$mangle_rules" | sed -n "s/^-A $CHAIN //p" | while IFS= read -r spec; do
        set -- $spec
        iptables -w -t mangle -D "$CHAIN" "$@" || exit 1
      done || return 1
      iptables -w -t mangle -X "$CHAIN" || return 1
    fi
  fi
  printf '%s\n' "$policy_rules" | sed -n "s/$policy_pattern/\1/p" | while read -r priority; do
    ip -4 rule del pref "$priority" from all fwmark "$MARK" lookup "$TABLE" || exit 1
  done || return 1
  printf '%s\n' "$policy_rules" | sed -n "s/^\([0-9][0-9]*\):[[:space:]]*from all fwmark $MARK iif lo lookup 254[[:space:]]*$/\1/p" |
    while read -r priority; do
      ip -4 rule del pref "$priority" from all fwmark "$MARK" iif lo lookup main || exit 1
    done || return 1
  if printf '%s\n' "$routes" | grep -Eq "$local_route_pattern"; then
    ip -4 route del local default dev lo table "$TABLE" || return 1
  fi
}

status() {
  ip rule show | grep "lookup $TABLE" || echo "no ip rule"
  iptables -t mangle -S PREROUTING | grep $CHAIN || echo "no PREROUTING jump"
}

case "${1:-}" in
  up) up ;;
  guard) guard ;;
  down) down ;;
  preflight) preflight ;;
  heal) heal ;;
  status) status ;;
  *) echo "usage: $0 up|guard|down|preflight|heal|status" >&2; exit 2 ;;
esac
"""

_TPROXY_UNIT = """[Unit]
Description=Amnezia Control: VPN containers egress into the cascade gateway
After=network-online.target docker.service ufw.service systemd-networkd.service
Wants=network-online.target docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=@DIR@/cascade-tproxy.sh up
ExecStop=@DIR@/cascade-tproxy.sh down

[Install]
WantedBy=multi-user.target
"""

_GUARD_UNIT = """[Unit]
Description=Amnezia Control: no direct egress for VPN containers before the cascade starts
After=ufw.service firewalld.service netfilter-persistent.service iptables.service nftables.service
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=@DIR@/cascade-tproxy.sh guard

[Install]
WantedBy=multi-user.target
"""

# циклом в одной службе, а не таймером: таймер раз в 20 секунд засорял бы журнал
_HEAL_UNIT = """[Unit]
Description=Amnezia Control: restore cascade routing rules if they are gone
After=acontrol-cascade-tproxy.service acontrol-gre.service

[Service]
ExecStart=/bin/sh -c 'while :; do if systemctl is-active -q acontrol-cascade-tproxy.service || systemctl is-failed -q acontrol-cascade-tproxy.service; then @DIR@/cascade-tproxy.sh heal && if systemctl is-failed -q acontrol-cascade-tproxy.service; then systemctl start acontrol-cascade-tproxy.service; fi; fi; if systemctl is-active -q acontrol-gre.service; then @DIR@/gre-tun.sh heal; fi; sleep 20; done'
Restart=always
RestartSec=20

[Install]
WantedBy=multi-user.target
"""

_GEO_SH = r"""#!/bin/sh
# Amnezia Control: обновляет геобазы runetfreedom (geoip.dat, geosite.dat) для
# шлюза каскада и перезапускает его, если базы изменились. Качает через выход
# каскада (со входа github бывает медленным), без шлюза или при ошибке напрямую.
# Версию выбирает панель: она проверяет выпуск и кладет сюда файл pin с тегом и
# sha256 обоих файлов; скрипт качает ровно этот выпуск и сверяет хэши с pin.
# Без pin (панель еще не прислала) - прежний путь: последний выпуск и суммы из него.
# Новые базы проверяются через xray -test до подмены, при ошибке остаются старые.
set -eu
DIR=@DIR@/geo
CONF=${1:-@DIR@/config}
# The installer holds a backup of the active config during gateway replacement.
[ "$#" -gt 0 ] || [ ! -d @DIR@/gateway-transaction ] || exit 0
REPO=https://github.com/runetfreedom/russia-v2ray-rules-dat/releases
BASE=$REPO/latest/download
PIN=""
if [ -s "$DIR/pin" ]; then
  read -r TAG SUM_IP SUM_SITE < "$DIR/pin" || true
  if ! printf '%s' "${TAG:-}" | grep -Eqx '[0-9]{12}' \
     || ! printf '%s' "${SUM_IP:-}" | grep -Eqx '[0-9a-f]{64}' \
     || ! printf '%s' "${SUM_SITE:-}" | grep -Eqx '[0-9a-f]{64}'; then
    echo "bad pin" >&2
    exit 1
  fi
  PIN=1
  BASE=$REPO/download/$TAG
fi
# on disk next to the databases: /tmp is often in memory, and the files are ~100 MiB
mkdir -p "$DIR"
# what an update killed by a reboot has left
find "$DIR" -maxdepth 1 -type d -name '.update.*' -mmin +60 -exec rm -rf {} +
TMP=$(mktemp -d "$DIR/.update.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
# dash does not run the EXIT trap when a signal ends the script
trap 'exit 143' HUP INT TERM
cd "$TMP"
# Test the route with the real HTTPS transfer, including redirects to the CDN.
# Skip a failed proxy for the rest of the update. Use explicit address families
# so an unavailable IPv4 or IPv6 route cannot consume both direct attempts.
VIA="IPv4 IPv6"
if docker ps --format "{{.Names}}" | grep -qx @GATEWAY@; then
  VIA="SOCKS5 $VIA"
fi
monotonic_seconds() {
  read -r uptime _ < /proc/uptime
  printf '%s\n' "${uptime%%.*}"
}
deadline=$(($(monotonic_seconds) + 360))
fetch() {
  asset=$1
  for via in $VIA; do
    remaining=$((deadline - $(monotonic_seconds)))
    if [ "$remaining" -le 0 ]; then
      echo "geo download budget exhausted ($asset)" >&2
      return 1
    fi
    cap=150
    connect=8
    speed=65536
    speed_time=15
    retries=1
    case "$via" in
      SOCKS5)
        set -- --noproxy '' --socks5-hostname 127.0.0.1:@SOCKS@
        cap=60
        connect=5
        speed=524288
        speed_time=8
        retries=0
        ;;
      IPv4)
        set -- --noproxy '*' -4
        # A large asset can keep transferring past 150s on a slow link.
        # Leave part of the shared budget for a direct IPv6 fallback.
        reserve=$((remaining / 4))
        [ "$reserve" -le 30 ] || reserve=30
        cap=$((remaining - reserve))
        ;;
      IPv6) set -- --noproxy '*' -6 ;;
    esac
    case "$asset" in *.sha256sum) [ "$cap" -le 12 ] || cap=12 ;; esac
    [ "$remaining" -ge "$cap" ] || cap=$remaining
    echo "geo downloading $asset via $via"
    # curl resets --max-time on a retry. Bound the whole invocation as well.
    if timeout -k 2s "${cap}s" curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 \
      --connect-timeout "$connect" --speed-limit "$speed" --speed-time "$speed_time" \
      --max-time "$cap" --retry "$retries" --retry-max-time 18 --retry-connrefused \
      "$@" -o "$asset" "$BASE/$asset"; then
      echo "geo downloaded $asset via $via"
      return 0
    else
      status=$?
      echo "geo $asset via $via failed (exit $status)" >&2
    fi
    [ "$via" != SOCKS5 ] || VIA="IPv4 IPv6"
  done
  return 1
}
changed=0
for f in geoip.dat geosite.dat; do
  if [ -n "$PIN" ]; then
    if [ "$f" = geoip.dat ]; then SUM=$SUM_IP; else SUM=$SUM_SITE; fi
    echo "$SUM  $f" > "$f.sha256sum"
  else
    fetch "$f.sha256sum"
  fi
  if [ -s "$DIR/$f" ] && (cd "$DIR" && sha256sum -c "$TMP/$f.sha256sum" >/dev/null 2>&1); then
    cp "$DIR/$f" "$f"
    continue
  fi
  fetch "$f"
  sha256sum -c "$f.sha256sum" >/dev/null
  changed=1
done
[ "$changed" = 1 ] || exit 0
mkdir -p "$TMP/geo" "$TMP/old" "$DIR"
listening() {
  for _ in $(seq 30); do
    ss -ltnH "sport = :@PORT@" 2>/dev/null | grep -q . && return 0
    sleep 1
  done
  return 1
}
if [ "$#" -eq 0 ] && docker ps --format "{{.Names}}" | grep -qx @GATEWAY@; then
  # The running gateway already holds the databases in memory; a second xray
  # loading them for a test would double that on small entries (1 GiB hosts ran
  # out of memory). Swap the files, restart and go back if it does not come up.
  for f in geoip.dat geosite.dat; do [ ! -s "$DIR/$f" ] || cp -p "$DIR/$f" "$TMP/old/$f"; done
  install -m 644 geoip.dat geosite.dat "$DIR/"
  docker restart @GATEWAY@ >/dev/null
  if ! listening; then
    for f in geoip.dat geosite.dat; do [ ! -s "$TMP/old/$f" ] || install -m 644 "$TMP/old/$f" "$DIR/$f"; done
    docker restart @GATEWAY@ >/dev/null
    echo "gateway did not start with the new geo databases, previous ones restored" >&2
    exit 1
  fi
else
  # installation (config passed as an argument) or no gateway running: nothing
  # else holds the databases, test them with the config before use
  @XRAY_CACHED@
  if [ "$#" -eq 0 ]; then
    # the installed config belongs to the stopped gateway: a newer image may
    # refuse its format, so test with the image the gateway will start with
    OWN=$(docker container inspect -f '{{.Image}}' @GATEWAY@ 2>/dev/null || true)
    [ -z "$OWN" ] || XRAY_REF=$OWN
  fi
  cp geoip.dat geosite.dat "$TMP/geo/"
  docker run --rm --user 0:0 -e GODEBUG=multipathtcp=0 -e XRAY_LOCATION_ASSET=/geo -v "$TMP/geo:/geo:ro" -v "$CONF:/cfg:ro" \
    "$XRAY_REF" run -test -confdir /cfg >/dev/null
  install -m 644 geoip.dat geosite.dat "$DIR/"
fi
echo "geo updated: $(date -Is)"
"""

_GEO_UNIT = """[Unit]
Description=Amnezia Control: cascade geo databases update
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=@DIR@/geo-update.sh
"""

_GEO_TIMER = """[Unit]
Description=Amnezia Control: daily cascade geo databases update

[Timer]
OnCalendar=*-*-* 04:30:00
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
"""

_UNITS = {
    "acontrol-gre.service": _GRE_UNIT,
    "acontrol-cascade-tproxy.service": _TPROXY_UNIT,
    "acontrol-cascade-geo.service": _GEO_UNIT,
    "acontrol-cascade-geo.timer": _GEO_TIMER,
    "acontrol-cascade-heal.service": _HEAL_UNIT,
    "acontrol-cascade-guard.service": _GUARD_UNIT,
}


def _fill(text: str) -> str:
    if "@XRAY_CACHED@" in text:
        text = text.replace("@XRAY_CACHED@", xray_cached_image())
    return (
        text.replace("@DIR@", DIR)
        .replace("@DEFAULTS@", GRE_DEFAULTS)
        .replace("@AWG_ENV@", f"{cascade_awg.BASE}/node.env")
        .replace("@AWG_IF@", cascade_awg.INTERFACE)
        .replace("@GRE_IF@", GRE_IF)
        .replace("@LINK_MARK@", hex(GRE_MARK))
        .replace("@PORT@", str(TPROXY_PORT))
        .replace("@MARK@", TPROXY_MARK)
        .replace("@TABLE@", str(TPROXY_TABLE))
        .replace("@GATEWAY@", GATEWAY)
        .replace("@SOCKS@", str(SOCKS_PORT))
        .replace("@REV@", SCRIPTS_REV)
    )


def _put(path: str, text: str, mode: str = "644") -> str:
    """Строка скрипта: записать файл через sudo (redirect до sudo шел бы не от root)."""
    return (
        f"echo {_b64(text)} | base64 -d | sudo sh -c "
        "'umask 077; cat > \"$1.tmp\" && chmod \"$2\" \"$1.tmp\" "
        "&& mv -f \"$1.tmp\" \"$1\"' sh "
        f"{path} {mode} || fail 'write {path}'"
    )


_HEAD = """set +e
fail() { echo "DEPLOY_ERROR: $1"; exit 1; }
log(){ echo "[$(date +%H:%M:%S)] $*"; }
"""

_DOCKER = (
    docker_install.command() + " || fail 'docker install'"
)

_SRC_OF = "sed -n 's/.* src \\([^ ]*\\).*/\\1/p'"
_DEV_OF = "sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'"


def _gre_defaults(role: str, remote: str, inner: str, net: str, key: int | None = None) -> str:
    lines = [
        f"IF={GRE_IF}", "LOCAL=$(printf %q \"$LOCAL\")", f"REMOTE={remote}", f"INNER={inner}", f"ROLE={role}",
    ]
    if key is not None:
        lines.append(f"KEY={int(key)}")
    if role == "exit":
        lines += ["EGRESS=$(printf %q \"$EGRESS\")", f"NET={net}"]
    else:
        lines += [f"MARK={hex(GRE_MARK)}", f"TABLE={GRE_TABLE}"]
    return "\n".join(lines) + "\n"


def _gre_install(role: str, remote: str, inner: str, net: str, key: int | None = None) -> list[str]:
    """Строки скрипта: поставить и поднять GRE-службу. LOCAL - адрес, с которого
    нода ходит к соседу (за NAT это внутренний адрес), EGRESS - внешний интерфейс."""
    remote = ssh_host.ip_literal(remote)
    defaults = _gre_defaults(role, remote, inner, net, key)
    return [
        f'LOCAL=$(ip -{ipaddress.ip_address(remote).version} route get {remote} | {_SRC_OF} | head -1)',
        '[ -n "$LOCAL" ] || fail "no route to peer"',
        f"EGRESS=$(ip -4 route get 1.1.1.1 | {_DEV_OF} | head -1)",
        '[ -n "$EGRESS" ] || fail "no default route"',
        f"sudo mkdir -p {DIR} || fail mkdir",
        _put(f"{DIR}/gre-tun.sh", _fill(_GRE_TUN_SH), "755"),
        # в файле параметров нужны значения LOCAL и EGRESS, поэтому heredoc, а не base64
        f"sudo tee {GRE_DEFAULTS}.next >/dev/null <<EOF || fail 'GRE environment'\n{defaults}EOF",
        f"sudo mv -f {GRE_DEFAULTS}.next {GRE_DEFAULTS} || fail 'GRE environment'",
        _put("/etc/systemd/system/acontrol-gre.service", _fill(_GRE_UNIT)),
        f"if command -v ufw >/dev/null 2>&1; then sudo ufw allow proto gre from {remote} >/dev/null 2>&1 || true; fi",
        "sudo systemctl daemon-reload || fail 'GRE daemon-reload'",
        "if sudo systemctl is-active --quiet acontrol-gre.service; then "
        f"sudo {DIR}/gre-tun.sh up || fail 'gre up'; "
        "else sudo systemctl start acontrol-gre.service || fail 'gre up'; fi",
        "sudo systemctl enable acontrol-gre.service >/dev/null 2>&1",
        f'log "{GRE_IF}: $LOCAL -> {remote}, {inner}"',
    ]


def build_exit_script(transport: str, entry_ip: str, cascade_id: int, params: dict) -> str:
    if cascade_exit.scoped(params):
        lines = [_HEAD]
        if transport != "gre":
            lines.append(_DOCKER)
        lines += cascade_exit.install(cascade_id, transport, entry_ip, params)
        return "\n".join(lines + ['echo "DEPLOY_DONE"']) + "\n"
    net, _ein, xin = inner_net(cascade_id)
    lines = [_HEAD]
    if transport == "awg":
        lines += [_DOCKER]
        lines += cascade_awg.install("exit", entry_ip, cascade_id, params,
                                     inner_net(cascade_id)[1].split('/')[0], xin.split('/')[0])
    elif transport == "gre":
        lines += [cascade_awg.foreign_guard().replace("exit 73", "fail 'external encrypted underlay'")]
        lines += ['log "[1/2] GRE-туннель до входа"']
        lines += _gre_install("exit", entry_ip, xin, net)
        lines += [
            'log "[2/2] выпуск в интернет"',
            'if command -v ufw >/dev/null 2>&1; then '
            f'sudo ufw route allow in on {GRE_IF} out on "$EGRESS" >/dev/null 2>&1 || true; fi',
            f"sudo {DIR}/gre-tun.sh status",
        ]
    else:
        port = int(params["port"])
        entry_ip = ssh_host.ip_literal(entry_ip)
        lines += [
            'log "[1/3] docker"',
            _DOCKER,
            registry_pull.SHELL,
            'log "[2/3] конфиг VLESS Reality"',
            "NAMES=$(sudo docker container ls -a --format '{{.Names}}') || fail 'exit containers'",
            f"if printf '%s\\n' \"$NAMES\" | grep -Fxq {EXIT_CONTAINER}; then",
            "  MOUNT=$(sudo docker container inspect -f '{{range .Mounts}}{{if eq .Destination \"/usr/local/etc/xray\"}}{{.Source}}{{end}}{{end}}' "
            f"{EXIT_CONTAINER}) || fail 'exit ownership'",
            f"  [ \"$MOUNT\" = {EXIT_DIR} ] || fail 'exit ownership'",
            f"  if [ \"$(sudo docker container inspect -f '{{{{.State.Running}}}}' {EXIT_CONTAINER})\" != true ]; then "
            f"sudo docker start {EXIT_CONTAINER} >/dev/null || fail 'exit start'; fi",
            "else",
            "  " + xray_install_image(),
            f"sudo mkdir -p {EXIT_DIR} || fail mkdir",
            _put(f"{EXIT_DIR}/config.json", exit_vless_config(params), "600"),
            f'log "[3/3] контейнер, порт {port}/tcp открыт только для {entry_ip}"',
            f"sudo docker run -d --name {EXIT_CONTAINER} --restart always --network host "
            "-e GODEBUG=multipathtcp=0 "
            "--user 0:0 --read-only --cap-drop ALL --cap-add NET_BIND_SERVICE "
            "--security-opt no-new-privileges:true --log-opt max-size=10m --log-opt max-file=3 "
            f'-v {EXIT_DIR}:/usr/local/etc/xray:ro "$XRAY_REF" >/dev/null || fail \'docker run\'',
            "fi",
            "sleep 3",
            f"sudo docker ps --format '{{{{.Names}}}}' | grep -qx {EXIT_CONTAINER} "
            f"|| fail \"xray: $(sudo docker logs --tail 3 {EXIT_CONTAINER} 2>&1 | tr '\\n' ' ')\"",
            "if command -v ufw >/dev/null 2>&1; then "
            f"sudo ufw allow from {entry_ip} to any port {port} proto tcp >/dev/null 2>&1 || true; fi",
            "if command -v firewall-cmd >/dev/null 2>&1; then sudo firewall-cmd --permanent "
            f"--add-rich-rule='rule family=ipv{ipaddress.ip_address(entry_ip).version} source address={entry_ip} port port={port} "
            "protocol=tcp accept' >/dev/null 2>&1 && sudo firewall-cmd "
            f"--add-rich-rule='rule family=ipv{ipaddress.ip_address(entry_ip).version} source address={entry_ip} port port={port} "
            "protocol=tcp accept' >/dev/null 2>&1; fi",
        ]
    lines += ['echo "DEPLOY_DONE"']
    return "\n".join(lines) + "\n"


def exit_vless_config(params: dict) -> str:
    sni = params["sni"]
    cfg = {
        # без журнала доступа: иначе на выходе копятся адреса сайтов клиентов
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [{
            "tag": "from-entry", "listen": params.get("exit_ip", "::") if params.get("address_family") == "ipv6" else "0.0.0.0", "port": int(params["port"]),
            "protocol": "vless",
            "settings": {
                "clients": [{"id": params["uuid"], "flow": "xtls-rprx-vision"}],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "target": f"{sni}:443", "serverNames": [sni],
                    "privateKey": params["private_key"], "shortIds": [params["short_id"]],
                },
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"rules": [
            # the exit reads geoip.dat bundled in the digest-pinned xray image,
            # not the downloaded geo databases of the entry gateway
            {"ip": ["geoip:private"], "outboundTag": "block"},
            {"protocol": ["bittorrent"], "outboundTag": "block"},
        ]},
    }
    return json.dumps(cfg, indent=2)


# доменные зоны страны входа, кроме двухбуквенной по ее коду
_TLDS = {
    "ru": ["ru", "su", "xn--p1ai"], "by": ["by", "xn--90ais"], "kz": ["kz", "xn--80ao21a"],
    "ua": ["ua", "xn--j1amh"], "rs": ["rs", "xn--90a3ac"], "gb": ["uk"],
}
# списки доменов страны в geosite есть не у всех стран, а без списка xray не стартует
_GEOSITE = {"ru": ["geosite:ru-available-only-inside", "geosite:category-ru"],
            "ir": ["geosite:category-ir"]}


def local_rules(country: str) -> list[dict]:
    """Правила шлюза "страна входа напрямую". Страна неизвестна - правил нет, все идет на выход."""
    cc = (country or "").lower()
    if not re.fullmatch(r"[a-z]{2}", cc):
        return []
    rules: list[dict] = []
    if cc == "ru":
        # заблокированное в России уходит на выход, даже если адрес российский
        rules += [
            {"domain": ["geosite:ru-blocked"], "outboundTag": "exit"},
            {"ip": ["geoip:ru-blocked"], "outboundTag": "exit"},
        ]
    domains = _GEOSITE.get(cc, []) + [f"domain:{tld}" for tld in _TLDS.get(cc, [cc])]
    rules += [
        {"domain": domains, "outboundTag": "direct"},
        {"ip": [f"geoip:{cc}"], "outboundTag": "direct"},
    ]
    return rules


def entry_gateway_config(transport: str, exit_ip: str, params: dict, bootstrap: bool = False,
                         country: str = "") -> str:
    """Конфиг шлюза на входе. Первый outbound (exit) - путь по умолчанию.
    bootstrap: без правил по геобазам, чтобы скачать их через выход, пока их еще нет."""
    if transport in ("gre", "awg"):
        out = {
            "tag": "exit", "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"},
            # метка уводит в таблицу GRE (gre-tun.sh), без туннеля - unreachable
            "streamSettings": {"sockopt": {"mark": GRE_MARK}},
        }
    else:
        out = {
            "tag": "exit", "protocol": "vless",
            # flat form: Xray 26.12.22 refuses the nested "vnext" one, older
            # pinned releases read both
            "settings": {
                "address": exit_ip, "port": int(params["port"]),
                "id": params["uuid"], "encryption": "none",
                "flow": "xtls-rprx-vision-udp443",
            },
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": params["sni"], "fingerprint": "chrome",
                    "publicKey": params["public_key"], "shortId": params["short_id"],
                },
            },
        }
    cfg = {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {
                "tag": "tproxy", "listen": "127.0.0.1", "port": TPROXY_PORT,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
                "sniffing": {
                    "enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True,
                },
            },
            # для проверок панели: curl --socks5 с самой ноды
            {
                "tag": "check", "listen": "127.0.0.1", "port": SOCKS_PORT,
                "protocol": "socks", "settings": {"udp": False},
            },
        ],
        "outbounds": [
            out,
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            # AsIs with routeOnly sniffing: domain rules use the sniffed name,
            # IP rules use the original destination, and no name is resolved.
            # IPIfNonMatch resolved every unmatched name with the entry's
            # system resolver, sending client site names to the entry's ISP.
            "domainStrategy": DOMAIN_STRATEGY,
            "rules": [
                dict(PRIVATE_RULE, ip=list(PRIVATE_NETS)),
                *cascade_routes.xray_rules(params.get("routes", [])),
                *local_rules(country),
            ],
        },
    }
    if bootstrap:
        cfg["routing"] = {"rules": []}
    return json.dumps(cfg, indent=2)


# сервис адреса в зоне страны входа: шлюз обязан выпустить его напрямую.
# Для других стран такого сервиса не держим, местный адрес не проверяется
_LOCAL_IP_URL = {"ru": "https://ip.nic.ru"}
_DIRECT_IP_CHECK = 'echo "CASCADE_DIRECT=$(curl -4 -fsS -m 10 --noproxy \'*\' https://api.ipify.org 2>/dev/null)"'
_IP_FROM_HTML = "grep -oE '([0-9]{1,3}[.]){3}[0-9]{1,3}' | head -1"
_GATEWAY_CURL_OPTIONS = f"-4 -fsS --noproxy '' --socks5-hostname 127.0.0.1:{SOCKS_PORT}"
_GATEWAY_CURL = f"curl {_GATEWAY_CURL_OPTIONS}"
_EGRESS_IPV4_PY = """import ipaddress
import sys

body = sys.stdin.buffer.read(65)
try:
    if len(body) > 64:
        raise ValueError
    print(ipaddress.IPv4Address(body.decode('ascii').strip()))
except ValueError:
    sys.exit(2)
"""


def _gateway_egress() -> str:
    # A failed transfer may still contain a valid-looking address. Require both stages to succeed.
    return "\n".join([
        "gateway_egress_probe() {",
        '  local endpoint="$1" url="$2" status rc',
        "  local -a codes",
        f'  curl -q {_GATEWAY_CURL_OPTIONS} --max-filesize 64 -m 20 "$url" 2>/dev/null | '
        f"python3 -c {shlex.quote(_EGRESS_IPV4_PY)} 2>/dev/null",
        '  codes=("${PIPESTATUS[@]}")',
        '  rc=${codes[0]}',
        '  if [ "$rc" -ne 0 ]; then status=curl_error; else',
        '    rc=${codes[1]}',
        '    case "$rc" in 0) status=ok;; 2) status=invalid_ipv4;; *) status=validator_error;; esac',
        '  fi',
        '  printf "CASCADE_EGRESS_PROBE endpoint=%s status=%s rc=%s\\n" "$endpoint" "$status" "$rc" >&2',
        '  [ "$rc" -eq 0 ]',
        '}',
        f'EG=$(gateway_egress_probe primary https://{cascade_routes.HEALTH_HOST}) ||',
        f'EG=$(gateway_egress_probe fallback https://{cascade_routes.HEALTH_FALLBACK_HOST}) || EG=""',
    ])


def _gateway_install_checks(country: str) -> list[str]:
    """Check the gateway before enabling client interception."""
    lines = [_gateway_egress(), 'echo "CASCADE_EGRESS=$EG"', 'RU=""']
    url = _LOCAL_IP_URL.get((country or "").lower())
    if url:
        lines.append(
            f"RU=$({_GATEWAY_CURL} -m 15 {url} 2>/dev/null | {_IP_FROM_HTML})"
        )
    return lines + ['echo "CASCADE_RU=$RU"']


def gateway_run(confdir: str, owner: str = "", *, prepare: bool = False, transaction: bool = False) -> str:
    """Create the replacement without binding its ports until cutover."""
    command = f'docker create --name "{GATEWAY}-next-$GW_TOKEN"' if prepare else f"docker run -d --name {GATEWAY}"
    return (
        f"sudo {command} --restart always --network host "
        + (f"--label org.amnezia.control.owner={shlex.quote(owner)} " if owner else "")
        + ('--label "$GW_LABEL=$GW_TOKEN" ' if transaction else "") +
        "-e GODEBUG=multipathtcp=0 "
        "--user 0:0 --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE "
        "--security-opt no-new-privileges:true --log-opt max-size=10m --log-opt max-file=3 "
        "-e XRAY_LOCATION_ASSET=/usr/local/share/xray "
        f"-v {confdir}:/usr/local/etc/xray:ro -v {DIR}/geo:/usr/local/share/xray:ro "
        '"$XRAY_REF"' + ("" if prepare else " >/dev/null || fail 'docker run'")
    )


def geo_pin_command(pin: str) -> str:
    """Write the geo databases pin the panel accepted (see app/geo_vet.py)."""
    if not re.fullmatch(r"[0-9]{12} [0-9a-f]{64} [0-9a-f]{64}", pin):
        raise ValueError("bad geo pin")
    return (f"sudo install -d -m 755 {DIR}/geo && "
            f"printf '%s\\n' '{pin}' | sudo tee {DIR}/geo/pin.new >/dev/null && "
            f"sudo mv -f {DIR}/geo/pin.new {DIR}/geo/pin")


def build_entry_script(transport: str, exit_ip: str, cascade_id: int, params: dict,
                       country: str = "", geo_pin: str | None = None) -> str:
    net, ein, _xin = cascade_exit.network(cascade_id, params)
    lines = [_HEAD]
    scoped = cascade_exit.scoped(params)
    if scoped:
        lines += [cascade_exit.entry_preflight(cascade_id, transport, params).replace("exit 73", "fail 'entry ownership'"),
                  cascade_exit.network_preflight(cascade_id, transport, params, "entry").replace("exit 73", "fail 'cascade subnet overlaps an existing route'")]
    owner = params.get("runtime_owner", "")
    lines += ['log "[1/5] docker"', _DOCKER,
              cascade_gateway.commands(DIR, GATEWAY, owner, _remove_tproxy(), tproxy_prepare=_prepare_tproxy_removal()),
              "gateway_recover || fail 'previous gateway transaction'",
              registry_pull.SHELL, xray_install_image()]
    if scoped:
        lines += [f"sudo install -d -m 700 {DIR}",
                  _put(f"{DIR}/owner.json", json.dumps(cascade_exit._owner(cascade_id, transport, params)), "600")]
    if transport == "awg":
        lines += ['log "[2/5] зашифрованный канал AWG 3.1"']
        lines += cascade_awg.install("entry", exit_ip, cascade_id, params,
                                     ein.split('/')[0], _xin.split('/')[0])
    elif transport == "gre":
        lines += [cascade_awg.foreign_guard().replace("exit 73", "fail 'external encrypted underlay'")]
        lines += ['log "[2/5] GRE-туннель до выхода"']
        lines += _gre_install("entry", exit_ip, ein, net, params.get("gre_key"))
        xpeer = _xin.split("/")[0]
        lines += [
            f"ping -c 3 -W 2 {xpeer} >/dev/null 2>&1 && log 'туннель отвечает' "
            "|| log 'выход не отвечает на ping внутри туннеля, проверю через шлюз'",
        ]
    else:
        lines += ['log "[2/5] связь VLESS Reality, настроит шлюз"']
    lines += [
        'log "[3/5] геобазы для сайтов страны входа"',
        "gateway_begin",
        f'sudo mkdir -p {DIR}/config {DIR}/geo {DIR}/boot "$GW_TX/config" || fail mkdir',
        _put(f"{DIR}/gateway-transaction/config/config.json",
             entry_gateway_config(transport, exit_ip, params, country=country), "600"),
        _put(f"{DIR}/geo-update.sh", _fill(_GEO_SH), "755"),
        _put(f"{DIR}/cascade-tproxy.sh", _fill(_TPROXY_SH), "755"),
    ]
    for name in ("acontrol-cascade-tproxy.service", "acontrol-cascade-guard.service", "acontrol-cascade-geo.service",
                 "acontrol-cascade-geo.timer", "acontrol-cascade-heal.service"):
        lines.append(_put(f"/etc/systemd/system/{name}", _fill(_UNITS[name])))
    if transport == "awg":
        # The interception unit cannot start at boot before the kill switch.
        lines += ["sudo mkdir -p /etc/systemd/system/acontrol-cascade-tproxy.service.d",
                  _put("/etc/systemd/system/acontrol-cascade-tproxy.service.d/awg.conf",
                       "[Unit]\nWants=acontrol-cascade-awg.service\nAfter=acontrol-cascade-awg.service\n")]
    lines += [
        "sudo systemctl daemon-reload || fail 'gateway daemon-reload'",
        # Wait out an updater started before the transaction marker existed.
        "sudo systemctl stop acontrol-cascade-geo.service || fail 'stop geo update'",
        *([geo_pin_command(geo_pin) + " || fail 'geo pin'"] if geo_pin else []),
        f"if ! sudo test -s {DIR}/geo/geoip.dat || ! sudo test -s {DIR}/geo/geosite.dat; then",
        '  if [ -z "$GW_OLD" ]; then',
        "    " + _put(f"{DIR}/boot/config.json",
                       entry_gateway_config(transport, exit_ip, params, bootstrap=True), "600"),
        "    " + gateway_run(f"{DIR}/boot", owner, transaction=True),
        "    sleep 3",
        "  fi",
        f'  sudo {DIR}/geo-update.sh "$GW_TX/config" || fail "geo download (github.com)"',
        f'  if [ -z "$GW_OLD" ]; then sudo docker rm -f {GATEWAY} >/dev/null || fail "remove bootstrap gateway"; fi',
        "fi",
        'log "[4/5] шлюз каскада"',
        "sudo docker run --rm --network none --user 0:0 -e GODEBUG=multipathtcp=0 "
        "-e XRAY_LOCATION_ASSET=/geo -v \"$GW_TX/config:/cfg:ro\" "
        f'-v {DIR}/geo:/geo:ro "$XRAY_REF" run -test -confdir /cfg >/dev/null || fail \'gateway config check\'',
        f'GW_NEXT=$({gateway_run(f"{DIR}/config", owner, prepare=True, transaction=True)}) || fail "create new gateway"',
        "gateway_switch",
        "sleep 3",
        '[ "$(sudo docker container inspect -f \'{{.State.Running}}\' "$GW_NEXT")" = true ] || fail "new gateway is not running"',
        'log "[5/5] проверка через шлюз"',
        *_gateway_install_checks(country),
        *([_DIRECT_IP_CHECK] if (country or "").lower() in _LOCAL_IP_URL else []),
        '[ -n "$EG" ] || fail "через выход интернет не открывается"',
        (f"sudo {cascade_awg.SCRIPT} status | grep -q '^CASCADE_AWG=yes$' "
         "|| fail 'AWG handshake or routing'" if transport == "awg" else ""),
        "gateway_commit",
        cascade_awg.check_command() if transport == "awg" else _reality_encryption_command(),
        'log "выход в интернет: $EG"',
        # только теперь заворачиваем клиентов: до этого они ходили напрямую
        'if ! sudo systemctl is-active --quiet acontrol-cascade-tproxy.service; then '
        'sudo touch "$GW_TX/new-tproxy" || fail "gateway transaction state"; fi',
        "sudo systemctl enable --now acontrol-cascade-tproxy.service >/dev/null 2>&1 "
        "|| fail 'tproxy'",
        "sudo systemctl enable acontrol-cascade-guard.service >/dev/null 2>&1 || fail 'guard'",
        f"sudo {DIR}/cascade-tproxy.sh heal || fail 'tproxy rules'",
        'if ! sudo systemctl is-active --quiet acontrol-cascade-heal.service; then '
        'sudo touch "$GW_TX/new-heal" || fail "gateway transaction state"; fi',
        "sudo systemctl enable --now acontrol-cascade-heal.service >/dev/null 2>&1 || fail 'heal'",
        'sudo touch "$GW_TX/committed" || fail "gateway transaction state"',
        "trap - EXIT HUP INT TERM",
        "gateway_finish || exit 1",
        "sudo systemctl enable --now acontrol-cascade-geo.timer >/dev/null 2>&1",
        'echo "DEPLOY_DONE"',
    ]
    return "\n".join(lines) + "\n"


def _client_container_select(docker: str = "sudo docker") -> list[str]:
    from app import native_deploy
    lines = [f"C=$({docker} ps --format '{{{{.Names}}}}' 2>/dev/null | grep -i '^amnezia' | grep -vx amnezia-dns | head -1)"]
    for spec in native_deploy.SPECS.values():
        template = "{{index .Config.Labels \"" + native_deploy.LABEL + "\"}}|{{.State.Running}}"
        lines.append(f'if [ -z "$C" ]; then N=$({docker} container inspect -f {shlex.quote(template)} {shlex.quote(spec.container)} 2>/dev/null); '
                     f'[ "$N" != {shlex.quote(spec.protocol + "|true")} ] || C={shlex.quote(spec.container)}; fi')
    return lines


def _other_clients(host: str) -> list[str]:
    """Addresses the other VPN containers of the entry have on the internet: one of
    them in a network of its own can bypass the gateway while the first one works.
    Only containers of the protocols: other software may have names like amnezia-*
    and go out directly on purpose."""
    from app import native_deploy
    native = "|".join(spec.container for spec in native_deploy.SPECS.values())
    return [
        "{ OTHER=$(for N in $(sudo docker ps --format '{{.Names}}' 2>/dev/null | "
        f"grep -E '^(amnezia-(awg[0-9]*|xray|openvpn|openvpn-cloak|wireguard|shadowsocks)|{native})$' | "
        "grep -vxF -- \"$C\" | head -8); do",
        "  { Q=$(sudo docker container inspect -f '{{if ne .HostConfig.NetworkMode \"host\"}}{{.State.Pid}}{{end}}' \"$N\" 2>/dev/null)",
        '    [ -n "$Q" ] && [ "$Q" != 0 ] || exit 0',
        f"    A=$(timeout 3s getent ahostsv4 {host} | awk 'NR == 1 {{print $1}}'); [ -n \"$A\" ] || exit 0",
        # one write per address: the answers come in parallel and must not stick together
        "    IP=$(sudo -n nsenter -t \"$Q\" -n curl -4 -fsS -m 10 --noproxy '*' "
        f"--resolve \"{host}:443:$A\" https://{host} 2>/dev/null); echo \"$IP\"; }} &",
        "done; wait)",
        "echo \"CASCADE_OTHERS=$(echo $OTHER | tr -cd '0-9. ')\"; } &",
    ]


def build_check_command(country: str = "") -> str:
    """Check the gateway, the host and both client routes from the VPN network."""
    local_url = _LOCAL_IP_URL.get((country or "").lower())
    primary = cascade_routes.HEALTH_HOST
    fallback = cascade_routes.HEALTH_FALLBACK_HOST
    return "\n".join([
        # Run independent checks together so a slow public IP service cannot
        # consume the SSH deadline before client and transport checks run.
        f'{{ echo "CASCADE_EGRESS=$({_GATEWAY_CURL} -m 10 https://{primary} 2>/dev/null)"; }} &',
        f'{{ echo "CASCADE_ALTEGRESS=$({_GATEWAY_CURL} -m 10 https://{fallback} 2>/dev/null)"; }} &',
        f"{{ {_DIRECT_IP_CHECK}; }} &",
        f'''{{ echo "CASCADE_ALTDIRECT=$(curl -4 -fsS -m 10 --noproxy '*' https://{fallback} 2>/dev/null)"; }} &''',
        "{",
        *_client_container_select(),
        *_other_clients(primary),
        'P=""; [ -z "$C" ] || P=$(sudo docker container inspect -f \'{{.State.Pid}}\' "$C" 2>/dev/null)',
        'client_https() {',
        '  [ -n "$P" ] && [ "$P" != 0 ] || return 1',
        '  HOST=$1',
        "  ADDR=$(timeout 3s getent ahostsv4 \"$HOST\" | awk 'NR == 1 {print $1}')",
        '  [ -n "$ADDR" ] || return 1',
        '  sudo -n nsenter -t "$P" -n curl -4 -fsS -m 10 --noproxy \'*\' '
        '--resolve "$HOST:443:$ADDR" "https://$HOST"',
        '}',
        f'{{ echo "CASCADE_CLIENT=$(client_https {primary} 2>/dev/null)"; }} &',
        f'{{ echo "CASCADE_ALTCLIENT=$(client_https {fallback} 2>/dev/null)"; }} &',
        *([f'echo "CASCADE_RU=$(client_https {local_url.removeprefix("https://")} 2>/dev/null | {_IP_FROM_HTML})"'] if local_url else []),
        'wait',
        "} &",
        f'echo "CASCADE_DNSSTRATEGY=$(sudo -n python3 -c {shlex.quote(_STRATEGY_PY)} {DIR}/config/config.json 2>/dev/null)"',
        f'echo "CASCADE_PRIVATERULE=$(sudo -n python3 -c {shlex.quote(_PRIVATE_PY)} {DIR}/config/config.json 2>/dev/null)"',
        f"echo \"CASCADE_GEOPIN=$(sudo -n cat {DIR}/geo/pin 2>/dev/null | cut -d' ' -f1)\"",
        f"GW=$(sudo docker ps --format '{{{{.Names}}}}' | grep -qx {GATEWAY} && echo yes || echo no)",
        "TP=$(systemctl is-active acontrol-cascade-tproxy.service 2>/dev/null)",
        f"TUN=$(ip -br link show {GRE_IF} 2>/dev/null | awk '{{print $2}}')",
        f"RULE=$(ip rule show | grep -q 'fwmark {TPROXY_MARK} lookup {TPROXY_TABLE}' && echo yes || echo no)",
        f"GRERULE=$(ip rule show | grep -q 'fwmark {hex(GRE_MARK)} lookup {GRE_TABLE}' && echo yes || echo no)",
        'echo "CASCADE_GW=$GW"',
        # чей это шлюз: на вход могли поставить каскад с другой панели
        f"echo \"CASCADE_OWNER=$(sudo -n sed -n 's/.*\"owner\": *\"\\([0-9a-f]*\\)\".*/\\1/p' {DIR}/owner.json 2>/dev/null)\"",
        'echo "CASCADE_TPROXY=$TP"',
        'echo "CASCADE_TUN=$TUN"',
        'echo "CASCADE_RULE=$RULE"',
        'echo "CASCADE_GRERULE=$GRERULE"',
        # скрипт без строки rev - ставили до ревизий, это 0. Через sudo: каталог
        # каскада бывает закрыт (700), и без sudo панель не под root его не видела -
        # такие входы никогда не получали новые скрипты
        f"if sudo -n test -f {DIR}/cascade-tproxy.sh; then REV=$(sudo -n sed -n 's/^# rev //p' {DIR}/cascade-tproxy.sh); "
        'echo "CASCADE_REV=${REV:-0}"; fi',
        'wait',
        cascade_awg.check_command(),
        # A leftover native AWG helper must not override live GRE or REALITY proof.
        CASCADE_PROBE_COMMAND,
        _reality_encryption_command(),
    ]) + "\n"


def _reality_encryption_command() -> str:
    """Inspect only the active gateway's mounted config; never print its keys."""
    script = r'''
import json,os,stat,subprocess
try:
    item=json.loads(subprocess.check_output(['docker','container','inspect','acontrol-cascade'],timeout=3))[0]
    if item.get('State',{}).get('Running') is not True: raise ValueError()
    mounts=[m for m in item.get('Mounts',[]) if m.get('Destination')=='/usr/local/etc/xray']
    if len(mounts)!=1: raise ValueError()
    path=os.path.realpath(mounts[0]['Source'])
    if path not in ('/opt/acontrol/cascade/config','/opt/acontrol/cascade/boot'): raise ValueError()
    fd=os.open(os.path.join(path,'config.json'),os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        meta=os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size>1048576: raise ValueError()
        cfg=json.loads(f.read(1048577))
    out=[o for o in cfg.get('outbounds',[]) if o.get('tag')=='exit']
    if len(out)==1 and out[0].get('protocol')=='vless' and out[0].get('streamSettings',{}).get('security')=='reality':
        print('CASCADE_ENCRYPTION=reality')
        print('CASCADE_ENCRYPTED=yes')
except Exception:
    pass
'''
    return "timeout 5s sudo -n python3 -c " + shlex.quote(script) + " 2>/dev/null;"


def build_entry_upgrade() -> str:
    """Новые скрипты входа поверх старых: шлюз, туннель и клиентов не трогает.
    Недостающие правила ставит служба heal на первом же круге."""
    lines = [
        _HEAD,
        # scripts here run as root (heal service, geo timer): nobody but root may write
        # to the directory; some older entries had it group- or world-writable
        f"sudo chmod go-w {DIR} || fail 'cascade dir mode'",
        f"if sudo test -d {DIR}/geo; then sudo chmod go-w {DIR}/geo || fail 'geo dir mode'; fi",
        _put(f"{DIR}/cascade-tproxy.sh", _fill(_TPROXY_SH), "755"),
    ]
    lines.append(_put(f"{DIR}/geo-update.sh", _fill(_GEO_SH), "755"))
    # GRE-скрипт только там, где каскад на GRE: его параметры уже лежат рядом
    lines.append(f"if [ -f {GRE_DEFAULTS} ]; then")
    # Externally managed GRE-over-AWG can relocate this path to a symlink and
    # bind GRE to acawg. A generic script replacement would expose public GRE.
    lines.append(f"  if ! sudo test -L {DIR}/gre-tun.sh && "
                 "! sudo test -e /etc/systemd/system/acontrol-awg-link.service && "
                 "! sudo test -e /lib65/scripts/acontrol-awg-link/node.json && "
                 "! ip -d tunnel show acgre 2>/dev/null | grep -q 'dev acawg'; then")
    lines.append("    " + _put(f"{DIR}/gre-tun.sh", _fill(_GRE_TUN_SH), "755"))
    lines.append("    " + _put("/etc/systemd/system/acontrol-gre.service", _fill(_GRE_UNIT)))
    lines.append("  fi")
    lines.append("fi")
    lines += [
        _put("/etc/systemd/system/acontrol-cascade-heal.service", _fill(_HEAL_UNIT)),
        _put("/etc/systemd/system/acontrol-cascade-tproxy.service", _fill(_TPROXY_UNIT)),
        _put("/etc/systemd/system/acontrol-cascade-guard.service", _fill(_GUARD_UNIT)),
        "sudo systemctl daemon-reload",
        "sudo systemctl enable acontrol-cascade-guard.service >/dev/null 2>&1 || fail 'guard'",
        "sudo systemctl enable acontrol-cascade-heal.service >/dev/null 2>&1",
        "sudo systemctl restart acontrol-cascade-heal.service || fail 'heal'",
        # первый круг heal
        "sleep 3",
        'echo "DEPLOY_DONE"',
    ]
    return "\n".join(lines) + "\n"


async def run_check(conn: asyncssh.SSHClientConnection, country: str = "",
                    timeout: int = 60) -> str:
    """Проверка каскада на входе; скрипты входа старой ревизии сначала обновляет
    и проверяет заново. Вывод - для parse_kv."""
    r = await conn.run(build_check_command(country), check=False, timeout=timeout)
    out = r.stdout if isinstance(r.stdout, str) else ""
    rev = parse_kv(out).get("rev")
    # rev пустой - на входе нет скрипта tproxy, это не наш каскад или он разобран
    if rev and rev != SCRIPTS_REV:
        await conn.run(build_entry_upgrade(), check=False, timeout=timeout)
        r = await conn.run(build_check_command(country), check=False, timeout=timeout)
        out = r.stdout if isinstance(r.stdout, str) else ""
    return out


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^CASCADE_([A-Z]+)=(.*)$", line.strip())
        if m:
            out[m.group(1).lower()] = m.group(2).strip()
    return out


def _ip_or_empty(value: str) -> str:
    try:
        return ssh_host.ip_literal(value.strip())
    except ValueError:
        return ""


def encryption_result(kv: dict[str, str]) -> dict:
    kind = kv.get("encryption", "unknown")
    if kind not in ("awg", "reality", "none"):
        kind = "unknown"
    encrypted = {"yes": True, "no": False}.get(kv.get("encrypted", ""))
    out = {"encryption": kind, "encrypted": encrypted, "handshake_age": None}
    try:
        age = int(kv["handshake"])
        out["handshake_age"] = age if age >= 0 else None
    except (KeyError, TypeError, ValueError):
        pass
    return out


def check_result(kv: dict[str, str]) -> dict:
    """Адреса из вывода проверки: мусор вместо адреса (страница ошибки) - пусто."""
    keys = ("egress", "client", "direct")
    paths = {key: _ip_or_empty(kv.get(key, "")) for key in keys}
    fallback = {key: _ip_or_empty(kv.get(f"alt{key}", "")) for key in keys}
    # The fallback's gateway request is forced to the exit, while its client
    # request follows the saved routing rules. Only agreement proves the exit.
    fallback_distinct = egress_confirmed(fallback)
    fallback_confirms = (
        fallback_distinct and fallback["client"] == fallback["egress"]
        and not leaks(paths)
        and (not egress_confirmed(paths) or paths["client"] != paths["egress"])
    )
    # Keep partial observations from one service when the direct sample timed
    # out or shares the same public address as the gateway sample.
    fallback_has_egress = (
        not fallback_distinct and not paths["egress"] and fallback["egress"]
        and (fallback["client"] or not paths["client"])
    )
    if fallback_confirms or fallback_has_egress:
        paths = fallback
    return paths | {"ru": _ip_or_empty(kv.get("ru", ""))} | encryption_result(kv)


def egress_confirmed(res: dict) -> bool:
    direct, egress = res.get("direct"), res.get("egress")
    return bool(direct and egress and direct != egress)


def health(transport: str, kv: dict[str, str], res: dict[str, str]) -> tuple[bool, str]:
    """Работает ли каскад по выводу проверки; при отказе - причина для человека."""
    if kv.get("gw") != "yes":
        return False, "шлюз на входе не запущен"
    if transport == "awg" and kv.get("awg") != "yes":
        return False, "канал AWG не подтвержден: проверьте рукопожатие и защиту маршрута"
    if transport == "gre" and kv.get("linkhealth") == "no":
        return False, "нет свежего рукопожатия защищенного канала AWG"
    if transport == "gre" and not kv.get("tun"):
        return False, "нет GRE-туннеля"
    # рабочий GRE-интерфейс Linux показывает как UNKNOWN (у него нет несущей),
    # DOWN - туннель есть, но выключен
    if transport == "gre" and kv.get("tun") == "DOWN":
        return False, "GRE-туннель выключен"
    if kv.get("tproxy") != "active":
        return False, "клиенты идут мимо шлюза (tproxy выключен)"
    # "no" - правило сняли; пусто - старая проверка, не судим
    if kv.get("rule") == "no" or (transport == "gre" and kv.get("grerule") == "no"):
        return False, "пропало правило маршрутизации в шлюз"
    if not res.get("egress"):
        return False, "шлюз не получил внешний адрес от сервисов проверки"
    if not res.get("client"):
        return False, "из сети клиентов не удалось получить внешний адрес"
    if not res.get("direct"):
        return False, "не удалось получить внешний адрес при прямом подключении"
    if not egress_confirmed(res):
        return False, "адрес выхода не удалось отличить от прямого подключения"
    if leaks(res):
        return False, "клиенты выходят в интернет мимо выхода"
    if res["client"] != res["egress"]:
        return False, "внешние адреса клиентов и шлюза различаются"
    if res["direct"] in kv.get("others", "").split():
        return False, "часть протоколов выходит в интернет мимо выхода"
    return True, ""


def leaks(res: dict[str, str]) -> bool:
    """Confirm a bypass only when the client uses the distinct entry address."""
    client, direct, egress = res.get("client"), res.get("direct"), res.get("egress")
    return bool(direct and egress and client == direct and client != egress)


def stop_units(*units: str) -> str:
    names = " ".join(map(shlex.quote, units))
    return (
        f"for ac_unit in {names}; do\n"
        '  ac_load=$(sudo systemctl show -p LoadState --value "$ac_unit") || exit 73\n'
        '  [ "$ac_load" = not-found ] && continue\n'
        '  sudo systemctl disable --now "$ac_unit" >/dev/null 2>&1 || exit 73\n'
        'done\n'
    )


def _remove_container(name: str) -> str:
    return (
        "if command -v docker >/dev/null; then\n"
        "  ac_containers=$(sudo docker container ls -a --format '{{.Names}}') || exit 73\n"
        f"  if printf '%s\\n' \"$ac_containers\" | grep -Fxq {shlex.quote(name)}; then\n"
        f"    sudo docker rm -f {shlex.quote(name)} >/dev/null || exit 73\n"
        "  fi\n"
        "fi\n"
    )


def _verify_tproxy_removed() -> str:
    return (
        "if command -v iptables >/dev/null; then\n"
        "  ac_rules=$(sudo iptables -w -t mangle -S) || exit 73\n"
        "  if printf '%s\\n' \"$ac_rules\" | grep -Eq '^-N ACONTROL_CASCADE$| -[jg] ACONTROL_CASCADE( |$)'; then exit 73; fi\n"
        "fi\n"
        "if command -v ip6tables >/dev/null; then\n"
        "  ac_rules=$(sudo ip6tables -w -t mangle -S 2>/dev/null) || ac_rules=''\n"
        "  if printf '%s\\n' \"$ac_rules\" | grep -Eq '^-N ACONTROL_CASCADE6$| -[jg] ACONTROL_CASCADE6( |$)'; then exit 73; fi\n"
        "fi\n"
        "if command -v nft >/dev/null && sudo nft list table inet acontrol_cascade >/dev/null 2>&1; then exit 73; fi\n"
        "ac_rules=$(sudo ip -N -4 rule show) || exit 73\n"
        f"if printf '%s\\n' \"$ac_rules\" | grep -Eq '^[0-9]+:[[:space:]]*from all fwmark {TPROXY_MARK} lookup {TPROXY_TABLE}[[:space:]]*$'; then exit 73; fi\n"
        "ac_routes=$(sudo ip -N -4 route show table all type local) || exit 73\n"
        f"if printf '%s\\n' \"$ac_routes\" | grep -Eq '^2 default dev lo table {TPROXY_TABLE} scope 254[[:space:]]*$'; then exit 73; fi\n"
    )


def _tproxy_command(action: str) -> str:
    return (f"sudo sh -s -- {action} <<'AC_CASCADE_TPROXY' || exit 73\n"
            + _fill(_TPROXY_SH) + "AC_CASCADE_TPROXY\n")


def _prepare_tproxy_removal() -> str:
    helper = f"{DIR}/cascade-tproxy.sh"
    # ExecStop uses the installed copy. Check live ownership before stopping
    # services, then replace legacy helpers that could delete unrelated rules.
    return ("if ! (\n" + _tproxy_command("preflight")
            + "); then echo CASCADE_RECOVERY_TPROXY_FAILED; exit 73; fi\n"
            + f"if sudo test -x {helper}; then\n"
            + "  (fail() { exit 73; }; " + _put(helper, _fill(_TPROXY_SH), "755")
            + ") || exit 73\nfi\n")


def _remove_tproxy(*, recover: bool = False) -> str:
    if recover:
        # A partial teardown can leave kernel rules after removing the node helper.
        return (
            "if ! (\n"
            + _tproxy_command("down")
            + _verify_tproxy_removed()
            + "); then echo CASCADE_RECOVERY_TPROXY_FAILED; exit 73; fi\n"
        )
    return (f"if sudo test -x {DIR}/cascade-tproxy.sh; then sudo {DIR}/cascade-tproxy.sh down || exit 73; fi\n"
            + _verify_tproxy_removed())


def verify_no_entry_gateway() -> str:
    units = (*_UNITS, cascade_awg.UNIT, cascade_awg.TIMER, cascade_awg.resources()["heal"])
    return (cascade_awg.preflight_command() + _verify_tproxy_removed()
            + "".join(f'[ "$(sudo systemctl show -p LoadState --value {unit})" = not-found ] || exit 73\n'
                      for unit in units))


def build_remove_entry(transport: str = "gre", cascade_id: int = 0, params: dict | None = None,
                       *, recover: bool = False) -> str:
    units = ("acontrol-cascade-geo.timer", "acontrol-cascade-geo.service", "acontrol-cascade-heal.service",
             "acontrol-cascade-guard.service", "acontrol-cascade-tproxy.service")
    if transport != "awg":
        units += ("acontrol-gre.service",)
    remove_tproxy = _remove_tproxy(recover=recover)
    return "\n".join([
        cascade_exit.entry_preflight(cascade_id, transport, params) if cascade_exit.scoped(params or {}) else "",
        cascade_awg.foreign_guard(),
        cascade_awg.preflight_command(cascade_id) if transport == "awg" else "",
        _prepare_tproxy_removal(),
        stop_units(*units),
        remove_tproxy,
        f"if sudo test -e {DIR}/gateway-transaction || sudo test -L {DIR}/gateway-transaction; then\n"
        + cascade_gateway.commands(DIR, GATEWAY, (params or {}).get("runtime_owner", ""), remove_tproxy)
        + "gateway_recover || exit 73\nfi",
        _remove_container(GATEWAY),
        cascade_awg.remove(cascade_id, owner=(params or {}).get("runtime_owner", ""), recover=recover)
        if transport == "awg" else "",
        "sudo rm -f /etc/systemd/system/acontrol-cascade-tproxy.service.d/awg.conf || exit 73",
        "sudo rmdir /etc/systemd/system/acontrol-cascade-tproxy.service.d 2>/dev/null || true",
        _remove_common(verify_no_entry_gateway() if recover else ""),
    ]) + "\n"


def build_remove_exit(transport: str = "gre", cascade_id: int = 0, params: dict | None = None) -> str:
    if cascade_exit.scoped(params or {}):
        return cascade_exit.remove(cascade_id, transport, params)
    if transport == "awg":
        return "\n".join([cascade_awg.preflight_command(cascade_id),
                          cascade_awg.remove(cascade_id), _remove_common()]) + "\n"
    return "\n".join([
        cascade_awg.foreign_guard(),
        cascade_awg.preflight_command(cascade_id) if transport == "awg" else "",
        stop_units("acontrol-gre.service"),
        _remove_container(EXIT_CONTAINER),
        f"sudo rm -rf {EXIT_DIR} || exit 73",
        _remove_common(),
    ]) + "\n"


def _remove_common(verify: str = "") -> str:
    # правила ufw по адресу соседа снимает панель отдельно (адрес известен ей)
    files = " ".join(f"/etc/systemd/system/{u}" for u in _UNITS)
    return (
        f"sudo rm -f {GRE_DEFAULTS} {files} || exit 73\n"
        "sudo systemctl daemon-reload || exit 73\n"
        f"{verify}"
        f"sudo rm -rf {DIR} || exit 73\n"
        "echo CASCADE_REMOVED=yes"
    )


def ufw_cleanup(peer_ip: str, port: int | None) -> str:
    try:
        peer_ip = ssh_host.ip_literal(peer_ip) if peer_ip else ""
    except ValueError:
        peer_ip = ""  # never run a stored value that is not a plain address
    if not peer_ip:
        return "true\n"
    cmds = [f"sudo ufw delete allow proto gre from {peer_ip}"]
    if port:
        cmds.append(f"sudo ufw delete allow from {peer_ip} to any port {int(port)} proto tcp")
    cmds.append(f"sudo ufw route delete allow in on {GRE_IF} out on $(ip -4 route get 1.1.1.1 | {_DEV_OF} | head -1)")
    body = "; ".join(f"{c} >/dev/null 2>&1" for c in cmds)
    text = f"if command -v ufw >/dev/null 2>&1; then {body}; fi; true\n"
    if port:
        rule = (f"rule family=ipv{ipaddress.ip_address(peer_ip).version} source address={peer_ip} "
                f"port port={int(port)} protocol=tcp accept")
        text += ("if command -v firewall-cmd >/dev/null 2>&1; then "
                 f"sudo firewall-cmd --permanent --remove-rich-rule='{rule}' >/dev/null 2>&1; "
                 f"sudo firewall-cmd --remove-rich-rule='{rule}' >/dev/null 2>&1; fi; true\n")
    return text


# --- проверка канала ---------------------------------------------------------

_RECV_PY = r"""
import json, socket, sys, time
bind, port, wait = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ':' in bind else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((bind, port))
s.listen(1)
s.settimeout(wait)
try:
    c, _ = s.accept()
except OSError:
    print(json.dumps({"bytes": 0, "secs": 0, "connected": False}))
    sys.exit()
c.settimeout(6)
t0 = time.time()
n = 0
while time.time() - t0 < wait:
    try:
        d = c.recv(262144)
    except OSError:
        break
    if not d:
        break
    n += len(d)
print(json.dumps({"bytes": n, "secs": round(time.time() - t0, 2), "connected": True}))
"""

_SEND_PY = r"""
import json, socket, sys, time
host, port, total, wait = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
t0 = time.time()
s = None
while time.time() - t0 < 10:
    try:
        s = socket.create_connection((host, port), timeout=5)
        break
    except OSError as e:
        err = str(e)
        time.sleep(0.5)
if s is None:
    print(json.dumps({"sent": 0, "error": err}))
    sys.exit()
s.settimeout(wait)
buf = b"\0" * 65536
sent = 0
t1 = time.time()
try:
    while sent < total and time.time() - t1 < wait:
        sent += s.send(buf)
except OSError as e:
    print(json.dumps({"sent": sent, "error": str(e)}))
    sys.exit()
s.close()
print(json.dumps({"sent": sent, "error": ""}))
"""


def _json_line(text: str) -> dict:
    for line in reversed((text or "").strip().splitlines()):
        try:
            v = json.loads(line)
        except ValueError:
            continue
        if isinstance(v, dict):
            return v
    return {}


def probe_verdict(recv: dict, send: dict) -> dict:
    n = int(recv.get("bytes") or 0)
    secs = float(recv.get("secs") or 0)
    ok = n >= PROBE_OK_BYTES
    mbps = round(n * 8 / secs / 1e6) if ok and secs > 0 else 0
    error = ""
    if not recv.get("connected"):
        error = send.get("error") or "не подключилось"
    return {"ok": ok, "bytes": n, "secs": secs, "mbps": mbps, "error": error}


async def _has_python(conn: asyncssh.SSHClientConnection) -> bool:
    r = await conn.run("command -v python3", check=False)
    return r.exit_status == 0


async def _pair(
    exit_conn, entry_conn, bind: str, target: str, port: int
) -> dict:
    wait = PROBE_SECONDS
    recv_task = exit_conn.run(
        f"python3 - {bind} {port} {wait}", input=_RECV_PY, check=False, timeout=wait * 3,
    )
    send_task = entry_conn.run(
        f"python3 - {target} {port} {PROBE_BYTES} {wait}", input=_SEND_PY, check=False,
        timeout=wait * 3,
    )
    recv_r, send_r = await asyncio.gather(recv_task, send_task, return_exceptions=True)
    recv = _json_line(recv_r.stdout) if not isinstance(recv_r, BaseException) else {}
    send = _json_line(send_r.stdout) if not isinstance(send_r, BaseException) else {}
    return probe_verdict(recv, send)


async def probe_tcp(exit_conn, entry_conn, entry_ip: str, exit_ip: str) -> dict:
    entry_ip, exit_ip = ssh_host.ip_literal(entry_ip), ssh_host.ip_literal(exit_ip)
    port = random.randint(40000, 49999)
    allow = f"INPUT -p tcp -s {entry_ip} --dport {port} -j ACCEPT"
    firewall = "ip6tables" if ipaddress.ip_address(exit_ip).version == 6 else "iptables"
    await exit_conn.run(f"sudo {firewall} -I {allow}", check=False)
    try:
        return await _pair(exit_conn, entry_conn, "::" if firewall == "ip6tables" else "0.0.0.0", exit_ip, port)
    finally:
        await exit_conn.run(f"sudo {firewall} -D {allow}", check=False)


async def probe_gre(exit_conn, entry_conn, entry_ip: str, exit_ip: str) -> dict:
    # Keep the legacy response, but share the owned/leased GRE implementation.
    # A fixed interface must never delete an unrelated preexisting tunnel.
    from app import cascade_probe

    result = await cascade_probe.run(exit_conn, entry_conn, entry_ip, exit_ip, "gre")
    return {"ok": result["ok"] is True, "bytes": result["bytes"],
            "secs": result["secs"] or 0, "mbps": round(result["mbps"] or 0),
            "error": result["error"]}


def recommend(tcp: dict, gre: dict) -> str:
    if tcp.get("ok"):
        return "vless"
    if gre.get("ok"):
        return "gre"
    return ""


async def public_ip(conn: asyncssh.SSHClientConnection) -> str:
    """Внешний адрес ноды, с которого она ходит наружу (за NAT это не адрес интерфейса)."""
    r = await conn.run(
        "curl -4 -fsS -m 8 https://api.ipify.org 2>/dev/null "
        "|| wget -qO- -T 8 https://api.ipify.org 2>/dev/null",
        check=False,
    )
    return _ip_or_empty(r.stdout if isinstance(r.stdout, str) else "")


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def pick_source(route_src: str, exit_ip: str, nat_ip: str) -> str:
    """С какого адреса выход видит вход. Обычно это адрес интерфейса, с которого
    вход ходит к выходу. Если он внутренний, а выход в интернете, вход за NAT и
    выход увидит внешний адрес; если оба в одной внутренней сети - внутренний."""
    if route_src and (_is_public(route_src) or not _is_public(exit_ip)):
        return route_src
    return nat_ip or route_src


async def entry_source_ip(conn: asyncssh.SSHClientConnection, exit_ip: str) -> str:
    exit_ip = ssh_host.ip_literal(exit_ip)
    version = ipaddress.ip_address(exit_ip).version
    r = await conn.run(f"ip -{version} route get {exit_ip} | {_SRC_OF} | head -1", check=False)
    src = _ip_or_empty(r.stdout if isinstance(r.stdout, str) else "")
    if version == 6:
        return src
    nat = "" if src and (_is_public(src) or not _is_public(exit_ip)) else await public_ip(conn)
    return pick_source(src, exit_ip, nat)


def behind_nat(route_src: str, public_ip: str) -> bool:
    """Сервер за NAT хостера: на интерфейсе внутренний адрес, а снаружи он виден
    по публичному (облачный floating IP). Такой NAT рассчитан на TCP, UDP и ICMP,
    GRE через него обычно не проходит: у GRE нет портов. Оба адреса внутренние -
    серверы в одной локальной сети, это не NAT."""
    return _internal(route_src) and not _internal(public_ip) and bool(_ip_or_empty(public_ip))


# внутренние сети за NAT хостеров: RFC 1918 и CGNAT
_INTERNAL = tuple(ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


def _internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in _INTERNAL)


async def _route_src(conn, peer: str) -> str:
    peer = ssh_host.ip_literal(peer)
    r = await conn.run(f"ip -{ipaddress.ip_address(peer).version} route get {peer} | {_SRC_OF} | head -1", check=False)
    return _ip_or_empty(r.stdout if isinstance(r.stdout, str) else "")


async def probe(exit_conn, entry_conn, entry_ip: str, exit_ip: str) -> dict:
    nat = {
        "entry_nat": behind_nat(await _route_src(entry_conn, exit_ip), entry_ip),
        "exit_nat": behind_nat(await _route_src(exit_conn, entry_ip), exit_ip),
    }
    if not (await _has_python(exit_conn) and await _has_python(entry_conn)):
        missing = {"ok": False, "bytes": 0, "secs": 0, "mbps": 0,
                   "error": "на сервере нет python3, проверить нечем"}
        return {"tcp": missing, "gre": missing, "recommend": "", **nat}
    tcp = await probe_tcp(exit_conn, entry_conn, entry_ip, exit_ip)
    gre = await probe_gre(exit_conn, entry_conn, entry_ip, exit_ip)
    return {"tcp": tcp, "gre": gre, "recommend": recommend(tcp, gre), **nat}
