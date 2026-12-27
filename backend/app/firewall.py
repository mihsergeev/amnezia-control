"""Правила ufw и firewalld для портов протоколов и каскадов."""

import ipaddress
import shlex

PORTS_FORMAT = ("PF='{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}"
                "{{println .HostPort $p}}{{end}}{{end}}'; ")

# Порты удаленного контейнера, открытые установкой в ufw и firewalld. Установка пишет
# правила без комментария и для всех адресов, точно такие и снимаем. Порт остается
# открытым, если его слушает кто-то еще или он опубликован у другого контейнера,
# в том числе остановленного. Не узнали, занят ли порт - не трогаем
CLOSE_PORTS = (
    'for E in $(printf "%s\\n" "$PORTS" | sort -u | tr " " "="); do HP=${E%%=*}; PR=${E##*/}; '
    'case "$HP" in ""|*[!0-9]*) continue ;; esac; '
    'case "$PR" in tcp) SS=-ltnH ;; udp) SS=-lunH ;; *) continue ;; esac; '
    'USED=$(sudo ss $SS "sport = :$HP" 2>/dev/null) || continue; [ -z "$USED" ] || continue; '
    'IDS=$(sudo docker ps -aq) || continue; '
    'if [ -n "$IDS" ]; then USED=$(sudo docker inspect -f "$PF" $IDS) || continue; '
    'printf "%s\\n" "$USED" | grep -Eq "^$HP [0-9]+/$PR$" && continue; fi; '
    'DONE=""; if command -v ufw >/dev/null 2>&1; then ADDED=$(sudo ufw show added 2>/dev/null); '
    'if printf "%s\\n" "$ADDED" | grep -Fqx "ufw allow $HP/$PR"; then '
    'sudo ufw --force delete allow "$HP/$PR" >/dev/null 2>&1 && DONE=1; fi; '
    'if printf "%s\\n" "$ADDED" | grep -Fqx "ufw route allow $HP/$PR"; then '
    'sudo ufw --force route delete allow proto "$PR" from any to any port "$HP" >/dev/null 2>&1 && DONE=1; fi; fi; '
    'if command -v firewall-cmd >/dev/null 2>&1 && sudo firewall-cmd --state >/dev/null 2>&1; then '
    'for OPT in --permanent ""; do sudo firewall-cmd $OPT --query-port="$HP/$PR" >/dev/null 2>&1 && '
    'sudo firewall-cmd $OPT --remove-port="$HP/$PR" >/dev/null 2>&1 && DONE=1; done; fi; '
    '[ -z "$DONE" ] || echo "CLOSED $HP/$PR"; done; '
)


def close_replaced_port(old: str, new: str, proto: str) -> str:
    """Закрывает порт, с которого протокол переехал. old и new - слова bash.
    Идет последним шагом, сбой здесь не отменяет уже примененный порт."""
    return (f'if [ -n "{old}" ] && [ "{old}" != "{new}" ]; then (set +eu; PORTS="{old} {old}/{proto}"; '
            + PORTS_FORMAT + CLOSE_PORTS + "true) || true; fi")


def cascade_exit_firewalld(action: str, transport: str, params: dict, interface: str, peer_inner: str) -> str:
    """firewalld отклоняет пакеты в своей таблице nftables, ACCEPT в iptables их не
    спасает. Нужны порт или GRE от входа, а туннелю еще и транзит в интернет: firewalld
    не пропускает его между интерфейсами. Зона trusted открыла бы из туннеля и порты
    самой ноды, их закрывает правило по адресу входа внутри туннеля."""
    if not params.get("entry_ip"):
        return ""
    peer = ipaddress.ip_address(params["entry_ip"])
    service = {"vless": lambda: f"port port={int(params['port'])} protocol=tcp",
               "awg": lambda: f"port port={int(params['exit_port'])} protocol=udp",
               "gre": lambda: "protocol value=gre"}[transport]()
    options = [f"--{action}-rich-rule=rule family=ipv{peer.version} source address={peer} {service} accept"]
    if transport != "vless":
        inner = ipaddress.IPv4Address(peer_inner)
        options += [f"--zone=trusted --{action}-rich-rule=rule family=ipv4 source address={inner} "
                    f"port port=1-65535 protocol={proto} reject" for proto in ("tcp", "udp")]
        options.append(f"--zone=trusted --{action}-interface={interface}")
    lines = []
    if action == "remove":  # сначала туннель выходит из trusted, потом снимаются запреты
        options.reverse()
    for option in options:
        zone, option = option.split(" ", 1) if option.startswith("--zone") else ("", option)
        for mode in ("--permanent", ""):
            lines.append(" ".join(filter(None, ("sudo firewall-cmd", mode, zone, shlex.quote(option)))) + " >/dev/null 2>&1")
    return ("if command -v firewall-cmd >/dev/null 2>&1 && sudo firewall-cmd --state >/dev/null 2>&1; then "
            + "; ".join(lines) + "; true; fi")
