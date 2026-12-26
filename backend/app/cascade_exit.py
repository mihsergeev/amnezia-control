"""Per-pair exit resources. Legacy cascades keep their original layout."""

import ipaddress
import json
import shlex

from app import cascade_awg, cascade_endpoints, registry_pull

INNER_POOL = ipaddress.IPv4Network("10.99.0.0/16")


def scoped(params: dict) -> bool:
    return params.get("runtime_layout") == 2


def paths(cid: int) -> dict[str, str]:
    result = cascade_awg.resources(cid)
    result["interface_gre"] = f"acgx{cid:x}"
    result["container_xray"] = f"acontrol-cascade-exit-{cid}-xray"
    return result


def network(cid: int, params: dict) -> tuple[str, str, str]:
    if not scoped(params):
        n = cid % 254 + 1
        net = ipaddress.IPv4Network(f"10.99.{n}.0/30")
    else:
        net = ipaddress.IPv4Network(params["inner_net"])
        if net.prefixlen != 30 or not net.subnet_of(INNER_POOL):
            raise ValueError("Invalid cascade subnet")
    return str(net), str(net[1]) + "/30", str(net[2]) + "/30"


def _owner(cid: int, transport: str, params: dict) -> dict:
    owner = params["runtime_owner"]
    if len(owner) != 32 or any(c not in "0123456789abcdef" for c in owner):
        raise ValueError("Invalid cascade owner")
    return {"cascade_id": cid, "transport": transport, "owner": owner, "layout": 2}


def entry_preflight(cid: int, transport: str, params: dict) -> str:
    expected = _owner(cid, transport, params)
    code = r'''
import ipaddress,json,pathlib,shutil,subprocess,sys
expected=json.loads(sys.argv[1]); base=pathlib.Path('/opt/acontrol/cascade'); marker=base/'owner.json'
if base.is_symlink() or marker.is_symlink():sys.exit(73)
owned=False
if base.exists():
 if not marker.is_file() or marker.stat().st_uid!=0 or marker.stat().st_size>1024:sys.exit(73)
 if json.loads(marker.read_text())!=expected:sys.exit(73)
 owned=True
for name in ('acontrol-cascade','acontrol-cascade-awg','acontrol-cascade-exit','xray-cascade'):
 if not shutil.which('docker'):continue
 r=subprocess.run(['docker','container','inspect',name],capture_output=True,timeout=10)
 if r.returncode==0:
  labels=json.loads(r.stdout)[0]['Config'].get('Labels') or {}
  if name in ('xray-cascade','acontrol-cascade-exit') or not owned or labels.get('org.amnezia.control.owner')!=expected['owner']:sys.exit(73)
  if name=='acontrol-cascade-awg' and expected['transport']!='awg':sys.exit(73)
 elif b'No such object:' not in r.stderr and b'No such container:' not in r.stderr:sys.exit(73)
for name in ('acgre','acawg'):
 r=subprocess.run(['ip','-j','-d','link','show','dev',name],capture_output=True)
 if r.returncode==0:
  if not owned:sys.exit(73)
  if name=='acawg' and expected['transport']!='awg':sys.exit(73)
  if name=='acgre':
   x=json.loads(r.stdout)[0];d=x.get('linkinfo',{});key=d.get('info_data',{}).get('ikey',0)
   key=int(key) if str(key).isdigit() else int(ipaddress.IPv4Address(key))
   if expected['transport']!='gre' or d.get('info_kind')!=sys.argv[3] or key!=int(sys.argv[2]):sys.exit(73)
print('CASCADE_AVAILABLE')
'''
    kind = "ip6gre" if params.get("address_family") == "ipv6" or ":" in params.get("exit_ip", "") else "gre"
    return cascade_awg.foreign_guard() + "sudo -n python3 -c " + shlex.quote(code) + " " + shlex.quote(json.dumps(expected)) + " " + str(int(params.get("gre_key", 0))) + " " + kind + " || exit 73\n"


# Use the same address and route inventory for selection and the install guard.
_NETWORKS_PY = r'''
import ipaddress
import json
import subprocess
import sys

def networks():
    addresses = subprocess.check_output(['ip', '-j', '-4', 'address', 'show'], timeout=5)
    for row in json.loads(addresses):
        for item in row.get('addr_info', []):
            address = f"{item['local']}/{item['prefixlen']}"
            yield address, row['ifname'], f'address {address}'
    routes = subprocess.check_output(['ip', '-j', '-4', 'route', 'show', 'table', 'all'], timeout=5)
    for row in json.loads(routes):
        dst = row.get('dst', 'default')
        if dst != 'default':
            yield dst, row.get('dev'), f"route {dst} (table {row.get('table', 'main')})"
'''

_OVERLAP_PY = _NETWORKS_PY + r'''
import re

network = ipaddress.ip_network(sys.argv[1])
own = sys.argv[2]
for dst, dev, what in networks():
    if dev == own or not network.overlaps(ipaddress.ip_network(dst, strict=False)):
        continue
    print(f"CASCADE_CONFLICT: {network} overlaps {what} on {dev or '-'}")
    match = re.fullmatch(r'ac[ag]x([0-9a-f]{1,8})', dev or '')
    if match:
        cid = int(match.group(1), 16)
        print(f'CASCADE_CONFLICT: {dev} matches the exit interface name for cascade {cid}. '
              'Check its owner and whether it is active.')
    sys.exit(73)
'''

_OCCUPIED_PY = _NETWORKS_PY + r'''
pool = ipaddress.ip_network(sys.argv[1])
occupied = set()
for dst, _, _ in networks():
    network = ipaddress.ip_network(dst, strict=False)
    if pool.overlaps(network):
        occupied.add(network)
print(json.dumps([str(net) for net in ipaddress.collapse_addresses(occupied)]))
'''


async def occupied_networks(conn) -> list[ipaddress.IPv4Network]:
    command = "python3 -c " + shlex.quote(_OCCUPIED_PY) + " " + str(INNER_POOL)
    result = await conn.run(command, check=False, timeout=15)
    if result.exit_status != 0:
        raise OSError("Не удалось прочитать IPv4-адреса и маршруты узла каскада")
    try:
        raw = json.loads(result.stdout)
        if not isinstance(raw, list) or any(not isinstance(value, str) for value in raw):
            raise ValueError("Expected a list of prefixes")
        return [ipaddress.IPv4Network(value) for value in raw]
    except (ValueError, TypeError) as exc:
        raise OSError("Узел каскада вернул неверный список IPv4-подсетей") from exc


def network_preflight(cid: int, transport: str, params: dict, role: str) -> str:
    if transport == "vless":
        return ""
    iface = ("acawg" if transport == "awg" else "acgre") if role == "entry" else paths(cid)["interface" if transport == "awg" else "interface_gre"]
    return "sudo -n python3 -c " + shlex.quote(_OVERLAP_PY) + " " + shlex.quote(params["inner_net"]) + " " + iface + " || exit 73\n"


def preflight(cid: int, transport: str, params: dict) -> str:
    p = paths(cid)
    expected = _owner(cid, transport, params)
    code = r'''
import json,pathlib,shutil,subprocess,sys
base=pathlib.Path(sys.argv[1]); expected=json.loads(sys.argv[2]); marker=base/'owner.json'
if base.parent.is_symlink() or base.is_symlink() or marker.is_symlink():sys.exit(73)
owned=False
if base.exists():
 if not marker.is_file() or marker.stat().st_uid!=0 or marker.stat().st_size>1024:sys.exit(73)
 if json.loads(marker.read_text())!=expected:sys.exit(73)
 owned=True
allowed=sys.argv[3] if expected['transport']=='awg' else sys.argv[4] if expected['transport']=='vless' else ''
for name in sys.argv[3:5]:
 if not shutil.which('docker'):continue
 r=subprocess.run(['docker','container','inspect',name],capture_output=True,timeout=10)
 if r.returncode==0:
  labels=json.loads(r.stdout)[0]['Config'].get('Labels') or {}
  if name!=allowed or not owned or labels.get('org.amnezia.control.owner')!=expected['owner']:sys.exit(73)
 elif b'No such object:' not in r.stderr and b'No such container:' not in r.stderr:sys.exit(73)
for name in sys.argv[5:]:
 path=pathlib.Path('/etc/systemd/system',name)
 if path.is_symlink() or (path.exists() and not owned):sys.exit(73)
print('CASCADE_AVAILABLE')
'''
    args = [p["base"], json.dumps(expected), p["container"], p["container_xray"],
            p["unit"], p["timer"], p["heal"]]
    return "sudo -n python3 -c " + shlex.quote(code) + " " + " ".join(map(shlex.quote, args)) + " || exit 73\n"


RUNTIME = r'''#!/bin/bash
set -eu
BASE=@BASE@
. "$BASE/exit.env"
case "$PEER" in *:*) PEER_IPTABLES=ip6tables; GRE_KIND=ip6gre;; *) PEER_IPTABLES=iptables; GRE_KIND=gre;; esac
exec 9>@LOCK@
flock -x -w 10 9 || exit 73
DOCKER_BIN=$(command -v docker || true)
docker() { [ -n "$DOCKER_BIN" ] && timeout 15s "$DOCKER_BIN" "$@"; }
remove_container() {
  RESULT=$(docker rm -f "$CONT" 2>&1) && return 0
  case "$RESULT" in *'No such container:'*|*'No such object:'*) return 0;; *) exit 73;; esac
}
rule() { t=$1; c=$2; shift 2; tool=iptables; [ "$c" != INPUT ] || tool=$PEER_IPTABLES; "$tool" -w -t "$t" -C "$c" "$@" -m comment --comment "$OWNER" 2>/dev/null || "$tool" -w -t "$t" -I "$c" 1 "$@" -m comment --comment "$OWNER"; }
unrule() { t=$1; c=$2; shift 2; tool=iptables; [ "$c" != INPUT ] || tool=$PEER_IPTABLES; while "$tool" -w -t "$t" -C "$c" "$@" -m comment --comment "$OWNER" 2>/dev/null; do "$tool" -w -t "$t" -D "$c" "$@" -m comment --comment "$OWNER"; done; }
owner() {
  if [ "$TRANSPORT" = gre ]; then
    if ip link show "$IF" >/dev/null 2>&1; then
      ip -j -d link show "$IF" | python3 -c 'import ipaddress,json,sys;x=json.load(sys.stdin)[0];d=x.get("linkinfo",{});v=d.get("info_data",{});key=lambda n:int(n) if str(n).isdigit() else int(ipaddress.IPv4Address(n));assert d.get("info_kind")==sys.argv[5] and v.get("local")==sys.argv[2] and v.get("remote")==sys.argv[3] and key(v.get("ikey",0))==int(sys.argv[4]) and key(v.get("okey",0))==int(sys.argv[4]) and x.get("ifalias",sys.argv[1])==sys.argv[1]' "$OWNER" "$LOCAL" "$PEER" "$KEY" "$GRE_KIND" || exit 73
    fi
  else
    NAMES=$(docker container ls -a --format '{{.Names}}') || exit 73
    if printf '%s\n' "$NAMES" | grep -Fxq "$CONT"; then
      [ "$(docker container inspect -f '{{ index .Config.Labels "org.amnezia.control.owner" }}' "$CONT")" = "$OWNER" ] || exit 73
    fi
  fi
}
rules() {
  action=$1
  if [ "$TRANSPORT" = gre ]; then
    "$action" filter INPUT -p gre -s "$PEER" -j ACCEPT
    "$action" filter FORWARD -i "$IF" -s "$PEER_INNER/32" -o "$EGRESS" -j ACCEPT
    "$action" filter FORWARD -i "$EGRESS" -o "$IF" -d "$PEER_INNER/32" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    "$action" mangle FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    "$action" mangle FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    "$action" nat POSTROUTING -s "$PEER_INNER/32" -o "$EGRESS" -j MASQUERADE
  else
    "$action" filter INPUT -p tcp -s "$PEER" --dport "$PORT" -j ACCEPT
    "$action" filter INPUT -p tcp ! -s "$PEER" --dport "$PORT" -j DROP
  fi
}
up() {
  owner
  if [ "$TRANSPORT" = gre ]; then
    if ! ip link show "$IF" >/dev/null 2>&1; then
      if [ "$GRE_KIND" = ip6gre ]; then ip link add "$IF" type ip6gre local "$LOCAL" remote "$PEER" key "$KEY" hoplimit 64 encaplimit none
      else ip link add "$IF" type gre local "$LOCAL" remote "$PEER" key "$KEY" ttl 64; fi
    fi
    ip link set dev "$IF" alias "$OWNER"
    ip addr replace "$INNER/32" dev "$IF"
    MTU=1472; [ "$GRE_KIND" != ip6gre ] || MTU=1452
    ip link set "$IF" mtu "$MTU" up
    ip route replace "$PEER_INNER/32" dev "$IF" src "$INNER"
    sysctl -qw "net.ipv4.conf.$IF.rp_filter=2" net.ipv4.ip_forward=1
  else
    if printf '%s\n' "$NAMES" | grep -Fxq "$CONT"; then
      if [ "$(docker container inspect -f '{{.State.Running}}' "$CONT")" != true ]; then docker start "$CONT" >/dev/null; fi
    else
      [ -z "$(ss -lntH "sport = :$PORT")" ] || exit 73
      @XRAY_CACHED@
      docker run -d --name "$CONT" --label "org.amnezia.control.owner=$OWNER" --label "org.amnezia.control.cascade=$CID" --restart always --network host -e GODEBUG=multipathtcp=0 --user 0:0 --read-only --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true --log-opt max-size=10m --log-opt max-file=3 -v "$BASE/xray:/usr/local/etc/xray:ro" "$XRAY_REF" >/dev/null
    fi
  fi
  rules rule
}
down() {
  owner
  rules unrule
  if [ "$TRANSPORT" = gre ]; then
    if ip link show "$IF" >/dev/null 2>&1; then ip link del "$IF"; fi
  else remove_container; fi
}
case "${1:-}" in up|heal) up;; down) down;; *) exit 2;; esac
'''


def install(cid: int, transport: str, peer: str, params: dict) -> list[str]:
    from app import cascade
    p = paths(cid)
    owner = _owner(cid, transport, params)
    _net, entry, exit_ = network(cid, params)
    lines = [preflight(cid, transport, params).replace("exit 73", "fail 'exit ownership'"),
             network_preflight(cid, transport, params, "exit").replace("exit 73", "fail 'cascade subnet overlaps an existing route'")]
    if transport == "vless":
        # Переустановка раньше оставляла контейнер выхода как есть, и он навсегда
        # застревал на версии Xray, с которой каскад создали. Старый работает, пока
        # новый образ не загружен и не принял его конфиг
        lines += ['CREATE_XRAY=0', 'REPLACE_XRAY=0', registry_pull.SHELL,
                  "NAMES=$(sudo docker container ls -a --format '{{.Names}}') || fail 'exit containers'",
                  f"if ! printf '%s\\n' \"$NAMES\" | grep -Fxq {p['container_xray']}; then",
                  "  " + cascade.xray_install_image(),
                  '  CREATE_XRAY=1',
                  f"elif ! sudo docker container inspect -f '{{{{.Config.Image}}}}' {p['container_xray']} | grep -Fq '@{cascade.XRAY_DIGEST}'; then",
                  "  " + cascade.xray_install_image(),
                  f"  sudo docker run --rm --network none --user 0:0 -v {p['base']}/xray:/usr/local/etc/xray:ro "
                  '"$XRAY_REF" run -test -confdir /usr/local/etc/xray >/dev/null 2>&1 '
                  "|| fail 'the new Xray version rejected the exit configuration'",
                  '  REPLACE_XRAY=1',
                  "fi"]
    lines += [f"sudo install -d -m 700 {p['base']}",
              cascade._put(p["base"] + "/owner.json", json.dumps(owner), "600")]
    if transport == "awg":
        lines += cascade_awg.install("exit", peer, cid, params, entry.split('/')[0],
                                     exit_.split('/')[0], scoped_exit=True)
        return lines
    values = {"CID": str(cid), "OWNER": owner["owner"], "TRANSPORT": transport,
              "IF": p["interface_gre"], "CONT": p["container_xray"],
              "PEER": cascade_endpoints.address(peer), "INNER": exit_.split('/')[0],
              "PEER_INNER": entry.split('/')[0], "KEY": str(int(params.get("gre_key", 0))),
              "PORT": str(int(params.get("port", 0)))}
    runtime = RUNTIME.replace("@BASE@", p["base"]).replace("@LOCK@", p["lock"]).replace(
        "@XRAY_CACHED@", cascade.xray_cached_image(),
    )
    script = p["base"] + "/exit.sh"
    lines += ["EGRESS=$(ip -4 route show default | awk '/^default/ {for (i = 1; i < NF; i++) if ($i == \"dev\") {print $(i+1); exit}}')",
              '[ -n "$EGRESS" ] || fail "exit egress"',
              f"LOCAL=$(ip -{cascade_endpoints.family(values['PEER'])} route get " + values["PEER"] + " | " + cascade._SRC_OF + " | head -1)",
              '[ -n "$LOCAL" ] || fail "exit source address"',
              cascade._put(script, runtime, "700"),
              cascade._put(p["base"] + "/exit.env.next", ''.join(f"{k}={shlex.quote(v)}\n" for k,v in values.items()), "600"),
              f"printf 'EGRESS=%q\\nLOCAL=%q\\n' \"$EGRESS\" \"$LOCAL\" | sudo tee -a {p['base']}/exit.env.next >/dev/null || fail 'exit environment'",
              f"sudo mv -f {p['base']}/exit.env.next {p['base']}/exit.env || fail 'exit environment'"]
    if transport == "vless":
        lines += ['if [ "$CREATE_XRAY" -eq 1 ]; then',
                  f"  sudo install -d -m 700 {p['base']}/xray || fail 'exit config directory'",
                  "  " + cascade._put(p["base"] + "/xray/config.json", cascade.exit_vless_config(params), "600"),
                  "fi"]
    unit = ("[Unit]\nDescription=Cascade exit\nAfter=network-online.target docker.service\nWants=network-online.target\n"
            f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={script} up\n[Install]\nWantedBy=multi-user.target\n")
    heal = f"[Unit]\nDescription=Repair cascade exit\n[Service]\nType=oneshot\nExecStart={script} heal\n"
    timer = f"[Timer]\nOnBootSec=20\nOnUnitActiveSec=20\nUnit={p['heal']}\n[Install]\nWantedBy=timers.target\n"
    for name, text in ((p["unit"],unit),(p["heal"],heal),(p["timer"],timer)):
        lines.append(cascade._put("/etc/systemd/system/" + name, text))
    if transport == "vless":
        # владелец контейнера проверен в preflight, создаст его снова exit.sh up
        lines += [_firewalld("add", params),
                  f"[ \"$REPLACE_XRAY\" -eq 0 ] || sudo docker rm -f {p['container_xray']} >/dev/null || fail 'exit container'"]
    lines += ["sudo systemctl daemon-reload",
              f"sudo systemctl enable {p['unit']} {p['timer']} >/dev/null 2>&1 || fail 'exit enable'",
              f"sudo systemctl restart {p['unit']} || fail 'exit start'",
              f"sudo systemctl start {p['timer']} || fail 'exit heal'"]
    return lines


def _firewalld(action: str, params: dict) -> str:
    """firewalld rejects in its own nftables table, an iptables ACCEPT does not help."""
    peer = ipaddress.ip_address(params["entry_ip"])
    rule = (f"rule family=ipv{peer.version} source address={peer} "
            f"port port={int(params['port'])} protocol=tcp accept")
    option = shlex.quote(f"--{action}-rich-rule={rule}")
    return ("if command -v firewall-cmd >/dev/null 2>&1 && sudo firewall-cmd --state >/dev/null 2>&1; then "
            f"sudo firewall-cmd --permanent {option} >/dev/null 2>&1; "
            f"sudo firewall-cmd {option} >/dev/null 2>&1; fi")


def remove(cid: int, transport: str, params: dict) -> str:
    from app import cascade

    guard = preflight(cid, transport, params)
    if transport == "awg":
        return guard + cascade_awg.remove(cid, scoped_exit=True, owner=params["runtime_owner"]) + "echo CASCADE_REMOVED=yes\n"

    p = paths(cid)
    script = p["base"] + "/exit.sh"
    runtime = RUNTIME.replace("@BASE@", p["base"]).replace("@LOCK@", p["lock"]).replace(
        "@XRAY_CACHED@", cascade.xray_cached_image(),
    )
    firewalld = _firewalld("remove", params) if transport == "vless" else ""
    return guard + cascade.stop_units(p["timer"], p["heal"], p["unit"]) + f'''
{firewalld}
if sudo test -L {p['base']}/exit.env || sudo test -L {script}; then exit 73; fi
if sudo test -f {p['base']}/exit.env; then
  sudo grep -qx 'OWNER={params["runtime_owner"]}' {p['base']}/exit.env || exit 73
  sudo grep -qx {shlex.quote('TRANSPORT=' + transport)} {p['base']}/exit.env || exit 73
  if sudo test -x {script}; then
    sudo {script} down || exit 73
  else
    sudo bash -s -- down <<'AC_CASCADE_EXIT_RUNTIME' || exit 73
{runtime}AC_CASCADE_EXIT_RUNTIME
  fi
fi
sudo rm -f /etc/systemd/system/{p['timer']} /etc/systemd/system/{p['heal']} /etc/systemd/system/{p['unit']} || exit 73
sudo rm -rf {p['base']} || exit 73
sudo systemctl daemon-reload || exit 73
echo CASCADE_REMOVED=yes
'''
