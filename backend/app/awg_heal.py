"""Bring a client AmneziaWG interface back when its engine died.

The client protocols run the userspace amneziawg-go inside a container whose
PID 1 is `tail -f /dev/null`. When the engine dies (OOM-killer on a small node),
awg0 disappears while the container stays Up, so `--restart always` never fires
and the boot units (awg-up/awg3-up, oneshot) are not run again. A root timer on
the node checks the interface every minute and brings it up with the same
idempotent steps as the boot unit. A live interface is never reloaded.

The panel installs the healer with every AWG deployment and on existing nodes
in the background (awg_boot.watch_loop). Each repair is counted in a small
state file that the server check reads, so the panel can alert about it.
"""

import base64
import logging
import shlex

from app import deploy, sshops

log = logging.getLogger("acontrol.awg_heal")

SCRIPT = "/usr/local/sbin/acontrol-awg-heal"
SERVICE = "acontrol-awg-heal@.service"
TIMER = "acontrol-awg-heal@.timer"
STATE_DIR = sshops.AWG_HEAL_STATE_DIR
LOG_TAG = "acontrol-awg-heal"
OOM_SCORE_ADJ = -500

# instance -> (container, boot unit, deployment tag). The repair restarts the
# node's own boot unit: it carries the subnet and NAT of that node, including
# an in-place 3.1 upgrade of the 2.0 container.
INSTANCES = {
    "awg2": (deploy.CONTAINER, "awg-up.service", "awg"),
    "awg3": (deploy.CONTAINER_V3, "awg3-up.service", "awg3"),
}
UNIT_INSTANCE = {unit: name for name, (_c, unit, _t) in INSTANCES.items()}
CONTAINER_INSTANCE = {cont: name for name, (cont, _u, _t) in INSTANCES.items()}

# The same test as ready() of the boot unit, written for both images: 2.0 is
# Amnezia's Alpine image (busybox ip), 3.x has iproute2 and `wg` -> `awg`.
_READY = (
    'p=$(awg show awg0 listen-port 2>/dev/null || wg show awg0 listen-port 2>/dev/null); '
    '[ "${p:-0}" -gt 0 ] 2>/dev/null && ip -4 addr show dev awg0 2>/dev/null | grep -q "inet "'
)


def script() -> str:
    cases = "\n".join(
        f"  {name}) C={cont}; U={unit}; TAG={tag} ;;"
        for name, (cont, unit, tag) in INSTANCES.items()
    )
    return f"""#!/bin/sh
# Amnezia Control: brings awg0 back when amneziawg-go died in a running container.
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
I=${{1:-}}
case "$I" in
{cases}
  *) exit 2 ;;
esac
exec 9>"/run/{LOG_TAG}-$I.lock"
flock -n 9 || exit 0
# Removed protocol or a foreign unit: nothing to do.
[ -f "/etc/systemd/system/$U" ] && grep -qw -- "$C" "/etc/systemd/system/$U" || exit 0
running() {{ [ "$(docker container inspect -f '{{{{.State.Running}}}}' "$C" 2>/dev/null)" = true ]; }}
# A stopped or paused container was stopped on purpose.
running || exit 0
# The engine must not be the first victim of the OOM-killer on a small node.
for p in $(pgrep -x amneziawg-go 2>/dev/null); do
  echo {OOM_SCORE_ADJ} > "/proc/$p/oom_score_adj" 2>/dev/null || true
done
ready() {{ docker exec "$C" sh -c {shlex.quote(_READY)} >/dev/null 2>&1; }}
busy() {{
  case "$(systemctl show -p ActiveState --value "$U" 2>/dev/null)" in
    activating|deactivating|reloading) return 0 ;;
  esac
  pgrep -f "[.]acontrol/$TAG/run[.]sh" >/dev/null 2>&1
}}
ready && exit 0
busy && exit 0
# The panel reloads the interface for some changes: give such a reload time.
sleep 15
ready && exit 0
busy && exit 0
running || exit 0
logger -t {LOG_TAG} "$I: awg0 is down in $C, bringing it up"
timeout 120 systemctl restart "$U" >/dev/null 2>&1 || true
sleep 2
if ready; then OK=1; logger -t {LOG_TAG} "$I: awg0 is up again"
else OK=0; logger -t {LOG_TAG} "$I: awg0 is still down"; fi
mkdir -p -m 755 {STATE_DIR}
F={STATE_DIR}/$I
set -- $(cat "$F" 2>/dev/null) 0 0
case "$1" in ''|*[!0-9]*) N=0 ;; *) N=$1 ;; esac
case "$2" in ''|*[!0-9]*) E=0 ;; *) E=$2 ;; esac
N=$((N + 1)); [ "$OK" = 1 ] || E=$((E + 1))
printf '%s %s %s %s\\n' "$N" "$E" "$(date +%s)" "$OK" > "$F.tmp" && chmod 644 "$F.tmp" && mv -f "$F.tmp" "$F"
"""


SERVICE_TEXT = f"""[Unit]
Description=Repair AmneziaWG client interface (%i)
After=docker.service
[Service]
Type=oneshot
ExecStart={SCRIPT} %i
"""

TIMER_TEXT = f"""[Unit]
Description=Check AmneziaWG client interface (%i)
[Timer]
OnBootSec=3min
OnUnitActiveSec=1min
AccuracySec=10s
Unit=acontrol-awg-heal@%i.service
[Install]
WantedBy=timers.target
"""


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def install_script(only: tuple[str, ...] = tuple(INSTANCES)) -> str:
    """Root shell: put the healer and enable it for each client AWG protocol
    whose boot unit is present. Idempotent, never touches the VPN itself."""
    pairs = " ".join(f"{name}:{cont}:{unit}" for name, (cont, unit, _t) in INSTANCES.items() if name in only)
    return f"""set -u
CHANGED=0
put() {{
  T=$(mktemp "$1.XXXXXX") || exit 1
  printf '%s' "$3" | base64 -d > "$T" && chmod "$2" "$T" && chown root:root "$T" || {{ rm -f "$T"; exit 1; }}
  if cmp -s "$T" "$1"; then rm -f "$T"; else mv -f "$T" "$1" || exit 1; CHANGED=1; fi
}}
WANT=""
for pair in {pairs}; do
  I=${{pair%%:*}}; rest=${{pair#*:}}; C=${{rest%%:*}}; U=${{rest#*:}}
  [ -f "/etc/systemd/system/$U" ] && grep -qw -- "$C" "/etc/systemd/system/$U" && WANT="$WANT $I"
done
[ -n "$WANT" ] || {{ echo AWG_HEAL_NONE; exit 0; }}
mkdir -p -m 755 /usr/local/sbin
put {SCRIPT} 700 {_b64(script())}
put /etc/systemd/system/{SERVICE} 644 {_b64(SERVICE_TEXT)}
put /etc/systemd/system/{TIMER} 644 {_b64(TIMER_TEXT)}
[ "$CHANGED" = 0 ] || systemctl daemon-reload || exit 1
for I in $WANT; do
  systemctl is-enabled --quiet "acontrol-awg-heal@$I.timer" || systemctl enable "acontrol-awg-heal@$I.timer" >/dev/null 2>&1 || exit 1
  systemctl is-active --quiet "acontrol-awg-heal@$I.timer" || systemctl start "acontrol-awg-heal@$I.timer" || exit 1
  echo "AWG_HEAL_ON $I"
done
[ "$CHANGED" = 0 ] || echo AWG_HEAL_UPDATED
"""


def install_command(only: tuple[str, ...] = tuple(INSTANCES)) -> str:
    return "sudo -n sh -c " + shlex.quote(install_script(only))


def deploy_lines(instance: str) -> list[str]:
    """Step [6/6] of the AWG deployments, after the boot unit is written."""
    return [
        f"{install_command((instance,))} >/dev/null 2>&1 && log 'автоподъем awg0 включен' "
        "|| log 'автоподъем awg0 не включен, панель повторит позже'",
    ]


def remove_script() -> str:
    """Root shell for protoremove: called after the boot unit of a removed
    container is gone. Drops the timer of that instance and, when no client AWG
    protocol is left, the healer itself."""
    units = " ".join(f"{unit}:{name}" for unit, name in UNIT_INSTANCE.items())
    return (
        f"for pair in {units}; do u=${{pair%%:*}}; i=${{pair#*:}}; "
        '[ -f "/etc/systemd/system/$u" ] && continue; '
        'systemctl disable --now "acontrol-awg-heal@$i.timer" >/dev/null 2>&1; '
        f'rm -f "{STATE_DIR}/$i"; done; '
        "if [ ! -f /etc/systemd/system/awg-up.service ] && [ ! -f /etc/systemd/system/awg3-up.service ] "
        f"&& [ -f /etc/systemd/system/{SERVICE} ]; then "
        f"rm -f {SCRIPT} /etc/systemd/system/{SERVICE} /etc/systemd/system/{TIMER}; "
        "systemctl daemon-reload; echo HEAL_REMOVED; fi; true"
    )


async def install_node(conn) -> str:
    result = await conn.run(install_command(), check=False, timeout=45)
    out = result.stdout if isinstance(result.stdout, str) else ""
    if result.exit_status:
        raise RuntimeError("AWG healer was not installed")
    return out


# --- alerts from the server check (collector) -------------------------------
# In memory: after a panel restart the first check is the baseline, so old
# repairs are not reported again and a still-dead interface is reported once.
_down_streak: dict[int, dict[str, int]] = {}
_down_alerted: dict[int, set[str]] = {}
_heal_seen: dict[int, dict[str, int]] = {}
# A single observation may be a deployment or a reload in progress; the healer
# needs about a minute, so two checks in a row mean it did not help.
DOWN_CHECKS = 2

_KIND_LABEL = {"awg1": "AmneziaWG Legacy", "awg2": "AmneziaWG 2.0", "awg3": "AmneziaWG 3.0", "awg31": "AmneziaWG 3.1"}


def _label(info: dict, container: str) -> str:
    kinds = info.get("protocols") if isinstance(info.get("protocols"), dict) else {}
    return _KIND_LABEL.get(kinds.get(container, ""), container)


def alert_not_sent(server_id: int, card) -> None:
    """The channel refused the card about a dead interface: report it again."""
    if card.level == "crit":
        _down_alerted.pop(server_id, None)


def alert_cards(server_id: int, name: str, info: dict) -> list:
    from app import alerts

    down = {c for c in info.get("awg_down") or [] if isinstance(c, str)}
    present = {c for c in info.get("amnezia_containers") or [] if isinstance(c, str)}
    streak = _down_streak.setdefault(server_id, {})
    for c in list(streak):
        if c not in down:
            del streak[c]
    for c in down:
        streak[c] = streak.get(c, 0) + 1
    cards = []
    alerted = _down_alerted.setdefault(server_id, set())
    for c in sorted(down):
        if streak[c] >= DOWN_CHECKS and c not in alerted:
            alerted.add(c)
            cards.append(alerts.Card(
                "crit", "🔌", alerts.t("Интерфейс AmneziaWG не работает"),
                alerts.t("{proto}: клиенты не могут подключиться, автоподъем не помог", proto=_label(info, c)),
                subject=name))
    for c in sorted(alerted - down):
        alerted.discard(c)
        if c in present:
            cards.append(alerts.Card(
                "ok", "🔌", alerts.t("Интерфейс AmneziaWG снова работает"), _label(info, c), subject=name))
    heals = info.get("awg_heal") if isinstance(info.get("awg_heal"), dict) else {}
    counts = {k: v["count"] for k, v in heals.items()
              if k in INSTANCES and isinstance(v, dict) and isinstance(v.get("count"), int)}
    seen = _heal_seen.get(server_id)
    _heal_seen[server_id] = counts
    if seen is None:
        return cards
    for inst, count in sorted(counts.items()):
        if count <= seen.get(inst, 0):
            continue
        proto = _label(info, INSTANCES[inst][0])
        if heals[inst].get("ok"):
            cards.append(alerts.Card(
                "warn", "🔌", alerts.t("Интерфейс AmneziaWG падал и поднят автоматически"),
                alerts.t("{proto}: восстановлений с прошлой проверки {n}, всего {total}",
                         proto=proto, n=count - seen.get(inst, 0), total=count),
                subject=name))
        elif not any(c in alerted for c in down):
            cards.append(alerts.Card(
                "crit", "🔌", alerts.t("Интерфейс AmneziaWG не удалось поднять"),
                alerts.t("{proto}: автоподъем не помог, нужна проверка ноды", proto=proto),
                subject=name))
    return cards

