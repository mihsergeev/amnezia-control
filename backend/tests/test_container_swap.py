"""Replacing a protocol container: every failure must bring the previous one back."""

import os
import shutil
import subprocess

import pytest

from app import container_swap

pytestmark = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="needs bash")

# containers are files: "<running> <network>"
DOCKER = r'''#!/bin/bash
cd "$STATE" || exit 1
case "$1 $2" in
  "image inspect") echo sha256:old; exit 0 ;;
  "container inspect")
    if [ "$3" = -f ]; then name=$5; else name=$3; fi
    [ -f "$name" ] || exit 1
    read -r run net < "$name"
    case "$4" in *PortBindings*) cat "$BINDS/$name" 2>/dev/null; exit 0 ;; *Running*) echo "$run" ;; *Networks*) echo "$net " ;; *Name*) echo "/$name" ;; esac
    exit 0 ;;
  "network connect") [ "$FAIL" != dns ] || exit 1; read -r run _ < "$4"; echo "$run $3" > "$4"; exit 0 ;;
esac
case "$1" in
  ps) port=; for a in "$@"; do case "$a" in publish=*) port=${a#publish=} ;; esac; done
    [ -n "$port" ] || { ls; exit 0; }
    for n in *; do read -r run _ < "$n"; [ "$run" = true ] || continue
      grep -q "/${port#*/}|.*|${port%/*}$" "$BINDS/$n" 2>/dev/null && echo "$n"; done; exit 0 ;;
  rename) [ ! -e "$3" ] && mv "$2" "$3" ;;
  stop) name=${@: -1}; read -r _ net < "$name"; echo "false $net" > "$name" ;;
  start) read -r _ net < "$2"; echo "true $net" > "$2" ;;
  run) [ "$FAIL" != run ] || exit 125; echo "true bridge" > "$2" ;;
  rm) rm -f "${@: -1}" ;;
  tag) echo "$2 $3" > ../tag ;;
esac
'''

SCRIPT = f'''set -eo pipefail
{container_swap.SHELL}
C=amnezia-awg2
ac_swap_begin $C local/image
ac_keep "$CONF"; ac_keep "$CONF.fresh"
echo new > "$CONF"; echo new > "$CONF.fresh"
[ "$FAIL" != early ] || exit 9
ac_set_aside $C
AC_NEW=1
docker run $C
ac_dns
[ "$FAIL" != late ] || exit 9
ac_done
'''


def run(tmp_path, fail="", containers=None, script=SCRIPT, binds=None):
    (tmp_path / "binds").mkdir()
    for name, text in (binds or {}).items():
        (tmp_path / "binds" / name).write_text(text + "\n")
    state, bin_dir, conf = tmp_path / "state", tmp_path / "bin", tmp_path / "awg0.conf"
    state.mkdir()
    bin_dir.mkdir()
    conf.write_text("old\n")
    for name, value in (containers or {"amnezia-awg2": f"true {container_swap.DNS_NET}"}).items():
        (state / name).write_text(value + "\n")
    for name, text in (("docker", DOCKER), ("sudo", '#!/bin/sh\nexec "$@"\n')):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=30,
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "STATE": str(state), "CONF": str(conf), "FAIL": fail, "BINDS": str(tmp_path / "binds")})
    return result, {p.name: p.read_text().strip() for p in state.iterdir()}, conf


def test_replaced_container_keeps_the_dns_network(tmp_path):
    result, containers, conf = run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert containers == {"amnezia-awg2": f"true {container_swap.DNS_NET}"}
    assert conf.read_text() == "new\n"
    assert not list(tmp_path.glob("*.ac-previous"))


@pytest.mark.parametrize("fail", ["early", "run", "dns", "late"])
def test_failure_returns_container_config_and_image(tmp_path, fail):
    result, containers, conf = run(tmp_path, fail)
    assert result.returncode != 0
    assert containers == {"amnezia-awg2": f"true {container_swap.DNS_NET}"}
    assert conf.read_text() == "old\n"
    assert (tmp_path / "tag").read_text().strip() == "sha256:old local/image"
    assert ("прежний контейнер возвращен" in result.stdout) is (fail != "early")


def test_stopped_container_is_not_started_by_the_rollback(tmp_path):
    result, containers, _ = run(tmp_path, "run", {"amnezia-awg2": "false bridge"})
    assert result.returncode != 0 and containers == {"amnezia-awg2": "false bridge"}


def test_container_left_by_a_reboot_is_found(tmp_path):
    script = f"set -e\n{container_swap.SHELL}\nac_swap_begin amnezia-awg2 local/image\nac_done\n"
    left = {"amnezia-awg2-previous-77": "false bridge", "amnezia-awg2-previous-x": "false bridge"}
    result, containers, _ = run(tmp_path, containers=left, script=script)
    assert result.returncode == 0, result.stderr
    assert containers == {"amnezia-awg2": "true bridge", "amnezia-awg2-previous-x": "false bridge"}


@pytest.mark.parametrize("main,left,kept", [
    ("true bridge", "false old", "true bridge"),
    ("false bridge", "true old", "true old"),
])
def test_reboot_in_the_middle_leaves_the_running_container(tmp_path, main, left, kept):
    script = f"set -e\n{container_swap.RECOVER}\nac_recover amnezia-xray\n"
    result, containers, _ = run(
        tmp_path, containers={"amnezia-xray": main, "amnezia-xray-previous-77": left}, script=script)
    assert result.returncode == 0, result.stderr
    assert containers == {"amnezia-xray": kept}


PUBLISH = f"""set -eo pipefail
{container_swap.SHELL}
ac_publish "$SRC" 51000 udp 51000 $MOVE
echo "PUB ${{AC_PUB[*]}}"
echo "TAKEN $(ac_port_taken udp amnezia-awg2)"
"""


@pytest.mark.parametrize("own,other,pub,taken", [
    ("", None, "-p 51000:51000/udp", ""),
    ("51000/udp||51000", None, "-p 51000:51000/udp", ""),
    ("51000/udp|192.0.2.1|443", None, "-p 192.0.2.1:443:51000/udp", ""),
    ("51000/udp|2001:db8::1|51000", None, "-p [2001:db8::1]:51000:51000/udp", ""),
    # the neighbour on another address stays and does not interfere
    ("51000/udp|192.0.2.1|51000", "80/udp|192.0.2.2|51000", "-p 192.0.2.1:51000:51000/udp", ""),
    ("51000/udp|192.0.2.1|51000", "80/udp|192.0.2.1|51000", "-p 192.0.2.1:51000:51000/udp", "caddy"),
    ("51000/udp||51000", "80/udp|192.0.2.2|51000", "-p 51000:51000/udp", "caddy"),
    ("51000/udp|192.0.2.1|51000", "80/udp||51000", "-p 192.0.2.1:51000:51000/udp", "caddy"),
])
def test_published_address_is_kept_and_a_neighbour_is_noticed(tmp_path, own, other, pub, taken):
    binds = {"amnezia-awg2": own} | ({"caddy": other} if other else {})
    containers = {"amnezia-awg2": "false bridge"} | ({"caddy": "true bridge"} if other else {})
    result, left, _ = run(tmp_path, containers=containers, binds=binds,
                          script="SRC=amnezia-awg2; MOVE=\n" + PUBLISH)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [f"PUB {pub}", f"TAKEN {taken}".rstrip() + ("" if taken else " ")]
    assert set(left) == set(containers)


def test_port_change_keeps_the_address(tmp_path):
    result, _, _ = run(tmp_path, binds={"amnezia-awg2": "51000/udp|127.0.0.1|443"},
                       script="SRC=amnezia-awg2; MOVE=move\n" + PUBLISH)
    assert "PUB -p 127.0.0.1:51000:51000/udp" in result.stdout
