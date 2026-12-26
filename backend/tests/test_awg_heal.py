"""A dead amneziawg-go in a running container: the panel sees it, the node
brings the interface back, a live interface is never touched."""

import os
import shutil
import subprocess

import pytest

from app import alerts, awg_boot, awg_heal, deploy, protoremove, sshops

needs_bash = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="requires a POSIX shell")


# --- detection in the server check ------------------------------------------

def test_check_output_reports_dead_interface_and_repairs():
    out = (
        "HOST=node\nSUDO=yes\namnezia-awg3\namnezia-awg2\n"
        "PROTO=amnezia-awg3|awg31\nPROTO=amnezia-awg2|awg2\n"
        "AWGDOWN=amnezia-awg3\n"
        "AWGHEAL=awg3|4 1 1765350000 1\n"
        "AWGHEAL=awg2|garbage\n"
    )
    result = sshops._parse_check_output(out)
    assert result.awg_down == ["amnezia-awg3"]
    assert result.awg_heal == {"awg3": {"count": 4, "failed": 1, "at": 1765350000, "ok": True}}
    # status lines are not containers
    assert result.containers == ["amnezia-awg3", "amnezia-awg2"]
    assert result.as_dict()["awg_down"] == ["amnezia-awg3"]


def test_check_command_tests_the_interface_of_awg_containers_only():
    probe = sshops._PROTO_PROBE
    # the test runs in the AWG branch, not for OpenVPN or XRay containers
    assert probe.index("AWGDOWN") > probe.index("*xray*) k=xray")
    assert "listen-port" in probe and "addr show dev" in probe
    assert sshops.AWG_HEAL_STATE_DIR in sshops.CHECK_COMMAND


@needs_bash
@pytest.mark.parametrize(("port", "addr", "down"), [("51820", "inet 10.8.3.1/24", False),
                                                    ("0", "inet 10.8.3.1/24", True),
                                                    ("", "", True),
                                                    ("51820", "", True)])
def test_probe_interface_test(tmp_path, port, addr, down):
    """The AWG part of the probe against a fake docker that runs the inner shell."""
    (tmp_path / "awg").write_text(f'#!/bin/sh\n[ -n "{port}" ] && echo {port} || exit 1\n')
    (tmp_path / "ip").write_text(f'#!/bin/sh\necho "{addr}"\n')
    (tmp_path / "docker").write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  ps) echo amnezia-awg3 ;;\n"
        '  exec) shift 2; case "$1" in\n'
        "     sh) shift 2; exec sh -c \"$@\" ;;\n"
        "     test) exit 0 ;;\n"
        '     cat) echo "DisableCookies = 1" ;;\n'
        "   esac ;;\n"
        "esac\n"
    )
    for name in ("awg", "ip", "docker"):
        (tmp_path / name).chmod(0o755)
    env = os.environ | {"PATH": f"{tmp_path}:{os.environ['PATH']}"}
    script = "D=docker; ls() { echo /opt/amnezia/awg/awg0.conf; }; " + sshops._PROTO_PROBE
    # `ls` inside the container is run by the fake docker through sh -c
    script = script.replace("sh -c 'ls /opt/amnezia/awg/awg0.conf /opt/amnezia/awg/wg0.conf 2>/dev/null | head -1'",
                            "sh -c 'echo /opt/amnezia/awg/awg0.conf'")
    out = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10).stdout
    assert "PROTO=amnezia-awg3|awg31" in out
    assert ("AWGDOWN=amnezia-awg3" in out) is down


# --- the healer on the node ---------------------------------------------------

def _fake_node(tmp_path, *, unit=True, running=True, state="active", busy=False, ready="no",
               comes_back=True, transient=False):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    etc = tmp_path / "etc"
    etc.mkdir()
    if unit:
        (etc / "awg3-up.service").write_text(deploy._systemd_unit_v3())
    fakes = {
        "docker": (
            'case "$1" in\n'
            f'  container) echo {"true" if running else "false"} ;;\n'
            '  exec) [ -f "$T/ready" ] ;;\n'
            "esac\n"
        ),
        "systemctl": (
            'case "$1" in\n'
            f'  show) echo {state} ;;\n'
            '  restart) echo "restart $2" >> "$T/actions"; '
            + ('touch "$T/ready"' if comes_back else "true") + " ;;\n"
            "esac\n"
        ),
        "pgrep": ('case "$*" in *acontrol*) exit ' + ("0" if busy else "1") + " ;; esac; exit 1\n"),
        "sleep": ('touch "$T/ready"\n' if transient else "true\n"),
        "logger": 'echo "$*" >> "$T/log"\n',
        "flock": "exit 0\n",
        "timeout": 'shift; exec "$@"\n',
        "date": "echo 1765350000\n",
    }
    for name, body in fakes.items():
        path = bin_ / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
    if ready == "yes":
        (tmp_path / "ready").touch()
    text = (awg_heal.script()
            .replace("PATH=/usr/local/sbin:", f"PATH={bin_}:/usr/local/sbin:")
            .replace("/etc/systemd/system", str(etc))
            .replace(awg_heal.STATE_DIR, str(tmp_path / "state"))
            .replace("/run/", f"{tmp_path}/")
            .replace("/proc/", f"{tmp_path}/proc-"))
    script = tmp_path / "heal"
    script.write_text(text)
    return script


def _run_heal(tmp_path, script, instance="awg3"):
    env = os.environ | {"T": str(tmp_path)}
    result = subprocess.run(["sh", str(script), instance], env=env, capture_output=True, text=True, timeout=10)
    actions = (tmp_path / "actions").read_text().splitlines() if (tmp_path / "actions").exists() else []
    state = tmp_path / "state" / instance
    return result.returncode, actions, state.read_text().split() if state.exists() else None


@needs_bash
def test_healer_brings_a_dead_interface_back_and_counts_it(tmp_path):
    code, actions, state = _run_heal(tmp_path, _fake_node(tmp_path))
    assert code == 0 and actions == ["restart awg3-up.service"]
    assert state == ["1", "0", "1765350000", "1"]
    assert "awg0 is up again" in (tmp_path / "log").read_text()


@needs_bash
def test_healer_counts_a_failed_repair(tmp_path):
    code, actions, state = _run_heal(tmp_path, _fake_node(tmp_path, comes_back=False))
    assert actions == ["restart awg3-up.service"] and state == ["1", "1", "1765350000", "0"]


@needs_bash
@pytest.mark.parametrize("case", [
    {"ready": "yes"},          # live interface: never reloaded
    {"transient": True},       # a reload by the panel finished meanwhile
    {"unit": False},           # protocol removed
    {"running": False},        # container stopped on purpose
    {"busy": True},            # deployment of this protocol in progress
    {"state": "activating"},   # boot bring-up in progress
])
def test_healer_leaves_the_node_alone(tmp_path, case):
    code, actions, state = _run_heal(tmp_path, _fake_node(tmp_path, **case))
    assert code == 0 and actions == [] and state is None


@needs_bash
def test_healer_ignores_a_unit_of_another_container(tmp_path):
    script = _fake_node(tmp_path)
    code, actions, _ = _run_heal(tmp_path, script, "awg2")  # awg-up.service is absent
    assert actions == []
    assert _run_heal(tmp_path, script, "bogus")[0] == 2


@needs_bash
def test_generated_shell_parses():
    for text in (awg_heal.script(), awg_heal.install_script(), awg_heal.remove_script()):
        assert subprocess.run(["sh", "-n"], input=text, text=True, capture_output=True).returncode == 0


def test_units_and_install():
    assert "OnBootSec=3min" in awg_heal.TIMER_TEXT and "OnUnitActiveSec=1min" in awg_heal.TIMER_TEXT
    assert f"ExecStart={awg_heal.SCRIPT} %i" in awg_heal.SERVICE_TEXT
    install = awg_heal.install_script()
    # only for protocols whose boot unit of the panel is present
    assert "awg3:amnezia-awg3:awg3-up.service" in install and "awg2:amnezia-awg2:awg-up.service" in install
    assert "put /usr/local/sbin/acontrol-awg-heal 700" in install
    assert awg_heal.install_command().startswith("sudo -n sh -c ")


@pytest.mark.parametrize(("script", "unit", "instance"), [
    (deploy.build_script("deploy", 47180, deploy.generate_server_config(47180)), "awg-up.service", "awg2"),
    (deploy.build_script_v3("deploy", 47300, deploy.generate_server_config_v3(47300)), "awg3-up.service", "awg3"),
])
def test_deployments_install_the_healer(script, unit, instance):
    # each deployment enables the healer of its own protocol only
    heal = script.index(awg_heal.install_command((instance,)))
    assert script.index(f"enable {unit}") < heal < script.index("echo DEPLOY_DONE")


async def test_protoremove_drops_the_healer_with_the_boot_unit(monkeypatch):
    class Conn:
        def __init__(self):
            self.cmds = []

        async def run(self, cmd, input=None, check=False):  # noqa: A002
            self.cmds.append(cmd)
            out = "REMOVED\nUNIT awg3-up.service\n"
            return type("R", (), {"exit_status": 0, "stdout": out, "stderr": ""})()

    async def find(conn, protocol):
        return "amnezia-awg3", "awg3"

    async def snap(conn, tag, keep=10, container=None):
        return "20261210-120000"

    monkeypatch.setattr(protoremove, "find_container", find)
    monkeypatch.setattr(deploy, "snapshot_config", snap)
    conn = Conn()
    await protoremove.remove(conn, "awg3")
    assert "acontrol-awg-heal@$i.timer" in conn.cmds[-1]


# --- alerts -------------------------------------------------------------------

def _info(down=(), heal=None):
    return {"amnezia_containers": ["amnezia-awg3"], "protocols": {"amnezia-awg3": "awg31"},
            "awg_down": list(down), "awg_heal": heal or {}}


def _titles(cards):
    return [c.title.text for c in cards]


def test_alerts_need_two_checks_and_report_recovery():
    sid = 9001
    assert awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"])) == []
    cards = awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    assert _titles(cards) == ["Интерфейс AmneziaWG не работает"]
    assert cards[0].detail.kw["proto"] == "AmneziaWG 3.1"
    assert awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"])) == []  # once
    assert _titles(awg_heal.alert_cards(sid, "node", _info())) == ["Интерфейс AmneziaWG снова работает"]


def test_a_single_down_observation_is_not_alerted():
    sid = 9002
    assert awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"])) == []
    assert awg_heal.alert_cards(sid, "node", _info()) == []


def test_removed_protocol_is_not_reported_as_recovered():
    sid = 9003
    awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    assert awg_heal.alert_cards(sid, "node", {"amnezia_containers": []}) == []


def test_repairs_since_the_previous_check_are_reported():
    sid = 9004
    heal = {"awg3": {"count": 2, "failed": 0, "at": 1, "ok": True}}
    # the first check after a panel start is the baseline
    assert awg_heal.alert_cards(sid, "node", _info(heal=heal)) == []
    assert awg_heal.alert_cards(sid, "node", _info(heal=heal)) == []
    more = {"awg3": {"count": 3, "failed": 0, "at": 2, "ok": True}}
    cards = awg_heal.alert_cards(sid, "node", _info(heal=more))
    assert _titles(cards) == ["Интерфейс AmneziaWG падал и поднят автоматически"]
    assert cards[0].detail.kw == {"proto": "AmneziaWG 3.1", "n": 1, "total": 3}
    failed = {"awg3": {"count": 4, "failed": 1, "at": 3, "ok": False}}
    assert _titles(awg_heal.alert_cards(sid, "node", _info(heal=failed))) == ["Интерфейс AmneziaWG не удалось поднять"]


def test_alert_texts_have_english():
    for text in ("Интерфейс AmneziaWG не работает", "Интерфейс AmneziaWG снова работает",
                 "Интерфейс AmneziaWG падал и поднят автоматически", "Интерфейс AmneziaWG не удалось поднять",
                 "{proto}: клиенты не могут подключиться, автоподъем не помог",
                 "{proto}: восстановлений с прошлой проверки {n}, всего {total}",
                 "{proto}: автоподъем не помог, нужна проверка ноды"):
        assert text in alerts.EN


async def test_existing_nodes_get_the_healer(monkeypatch):
    calls = []

    class Conn:
        async def run(self, cmd, check=False, timeout=None):
            calls.append(cmd)
            return type("R", (), {"exit_status": 0, "stdout": "AWG_HEAL_ON awg3\nAWG_HEAL_UPDATED\n"})()

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def connect(server, settings=None):
        yield Conn()

    monkeypatch.setattr(awg_boot.cascadejob, "connect", connect)
    await awg_boot.heal_node(type("S", (), {"id": 1})(), None)
    assert calls == [awg_heal.install_command()]


def test_undelivered_alert_is_reported_again():
    sid = 9010
    awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    card, = awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    awg_heal.alert_not_sent(sid, card)
    again = awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"]))
    assert _titles(again) == ["Интерфейс AmneziaWG не работает"]
    assert awg_heal.alert_cards(sid, "node", _info(["amnezia-awg3"])) == []
