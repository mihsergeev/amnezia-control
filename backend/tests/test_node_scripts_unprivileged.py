"""Node scripts run as an ordinary user with sudo: /opt/amnezia is 0700 there."""

import base64
import shutil
import subprocess

import pytest

from app import cascade, deploy, docker_install, openvpn, protoremove, xray

BASH = shutil.which("bash")
CONF = deploy.generate_server_config_v3(47180)["conf"]


def _scripts():
    cfg, cfg3 = deploy.generate_server_config(47180), deploy.generate_server_config_v3(47300)
    return {
        "awg2": deploy.build_script("update", 47180, cfg),
        "awg3": deploy.build_script_v3("update", 47300, cfg3),
        "openvpn": openvpn.build_deploy_script(443, "example.com"),
        "xray": xray.build_deploy_script(443, "example.com"),
    }


def test_config_is_looked_up_with_sudo_only():
    scripts = _scripts()
    for name in ("awg2", "awg3"):
        assert 'if ! sudo test -f "$D/awg0.conf"; then' in scripts[name]
        assert '[ ! -f "$D' not in scripts[name]
    assert "[ -d " not in protoremove._REMOVE_SCRIPT and "[ -f " not in protoremove._REMOVE_SCRIPT


def test_docker_is_installed_from_the_verified_repository():
    for name, script in _scripts().items():
        assert "get.docker.com" not in script and docker_install.command() in script, name
        assert "firewall-cmd --reload" not in script, name
    assert docker_install.command() in cascade._DOCKER
    assert docker_install.DEB_SIGNER in docker_install.SCRIPT and docker_install.RPM_SIGNER in docker_install.SCRIPT


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_scripts_are_valid_shell():
    for script in (*_scripts().values(), docker_install.SCRIPT, docker_install.command(),
                   deploy.build_script_upgrade31(CONF, rebuild=True)):
        done = subprocess.run([BASH, "-n"], input=script.encode(), capture_output=True)
        assert done.returncode == 0, done.stderr


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("live, ok", [(CONF, True), (CONF + "\n[Peer]\nPublicKey = new\n", False)])
def test_inplace_rebuild_stops_when_clients_changed_during_the_build(tmp_path, live, ok):
    lines = deploy.build_script_upgrade31(CONF, rebuild=True).splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("read_conf()"))
    end = next(i for i, line in enumerate(lines) if "[3/5]" in line)
    encoded = base64.b64encode(live.encode()).decode()
    program = ("set -e; CONT=c; LIVE=yes; log(){ :; }\nsudo() { \"$@\"; }\n"
               f"docker() {{ echo {encoded} | base64 -d; }}\n" + "\n".join(lines[start:end]) + "\necho REPLACED\n")
    done = subprocess.run([BASH, "-c", program], capture_output=True, text=True)
    assert ("REPLACED" in done.stdout) is ok, done.stdout + done.stderr
    assert ("DEPLOY_ERROR" in done.stdout) is not ok
