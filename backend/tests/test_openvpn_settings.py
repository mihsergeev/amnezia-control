"""OpenVPN over Cloak settings: subnet and ports, client profile, router files,
idempotent firewall rules and diagnostics."""

import base64
import io
import json
import re
import shutil
import subprocess
import zipfile

import httpx
import pytest
from fastapi import HTTPException

from app import awg_settings, openvpn, openvpn_settings
from app.api import openvpn as ovpn_api
from app.models import OvpnConfig

CA = "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----"
CERT = "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----"
TA = "-----BEGIN OpenVPN Static key V1-----\nVEE=\n-----END OpenVPN Static key V1-----"

SERVER_CONF = """port 1194
proto tcp
dev tun
server 10.8.0.0 255.255.255.0
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth SHA512
"""
CK = {"ProxyBook": {"openvpn": ["tcp", "localhost:1194"], "shadowsocks": ["tcp", "localhost:6789"]},
      "BindAddr": [":443"], "RedirAddr": "tile.openstreetmap.org"}


def bits(**over):
    value = {
        "ca": CA, "ta": TA, "cloak_pub": "PUBKEY", "cloak_uid": "UIDVALUE",
        "redir": "tile.openstreetmap.org", "cloak_port": "8443",
        "ss_method": "chacha20-ietf-poly1305", "ss_password": "pw", "ss_server_port": "6789",
        "cloak_config": CK, "server_conf": SERVER_CONF, "profile": "",
    }
    value.update(over)
    return value


CREDS = {"client_id": "CID", "ca": CA, "cert": CERT, "key": KEY, "ta": TA}


def old_link(host="203.0.113.7", description="srv", dns=("1.1.1.1", "1.0.0.1")):
    b = bits()
    return openvpn.assemble_ovpn_link(
        host=host, description=description, dns1=dns[0], dns2=dns[1], client_id="CID",
        ca=CA, cert=CERT, key=KEY, ta=TA, cloak_pub=b["cloak_pub"], cloak_uid=b["cloak_uid"],
        redir=b["redir"], cloak_port=b["cloak_port"], ss_method=b["ss_method"],
        ss_password=b["ss_password"], ss_server_port=b["ss_server_port"],
    )


# ---------- rendering ----------

def test_default_render_is_the_old_template() -> None:
    expected = openvpn.OVPN_TEMPLATE.format(host="203.0.113.7", ca=CA, cert=CERT, key=KEY, ta=TA)
    assert openvpn.render_ovpn(host="203.0.113.7", ca=CA, cert=CERT, key=KEY, ta=TA) == expected


def test_default_profile_keeps_existing_links() -> None:
    link = old_link()
    rebuilt = openvpn_settings.render_link(
        openvpn_settings.credentials(link), host="203.0.113.7", description="srv",
        bits=bits(), dns_default=("1.1.1.1", "1.0.0.1"))
    assert rebuilt == link
    assert openvpn_settings.credentials(link) == CREDS


def test_profile_changes_the_link_but_not_the_keys() -> None:
    profile = openvpn_settings.normalize_profile({
        "dns1": "9.9.9.9", "cipher": "aes-128-gcm", "full_tunnel": False,
        "routes": ["10.20.0.5/16", "192.168.50.0/24"], "extra": "remap-usr1 SIGTERM\n# note",
    }, strict=True, ciphers=list(openvpn.SERVER_CIPHERS))
    link = openvpn_settings.render_link(CREDS, host="203.0.113.7", description="srv", bits=bits(),
                                        dns_default=("1.1.1.1", "1.0.0.1"), profile=profile)
    payload = openvpn_settings.decode_link(link)
    assert payload["dns1"] == "9.9.9.9" and payload["dns2"] == "1.0.0.1"
    text = json.loads(payload["containers"][0]["openvpn"]["last_config"])["config"]
    assert "redirect-gateway" not in text
    assert "route 10.20.0.0 255.255.0.0" in text and "route 192.168.50.0 255.255.255.0" in text
    assert "cipher AES-128-GCM\ndata-ciphers AES-128-GCM" in text
    assert "remap-usr1 SIGTERM" in text and "# note" not in text
    # the app placeholders stay in vpn://, the app fills them from dns1/dns2
    assert "dhcp-option DNS $PRIMARY_DNS" in text
    assert openvpn_settings.credentials(link) == CREDS


@pytest.mark.parametrize("raw, message", [
    ({"dns1": "dns.example"}, "DNS 1"),
    ({"extra": "up /bin/sh"}, "не разрешена"),
    ({"extra": "script-security 2"}, "не разрешена"),
    ({"extra": "<ca>"}, "не разрешена"),
    ({"extra": "remote 198.51.100.1 443"}, "не разрешена"),
    ({"extra": "tls-auth ta.key 1"}, "не разрешена"),
    ({"extra": "sndbuf 0\\nup x"}, "не разрешена"),
    ({"cipher": "BF-CBC"}, "не принимает"),
    ({"full_tunnel": False, "routes": []}, "хотя бы одну"),
    ({"routes": ["10.0.0.0/33"]}, "CIDR"),
    ({"local_port": 0}, "1..65535"),
    ({"extra": "\n".join(["sndbuf 0"] * 41)}, "40"),
])
def test_profile_validation(raw, message) -> None:
    with pytest.raises(HTTPException) as exc:
        openvpn_settings.normalize_profile(raw, strict=True, ciphers=["AES-256-GCM"])
    assert exc.value.status_code == 422
    assert message in exc.value.detail


def test_damaged_profile_on_the_node_falls_back_to_defaults() -> None:
    raw = {"dns1": "x", "cipher": "NOPE", "full_tunnel": False, "routes": ["bad"],
           "extra": "up /bin/sh", "local_port": "70000"}
    profile = openvpn_settings.normalize_profile(raw, strict=False)
    assert profile == openvpn_settings.DEFAULT_PROFILE
    assert openvpn_settings.profile_from_bits(bits(profile="{not json")) == openvpn_settings.DEFAULT_PROFILE


def test_router_bundle() -> None:
    profile = {"local_port": 1196, "extra": "remap-usr1 SIGTERM", "dns1": ""}
    name, data = openvpn_settings.router_bundle(
        old_link(), name="Кухня router", host="203.0.113.7",
        bits=bits(profile=json.dumps(profile)), dns_default=("1.1.1.1", "1.0.0.1"))
    assert name == "router-openvpn-cloak.zip"
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert sorted(archive.namelist()) == ["README.txt", "ck-client.json", "router.ovpn"]
    ovpn = archive.read("router.ovpn").decode()
    assert "remote 127.0.0.1 1196" in ovpn
    assert "route 203.0.113.7 255.255.255.255 net_gateway" in ovpn
    assert "dhcp-option DNS 1.1.1.1\ndhcp-option DNS 1.0.0.1" in ovpn
    assert "$PRIMARY_DNS" not in ovpn and "block-outside-dns" not in ovpn
    assert "remap-usr1 SIGTERM" in ovpn and KEY in ovpn
    ck = json.loads(archive.read("ck-client.json"))
    assert ck["UID"] == "UIDVALUE" and ck["PublicKey"] == "PUBKEY"
    assert ck["RemoteHost"] == "203.0.113.7" and ck["RemotePort"] == "8443"
    assert ck["LocalPort"] == "1196" and ck["ProxyMethod"] == "openvpn"
    assert ck["ServerName"] == "tile.openstreetmap.org"
    readme = archive.read("README.txt").decode()
    assert "ck-client -c ck-client.json -s 203.0.113.7 -p 8443 -i 127.0.0.1 -l 1196" in readme


def test_split_router_profile_keeps_the_router_dns() -> None:
    profile = {"full_tunnel": False, "routes": ["10.40.0.0/16"]}
    _, data = openvpn_settings.router_bundle(
        old_link(), name="r", host="203.0.113.7", bits=bits(profile=json.dumps(profile)),
        dns_default=("1.1.1.1", "1.0.0.1"))
    ovpn = zipfile.ZipFile(io.BytesIO(data)).read("r.ovpn").decode()
    assert "dhcp-option" not in ovpn and "redirect-gateway" not in ovpn
    assert "route 10.40.0.0 255.255.0.0" in ovpn


def test_parse_server_conf_of_a_native_container() -> None:
    conf = openvpn_settings.parse_server_conf(
        "port 1194\nserver 10.8.0.0 255.255.255.0\ncipher AES-256-GCM\nauth SHA512\n")
    assert conf == {"ovpn_port": 1194, "subnet": "10.8.0.0/24",
                    "ciphers": ["AES-256-GCM", "AES-128-GCM"], "auth": "SHA512"}
    conf = openvpn_settings.parse_server_conf(
        "port 1196\nserver 10.40.13.0 255.255.255.0\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\n")
    assert conf["ovpn_port"] == 1196 and conf["subnet"] == "10.40.13.0/24"
    assert conf["ciphers"] == ["AES-256-GCM", "CHACHA20-POLY1305"]


# ---------- deploy script ----------

def _decoded(script: str, marker: str) -> str:
    for chunk in re.findall(r"echo ([A-Za-z0-9+/=]{100,}) \| base64 -d", script):
        text = base64.b64decode(chunk).decode()
        if marker in text:
            return text
    raise AssertionError(marker)


def test_deploy_script_carries_settings() -> None:
    script = openvpn.build_deploy_script(8443, "tile.openstreetmap.org", "203.0.113.9",
                                         subnet="10.40.13.0/24", ovpn_port=1196)
    assert "OVPN_PORT=1196\n" in script
    assert "OVPN_NET='10.40.13.0 255.255.255.0'" in script
    assert "CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305" in script
    # settings are applied before the live container is removed
    assert script.index('fail "OpenVPN settings"') < script.index('docker rm -f "$SRC"')
    assert _decoded(script, "SETTINGS_OK") == openvpn._OVPN_SETTINGS
    assert _decoded(script, "Container startup") == openvpn._OVPN_START
    plain = openvpn.build_deploy_script(8443, "tile.openstreetmap.org", "203.0.113.9")
    assert "OVPN_PORT=\n" in plain and "OVPN_NET=''" in plain
    with pytest.raises(ValueError):
        openvpn.build_deploy_script(8443, "x", subnet="10.40.13.1/24")


def test_update_can_move_the_published_port() -> None:
    script = openvpn.build_deploy_script(8443, "x", update=True, new_port=9443)
    assert script.index('[ -n "$DPORT" ] && PORT=$DPORT') < script.index("  PORT=9443")
    assert "PORT=9443" not in openvpn.build_deploy_script(8443, "x", update=True)


def _write_node(tmp_path, conf=SERVER_CONF, ck=None, ss_port=6789):
    root = tmp_path / "amnezia"
    for sub in ("openvpn", "cloak", "shadowsocks"):
        (root / sub).mkdir(parents=True)
    (root / "openvpn/server.conf").write_text(conf)
    (root / "cloak/ck-config.json").write_text(json.dumps(ck or CK, indent=4))
    (root / "shadowsocks/ss-config.json").write_text(json.dumps({"server_port": ss_port}))
    return root


def _run_settings(tmp_path, root, **env):
    script = tmp_path / "settings.sh"
    script.write_text(openvpn._OVPN_SETTINGS.replace("/opt/amnezia", str(root)))
    full = {"PATH": "/usr/bin:/bin", "OVPN_PORT": "", "OVPN_NET": "", "CIPHERS": ""}
    full.update(env)
    return subprocess.run(["sh", str(script)], capture_output=True, text=True, env=full)


@pytest.mark.skipif(shutil.which("jq") is None or shutil.which("sh") is None, reason="requires sh and jq")
def test_settings_script_changes_port_subnet_and_proxybook(tmp_path) -> None:
    root = _write_node(tmp_path)
    ciphers = ":".join(openvpn.SERVER_CIPHERS)
    for _ in range(2):  # a repeated run gives the same files
        out = _run_settings(tmp_path, root, OVPN_PORT="1196", OVPN_NET="10.40.13.0 255.255.255.0",
                            CIPHERS=ciphers)
        assert out.returncode == 0, out.stdout + out.stderr
        assert "SETTINGS_OK port=1196 10.40.13.0/255.255.255.0" in out.stdout
    conf = (root / "openvpn/server.conf").read_text()
    assert conf.count("port 1196") == 1 and "port 1194" not in conf
    assert conf.count("server 10.40.13.0 255.255.255.0") == 1
    assert conf.count(f"data-ciphers {ciphers}") == 1
    assert "auth SHA512" in conf and "dev tun" in conf
    ck = json.loads((root / "cloak/ck-config.json").read_text())
    assert ck["ProxyBook"]["openvpn"] == ["tcp", "localhost:1196"]
    assert ck["ProxyBook"]["shadowsocks"] == ["tcp", "localhost:6789"]
    assert ck["RedirAddr"] == "tile.openstreetmap.org"
    # empty values keep what is there
    out = _run_settings(tmp_path, root)
    assert out.returncode == 0 and "port=1196 10.40.13.0" in out.stdout


@pytest.mark.skipif(shutil.which("jq") is None or shutil.which("sh") is None, reason="requires sh and jq")
@pytest.mark.parametrize("port", ["443", "6789"])
def test_settings_script_refuses_a_taken_port(tmp_path, port) -> None:
    root = _write_node(tmp_path)
    out = _run_settings(tmp_path, root, OVPN_PORT=port)
    assert out.returncode != 0 and "SETTINGS_ERROR" in out.stdout
    assert json.loads((root / "cloak/ck-config.json").read_text())["ProxyBook"]["openvpn"][1] == "localhost:1194"


FAKE_IPTABLES = r'''#!/bin/bash
# tiny iptables: rules are lines in $IPT/<table>.<chain>
T=filter
[ "$1" = -t ] && { T=$2; shift 2; }
op=$1; chain=$2; shift 2
f="$IPT/$T.$chain"
case "$op" in
  -N) [ -e "$f" ] && exit 1; : > "$f" ;;
  -F) [ -e "$f" ] || exit 1; : > "$f" ;;
  -C) [ -e "$f" ] && grep -Fxq -- "$*" "$f" ;;
  -A) echo "$*" >> "$f" ;;
  -I) echo "$*" | cat - "$f" > "$f.n" 2>/dev/null; mv "$f.n" "$f" ;;
  *) exit 2 ;;
esac
'''


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
def test_start_script_rules_do_not_duplicate(tmp_path) -> None:
    root = _write_node(tmp_path, conf=SERVER_CONF.replace("10.8.0.0", "10.40.13.0"))
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "iptables").write_text(FAKE_IPTABLES)
    for name in ("ifconfig", "killall", "ssserver", "ck-server", "mknod", "tail"):
        (stubs / name).write_text("#!/bin/sh\nexit 0\n")
    (stubs / "openvpn").write_text(f'#!/bin/sh\necho "$*" > {tmp_path}/openvpn.args\n')
    (root / "openvpn" / "ccd").mkdir(parents=True, exist_ok=True)
    (root / "openvpn" / "ccd" / "CID").write_text("disable\n")
    (root / "openvpn" / "ca.crt").write_text("x")
    (root / "openvpn" / "crl.pem").write_text("CRL")
    (root / "openvpn" / "crl.pem").chmod(0o600)
    run = tmp_path / "run"
    for item in stubs.iterdir():
        item.chmod(0o755)
    ipt = tmp_path / "ipt"
    ipt.mkdir()
    for chain in ("filter.INPUT", "filter.OUTPUT", "filter.FORWARD", "nat.POSTROUTING"):
        (ipt / chain).write_text("")
    (ipt / "filter.FORWARD").write_text("! -i eth0 -j ACONTROL_TORRENT\n")
    start = tmp_path / "start.sh"
    start.write_text(openvpn._OVPN_START.replace("@SRVIP@", "203.0.113.9")
                     .replace("/opt/amnezia", str(root)).replace(openvpn.OVPN_RUN, str(run)))
    env = {"PATH": f"{stubs}:/usr/bin:/bin", "IPT": str(ipt)}
    snapshots = []
    for _ in range(2):
        out = subprocess.run(["bash", str(start)], capture_output=True, text=True, env=env)
        assert out.returncode == 0, out.stderr
        snapshots.append({p.name: p.read_text() for p in sorted(ipt.iterdir())})
    assert snapshots[0] == snapshots[1]
    rules = snapshots[1]
    assert rules["nat.ACONTROL_OVPN_NAT"] == "-s 10.40.13.0/255.255.255.0 ! -o tun0 -j MASQUERADE\n"
    assert rules["nat.POSTROUTING"] == "-j ACONTROL_OVPN_NAT\n"
    # the torrent block stays in front of the VPN accept rules
    assert rules["filter.FORWARD"] == "! -i eth0 -j ACONTROL_TORRENT\n-j ACONTROL_OVPN_FWD\n"
    assert rules["filter.ACONTROL_OVPN_FWD"].count("-i tun0 -j ACCEPT") == 1
    # pause files and the CRL reach openvpn through copies it can read as nobody
    assert (run / "ccd" / "CID").read_text() == "disable\n"
    assert oct((run / "ccd" / "CID").stat().st_mode & 0o777) == "0o644"
    assert oct((run / "crl.pem").stat().st_mode & 0o777) == "0o644"
    args = (tmp_path / "openvpn.args").read_text()
    assert f"--client-config-dir {run}/ccd" in args
    assert f"--crl-verify {run}/crl.pem" in args
    assert "--status /openvpn-status.log 10" in args


class _CcdConn:
    def __init__(self, check_output):
        self.check_output = check_output
        self.commands = []

    async def run(self, cmd, check=False, input=None):  # noqa: A002
        self.commands.append(cmd)
        if "CCD_BLOCKED" in cmd:
            return _Result(self.check_output)
        if "cat " in cmd and "server.conf" in cmd:
            return _Result("client-config-dir /opt/amnezia/openvpn/ccd\n")
        return _Result("amnezia-openvpn-cloak\n")


async def test_pause_refuses_a_container_that_cannot_read_pause_files() -> None:
    conn = _CcdConn("CCD_BLOCKED\n")
    with pytest.raises(openvpn.OpenVpnNeedsUpdate):
        await openvpn.pause_client(conn, "amnezia-openvpn-cloak", "CID")
    # nothing written, nothing restarted
    assert not any("disable" in c for c in conn.commands)
    assert not any(" restart " in c for c in conn.commands)
    conn = _CcdConn("CCD_OK\n")
    await openvpn.pause_client(conn, "amnezia-openvpn-cloak", "CID")
    assert any("disable" in c for c in conn.commands)
    assert any(" restart " in c for c in conn.commands)


# ---------- node checks ----------

class _Result:
    def __init__(self, stdout="", exit_status=0):
        self.stdout, self.stderr, self.exit_status = stdout, "", exit_status


class _DiscoverConn:
    def __init__(self, output):
        self.output = output
        self.calls = 0

    async def run(self, cmd, input=None, check=False):  # noqa: A002
        self.calls += 1
        return _Result(self.output)


DISCOVER_OUT = """[{"dst":"default"},{"dst":"10.40.13.0/24"}]
===ADDR===
[]
===CONTAINERS===
NETWORK=172.17.0.0/16
CONTAINER=amnezia-openvpn-cloak
[{"dst":"10.8.0.0/24"}]
"""


async def test_subnet_must_not_overlap_node_networks() -> None:
    current = {"subnet": "10.8.0.0/24", "ovpn_port": 1194, "ss_port": 6789, "bits": bits()}
    with pytest.raises(HTTPException) as exc:
        await openvpn_settings.check_server_settings(
            _DiscoverConn(DISCOVER_OUT), current, subnet="10.40.13.0/24", ovpn_port=None)
    assert exc.value.status_code == 409
    with pytest.raises(HTTPException):
        await openvpn_settings.check_server_settings(
            _DiscoverConn(DISCOVER_OUT), current, subnet="172.17.5.0/24", ovpn_port=None)
    # the own container's subnet is not a conflict, an unchanged one is not checked
    conn = _DiscoverConn(DISCOVER_OUT)
    assert await openvpn_settings.check_server_settings(
        conn, current, subnet="10.40.14.0/24", ovpn_port=1196) == ("10.40.14.0/24", 1196)
    conn = _DiscoverConn("")
    assert await openvpn_settings.check_server_settings(
        conn, current, subnet="10.8.0.0/24", ovpn_port=1194) == (None, None)
    assert conn.calls == 0
    with pytest.raises(HTTPException) as exc:
        await openvpn_settings.check_server_settings(conn, current, subnet="198.51.100.0/24", ovpn_port=None)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await openvpn_settings.check_server_settings(conn, current, subnet="10.8.0.5/24", ovpn_port=None)
    assert exc.value.status_code == 422
    assert "10.8.0.0/24" in exc.value.detail


@pytest.mark.parametrize("port", [443, 6789])
async def test_openvpn_port_must_be_free_in_the_container(port) -> None:
    current = {"subnet": "10.8.0.0/24", "ovpn_port": 1194, "ss_port": 6789, "bits": bits()}
    with pytest.raises(HTTPException) as exc:
        await openvpn_settings.check_server_settings(_DiscoverConn(""), current, subnet=None, ovpn_port=port)
    assert exc.value.status_code == 409


DIAG_OK = """OVPN_PID=41
CK_PID=42
SS_PID=43
===LISTEN===
0.0.0.0:1194
:::443
0.0.0.0:6789
===TUN===
10.8.0.1
===NAT===
-A ACONTROL_OVPN_NAT -s 10.8.0.0/24 ! -o tun0 -j MASQUERADE
===FWD===
-A ACONTROL_OVPN_FWD -i tun0 -j ACCEPT
===EGRESS===
ok
===END===
"""


def _settings(**over):
    value = {"subnet": "10.8.0.0/24", "ovpn_port": 1194, "port": 8443, "proxybook_port": 1194,
             "bits": bits()}
    value.update(over)
    return value


def test_diagnostics_all_good() -> None:
    checks = openvpn_settings.evaluate(DIAG_OK, _settings(), (True, "ok"), 2)
    assert all(c["ok"] is not False for c in checks)
    assert {c["id"] for c in checks} >= {"openvpn_running", "cloak_running", "proxybook", "nat", "egress"}


def test_diagnostics_find_problems() -> None:
    broken = DIAG_OK.replace("CK_PID=42", "CK_PID=").replace("10.8.0.1", "").replace(
        "-s 10.8.0.0/24", "-s 10.9.0.0/24").replace("\nok\n", "\nfail\n")
    checks = {c["id"]: c["ok"] for c in openvpn_settings.evaluate(
        broken, _settings(proxybook_port=1195), (False, "timeout"), None)}
    assert checks["cloak_running"] is False and checks["proxybook"] is False
    assert checks["tun"] is False and checks["nat"] is False and checks["egress"] is False
    assert checks["openvpn_running"] is True and checks["clients_online"] is None


# ---------- API ----------

class _NodeConn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


async def _wrap(value=None):
    return value


async def test_client_profile_rebuilds_stored_links(
    client: httpx.AsyncClient, auth_headers, session_factory, monkeypatch,
) -> None:
    r = await client.post("/api/servers", json={"name": "srv", "host": "203.0.113.7",
                                                "ssh_port": 22, "ssh_user": "root"}, headers=auth_headers)
    sid = r.json()["id"]
    async with session_factory() as s:
        s.add(OvpnConfig(server_id=sid, client_id="CID", name="router", config_amnezia=old_link()))
        s.add(OvpnConfig(server_id=sid, client_id="BAD", name="broken", config_amnezia="vpn://AAAA"))
        await s.commit()
    written = {}
    node_bits = bits()

    async def write_file(conn, container, path, payload):
        written[path] = payload
        node_bits["profile"] = payload

    monkeypatch.setattr(ovpn_api, "_connect", lambda server: _NodeConn())
    monkeypatch.setattr(openvpn, "detect_container", lambda conn: _wrap("amnezia-openvpn-cloak"))
    monkeypatch.setattr(openvpn, "read_server_bits", lambda conn, c: _wrap(dict(node_bits)))
    monkeypatch.setattr(openvpn, "_write_file", write_file)
    monkeypatch.setattr(ovpn_api.deploy, "ensure_idle", lambda conn, tag: _wrap())

    r = await client.post(f"/api/servers/{sid}/openvpn/client-profile", headers=auth_headers,
                          json={"dns1": "9.9.9.9", "extra": "remap-usr1 SIGTERM", "local_port": 1196})
    assert r.status_code == 200, r.text
    assert r.json()["updated"] == 1
    assert json.loads(written[openvpn.CLIENT_PROFILE])["local_port"] == 1196
    r = await client.post(f"/api/servers/{sid}/openvpn/config", json={"client_id": "CID"},
                          headers=auth_headers)
    payload = openvpn_settings.decode_link(r.json()["config_amnezia"])
    assert payload["dns1"] == "9.9.9.9"
    assert "remap-usr1 SIGTERM" in json.loads(payload["containers"][0]["openvpn"]["last_config"])["config"]

    r = await client.post(f"/api/servers/{sid}/openvpn/client-profile", headers=auth_headers,
                          json={"extra": "up /tmp/x"})
    assert r.status_code == 422

    r = await client.post(f"/api/servers/{sid}/openvpn/router-files", json={"client_id": "CID"},
                          headers=auth_headers)
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "router-openvpn-cloak.zip" in r.headers["content-disposition"]
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert "ck-client.json" in names and "router.ovpn" in names
    r = await client.post(f"/api/servers/{sid}/openvpn/router-files", json={"client_id": "BAD"},
                          headers=auth_headers)
    assert r.status_code == 409

    r = await client.get(f"/api/servers/{sid}/openvpn/cloak-settings", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["subnet"] == "10.8.0.0/24" and body["ovpn_port"] == 1194 and body["port"] == 8443
    assert body["proxybook_port"] == 1194 and body["profile"]["dns1"] == "9.9.9.9"


async def test_update_with_settings_checks_and_passes_them(
    client: httpx.AsyncClient, auth_headers, monkeypatch,
) -> None:
    r = await client.post("/api/servers", json={"name": "srv", "host": "203.0.113.7",
                                                "ssh_port": 22, "ssh_user": "root"}, headers=auth_headers)
    sid = r.json()["id"]
    launched = []

    async def launch(conn, script, tag):
        launched.append(script)

    async def port_owner(conn, port, proto, own=None):
        return "nginx" if port == 80 else ""

    monkeypatch.setattr(ovpn_api, "_connect", lambda server: _NodeConn())
    monkeypatch.setattr(openvpn, "detect_container", lambda conn: _wrap("amnezia-openvpn-cloak"))
    monkeypatch.setattr(openvpn, "read_server_bits", lambda conn, c: _wrap(bits()))
    monkeypatch.setattr(ovpn_api.deploy, "ensure_idle", lambda conn, tag: _wrap())
    monkeypatch.setattr(ovpn_api.deploy, "snapshot_config", lambda conn, tag: _wrap())
    monkeypatch.setattr(ovpn_api.deploy, "launch", launch)
    monkeypatch.setattr(ovpn_api.deploy, "port_owner", port_owner)
    monkeypatch.setattr(ovpn_api.deploywatch, "spawn", lambda *a, **k: None)

    original = openvpn_settings.check_server_settings

    async def free(conn, current, subnet, ovpn_port):
        return await original(
            _DiscoverConn(DISCOVER_OUT), current, subnet=subnet, ovpn_port=ovpn_port)

    monkeypatch.setattr(openvpn_settings, "check_server_settings",
                        lambda conn, current, subnet=None, ovpn_port=None: free(conn, current, subnet, ovpn_port))

    r = await client.post(f"/api/servers/{sid}/openvpn/update", headers=auth_headers,
                          json={"subnet": "10.40.14.0/24", "ovpn_port": 1196, "port": 9443})
    assert r.status_code == 202, r.text
    assert "OVPN_NET='10.40.14.0 255.255.255.0'" in launched[-1]
    assert "OVPN_PORT=1196\n" in launched[-1] and "  PORT=9443" in launched[-1]

    r = await client.post(f"/api/servers/{sid}/openvpn/update", headers=auth_headers, json={"port": 80})
    assert r.status_code == 409 and "80/tcp" in r.json()["detail"]
    r = await client.post(f"/api/servers/{sid}/openvpn/update", headers=auth_headers,
                          json={"subnet": "10.40.13.0/24"})
    assert r.status_code == 409
    # a plain update without a body still works and changes nothing
    r = await client.post(f"/api/servers/{sid}/openvpn/update", headers=auth_headers)
    assert r.status_code == 202
    assert "OVPN_PORT=\n" in launched[-1] and "OVPN_NET=''" in launched[-1]
    assert len(launched) == 2


_ = awg_settings  # DISCOVER output format is shared with the AWG subnet check
