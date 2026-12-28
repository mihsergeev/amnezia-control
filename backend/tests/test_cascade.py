import asyncio
import base64
import json
import os
import shutil
import shlex
import socket
import subprocess
import sys
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest

from app import cascade, cascade_awg, cascade_exit, cascadejob
from app.models import Cascade, Server
from test_cascade_address_family import mock_unavailable_network_inventory

VLESS = {
    "entry_ip": "203.0.113.10", "exit_ip": "198.51.100.20", "port": 443,
    "uuid": "11111111-2222-3333-4444-555555555555", "private_key": "priv",
    "public_key": "pub", "short_id": "0123456789abcdef", "sni": "www.example.com",
}


def _bash_ok(script: str) -> None:
    r = subprocess.run(
        [shutil.which("bash"), "-n"], input=script, capture_output=True, text=True
    )
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="нужен bash")
@pytest.mark.parametrize("transport", ["vless", "gre"])
def test_scripts_are_valid_shell(transport) -> None:
    _bash_ok(cascade.build_exit_script(transport, "203.0.113.10", 3, VLESS))
    _bash_ok(cascade.build_entry_script(transport, "198.51.100.20", 3, VLESS))
    _bash_ok(cascade.build_remove_entry() + cascade.ufw_cleanup("198.51.100.20", None))
    _bash_ok(cascade.build_remove_entry(transport, 3, recover=True))
    _bash_ok(cascade.build_remove_exit() + cascade.ufw_cleanup("203.0.113.10", 443))
    _bash_ok(cascade.build_check_command())
    for text in (cascade._GRE_TUN_SH, cascade._TPROXY_SH, cascade._GEO_SH):
        _bash_ok(cascade._fill(text))


@pytest.mark.skipif(shutil.which("bash") is None, reason="нужен bash")
@pytest.mark.parametrize("transport", ["awg", "gre", "vless"])
@pytest.mark.parametrize("fault", ["service", "tproxy", "rule", "route", "container", "absent", "foreign"])
def test_remove_entry_only_reports_confirmed_cleanup(transport, fault) -> None:
    commands = r'''
fault=$1
ip() { return 1; }
iptables() { return 1; }
docker() { return 1; }
sudo() {
  case "$1 $2" in
    'systemctl show')
      echo systemctl_show_attempt >&2
      if [ "$fault" = absent ]; then echo not-found; else echo loaded; fi
      ;;
    'systemctl disable') [ "$fault" != service ] ;;
    'systemctl daemon-reload'|'rm -rf'|'rm -f') return 0 ;;
    'sh -s') cat >/dev/null; [ "$fault" != foreign ] ;;
    'iptables -w')
      if [ "$fault" = tproxy ]; then echo '-N ACONTROL_CASCADE'; fi
      ;;
    'ip -N')
      if [ "$fault" = rule ]; then echo '100: from all fwmark 0x100 lookup 241'; fi
      if [ "$fault" = route ] && [ "$4" = route ]; then echo '2 default dev lo table 241 scope 254'; fi
      ;;
    'docker container')
      [ "$3" = ls ] || return 1
      if [ "$fault" != absent ]; then echo acontrol-cascade; fi
      ;;
    'docker rm') echo docker_remove_attempt >&2; [ "$fault" != container ] ;;
    *) return 1 ;;
  esac
}
'''
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", fault],
        input=commands + cascade.build_remove_entry(transport, 3),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == (0 if fault == "absent" else 73), result.stderr
    assert ("CASCADE_REMOVED=yes" in result.stdout) == (fault == "absent")
    assert ("docker_remove_attempt" in result.stderr) == (fault == "container")
    assert ("systemctl_show_attempt" in result.stderr) == (fault != "foreign")


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("conflict", [False, True])
def test_gateway_retry_replaces_legacy_tproxy_before_exec_stop(conflict) -> None:
    commands = r'''
sudo() {
  case "$1 $2" in
    'test -e') [ "$3" = "$GW_TX" ] ;;
    'test -L') return 1 ;;
    'test -f')
      case "$3" in "$GW_TX/state"|"$GW_TX/new-tproxy"|"$GW_TX/new-heal") return 0 ;; *) return 1 ;; esac
      ;;
    'test -x') return 0 ;;
    'stat -c') echo 0:700 ;;
    'sh -s') cat >/dev/null; echo preflight >&2; [ "$CONFLICT" = no ] ;;
    'sh -c') cat >/dev/null; echo helper_replaced >&2 ;;
    'systemctl disable') echo "stop $4" >&2 ;;
    'iptables -w'|'ip -N'|'docker container'|'rm -rf') return 0 ;;
    *)
      if [ "$1" = cat ]; then echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa - false no'; return 0; fi
      if [ "$1" = '/opt/acontrol/cascade/cascade-tproxy.sh' ] && [ "$2" = down ]; then
        echo safe_down >&2; return 0
      fi
      echo "unexpected $*" >&2; return 1
      ;;
  esac
}
ip() { return 1; }
iptables() { return 1; }
'''
    script = cascade.cascade_gateway.commands(
        cascade.DIR, cascade.GATEWAY, "", cascade._remove_tproxy(),
        tproxy_prepare=cascade._prepare_tproxy_removal(),
    )
    installed = cascade.build_entry_script("vless", "198.51.100.20", 3, VLESS)
    assert script.split("GW_TOKEN=")[0] in installed
    result = subprocess.run(
        [shutil.which("bash"), "-s"],
        input=f"CONFLICT={'yes' if conflict else 'no'}\n" + commands + script + "gateway_recover || exit 73\n",
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == (73 if conflict else 0), result.stderr
    assert result.stderr.splitlines() == (["preflight"] if conflict else [
        "preflight", "helper_replaced", "stop acontrol-cascade-heal.service",
        "stop acontrol-cascade-tproxy.service", "safe_down",
    ])


def test_mptcp_optout_covers_gateway_exit_and_geo_check() -> None:
    scripts = [
        cascade.gateway_run(f"{cascade.DIR}/config"),
        cascade.gateway_run(f"{cascade.DIR}/boot"),
        cascade.build_exit_script("vless", "203.0.113.10", 3, VLESS),
        cascade._fill(cascade._GEO_SH),
    ]
    for script in scripts:
        runs = [line for line in script.splitlines() if "docker run " in line]
        assert runs
        assert all("-e GODEBUG=multipathtcp=0" in line for line in runs)
        assert "--sysctl net.mptcp" not in script
    # Обновление скриптов сохраняет защиту и у служебных запусков геобаз.
    assert f"{cascade.DIR}/geo-update.sh" in cascade.build_entry_upgrade()


def test_cascade_security_release_keeps_reality_identity() -> None:
    assert cascade.XRAY_IMAGE == (
        "ghcr.io/xtls/xray-core:26.12.22"
        "@sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7"
    )
    entry = json.loads(cascade.entry_gateway_config("vless", "198.51.100.20", VLESS))
    exit_cfg = json.loads(cascade.exit_vless_config(VLESS))
    out = entry["outbounds"][0]
    reality = out["streamSettings"]["realitySettings"]
    assert reality == {
        "serverName": VLESS["sni"], "fingerprint": "chrome",
        "publicKey": VLESS["public_key"], "shortId": VLESS["short_id"],
    }
    assert out["settings"]["id"] == VLESS["uuid"]
    inbound = exit_cfg["inbounds"][0]
    assert inbound["settings"]["clients"][0]["id"] == VLESS["uuid"]
    assert inbound["streamSettings"]["realitySettings"]["privateKey"] == VLESS["private_key"]


def test_entry_turns_clients_over_only_after_check() -> None:
    script = cascade.build_entry_script("gre", "198.51.100.20", 3, VLESS)
    # клиенты уходят в шлюз только после того, как через него открылся интернет
    assert script.index('[ -n "$EG" ] || fail') < script.index("enable --now acontrol-cascade-tproxy")
    assert script.rstrip().endswith('echo "DEPLOY_DONE"')


def test_gre_defaults_per_role() -> None:
    exit_script = cascade.build_exit_script("gre", "203.0.113.10", 3, {})
    assert "ROLE=exit" in exit_script and "NET=10.99.4.0/30" in exit_script
    assert "INNER=10.99.4.2/30" in exit_script and "REMOTE=203.0.113.10" in exit_script
    entry_script = cascade.build_entry_script("gre", "198.51.100.20", 3, {})
    assert "ROLE=entry" in entry_script and "MARK=0x200" in entry_script
    assert "INNER=10.99.4.1/30" in entry_script


def test_gateway_default_route_is_exit() -> None:
    gre = json.loads(cascade.entry_gateway_config("gre", "198.51.100.20", {}))
    assert gre["outbounds"][0]["tag"] == "exit"
    assert gre["outbounds"][0]["streamSettings"]["sockopt"]["mark"] == cascade.GRE_MARK
    vless = json.loads(cascade.entry_gateway_config("vless", "198.51.100.20", VLESS, country="RU"))
    out = vless["outbounds"][0]
    assert out["tag"] == "exit" and out["protocol"] == "vless"
    # Xray 26.12.22 refuses the nested "vnext" form
    assert out["settings"] == {
        "address": "198.51.100.20", "port": 443, "id": VLESS["uuid"],
        "encryption": "none", "flow": "xtls-rprx-vision-udp443",
    }
    rules = vless["routing"]["rules"]
    assert {"ip": ["geoip:ru"], "outboundTag": "direct"} in rules


def test_exit_vless_config_matches_entry_keys() -> None:
    cfg = json.loads(cascade.exit_vless_config(VLESS))
    inbound = cfg["inbounds"][0]
    assert inbound["port"] == 443
    assert inbound["settings"]["clients"][0]["id"] == VLESS["uuid"]
    assert inbound["streamSettings"]["realitySettings"]["privateKey"] == "priv"


def test_new_vless_params_are_fresh() -> None:
    a, b = cascade.new_vless_params(), cascade.new_vless_params()
    assert a["uuid"] != b["uuid"] and a["private_key"] != b["private_key"]
    assert len(a["short_id"]) == 16


def test_probe_verdict() -> None:
    frozen = cascade.probe_verdict({"bytes": 36200, "secs": 6.0, "connected": True}, {})
    assert frozen["ok"] is False and frozen["mbps"] == 0
    full = cascade.probe_verdict({"bytes": 20 * 2**20, "secs": 0.5, "connected": True}, {})
    assert full["ok"] is True and full["mbps"] == 336
    refused = cascade.probe_verdict({"connected": False}, {"error": "timed out"})
    assert refused["ok"] is False and refused["error"] == "timed out"
    assert cascade.recommend(full, frozen) == "vless"
    assert cascade.recommend(frozen, full) == "gre"
    assert cascade.recommend(frozen, frozen) == ""


def test_probe_helpers_move_bytes_locally() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    recv = subprocess.Popen(
        [sys.executable, "-c", cascade._RECV_PY, "127.0.0.1", str(port), "10"],
        stdout=subprocess.PIPE, text=True,
    )
    send = subprocess.run(
        [sys.executable, "-c", cascade._SEND_PY, "127.0.0.1", str(port), str(4 * 2**20), "10"],
        capture_output=True, text=True, timeout=30,
    )
    out, _ = recv.communicate(timeout=30)
    verdict = cascade.probe_verdict(cascade._json_line(out), cascade._json_line(send.stdout))
    assert verdict["ok"] is True and verdict["bytes"] >= 4 * 2**20


def test_check_result_ignores_garbage() -> None:
    kv = cascade.parse_kv("CASCADE_EGRESS=198.51.100.20\nCASCADE_RU=<html>\nCASCADE_GW=yes\n")
    assert kv["gw"] == "yes"
    assert cascade.check_result(kv) == {"egress": "198.51.100.20", "ru": "", "client": "", "direct": "",
                                        "encryption": "unknown", "encrypted": None, "handshake_age": None}


async def _servers(session_factory, n=3, ok=True) -> list[int]:
    async with session_factory() as session:
        rows = [
            Server(name=f"vpn-{i}", host=f"203.0.113.{10 + i}", last_check_ok=ok)
            for i in range(n)
        ]
        session.add_all(rows)
        await session.commit()
        return [r.id for r in rows]


async def test_pair_validation(client: httpx.AsyncClient, auth_headers, session_factory) -> None:
    a, b, c = await _servers(session_factory)
    r = await client.post("/api/cascades/probe", json={"entry_id": a, "exit_id": a},
                          headers=auth_headers)
    assert r.status_code == 400
    async with session_factory() as session:
        session.add(Cascade(entry_server_id=a, exit_server_id=b, transport="gre", status="ready"))
        await session.commit()
    r = await client.post("/api/cascades", json={"entry_id": b, "exit_id": c, "transport": "gre"},
                          headers=auth_headers)
    assert r.status_code == 409
    down = (await _servers(session_factory, 1, ok=False))[0]
    async with session_factory() as session:
        (await session.get(Server, down)).host = "203.0.113.90"
        await session.commit()
    r = await client.post("/api/cascades/probe", json={"entry_id": c, "exit_id": down},
                          headers=auth_headers)
    assert r.status_code == 409 and "не на связи" in r.json()["detail"]


async def test_interrupted_install_becomes_error(
    client: httpx.AsyncClient, auth_headers, session_factory
) -> None:
    a, b, _c = await _servers(session_factory)
    async with session_factory() as session:
        session.add(Cascade(entry_server_id=a, exit_server_id=b, transport="vless"))
        await session.commit()
    r = await client.get("/api/cascades", headers=auth_headers)
    assert r.status_code == 200
    row = r.json()[0]
    assert row["status"] == "error" and "перезапуском" in row["error"]


async def test_install_wait_includes_unresponsive_ssh_poll(monkeypatch):
    @asynccontextmanager
    async def connect(*args):
        yield object()

    async def launch(*args, **kwargs):
        return None

    poll_started = asyncio.Event()

    async def read_status(*args, **kwargs):
        poll_started.set()
        await asyncio.Future()

    monkeypatch.setattr(cascadejob, "connect", connect)
    monkeypatch.setattr(cascadejob, "_progress", {})
    monkeypatch.setattr(cascadejob, "_POLL_SECONDS", 0)
    monkeypatch.setattr(cascadejob, "_MAX_SECONDS", 0.1)
    monkeypatch.setattr(cascadejob.deploy, "launch", launch)
    monkeypatch.setattr(cascadejob.deploy, "read_status", read_status)
    result, log = await asyncio.wait_for(cascadejob._side(
        1, "exit", Server(name="test-exit"), "", {}, SimpleNamespace(ssh_connect_timeout=10),
    ), timeout=2)
    assert poll_started.is_set()
    assert result == "error" and "не дождался конца установки" in log


async def test_install_progress_tracks_real_launch_and_completed_peer(monkeypatch):
    launching, release = asyncio.Event(), asyncio.Event()

    @asynccontextmanager
    async def connect(*args):
        yield object()

    async def launch(*args, **kwargs):
        launching.set()
        await release.wait()

    states = iter(["done", "error"])
    snapshots = []

    async def read_status(*args, **kwargs):
        snapshots.append(json.loads(json.dumps(cascadejob.progress(1))))
        return {"state": next(states), "log": "synthetic result"}

    monkeypatch.setattr(cascadejob, "connect", connect)
    monkeypatch.setattr(cascadejob, "_progress", {})
    monkeypatch.setattr(cascadejob, "_POLL_SECONDS", 0)
    monkeypatch.setattr(cascadejob.deploy, "launch", launch)
    monkeypatch.setattr(cascadejob.deploy, "read_status", read_status)
    logs, settings = {}, SimpleNamespace(ssh_connect_timeout=10)
    task = asyncio.create_task(cascadejob._side(1, "exit", Server(name="exit"), "", logs, settings))
    await asyncio.wait_for(launching.wait(), timeout=2)
    snapshot = cascadejob.progress(1)["sides"]
    assert snapshot["exit"]["stage"] == "connecting"
    assert snapshot["exit"]["started_at"]
    assert snapshot["entry"]["status"] == "pending" and snapshot["entry"]["started_at"] is None
    release.set()
    assert (await task)[0] == "done"
    assert snapshots[0]["sides"]["exit"]["stage"] == "installing"
    await cascadejob._side(1, "entry", Server(name="entry"), "", logs, settings)
    snapshot = cascadejob.progress(1)["sides"]
    assert snapshot["exit"]["status"] == "done"
    assert snapshot["entry"]["stage"] == "failed" and snapshot["entry"]["status"] == "error"


@pytest.mark.parametrize(("cached_country", "explicit_country", "entry_ip", "lookup_ip"), [
    ("", "", VLESS["entry_ip"], "entry.example.com"),
    ("", "", "1.1.1.1", "1.1.1.1"),
    ("RU", "", VLESS["entry_ip"], ""),
    ("FI", "ru", VLESS["entry_ip"], ""),
    ("ru", "ZZ", VLESS["entry_ip"], ""),
    ("QX", "ZZ", VLESS["entry_ip"], "entry.example.com"),
])
async def test_install_uses_entry_country_before_collector_runs(
    session_factory, monkeypatch, cached_country, explicit_country, entry_ip, lookup_ip,
):
    entry_id, exit_id, _ = await _servers(session_factory)
    async with session_factory() as session:
        entry = await session.get(Server, entry_id)
        entry.country = cached_country
        entry.host = "entry.example.com"
        params = {**VLESS, "entry_ip": entry_ip}
        if explicit_country:
            params["entry_country"] = explicit_country
        row = Cascade(entry_server_id=entry_id, exit_server_id=exit_id, transport="vless",
                      params=json.dumps(params), status="installing")
        session.add(row)
        await session.commit()
        cascade_id = row.id

    lookups = []
    entry_scripts = []

    async def country_code(address):
        lookups.append(address)
        return "RU"

    async def side(_cid, phase, _server, script, *_args, **_kwargs):
        if phase == "entry":
            entry_scripts.append(script)
        return "done", "DEPLOY_DONE"

    async def run_check(*_args):
        pass

    monkeypatch.setattr(cascadejob.geo, "country_code", country_code)
    monkeypatch.setattr(cascadejob, "_side", side)
    monkeypatch.setattr(cascadejob.server_ops, "run_check", run_check)
    monkeypatch.setattr(cascadejob, "_progress", {})
    await cascadejob._run_locked(cascade_id, session_factory, None)
    assert lookups == ([lookup_ip] if lookup_ip else [])
    assert len(entry_scripts) == 1
    config_line = next(line for line in entry_scripts[0].splitlines()
                       if line.endswith(f"|| fail 'write {cascade.DIR}/gateway-transaction/config/config.json'"))
    config = json.loads(base64.b64decode(config_line.split()[1]))
    assert {"ip": ["geoip:ru"], "outboundTag": "direct"} in config["routing"]["rules"]
    assert "ip.nic.ru" in entry_scripts[0] and "CASCADE_DIRECT=" in entry_scripts[0]
    async with session_factory() as session:
        row = await session.get(Cascade, cascade_id)
        assert row.status == "ready"
        assert json.loads(row.params)["entry_country"] == "RU"


@pytest.mark.parametrize(("log", "detail"), [
    ("DEPLOY_ERROR: geo download (github.com)\nDEPLOY_ERROR: cascade operation failed", "geo download (github.com)"),
    ("DEPLOY_ERROR: cascade operation failed", "cascade operation failed"),
    ("DEPLOY_ERROR:   ", "ошибка установки"),
])
def test_install_error_prefers_specific_failure_over_wrapper_fallback(log, detail):
    assert cascadejob._error_line(log) == detail


@pytest.mark.parametrize("lookup_result", [None, "R1", "ZZ"], ids=["timeout", "malformed-code", "unassigned-code"])
async def test_install_requires_country_before_remote_changes(session_factory, monkeypatch, lookup_result):
    entry_id, exit_id, _ = await _servers(session_factory)
    async with session_factory() as session:
        entry = await session.get(Server, entry_id)
        entry.host = "entry.example.com"
        entry.country = "QX"
        row = Cascade(entry_server_id=entry_id, exit_server_id=exit_id, transport="vless",
                      params=json.dumps({**VLESS, "entry_country": "ZZ"}), status="installing")
        session.add(row)
        await session.commit()
        cascade_id = row.id

    phases = []
    lookups = []

    async def geo_response(request):
        lookups.append(request.url.path)
        if lookup_result is None:
            raise httpx.ReadTimeout("simulated geolocation timeout", request=request)
        return httpx.Response(200, json={"success": True, "country_code": lookup_result})

    async def side(_cid, phase, *_args, **_kwargs):
        phases.append(phase)
        return "done", "DEPLOY_DONE"

    async def run_check(*_args):
        pass

    async_client = httpx.AsyncClient
    monkeypatch.setattr(cascadejob.geo.httpx, "AsyncClient", lambda **kwargs: async_client(
        **kwargs, transport=httpx.MockTransport(geo_response),
    ))
    monkeypatch.setattr(cascadejob, "_side", side)
    monkeypatch.setattr(cascadejob.server_ops, "run_check", run_check)
    monkeypatch.setattr(cascadejob, "_progress", {})
    await cascadejob._run_locked(cascade_id, session_factory, None)
    async with session_factory() as session:
        row = await session.get(Cascade, cascade_id)
        assert row.status == "error"
        assert row.error
        result = json.loads(row.result)
        assert result["error_code"] == "cascade_entry_country_unknown"
        assert not result.get("failed_phase")
    assert phases == []
    assert lookups == ["/entry.example.com"]


async def test_cascade_entry_country_api_preserves_override_for_retry_and_check(
    client, auth_headers, session_factory, monkeypatch,
):
    from app.api import cascades as api

    mock_unavailable_network_inventory(monkeypatch)
    entry_id, exit_id, _ = await _servers(session_factory)
    spawned = []
    checks = []

    @asynccontextmanager
    async def locked(_server):
        yield object()

    async def addresses(*_args):
        return VLESS["entry_ip"], VLESS["exit_ip"]

    async def available(*_args):
        pass

    async def run_check(_conn, country):
        checks.append(country)
        return ""

    async def occupied(_conn):
        return []

    monkeypatch.setattr(api, "_locked", locked)
    monkeypatch.setattr(api, "_addresses", addresses)
    monkeypatch.setattr(api, "_entry_creation_available", available)
    monkeypatch.setattr(api, "_external_preflight", available)
    monkeypatch.setattr(api, "_operation_available", available)
    monkeypatch.setattr(cascade_exit, "occupied_networks", occupied)
    monkeypatch.setattr(cascadejob, "spawn", lambda _app, cid: spawned.append(cid))
    monkeypatch.setattr(cascade, "run_check", run_check)
    create = {"entry_id": entry_id, "exit_id": exit_id, "transport": "gre"}
    invalid_create = await client.post("/api/cascades", headers=auth_headers, json=create | {"entry_country": "ZZ"})
    assert invalid_create.status_code == 422, invalid_create.text
    assert spawned == []
    r = await client.post("/api/cascades", headers=auth_headers, json={
        **create, "entry_country": "fi",
    })
    assert r.status_code == 202, r.text
    assert r.json()["entry_country"] == "FI"
    cid = r.json()["id"]
    async with session_factory() as session:
        row = await session.get(Cascade, cid)
        assert json.loads(row.params)["entry_country"] == "FI"
        (await session.get(Server, entry_id)).country = "DE"
        await session.commit()

    retry_path = f"/api/cascades/{cid}/install"
    for invalid_country in ("R1", "qx", "ZZ"):
        invalid = await client.post(retry_path, headers=auth_headers, json={"entry_country": invalid_country})
        assert invalid.status_code == 422, invalid.text
    assert spawned == [cid]
    supported = await client.post(retry_path, headers=auth_headers, json={"entry_country": "xk"})
    assert supported.status_code == 202, supported.text
    assert supported.json()["entry_country"] == "XK"
    retry = await client.post(retry_path, headers=auth_headers, json={"entry_country": "ru"})
    assert retry.status_code == 202, retry.text
    legacy = await client.post(retry_path, headers=auth_headers)
    assert legacy.status_code == 202, legacy.text
    assert legacy.json()["entry_country"] == "RU"
    async with session_factory() as session:
        row = await session.get(Cascade, cid)
        row.status = "ready"
        await session.commit()
    checked = await client.post(f"/api/cascades/{cid}/check", headers=auth_headers)
    assert checked.status_code == 200, checked.text
    listed = await client.get("/api/cascades", headers=auth_headers)
    assert listed.status_code == 200, listed.text
    result = listed.json()[0]["result"]
    assert result["manual_check"]["ok"] == checked.json()["ok"] is False
    assert result["manual_check"]["reason"] == checked.json()["reason"]
    assert "health" not in result
    assert checks == ["RU"]
    assert spawned == [cid, cid, cid, cid]


async def test_delete_dismantles_entry_first(
    client: httpx.AsyncClient, auth_headers, session_factory, monkeypatch
) -> None:
    a, b, _c = await _servers(session_factory)
    async with session_factory() as session:
        cas = Cascade(entry_server_id=a, exit_server_id=b, transport="gre", status="ready",
                      params=json.dumps({"entry_ip": "203.0.113.10", "exit_ip": "203.0.113.11"}))
        session.add(cas)
        entry = await session.get(Server, a)
        entry.egress_ip = "203.0.113.11"
        await session.commit()
        cid = cas.id
    calls: list[tuple[str, str]] = []

    async def fake(server, script, cascade_id, side):
        calls.append((server.name, script))
        return "" if server.id == a else "«vpn-1»: нет связи"

    from app.api import cascades as api

    monkeypatch.setattr(api, "_dismantle", fake)
    r = await client.delete(f"/api/cascades/{cid}", headers=auth_headers)
    assert r.status_code == 502
    assert [c[0] for c in calls] == ["vpn-0", "vpn-1"]
    assert "acontrol-cascade-tproxy" in calls[0][1]
    r = await client.delete(f"/api/cascades/{cid}?force=true", headers=auth_headers)
    assert r.status_code == 204
    assert (await client.get("/api/cascades", headers=auth_headers)).json() == []
    async with session_factory() as session:
        assert (await session.get(Server, a)).egress_ip == ""


async def test_server_delete_drops_cascade(
    client: httpx.AsyncClient, auth_headers, session_factory
) -> None:
    a, b, _c = await _servers(session_factory)
    async with session_factory() as session:
        session.add(Cascade(entry_server_id=a, exit_server_id=b, transport="gre", status="ready"))
        await session.commit()
    r = await client.delete(f"/api/servers/{b}", headers=auth_headers)
    assert r.status_code == 200
    assert (await client.get("/api/cascades", headers=auth_headers)).json() == []


def test_pick_source() -> None:
    # адрес на интерфейсе публичный - его и видит выход
    assert cascade.pick_source("203.0.113.10", "198.51.100.20", "") == "203.0.113.10"
    # вход за NAT, выход в интернете - внешний адрес
    assert cascade.pick_source("10.0.0.5", "8.8.8.8", "203.0.113.10") == "203.0.113.10"
    # оба во внутренней сети - внутренний адрес, а не адрес роутера
    assert cascade.pick_source("192.168.1.21", "192.168.1.22", "8.8.4.4") == "192.168.1.21"


def test_egress_due_accepts_naive_sqlite_dates() -> None:
    from datetime import datetime, timedelta, timezone

    from app import server_ops

    now = datetime.now(timezone.utc)
    s = Server(name="vpn-a", host="203.0.113.10")
    s.egress_at = (now - timedelta(minutes=5)).replace(tzinfo=None)
    assert server_ops.egress_due(s, now) is False
    s.egress_at = (now - timedelta(hours=2)).replace(tzinfo=None)
    assert server_ops.egress_due(s, now) is True


def test_bootstrap_gateway_needs_no_geo_files() -> None:
    for transport in ("gre", "vless"):
        boot = cascade.entry_gateway_config(transport, "198.51.100.20", VLESS, bootstrap=True)
        assert "geoip:" not in boot and "geosite:" not in boot
        assert json.loads(boot)["outbounds"][0]["tag"] == "exit"


def test_entry_fetches_geo_through_bootstrap_gateway() -> None:
    script = cascade.build_entry_script("vless", "198.51.100.20", 3, VLESS)
    boot = script.index(f"-v {cascade.DIR}/boot:")
    geo = script.index(f"sudo {cascade.DIR}/geo-update.sh")
    full = script.index(f"-v {cascade.DIR}/config:")
    assert boot < geo < full
    assert "--socks5-hostname 127.0.0.1:@SOCKS@" in cascade._GEO_SH
    assert f"127.0.0.1:{cascade.SOCKS_PORT}" in cascade._fill(cascade._GEO_SH)


def _geo_run(tmp_path, gateway_up: bool, cached_image: str | None = None, *,
             reject: tuple[str, ...] = (), reject_asset: str = "*", expect_failure: bool = False) -> str:
    import hashlib

    base = (tmp_path / "cas").as_posix()
    src, bin_ = tmp_path / "src", tmp_path / "bin"
    for d in (src, bin_, tmp_path / "cas" / "config"):
        d.mkdir(parents=True, exist_ok=True)
    for name in ("geoip.dat", "geosite.dat"):
        data = name.encode() * 100
        (src / name).write_bytes(data)
        (src / f"{name}.sha256sum").write_bytes(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
    log = (tmp_path / "log").as_posix()
    # подставные curl и docker: пишут вызовы в лог, curl отдает файлы из src
    (bin_ / "curl").write_text(
        "#!/bin/sh\n"
        f'echo "curl $*" >> {log}\n'
        'route=SOCKS5\n'
        'for a in "$@"; do case "$a" in -4) route=IPv4;; -6) route=IPv6;; esac; done\n'
        'out=""; prev=""; for a in "$@"; do [ "$prev" = -o ] && out=$a; prev=$a; done\n'
        f'case {shlex.quote(" " + " ".join(reject) + " ")}:"$out" in\n'
        f'  *" $route "*:{reject_asset}) printf partial > "$out"; exit 28;;\n'
        'esac\n'
        f'cp "{src.as_posix()}/$(basename "$a")" "$out"\n',
        newline="\n",
    )
    inspect_image = (
        f'if [ "$1 $2" = "image inspect" ]; then test "$3" = {shlex.quote(cached_image)}; exit $?; fi\n'
        if cached_image is not None else ""
    )
    (bin_ / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "docker $*" >> {log}\n'
        f"{inspect_image}"
        f'[ "$1" = ps ] && {"echo " + cascade.GATEWAY if gateway_up else "true"}\n'
        "exit 0\n",
        newline="\n",
    )
    (bin_ / "sudo").write_text('#!/bin/sh\nexec "$@"\n', newline="\n")
    # the restarted gateway listens again
    (bin_ / "ss").write_text("#!/bin/sh\necho 'LISTEN 0 4096 127.0.0.1:12350'\n", newline="\n")
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    script = cascade._fill(cascade._GEO_SH.replace("@DIR@", base))
    env = {**os.environ, "PATH": str(bin_) + os.pathsep + os.environ["PATH"]}
    if os.name == "nt":
        # Git Bash переводит Windows PATH при старте, но каталог с тестовыми
        # shell-файлами без расширений должен стоять первым в POSIX PATH.
        script = f'export PATH="$(cygpath -u "{bin_.as_posix()}"):$PATH"\n' + script
    r = subprocess.run(
        [shutil.which("bash"), "-c", script], capture_output=True, text=True, timeout=60, env=env,
    )
    assert (r.returncode != 0) == expect_failure, r.stderr
    text = open(log).read()
    open(log, "w").close()
    return text


@pytest.mark.skipif(shutil.which("bash") is None, reason="нужен bash")
def test_geo_update_goes_through_gateway_and_skips_unchanged(tmp_path) -> None:
    first = _geo_run(tmp_path, gateway_up=True)
    proxy = f"--socks5-hostname 127.0.0.1:{cascade.SOCKS_PORT}"
    downloads = [line for line in first.splitlines() if line.startswith("curl")]
    assert len(downloads) == 4 and all(proxy in line for line in downloads)
    assert (tmp_path / "cas" / "geo" / "geosite.dat").exists()
    assert f"docker restart {cascade.GATEWAY}" in first
    # базы не менялись: качаются только контрольные суммы, шлюз не трогаем
    second = _geo_run(tmp_path, gateway_up=True)
    assert "geosite.dat " not in second and "geosite.dat.sha256sum" in second
    assert "restart" not in second
    # без шлюза напрямую
    (tmp_path / "cas" / "geo" / "geoip.dat").write_bytes(b"old")
    third = _geo_run(tmp_path, gateway_up=False)
    assert "socks5" not in third
    assert any(line.endswith("/geoip.dat") and "socks5" not in line for line in third.splitlines())


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash is required")
@pytest.mark.parametrize("mirror_cached", [True, False])
def test_geo_update_tests_config_with_pinned_xray(tmp_path, monkeypatch, mirror_cached):
    mirror = "registry.example.test/images/xray"
    ref = f"{mirror}@{cascade.XRAY_DIGEST}"
    monkeypatch.setattr(cascade, "get_settings", lambda: SimpleNamespace(xray_registry_mirror=mirror))

    calls = _geo_run(tmp_path, gateway_up=False, cached_image=ref if mirror_cached else "").splitlines()
    assert f"docker image inspect {cascade.XRAY_IMAGE}" in calls
    assert f"docker image inspect {ref}" in calls
    expected = ref if mirror_cached else cascade.XRAY_IMAGE
    assert len([line for line in calls if line.startswith("docker run --rm") and expected in line]) == 1
    assert not any(line.startswith("docker pull") for line in calls)


def test_local_rules_follow_entry_country() -> None:
    def rules(cc):
        return json.loads(cascade.entry_gateway_config("gre", "198.51.100.20", {}, country=cc))["routing"]["rules"]

    kz = rules("KZ")
    assert {"ip": ["geoip:kz"], "outboundTag": "direct"} in kz
    assert {"domain": ["domain:kz", "domain:xn--80ao21a"], "outboundTag": "direct"} in kz
    # списка доменов Казахстана в geosite нет: ссылка на него уронила бы шлюз
    assert "geosite:" not in json.dumps(kz) and "ru-blocked" not in json.dumps(kz)
    assert {"domain": ["domain:de"], "outboundTag": "direct"} in rules("de")
    assert "geosite:category-ir" in json.dumps(rules("IR"))
    ru = json.dumps(rules("RU"))
    assert "geosite:ru-blocked" in ru and "geoip:ru" in ru and "domain:xn--p1ai" in ru
    assert rules("")[0] == cascade.PRIVATE_RULE
    assert "geoip:private" not in json.dumps(rules(""))
    assert all(rule["outboundTag"] == "exit" for rule in rules("")[1:])


def test_local_ip_check_only_where_known() -> None:
    ru = cascade.build_check_command("RU")
    _bash_ok(ru)
    assert "RU=$(client_https ip.nic.ru " in ru
    assert not any("ip.nic.ru" in line and "--socks5" in line for line in ru.splitlines())
    kz = cascade.build_check_command("KZ")
    assert "ip.nic.ru" not in kz and "CASCADE_RU=" not in kz
    script = cascade.build_entry_script("gre", "198.51.100.20", 3, VLESS, "KZ")
    assert "ip.nic.ru" not in script
    install_ru = cascade.build_entry_script("gre", "198.51.100.20", 3, VLESS, "RU")
    assert any("ip.nic.ru" in line and "--socks5" in line for line in install_ru.splitlines())


def test_tproxy_catches_amnezia_dns_net() -> None:
    tp = cascade._fill(cascade._TPROXY_SH)
    # контейнеры приложения Amnezia выходят через amnezia-dns-net, а не docker0
    assert "amnezia-dns-net" in tp and "for IF in $(bridges)" in tp


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("conflict", ["", "goto", "foreign-interface", "foreign-live-bridge", "extra-match",
                                      "foreign-chain-rule", "foreign-chain-race", "foreign-policy"])
def test_tproxy_removes_stale_rules_without_touching_other_routes(conflict) -> None:
    commands = r'''
export PATH="/usr/bin:/bin:$PATH"
docker() { return 1; }
iptables() {
  case "$*" in
    '-w -S INPUT')
      echo '-A INPUT -i docker0 -m mark --mark 0x100/0x100 -j ACCEPT'
      echo '-A INPUT -i br-deadbeef1234 -m mark --mark 0x100/0x100 -j ACCEPT'
      echo '-A INPUT -i br-deadbeef4321 -m mark --mark 0x100/0x100 -j ACCEPT'
      echo '-A INPUT -i eth0 -m mark --mark 0x100/0x100 -j ACCEPT'
      echo '-A INPUT -i eth0 -p tcp -m mark --mark 0x100/0x100 -j ACCEPT'
      ;;
    '-w -t mangle -S')
      echo '-N ACONTROL_CASCADE'
      echo '-A ACONTROL_CASCADE -d 10.0.0.0/8 -j RETURN'
      echo '-A ACONTROL_CASCADE -d 192.0.2.10/32 -j RETURN'
      echo '-A ACONTROL_CASCADE -m conntrack --ctstate DNAT -j RETURN'
      echo '-A ACONTROL_CASCADE -p tcp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100'
      echo '-A ACONTROL_CASCADE -p udp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100'
      echo '-A ACONTROL_CASCADE -m addrtype --dst-type LOCAL -j RETURN'
      echo '-A ACONTROL_CASCADE -p icmp -j DROP'
      echo '-A ACONTROL_CASCADE -j DROP'
      if [ "${live_jump_removed:-no}" = no ]; then
        echo '-A PREROUTING -i docker0 -j ACONTROL_CASCADE'
      fi
      if [ "${stale_jump_removed:-no}" = no ]; then
        echo '-A PREROUTING -i br-deadbeef1234 -j ACONTROL_CASCADE'
      fi
      case "$FOREIGN" in
        goto) echo '-A OUTPUT -g ACONTROL_CASCADE' ;;
        foreign-interface) echo '-A PREROUTING -i eth0 -j ACONTROL_CASCADE' ;;
        foreign-live-bridge) echo '-A PREROUTING -i br-deadbeef4321 -j ACONTROL_CASCADE' ;;
        extra-match) echo '-A PREROUTING -i docker0 -p tcp -j ACONTROL_CASCADE' ;;
        foreign-chain-rule) echo '-A ACONTROL_CASCADE -j MARK --set-xmark 0x200/0x200' ;;
        foreign-chain-race)
          if [ "${stale_jump_removed:-no}" = yes ]; then
            echo '-A ACONTROL_CASCADE -j MARK --set-xmark 0x200/0x200'
          fi
          ;;
      esac
      ;;
    '-w -t mangle -D PREROUTING -i docker0 -j ACONTROL_CASCADE')
      live_jump_removed=yes; echo "iptables $*" ;;
    '-w -t mangle -D PREROUTING -i br-deadbeef1234 -j ACONTROL_CASCADE')
      stale_jump_removed=yes; echo "iptables $*" ;;
    '-w -t mangle -X ACONTROL_CASCADE')
      echo "iptables $*"; [ "$FOREIGN" != foreign-chain-race ] ;;
    *) echo "iptables $*";;
  esac
}
ip() {
  case "$*" in
    '-o link show')
      printf '%s\n' '1: lo: <LOOPBACK>' '2: br-deadbeef4321: <UP>'
      ;;
    '-N -4 rule show')
      printf '%s\n' '100: from all fwmark 0x100 lookup 241' '101: from all fwmark 0x100 lookup 241' \
        '102: from 192.0.2.10 fwmark 0x100 lookup 242' '99: from all fwmark 0x100 iif lo lookup 254'
      if [ "$FOREIGN" = foreign-policy ]; then echo '103: from 192.0.2.10 lookup 241'; fi
      ;;
    '-N -4 route show table all type local')
      printf '%s\n' '2 default dev lo table 241 scope 254' '2 192.0.2.1 dev lo table 241 scope 254'
      ;;
    *) echo "ip $*";;
  esac
}
'''
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", "down"],
        input=f"FOREIGN={conflict}\n" + commands + cascade._fill(cascade._TPROXY_SH),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == bool(conflict), result.stderr
    deletions = [
            "iptables -w -D INPUT -i docker0 -m mark --mark 0x100/0x100 -j ACCEPT",
            "iptables -w -D INPUT -i br-deadbeef1234 -m mark --mark 0x100/0x100 -j ACCEPT",
            "iptables -w -t mangle -D PREROUTING -i docker0 -j ACONTROL_CASCADE",
            "iptables -w -t mangle -D PREROUTING -i br-deadbeef1234 -j ACONTROL_CASCADE",
            "iptables -w -t mangle -D ACONTROL_CASCADE -d 10.0.0.0/8 -j RETURN",
            "iptables -w -t mangle -D ACONTROL_CASCADE -d 192.0.2.10/32 -j RETURN",
            "iptables -w -t mangle -D ACONTROL_CASCADE -m conntrack --ctstate DNAT -j RETURN",
            "iptables -w -t mangle -D ACONTROL_CASCADE -p tcp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100",
            "iptables -w -t mangle -D ACONTROL_CASCADE -p udp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100",
            "iptables -w -t mangle -D ACONTROL_CASCADE -m addrtype --dst-type LOCAL -j RETURN",
            "iptables -w -t mangle -D ACONTROL_CASCADE -p icmp -j DROP",
            "iptables -w -t mangle -D ACONTROL_CASCADE -j DROP",
            "iptables -w -t mangle -X ACONTROL_CASCADE",
            "ip -4 rule del pref 100 from all fwmark 0x100 lookup 241",
            "ip -4 rule del pref 101 from all fwmark 0x100 lookup 241",
            "ip -4 rule del pref 99 from all fwmark 0x100 iif lo lookup main",
            "ip -4 route del local default dev lo table 241",
    ]
    if conflict == "foreign-chain-race":
        deletions = deletions[:-4]
    elif conflict:
        deletions = []
    assert result.stdout.splitlines() == deletions


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("action", ["up", "heal"])
@pytest.mark.parametrize("fails", [False, True])
def test_tproxy_reports_failure_to_install_tcp_rule(action, fails) -> None:
    commands = r'''
export PATH="/usr/bin:/bin:$PATH"
modprobe() { return 0; }
docker() { return 1; }
ip() { return 0; }
logger() { return 0; }
iptables() { return 0; }
# a kernel without TPROXY refuses the whole table
iptables-restore() {
  if grep -q TPROXY; then [ "$FAULT" != tcp ]; else echo "drop only"; fi
}
'''
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", action],
        input=f"FAULT={'tcp' if fails else 'none'}\n" + commands + cascade._fill(cascade._TPROXY_SH),
        capture_output=True, text=True,
    )
    assert result.returncode == int(fails), result.stderr
    # no internet for the clients then, but no direct egress either
    assert ("drop only" in result.stdout) is fails


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("action", ["up", "heal"])
@pytest.mark.parametrize("before, changed", [
    ([], True),
    (["100: from all fwmark 0x100 lookup 241"], True),  # an entry with the previous scripts
    (["98: from all fwmark 0x100 lookup 241", "99: from all fwmark 0x100 iif lo lookup main"], True),
    (["99: from all fwmark 0x100 iif lo lookup main", "100: from all fwmark 0x100 lookup 241"], False),
])
def test_marked_packets_pass_the_reverse_path_check(action, before, changed, tmp_path) -> None:
    """With src_valid_mark=1 on the host (wg-quick, Tailscale) the kernel looks up the
    way back to the client with the same mark and drops the packet as martian."""
    rules = tmp_path / "rules"
    rules.write_text("".join(f"{line}\n" for line in before), encoding="utf-8", newline="\n")
    commands = r'''
export PATH="/usr/bin:/bin:$PATH"
modprobe() { return 0; }
docker() { return 1; }
logger() { return 0; }
iptables() { return 0; }
iptables-restore() { cat >/dev/null; }
ip() {
  case "$*" in
    'rule show') cat rules ;;
    'rule add '*)
      echo "$*" >> calls; shift 2
      # without pref a rule goes in front of the others
      { echo "50: from all $*"; cat rules; } > rules.new; mv rules.new rules ;;
    'rule del '*) shift 2; grep -v "from all $*\$" rules > rules.new; mv rules.new rules ;;
  esac
}
'''
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", action], cwd=tmp_path,
        input=commands + cascade._fill(cascade._TPROXY_SH), capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    after = [line.split("from all ")[1] for line in rules.read_text().splitlines()]
    assert after == ["fwmark 0x100 iif lo lookup main", "fwmark 0x100 lookup 241"]
    assert (tmp_path / "calls").exists() is changed


_TPROXY_FAKES = r'''
export PATH="/usr/bin:/bin:$PATH"
modprobe() { return 0; }
docker() { return 1; }
logger() { return 0; }
ip() {
  case "$*" in
    'rule show') printf '%s\n' '99: from all fwmark 0x100 iif lo lookup main' '100: from all fwmark 0x100 lookup 241' ;;
    'route show table 241') echo 'local default dev lo scope host' ;;
    '-4 -o addr show scope global') echo '2: eth0 inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0' ;;
    *) return 0 ;;
  esac
}
iptables-restore() { sed 's/^/restore: /' >> "$LOG"; }
iptables() {
  echo "iptables $*" >> "$LOG"
  case "$*" in
    '-t mangle -S ACONTROL_CASCADE')
      [ "$CHAIN_STATE" = legacy ] || return 1
      echo '-A ACONTROL_CASCADE -p tcp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100'
      echo '-A ACONTROL_CASCADE -p udp -j TPROXY --on-port 12350 --on-ip 127.0.0.1 --tproxy-mark 0x100/0x100' ;;
    '-t mangle -C ACONTROL_CASCADE -j DROP') return 1 ;;
    *'-C '*) return 0 ;;
    *) return 0 ;;
  esac
}
'''


def _run_tproxy(action: str, chain_state: str, tmp_path) -> list[str]:
    log = tmp_path / "iptables.log"
    log.write_text("")
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", action],
        input=f"LOG={log}\nCHAIN_STATE={chain_state}\n" + _TPROXY_FAKES + cascade._fill(cascade._TPROXY_SH),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    return [line for line in log.read_text().splitlines() if "-A ACONTROL_CASCADE " in line or " -F ACONTROL_CASCADE" in line]


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("action", ["up", "heal"])
def test_tproxy_chain_drops_everything_the_gateway_cannot_take(action, tmp_path) -> None:
    # ping, ESP и GRE клиентов не проходят через шлюз (только TCP/UDP) и не должны
    # уходить с адреса входа. Цепочка ставится одной подменой, без пустого окна
    changes = _run_tproxy(action, "fresh", tmp_path)
    assert all(line.startswith("restore: ") for line in changes)
    rules = [line.split("-A ACONTROL_CASCADE ", 1)[1] for line in changes]
    assert rules[-1] == "-j DROP" and all("-j TPROXY" in r for r in rules[-3:-1])
    assert "-d 10.0.0.0/8 -j RETURN" in rules and "-m addrtype --dst-type LOCAL -j RETURN" in rules


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
def test_up_does_not_touch_a_working_chain(tmp_path) -> None:
    changes = _run_tproxy("up", "legacy", tmp_path)
    assert changes == ["iptables -t mangle -A ACONTROL_CASCADE -j DROP"]


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("enabled", [True, False])
def test_guard_blocks_direct_egress_before_docker_starts(enabled, tmp_path) -> None:
    script = cascade._fill(cascade._TPROXY_SH).replace(f"{cascade.DIR}/bridges", str(tmp_path / "bridges"))
    (tmp_path / "bridges").write_text("br-aaaabbbbcccc\n")
    fakes = _TPROXY_FAKES.replace("docker() { return 1; }", "docker() { echo docker >> \"$LOG\"; }").replace(
        "*'-C '*) return 0", "*'-C '*) return 1")
    log = tmp_path / "log"
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", "guard"], capture_output=True, text=True, timeout=10,
        input=f"LOG={log}\nCHAIN_STATE=fresh\nsystemctl() {{ {'true' if enabled else 'false'}; }}\n" + fakes + script)
    assert result.returncode == 0, result.stderr
    text = log.read_text() if log.exists() else ""
    assert "docker" not in text.splitlines()  # the daemon is not running yet
    for bridge in ("docker0", "br-aaaabbbbcccc"):
        assert (f"PREROUTING -i {bridge} -j ACONTROL_CASCADE" in text or f"PREROUTING 1 -i {bridge} -j ACONTROL_CASCADE" in text) is enabled


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("link", ["awg", "gre", "vless"])
def test_guard_keeps_the_gateway_inside_a_link_that_is_not_up_yet(link, tmp_path) -> None:
    # Docker starts the gateway before the link: its marked traffic must not leave directly
    script = cascade._fill(cascade._TPROXY_SH).replace(f"{cascade.DIR}/bridges", str(tmp_path / "bridges"))
    awg_env, gre_env = f"{cascade_awg.BASE}/node.env", cascade.GRE_DEFAULTS
    assert awg_env in script and gre_env in script
    script = script.replace(awg_env, str(tmp_path / "awg")).replace(gre_env, str(tmp_path / "gre"))
    if link != "vless":
        (tmp_path / link).write_text("IF=x\nROLE=entry\n")
    log = tmp_path / "log"
    result = subprocess.run(
        [shutil.which("bash"), "-s", "--", "guard"], capture_output=True, text=True, timeout=10,
        input=f"LOG={log}\nCHAIN_STATE=fresh\nsystemctl() {{ true; }}\n"
        + _TPROXY_FAKES.replace("*'-C '*) return 0", "*'-C '*) return 1") + script)
    assert result.returncode == 0, result.stderr
    drops = [line for line in log.read_text().splitlines() if "--mark 0x200" in line and " -I " in line]
    rule = {"awg": "-m mark --mark 0x200 ! -o acawg -j DROP",
            "gre": "-m mark --mark 0x200 ! -o acgre ! -p gre -j DROP"}.get(link)
    assert [line.split("OUTPUT 1 ", 1)[1] for line in drops] == ([rule] if rule else [])


# keeps the ip6tables mangle table in a file, the way `ip6tables -S` prints it
_V6_FAKES = r'''
command() { [ "$2" = ip6tables ] && return 0; builtin command "$@"; }
systemctl() { return 0; }
ip6tables-restore() { case "$V6 $1" in broken*|"old -w") cat >/dev/null; return 1 ;; esac; echo restore >> v6calls
  sed -n -e "s/^:\\([A-Z0-9_]*\\) .*/-N \\1/p" -e "/^-A/p" >> v6; }
ip6tables() {
  [ "$V6" != broken ] || return 3
  shift 3
  case "$1" in
    -S) cat v6 ;;
    -C) shift; grep -Fxq -- "-A $*" v6 ;;
    -A) echo "$*" >> v6; echo "$*" >> v6calls ;;
    -D) shift; grep -vFx -- "-A $*" v6 > v6.new; mv v6.new v6 ;;
    -X) grep -q -- "-A $2 " v6 && return 1; grep -vFx -- "-N $2" v6 > v6.new; mv v6.new v6 ;;
  esac
}
'''
_V6_BASE = "-P PREROUTING ACCEPT\n-P FORWARD ACCEPT\n-A FORWARD -o eth0 -j MARK --set-mark 0x1\n"


def _run_v6(action, tmp_path, *, v6="ok", address=False):
    if not (tmp_path / "v6").exists():
        (tmp_path / "v6").write_text(_V6_BASE, encoding="utf-8", newline="\n")
    fakes = _TPROXY_FAKES.replace("    'rule show')", f"""    '-6 -o addr show'*) {"echo '3: docker0 inet6 2001:db8::1/64'" if address else ':'} ;;
    'rule show')""").replace("'-t mangle -S ACONTROL_CASCADE')", "*'-w -S INPUT'*|*'-w -t mangle -S'*) return 0 ;;\n    '-t mangle -S ACONTROL_CASCADE')")
    script = cascade._fill(cascade._TPROXY_SH).replace(f"{cascade.DIR}/bridges", str(tmp_path / "bridges"))
    script = script.replace("/proc/net/if_inet6", "/dev/null")
    return subprocess.run([shutil.which("bash"), "-s", "--", action], cwd=tmp_path, capture_output=True, text=True, timeout=10,
                          input=f"LOG={tmp_path / 'log'}\nCHAIN_STATE=legacy\nV6={v6}\n" + fakes + _V6_FAKES + script)


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("action", ["up", "heal"])
def test_containers_cannot_bypass_the_gateway_over_ipv6(action, tmp_path) -> None:
    # the gateway takes IPv4 only: with IPv6 in the Docker network Xray left through the entry
    result = _run_v6(action, tmp_path, address=True)
    assert result.returncode == 0, result.stderr
    rules = (tmp_path / "v6").read_text().splitlines()
    chain = [r for r in rules if r.startswith("-A ACONTROL_CASCADE6 ")]
    assert chain == ["-A ACONTROL_CASCADE6 -d fe80::/10 -j RETURN", "-A ACONTROL_CASCADE6 -d fc00::/7 -j RETURN",
                     "-A ACONTROL_CASCADE6 -d ff00::/8 -j RETURN",
                     "-A ACONTROL_CASCADE6 -m conntrack --ctdir REPLY -j RETURN", "-A ACONTROL_CASCADE6 -j DROP"]
    assert "-A FORWARD -i docker0 ! -o docker0 -j ACONTROL_CASCADE6" in rules
    (tmp_path / "v6calls").unlink()
    assert _run_v6("heal", tmp_path, address=True).returncode == 0
    assert not (tmp_path / "v6calls").exists()  # in place: nothing is touched
    result = _run_v6("down", tmp_path)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "v6").read_text() == _V6_BASE


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
def test_ipv6_is_blocked_before_docker_starts(tmp_path) -> None:
    assert _run_v6("guard", tmp_path).returncode == 0
    assert "-A ACONTROL_CASCADE6 -j DROP" in (tmp_path / "v6").read_text()


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
def test_old_ip6tables_without_the_lock_option(tmp_path) -> None:
    assert _run_v6("up", tmp_path, v6="old", address=True).returncode == 0
    assert "-A ACONTROL_CASCADE6 -j DROP" in (tmp_path / "v6").read_text()


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("left", ["", "-N ACONTROL_CASCADE6", "-A FORWARD -i docker0 ! -o docker0 -j ACONTROL_CASCADE6"])
def test_removal_is_confirmed_only_without_ipv6_rules(left) -> None:
    fakes = f"""export PATH="/usr/bin:/bin:$PATH"
sudo() {{ "$@"; }}; iptables() {{ :; }}; ip() {{ :; }}
command() {{ builtin [ "$2" = ip6tables ] && return 0; builtin command "$@"; }}
ip6tables() {{ printf '%s\\n' '-P FORWARD ACCEPT' {shlex.quote(left)}; }}
"""
    result = subprocess.run([shutil.which("bash"), "-s"], input=fakes + cascade._verify_tproxy_removed(),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == (73 if left else 0), result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("address", [False, True])
def test_missing_ipv6_filter_matters_only_with_ipv6_in_docker(address, tmp_path) -> None:
    assert _run_v6("heal", tmp_path, v6="broken", address=address).returncode == int(address)
    assert _run_v6("up", tmp_path, v6="broken", address=address).returncode == int(address)
    assert _run_v6("down", tmp_path, v6="broken").returncode == 0


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
@pytest.mark.parametrize("foreign", ["-A ACONTROL_CASCADE6 -s 2001:db8::5/128 -j RETURN",
                                     "-A PREROUTING -i eth0 -j ACONTROL_CASCADE6"])
def test_foreign_ipv6_rules_stop_the_removal(foreign, tmp_path) -> None:
    assert _run_v6("up", tmp_path).returncode == 0
    with (tmp_path / "v6").open("a", newline="\n") as f:
        f.write(foreign + "\n")
    before = (tmp_path / "v6").read_text()
    assert _run_v6("down", tmp_path).returncode == 1
    assert (tmp_path / "v6").read_text() == before


def test_guard_unit_is_installed_and_removed() -> None:
    unit = "/etc/systemd/system/acontrol-cascade-guard.service"
    assert "Before=docker.service" in cascade._GUARD_UNIT
    for script in (cascade.build_entry_script("vless", "198.51.100.20", 3, VLESS), cascade.build_entry_upgrade()):
        assert unit in script and "enable acontrol-cascade-guard.service" in script
    assert "acontrol-cascade-guard.service" in cascade.build_remove_entry()
    # остановка networkd не должна снимать правила
    assert "\nPartOf=" not in cascade._TPROXY_UNIT + cascade._GRE_UNIT


@pytest.mark.skipif(shutil.which("bash") is None, reason="requires bash")
def test_heal_adds_the_final_drop_to_a_legacy_chain_without_flushing(tmp_path) -> None:
    # цепочка прошлой ревизии: TPROXY на месте, общего запрета нет. Без -F, чтобы не
    # открыть окно, в котором клиенты выходят мимо шлюза
    changes = _run_tproxy("heal", "legacy", tmp_path)
    assert changes == ["iptables -t mangle -A ACONTROL_CASCADE -j DROP"]


def test_entry_upgrade_triggered_by_new_script_revision() -> None:
    # действующие каскады получают запрет ICMP через обновление скриптов по ревизии
    assert int(cascade.SCRIPTS_REV) >= 7
    assert f"# rev {cascade.SCRIPTS_REV}" in cascade._fill(cascade._TPROXY_SH)
    script = cascade._fill(cascade._TPROXY_SH)
    assert '-A $CHAIN -j DROP' in script
    assert cascade._put(f"{cascade.DIR}/cascade-tproxy.sh", script, "755") in cascade.build_entry_upgrade()


def test_lost_gre_rule_drops_instead_of_leaking() -> None:
    tp = cascade._fill(cascade._TPROXY_SH)
    gre = cascade._GRE_TUN_SH
    # сам GRE не режем: внешний пакет туннеля может унаследовать метку
    assert 'rule filter OUTPUT -m mark --mark "$MARK" ! -o "$IF" ! -p gre -j DROP' in gre
    assert 'unrule filter OUTPUT -m mark --mark "$MARK" ! -o "$IF" ! -p gre -j DROP' in gre
    for text in (tp, gre):
        assert "heal) heal ;;" in text


def test_heal_service_installed_and_removed() -> None:
    script = cascade.build_entry_script("vless", "198.51.100.20", 3, VLESS)
    assert "/etc/systemd/system/acontrol-cascade-heal.service" in script
    assert "systemctl enable --now acontrol-cascade-heal.service" in script
    unit = cascade._fill(cascade._HEAL_UNIT)
    assert f"{cascade.DIR}/cascade-tproxy.sh heal" in unit and f"{cascade.DIR}/gre-tun.sh heal" in unit
    assert "acontrol-cascade-heal.service" in cascade.build_remove_entry()


def test_check_looks_from_inside_the_vpn_container() -> None:
    cmd = cascade.build_check_command()
    assert 'nsenter -t "$P" -n curl' in cmd and 'echo "CASCADE_CLIENT=$(client_https' in cmd
    assert "CASCADE_DIRECT=" in cmd
    assert "fwmark 0x100 lookup 241" in cmd and "fwmark 0x200 lookup 242" in cmd


def test_check_prefers_live_gre_and_reality_proofs_over_an_old_native_awg_helper() -> None:
    cmd = cascade.build_check_command()
    native = cmd.index(cascade.cascade_awg.check_command())
    gre_underlay = cmd.index(cascade.CASCADE_PROBE_COMMAND)
    reality = cmd.index(cascade._reality_encryption_command())
    assert cmd.rindex("\nwait\n") < native < gre_underlay < reality


def test_health_catches_a_leak() -> None:
    base = ("CASCADE_GW=yes\nCASCADE_TPROXY=active\nCASCADE_TUN=UNKNOWN\nCASCADE_RULE=yes\n"
            "CASCADE_GRERULE=yes\nCASCADE_EGRESS=198.51.100.20\nCASCADE_DIRECT=203.0.113.10\n")

    def health(text, transport="vless"):
        kv = cascade.parse_kv(text)
        return cascade.health(transport, kv, cascade.check_result(kv))

    assert health(base + "CASCADE_CLIENT=198.51.100.20\n") == (True, "")
    assert health(base + "CASCADE_CLIENT=\n") == (
        False, "из сети клиентов не удалось получить внешний адрес")
    assert health(base + "CASCADE_CLIENT=203.0.113.10\n") == (
        False, "клиенты выходят в интернет мимо выхода")
    assert health(base + "CASCADE_CLIENT=198.51.100.99\n") == (
        False, "внешние адреса клиентов и шлюза различаются")
    assert health(base + "CASCADE_DIRECT=198.51.100.20\nCASCADE_CLIENT=198.51.100.20\n") == (
        False, "адрес выхода не удалось отличить от прямого подключения")
    no_rule = base.replace("CASCADE_RULE=yes", "CASCADE_RULE=no")
    assert health(no_rule)[1] == "пропало правило маршрутизации в шлюз"
    no_gre_rule = base.replace("CASCADE_GRERULE=yes", "CASCADE_GRERULE=no")
    assert health(no_gre_rule, "gre")[1] == "пропало правило маршрутизации в шлюз"
    assert health(no_gre_rule + "CASCADE_CLIENT=198.51.100.20\n", "vless") == (True, "")


def test_fallback_compares_only_addresses_from_the_same_service():
    primary = {"egress": "203.0.113.10", "client": "203.0.113.10", "direct": "203.0.113.10"}
    fallback = {"altegress": "198.51.100.20", "altclient": "198.51.100.20", "altdirect": "203.0.113.11"}
    result = cascade.check_result(primary | fallback)
    assert result["client"] == result["egress"] == "198.51.100.20"
    assert result["direct"] == "203.0.113.11"
    assert cascade.egress_confirmed(result)
    assert not cascade.egress_confirmed(cascade.check_result(primary | fallback | {"altdirect": ""}))


def test_check_preserves_fallback_gateway_and_client_after_direct_timeout():
    kv = {"gw": "yes", "tproxy": "active", "awg": "yes", "direct": "203.0.113.10",
          "altegress": "198.51.100.20", "altclient": "198.51.100.20"}
    result = cascade.check_result(kv)
    assert result["client"] == result["egress"] == "198.51.100.20"
    assert result["direct"] == ""
    assert cascade.health("awg", kv, result) == (
        False, "не удалось получить внешний адрес при прямом подключении",
    )
    assert not cascade.leaks(result) and not cascade.egress_confirmed(result)


@pytest.mark.parametrize("primary_ip", ["", "203.0.113.10"])
@pytest.mark.parametrize("fallback_client", ["203.0.113.11", "198.51.100.21", ""])
def test_fallback_client_route_cannot_prove_a_leak_or_confirm_the_exit(primary_ip, fallback_client):
    primary = dict.fromkeys(("direct", "egress", "client"), primary_ip)
    result = cascade.check_result(primary | {
        "altegress": "198.51.100.20", "altclient": fallback_client, "altdirect": "203.0.113.11",
    })
    assert {key: result[key] for key in primary} == primary
    assert not cascade.leaks(result) and not cascade.egress_confirmed(result)


def test_check_fallback_preserves_confirmed_client_bypass():
    kv = {"gw": "yes", "tproxy": "active", "awg": "yes", "direct": "203.0.113.10",
          "egress": "198.51.100.20", "client": "203.0.113.10",
          "altegress": "198.51.100.21", "altclient": "198.51.100.21", "altdirect": "203.0.113.11"}
    result = cascade.check_result(kv)
    assert cascade.leaks(result)
    assert cascade.health("awg", kv, result) == (False, "клиенты выходят в интернет мимо выхода")


class _Conn:
    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.ran: list[str] = []

    async def run(self, cmd, check=False, timeout=None):
        self.ran.append(cmd)
        out = self.outputs.pop(0) if "CASCADE_GW" in cmd else "DEPLOY_DONE\n"
        return type("R", (), {"stdout": out})()


@pytest.mark.parametrize("rev, upgraded", [("0", True), ("1", True), ("11", True), (cascade.SCRIPTS_REV, False), ("", False)])
async def test_check_upgrades_old_entry_scripts(rev, upgraded) -> None:
    first = "CASCADE_GW=yes\n" + (f"CASCADE_REV={rev}\n" if rev else "")
    conn = _Conn([first, f"CASCADE_GW=yes\nCASCADE_REV={cascade.SCRIPTS_REV}\n"])
    out = await cascade.run_check(conn)
    assert any("acontrol-cascade-heal.service" in c and "CASCADE_GW" not in c for c in conn.ran) is upgraded
    assert len(conn.ran) == (3 if upgraded else 1)
    if upgraded:
        assert cascade.parse_kv(out)["rev"] == cascade.SCRIPTS_REV


@pytest.mark.skipif(shutil.which("bash") is None, reason="нужен bash")
def test_upgrade_script_is_valid_shell() -> None:
    script = cascade.build_entry_upgrade()
    _bash_ok(script)
    assert f"# rev {cascade.SCRIPTS_REV}" in cascade._fill(cascade._TPROXY_SH)
    # GRE-скрипт только там, где каскад на GRE
    assert f"if [ -f {cascade.GRE_DEFAULTS} ]; then" in script


def test_behind_nat() -> None:
    # облако: на интерфейсе внутренний адрес, снаружи публичный
    assert cascade.behind_nat("192.168.0.221", "198.51.100.20")
    # публичный адрес прямо на интерфейсе
    assert not cascade.behind_nat("198.51.100.20", "198.51.100.20")
    # оба в одной локальной сети - не NAT
    assert not cascade.behind_nat("192.168.42.11", "192.168.42.12")
    assert not cascade.behind_nat("", "198.51.100.20")


class _RouteConn:
    def __init__(self, src: str):
        self.src = src

    async def run(self, cmd, check=False, input=None, timeout=None):
        out = f"{self.src}\n" if "route get" in cmd else ""
        # python3 нет - сами пробы канала не идут, NAT все равно определяется
        return type("R", (), {"stdout": out, "exit_status": 1})()


async def test_probe_reports_nat_without_python() -> None:
    res = await cascade.probe(_RouteConn("192.168.0.221"), _RouteConn("203.0.113.10"),
                              "203.0.113.10", "198.51.100.20")
    assert res["exit_nat"] is True and res["entry_nat"] is False
    assert res["recommend"] == ""


def test_revision_is_read_even_from_a_closed_cascade_dir() -> None:
    """The cascade dir can be 0700; a panel that logs in as a regular user must
    still see the scripts revision, or the entry never gets new scripts."""
    check = cascade.build_check_command("ru")
    line = next(part for part in check.splitlines() if "CASCADE_REV" in part or "cascade-tproxy.sh; then REV" in part)
    assert f"sudo -n test -f {cascade.DIR}/cascade-tproxy.sh" in check
    assert f"REV=$(sudo -n sed -n" in check
    assert f"if [ -f {cascade.DIR}/cascade-tproxy.sh ]" not in check and line


def test_upgrade_closes_writable_cascade_dirs() -> None:
    script = cascade.build_entry_upgrade()
    assert f"sudo chmod go-w {cascade.DIR} " in script
    assert script.index("chmod go-w") < script.index("cascade-tproxy.sh")


def _overlap_run(tmp_path, addresses, routes):
    import sys as _sys
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "ip").write_text(
        "#!/bin/sh\n"
        f"case \"$*\" in *address*) cat {tmp_path / 'a.json'};; *) cat {tmp_path / 'r.json'};; esac\n", newline="\n")
    (bin_ / "ip").chmod(0o755)
    (tmp_path / "a.json").write_text(json.dumps(addresses))
    (tmp_path / "r.json").write_text(json.dumps(routes))
    env = {**os.environ, "PATH": str(bin_) + os.pathsep + os.environ["PATH"]}
    return subprocess.run([_sys.executable, "-c", cascade_exit._OVERLAP_PY, "10.99.3.0/30", "acax5"],
                          env=env, capture_output=True, text=True)


@pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX shell for the fake ip")
def test_subnet_conflict_names_the_network_without_assuming_ownership(tmp_path) -> None:
    left = _overlap_run(tmp_path, [{"ifname": "acax1f", "addr_info": [{"local": "10.99.3.1", "prefixlen": 30}]}], [])
    assert left.returncode == 73
    assert "10.99.3.0/30 overlaps address 10.99.3.1/30 on acax1f" in left.stdout
    assert "exit interface name for cascade 31" in left.stdout
    assert "Check its owner and whether it is active." in left.stdout
    assert "sudo" not in left.stdout
    (tmp_path / "bin").rename(tmp_path / "bin1")
    other = _overlap_run(tmp_path, [], [{"dst": "10.99.0.0/16", "dev": "eth1", "table": "main"}])
    assert other.returncode == 73
    assert "overlaps route 10.99.0.0/16 (table main) on eth1" in other.stdout
    assert "Check its owner" not in other.stdout
    (tmp_path / "bin").rename(tmp_path / "bin2")
    clean = _overlap_run(tmp_path, [{"ifname": "acax5", "addr_info": [{"local": "10.99.3.1", "prefixlen": 30}]}],
                         [{"dst": "default", "dev": "eth0"}])
    assert clean.returncode == 0 and clean.stdout == ""


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash is required")
def test_geo_download_skips_failed_socks_and_uses_explicit_ipv6_fallback(tmp_path) -> None:
    log = _geo_run(tmp_path, gateway_up=True, reject=("SOCKS5", "IPv4"))
    downloads = [line for line in log.splitlines() if line.startswith("curl ")]
    assert len(downloads) == 9
    assert "--socks5-hostname" in downloads[0] and "--speed-time 8" in downloads[0]
    assert sum("--socks5-hostname" in line for line in downloads) == 1
    for ipv4, ipv6 in zip(downloads[1::2], downloads[2::2], strict=True):
        assert " -4 " in ipv4 and " -6 " in ipv6
        assert ipv4.split()[-1] == ipv6.split()[-1]
        assert "--retry 1 --retry-max-time 18" in ipv4
        limit4, limit6 = (int(line.split("--max-time ", 1)[1].split()[0]) for line in (ipv4, ipv6))
        if ipv4.endswith(".sha256sum"):
            assert limit4 == limit6 == 12
        else:
            assert 300 < limit4 <= 330
            assert limit6 == 150


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash is required")
def test_geo_download_timeout_preserves_existing_databases(tmp_path) -> None:
    geo = tmp_path / "cas" / "geo"
    geo.mkdir(parents=True)
    names = ("geoip.dat", "geosite.dat")
    for name in names:
        (geo / name).write_bytes(name.encode())
    log = _geo_run(tmp_path, gateway_up=True, reject=("SOCKS5", "IPv4", "IPv6"),
                   reject_asset="geosite.dat", expect_failure=True)
    assert "docker restart" not in log
    assert all((geo / name).read_bytes() == name.encode() for name in names)
    assert not list(geo.glob(".update.*"))


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="needs sh")
@pytest.mark.parametrize("docker,expected", [
    ("return 1", ["docker0", "br-aaaabbbbcccc"]),  # the daemon does not answer
    ('[ "$2" = ls ]', ["docker0"]),  # it answers, and the network is gone
])
def test_bridges_are_not_forgotten_while_docker_is_down(tmp_path, docker, expected):
    saved = tmp_path / "bridges"
    saved.write_text("docker0\nbr-aaaabbbbcccc\n")
    script = cascade._fill(cascade._TPROXY_SH).replace(f"{cascade.DIR}/bridges", str(saved))
    script = script[:script.index('case "${1:-}" in')]
    result = subprocess.run(["sh", "-s"], input=f"{script}\ndocker() {{ {docker}; }}\nbridges\n",
                            capture_output=True, text=True)
    assert result.stdout.split() == expected, result.stderr


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_check_command_is_valid_shell_and_reports_the_owner(tmp_path):
    text = cascade.build_check_command("ru")
    assert subprocess.run(["bash", "-n"], input=text, text=True, capture_output=True).stderr == ""
    line = next(x for x in text.splitlines() if "CASCADE_OWNER" in x)
    marker = tmp_path / "owner.json"
    marker.write_text('{"cascade_id": 1, "transport": "gre", "owner": "' + "ab" * 16 + '", "layout": 2}')
    result = subprocess.run(["bash", "-s"], input="sudo() { shift; \"$@\"; }\n"
                            + line.replace(f"{cascade.DIR}/owner.json", str(marker)), text=True, capture_output=True)
    assert result.stdout.strip() == "CASCADE_OWNER=" + "ab" * 16, result.stderr


def test_old_vless_exit_closes_its_firewalld_port():
    script = cascade.ufw_cleanup("203.0.113.10", 8443)
    _bash_ok(script)
    rule = "'rule family=ipv4 source address=203.0.113.10 port port=8443 protocol=tcp accept'"
    assert f"--permanent --remove-rich-rule={rule}" in script and f"firewall-cmd --remove-rich-rule={rule}" in script
    assert "firewall-cmd" not in cascade.ufw_cleanup("203.0.113.10", None)


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="needs sh")
@pytest.mark.parametrize("firewalld, table, wanted", [
    (False, None, False),  # no firewalld: nothing new on the node
    (True, None, True),
    (True, "acontrol docker0", True),  # the list of bridges has changed
    (True, "acontrol docker0 br-aaaabbbbcccc", False),
    (False, "acontrol docker0", True),
])
def test_clients_are_guarded_from_a_firewalld_reload(tmp_path, firewalld, table, wanted):
    if table:
        (tmp_path / "table").write_text(f'table inet acontrol_cascade {{ counter drop comment "{table}" }}\n')
    fakes = f"""
bridges() {{ echo docker0; echo br-aaaabbbbcccc; }}
systemctl() {{ [ {int(firewalld)} = 1 ]; }}
nft() {{
  case "$1" in
    list) cat "{tmp_path}/table" 2>/dev/null ;;
    delete) rm "{tmp_path}/table" ;;
    -f) cat > "{tmp_path}/table"; echo load >> "{tmp_path}/calls" ;;
  esac
}}
"""
    script = cascade._fill(cascade._TPROXY_SH)
    script = script[:script.index('case "${1:-}" in')] + fakes

    def run(body):
        return subprocess.run(["sh", "-s"], input=script + body, capture_output=True, text=True)

    assert run("nft_ok || nft_up; nft_ok").returncode == 0
    assert (tmp_path / "calls").exists() is wanted
    if wanted:
        rules = (tmp_path / "table").read_text()
        assert "iifname != { docker0, br-aaaabbbbcccc } accept" in rules
        assert rules.index("10.0.0.0/8, 100.64.0.0/10") < rules.index("counter drop")
    assert run("nft_preflight && nft_down && nft_down").returncode == 0
    assert not (tmp_path / "table").exists()
    (tmp_path / "table").write_text("table inet acontrol_cascade { chain x { } }\n")
    assert run("nft_preflight").returncode == 1
    assert run("nft_ok || nft_up").returncode == 1
    assert "chain x" in (tmp_path / "table").read_text()  # not ours: neither replaced nor deleted
