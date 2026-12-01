import asyncio
import hashlib
import io
import json
import socket
import subprocess
import threading
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app import cascade, cascade_awg, cascade_awg_probe_state, cascade_probe
from app.api import cascades as api
from app.models import AppSetting, Cascade, Server
from test_cascade_address_family import mock_unavailable_network_inventory


def worker_namespace():
    scope = {"__name__": "probe_test"}
    exec(compile(cascade_probe.WORKER, "probe_worker", "exec"), scope)
    return scope


@pytest.mark.parametrize("transport,purpose,total", [
    ("awg", "connectivity", cascade_probe.AWG_CONNECTIVITY_BYTES),
    ("awg", "speed", cascade_probe.PAYLOAD_BYTES),
    ("gre", "connectivity", cascade_probe.PAYLOAD_BYTES),
])
def test_transfer_confirms_receiver_bytes_and_digest_without_rounding(transport, purpose, total):
    worker = worker_namespace()
    result = {}
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        token = b"test-token"
        thread = threading.Thread(target=lambda: result.update(worker["receive"](listener, token, total)))
        thread.start()
        sent = worker["send"]("127.0.0.1", listener.getsockname()[1], token, total)
        thread.join(timeout=20)
    assert not thread.is_alive()
    assert sent["digest_matches"] is True
    verdict = cascade_probe.verdict(sent, result, transport=transport, purpose=purpose)
    assert verdict["ok"] is True
    assert verdict["bytes"] == total
    assert verdict["receiver_reported"] is True
    assert verdict["sent_bytes"] == total
    assert verdict["secs"] == (sent["secs"] or None)
    assert verdict["receiver_secs"] == (result["receiver_secs"] or None)
    assert verdict["speed_estimated"] is False
    if transport == "awg" and purpose == "connectivity":
        assert total == 32 * 1024
        assert verdict["mbps"] is None
    else:
        elapsed = result["receiver_secs"] if purpose == "speed" else sent["secs"]
        assert elapsed > 0
        assert verdict["mbps"] == pytest.approx(total * 8 / elapsed / 1e6)
    assert (result["stage"], result["outcome"]) == ("receive", "ok")
    assert (sent["stage"], sent["outcome"]) == ("acknowledgement", "ok")


@pytest.mark.parametrize("stop,expected", [
    (b"", "eof"), (TimeoutError(), "timeout"), (OSError("private detail"), "unknown"),
])
def test_receiver_preserves_payload_already_read_before_socket_stops(stop, expected):
    worker = worker_namespace()
    parts = iter([b"token", b"part", stop])
    replies = []

    class Connection:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def settimeout(self, _seconds): pass
        def sendall(self, data): replies.append(data)

        def recv(self, _size):
            part = next(parts)
            if isinstance(part, Exception):
                raise part
            return part

    listener = SimpleNamespace(settimeout=lambda _: None, accept=lambda: (Connection(), None))
    record = worker["receive"](listener, b"token", 20)
    assert (record["stage"], record["outcome"]) == ("receive", expected)
    assert record["bytes"] == 4
    assert replies[0] == b"READY"
    acknowledgement = json.loads(replies[1])
    assert acknowledgement["bytes"] == record["bytes"]
    assert acknowledgement["sha256"] == hashlib.sha256(b"part").hexdigest()
    assert "private detail" not in str(record)


@pytest.mark.parametrize("clock,stop,stage,outcome", [
    ([0, 0, 16_000_000_000, 19_000_000_000], b"", "send", "transfer_window_elapsed"),
    ([0, 0, 19_000_000_000], b"", "acknowledgement", "eof"),
    ([0, 0, 19_000_000_000], TimeoutError(), "acknowledgement", "timeout"),
    ([0, 0, 19_000_000_000], OSError("private detail"), "acknowledgement", "unknown"),
    ([0, 0, 19_000_000_000], b'{"bytes":20}\n', "acknowledgement", "unknown"),
    ([0, 0, 19_000_000_000], json.dumps({"bytes": 20, "sha256": "0" * 64}).encode() + b"\n",
     "acknowledgement", "integrity_mismatch"),
])
def test_sender_distinguishes_payload_window_from_ack_failure(clock, stop, stage, outcome):
    worker = worker_namespace()
    parts = iter([b"READY", stop])
    timestamps = iter(clock)

    class Connection:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def settimeout(self, _seconds): pass
        def connect(self, _address): pass
        def sendall(self, _data): pass
        def shutdown(self, _direction): pass

        def send(self, data):
            return 4 if outcome == "transfer_window_elapsed" else len(data)

        def recv(self, _size):
            part = next(parts)
            if isinstance(part, Exception):
                raise part
            return part

    worker["socket"] = SimpleNamespace(socket=Connection, SHUT_WR=1, timeout=socket.timeout)
    worker["time"] = SimpleNamespace(monotonic_ns=lambda: next(timestamps))
    record = worker["send"]("127.0.0.1", 1, b"token", 20)
    assert (record["stage"], record["outcome"]) == (stage, outcome)
    assert record["secs"] == 19
    assert record["sent"] == (4 if outcome == "transfer_window_elapsed" else 20)
    assert record["bytes"] == (20 if outcome == "integrity_mismatch" else None)
    assert "private detail" not in str(record)


@pytest.mark.parametrize("count", [0, 2 * 1024 * 1024, cascade_probe.PAYLOAD_BYTES - 1])
def test_partial_transfer_never_passes(count):
    verdict = cascade_probe.verdict({"bytes": count, "sent": count, "secs": 0.003,
                                     "digest_matches": True}, {"bytes": count})
    assert verdict["status"] == "failed" and verdict["ok"] is False
    assert verdict["bytes"] == count


def test_short_transfer_keeps_real_time_and_requires_digest():
    total = cascade_probe.PAYLOAD_BYTES
    sent = {"bytes": total, "sent": total, "secs": 0.00123456789, "digest_matches": True}
    assert cascade_probe.verdict(sent, {"bytes": total})["secs"] == 0.00123456789
    sent["digest_matches"] = False
    assert cascade_probe.verdict(sent, {"bytes": total})["ok"] is False


@pytest.mark.parametrize("side,field,bad", [
    ("entry", "bytes", None), ("entry", "sent", 1024), ("entry", "digest_matches", False),
    ("exit", "bytes", None), ("exit", "bytes", cascade_probe.AWG_CONNECTIVITY_BYTES + 1),
])
def test_awg_connectivity_requires_exact_authenticated_transfer(side, field, bad):
    total = cascade_probe.AWG_CONNECTIVITY_BYTES
    workers = {
        "entry": {"bytes": total, "sent": total, "secs": 4.1, "digest_matches": True},
        "exit": {"bytes": total, "receiver_secs": 4.1},
    }
    workers[side][field] = bad
    result = cascade_probe.verdict(workers["entry"], workers["exit"], transport="awg")
    assert result["status"] == "failed" and result["ok"] is False
    assert result["mbps"] is None


@pytest.mark.parametrize("exit_outcome,entry_stage,entry_outcome,estimated", [
    ("transfer_window_elapsed", "send", "unknown", True),
    ("timeout", "send", "unknown", True),
    ("eof", "send", "transfer_window_elapsed", True),
    ("eof", "acknowledgement", "timeout", False),
    ("unknown", "send", "transfer_window_elapsed", False),
])
def test_awg_speed_partial_rate_requires_observed_payload_timeout(
    exit_outcome, entry_stage, entry_outcome, estimated,
):
    result = cascade_probe.verdict(
        {"sent": 1_000_000, "secs": 21.0, "stage": entry_stage, "outcome": entry_outcome},
        {"bytes": 120_000, "receiver_secs": 15.0, "stage": "receive", "outcome": exit_outcome},
        transport="awg", purpose="speed",
    )
    assert result["status"] == "failed" and result["ok"] is False
    assert result["bytes"] == 120_000
    assert result["speed_estimated"] is estimated
    assert result["mbps"] == (0.064 if estimated else None)


@pytest.mark.parametrize("exit_record", [{}, {"bytes": 120_000, "receiver_secs": None},
                                          {"bytes": 120_001, "receiver_secs": 15.0}])
def test_awg_speed_partial_rate_requires_consistent_exit_count_and_timing(exit_record):
    result = cascade_probe.verdict(
        {"bytes": 120_000, "sent": 1_000_000, "receiver_secs": 15.0,
         "stage": "send", "outcome": "transfer_window_elapsed"},
        {"stage": "receive", "outcome": "transfer_window_elapsed"} | exit_record,
        transport="awg", purpose="speed",
    )
    assert result["speed_estimated"] is False
    assert result["mbps"] is None


def test_reality_config_has_no_direct_fallback_and_restricts_exit_receiver():
    entry, exit_ = cascade_probe.xray_configs(cascade.new_vless_params(), "203.0.113.20", 8443, 43123)
    assert entry["inbounds"][0]["listen"] == "127.0.0.1"
    assert [item["protocol"] for item in entry["outbounds"]] == ["vless"]
    assert entry["outbounds"][0]["streamSettings"]["security"] == "reality"
    assert exit_["outbounds"][0]["protocol"] == "blackhole"
    assert exit_["routing"]["rules"] == [{"inboundTag": ["from-entry"], "ip": ["127.0.0.1/32"],
                                            "port": "1", "outboundTag": "receiver"}]
    assert exit_["outbounds"][1]["settings"]["finalRules"] == [
        {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": "1"}]
    assert "geoip:" not in json.dumps(exit_)


def test_reality_receiver_final_rule_and_routing_bind_same_actual_port():
    _, config = cascade_probe.xray_configs(cascade.new_vless_params(), "203.0.113.20", 8443, 43123)
    worker_namespace()["bind_receiver"](config, 43199)
    assert config["routing"]["rules"][0]["port"] == "43199"
    assert config["outbounds"][1]["settings"]["finalRules"] == [
        {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": "43199"}]


@pytest.mark.parametrize("release", ["go", "close", ""])
def test_exit_receiver_deadline_starts_after_delayed_entry_preparation(tmp_path, release):
    worker = worker_namespace()
    config = {"tag": "a" * 32, "interface": "acp1234567890", "container": "probe-test",
              "transport": "gre", "role": "exit", "peer_ip": "203.0.113.20", "peer_source": "203.0.113.20",
              "inner": "198.51.100.1", "peer_inner": "198.51.100.2", "total": 4, "token": "test-token",
              "network": "198.51.100.0/30", "lease": 100, "cleanup_rules": [], "gre_key": 123456}
    events, deadlines, stopped = [], [], []
    clock = {"now": 0}

    class Connection:
        def __init__(self):
            self.parts = iter([b"test-token", b"data"])

        def __enter__(self): return self
        def __exit__(self, *args): return False
        def settimeout(self, _seconds): pass
        def recv(self, _size): return next(self.parts)
        def sendall(self, _data): pass

    class Listener:
        closed = False

        def setsockopt(self, *_args): pass
        def bind(self, _address): pass
        def listen(self, _backlog): pass
        def getsockname(self): return (config["inner"], 43123)
        def settimeout(self, seconds): deadlines.append((clock["now"], seconds))
        def accept(self): return Connection(), (config["peer_inner"], 12345)
        def close(self): self.closed = True

    listener = Listener()

    class Input:
        count = 0

        def readline(self):
            self.count += 1
            if self.count == 1:
                return json.dumps(config) + "\n"
            if self.count == 2:
                assert events[-1]["event"] == "ready"
                assert deadlines == []
                # Entry preparation takes longer than the old 25-second accept
                # deadline; virtual time advances without any real sleeping.
                clock["now"] = 31
                return release + "\n" if release else ""
            return "close\n"

    def command(args, required=True):
        data, code = b"", 0
        if args[:4] == ["ip", "link", "show", "dev"]:
            code = 1
        elif args[:4] == ["ip", "-j", "-4", "route"]:
            data = json.dumps([{"prefsrc": "203.0.113.10"}] if "get" in args else []).encode()
        elif args[:4] == ["ip", "-j", "-4", "address"]:
            data = b"[]"
        elif args[:4] == ["ip", "-j", "-d", "link"]:
            data = json.dumps([{"ifindex": 42, "ifalias": config["tag"]}] if "dev" in args else []).encode()
        elif args[:4] == ["ip", "-j", "link", "show"]:
            data = b'[{"ifindex":42}]'
        return subprocess.CompletedProcess(args, code, data, b"")

    worker["command"] = command
    worker["Path"] = lambda _value: tmp_path
    worker["shutil"] = SimpleNamespace(which=lambda _: "/test/tool")
    worker["sys"] = SimpleNamespace(stdin=Input())
    worker["os"] = SimpleNamespace(umask=lambda _: None, fork=lambda: 123,
        kill=lambda *args: stopped.append(args), waitpid=lambda *args: (123, 0))
    worker["signal"] = SimpleNamespace(SIGTERM=15, SIGALRM=14, signal=lambda *args: None, alarm=lambda _: None)
    worker["socket"] = SimpleNamespace(socket=lambda: listener, SOL_SOCKET=1, SO_REUSEADDR=2)
    worker["time"] = SimpleNamespace(monotonic_ns=lambda: clock["now"] * 1_000_000_000)
    worker["emit"] = lambda **value: events.append(value)
    worker["main"]()
    results = [event for event in events if event["event"] == "result"]
    assert bool(results) is (release == "go")
    assert deadlines == ([(31, 25)] if release == "go" else [])
    if results:
        assert results[0]["bytes"] == 4
    assert listener.closed and stopped == [(123, 15)]
    assert events[-1] == {"event": "cleanup", "ok": True}
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("occupied,alias_failure,delete_failure,atomic_failure,create_interrupt", [
    (False, False, False, False, False), (False, True, False, False, False),
    (True, False, False, False, False), (False, True, True, False, False),
    (False, False, False, True, False), (False, False, False, False, True),
])
@pytest.mark.parametrize("version", [4, 6])
def test_worker_partial_gre_setup_cleans_exact_owned_interface_and_rules(
    tmp_path, monkeypatch, occupied, alias_failure, delete_failure, atomic_failure, create_interrupt, version,
):
    worker = worker_namespace()
    config = {"tag": "a" * 32, "interface": "acp1234567890", "container": "probe-test",
              "transport": "gre", "role": "exit", "peer_ip": "203.0.113.20", "peer_source": "203.0.113.20",
              "inner": "198.51.100.1", "peer_inner": "198.51.100.2",
              "network": "198.51.100.0/30", "lease": 100, "cleanup_rules": [], "gre_key": 123456}
    local = "203.0.113.10"
    kind = "gre"
    if version == 6:
        local, kind = "2001:db8::10", "ip6gre"
        config.update(address_family=6, peer_ip="2001:db8::20", peer_source="2001:db8::20")
    calls, events, state = [], [], {"link": occupied, "rules": [], "alias": ""}
    def command(args, required=True):
        calls.append(args)
        data, code = b"", 0
        if args[:4] == ["ip", "link", "show", "dev"]: code = 0 if occupied else 1
        elif args[:4] == ["ip", "-j", "-" + str(version), "route"]:
            data = json.dumps([{"prefsrc": local}] if "get" in args else []).encode()
        elif args[:4] == ["ip", "-j", "-4", "route"]: data = b"[]"
        elif args[:4] == ["ip", "-j", "-4", "address"]: data = b"[]"
        elif args[:4] == ["ip", "-j", "-d", "link"]:
            if "dev" in args:
                data = json.dumps([{"ifindex": 42, "ifalias": state["alias"], "linkinfo": {
                    "info_kind": kind, "info_data": {"local": local, "remote": config["peer_ip"],
                                                       "ikey": 123456, "okey": 123456}}}]).encode()
            else: data = b"[]"
        elif args[:3] == ["ip", "link", "add"]:
            assert "alias" not in args
            assert args[args.index("type") + 1] == kind
            if version == 6:
                assert args[-4:] == ["hoplimit", "64", "encaplimit", "none"]
            state["link"] = True
            if create_interrupt: raise worker["WorkerStopped"]()
        elif args[:3] == ["ip", "link", "set"] and "alias" in args:
            if alias_failure: raise worker["Unavailable"]("resource operation failed")
            state["alias"] = config["tag"]
        elif args[:3] == ["ip", "address", "add"]: raise worker["Unavailable"]("resource operation failed")
        elif args[:4] == ["ip", "-j", "link", "show"]:
            data = json.dumps([{"ifindex": 42}]).encode()
        elif args[:3] == ["ip", "link", "del"]:
            if delete_failure: code = 1
            else: state["link"] = False
        elif args[0] in ("iptables", "ip6tables"):
            assert args[0] == ("ip6tables" if version == 6 else "iptables")
            operation, spec = args[3], args[4:]
            if operation == "-I": state["rules"].append(spec)
            elif operation == "-C": code = 0 if spec in state["rules"] else 1
            elif operation == "-D": state["rules"].remove(spec)
        return subprocess.CompletedProcess(args, code, data, b"")
    worker["command"] = command
    worker["shutil"] = SimpleNamespace(which=lambda _: "/test/tool")
    worker["Path"] = lambda value: tmp_path
    worker["emit"] = lambda **value: events.append(value)
    worker["sys"] = SimpleNamespace(stdin=io.StringIO(json.dumps(config) + "\n"))
    worker["os"] = SimpleNamespace(umask=lambda _: None, fork=lambda: 123,
                                    kill=lambda *args: None, waitpid=lambda *args: (123, 0))
    worker["signal"] = SimpleNamespace(SIGTERM=15, SIGALRM=14, signal=lambda *args: None,
                                        alarm=lambda _: None)
    if atomic_failure:
        replace = type(tmp_path).replace
        writes = []
        def atomic_replace(path, target):
            writes.append(True)
            if len(writes) == 2:
                old = json.loads(target.read_text())
                assert old["key"] == 123456 and "ifindex" not in old
                raise worker["WorkerStopped"]()
            return replace(path, target)
        monkeypatch.setattr(type(tmp_path), "replace", atomic_replace)
    worker["main"]()
    assert state["link"] is (occupied or delete_failure) and not state["rules"]
    assert events[-1] == {"event": "cleanup", "ok": not delete_failure}
    if delete_failure:
        owner = tmp_path / ("acontrol-probe-" + config["tag"]) / "link-owner.json"
        assert owner.is_file() and json.loads(owner.read_text())["key"] == 123456
    else: assert not list(tmp_path.iterdir())
    assert [call for call in calls if call[:3] == ["ip", "link", "del"]] == (
        [] if occupied else [["ip", "link", "del", config["interface"]]])


def test_gre_key_ownership_parser_handles_iproute2_representations():
    worker = worker_namespace()
    assert worker["gre_key"](123456) == worker["gre_key"]("123456") == worker["gre_key"]("0.1.226.64")
    assert worker["gre_key"]("invalid") == -1


def test_gre_watchdog_needs_no_docker_and_removes_empty_private_lease(tmp_path):
    worker = worker_namespace()
    config = {"tag": "a" * 32, "interface": "acp1234567890", "container": "probe-test",
              "transport": "gre", "lease": 100, "cleanup_rules": []}
    calls = []
    class ChildExit(BaseException): pass
    def command(args, required=True):
        calls.append(args)
        assert args[0] != "docker"
        return subprocess.CompletedProcess(args, 1, b"", b'Device "acp1234567890" does not exist.\n')
    def child_exit(code): raise ChildExit(code)
    worker["command"] = command
    worker["Path"] = lambda _: tmp_path
    worker["sys"] = SimpleNamespace(stdin=io.StringIO(json.dumps(config) + "\n"))
    worker["os"] = SimpleNamespace(umask=lambda _: None, fork=lambda: 0, setsid=lambda: None,
        devnull="null", O_RDWR=2, open=lambda *args: 99, dup2=lambda *args: None, _exit=child_exit)
    worker["signal"] = SimpleNamespace(SIGTERM=15, SIG_DFL=0, signal=lambda *args: None)
    worker["time"] = SimpleNamespace(sleep=lambda _: None)
    with pytest.raises(ChildExit): worker["main"]()
    assert calls and not list(tmp_path.iterdir())


@pytest.mark.parametrize(("error", "absent"), [
    (b"error: no such object: probe-test\n", True),
    (b"Error response from daemon: No such container: probe-test\n", True),
    (b"permission denied while trying to connect to the docker API\n", False),
    (b"Error response from daemon: No such container: other-probe-test\n", False),
])
def test_awg_watchdog_distinguishes_absent_container_from_unknown_state(tmp_path, error, absent):
    worker = worker_namespace()
    config = {"tag": "a" * 32, "interface": "acp1234567890", "container": "probe-test",
              "transport": "awg", "lease": 100, "cleanup_rules": []}

    class ChildExit(BaseException): pass

    def command(args, required=True):
        if args == ["docker", "container", "inspect", "probe-test"]:
            return subprocess.CompletedProcess(args, 1, b"[]", error)
        assert args == ["ip", "-j", "-d", "link", "show", "dev", config["interface"]]
        return subprocess.CompletedProcess(args, 1, b"", b'Device "acp1234567890" does not exist.\n')

    def child_exit(code): raise ChildExit(code)

    worker["command"] = command
    worker["Path"] = lambda value: tmp_path
    worker["sys"] = SimpleNamespace(stdin=io.StringIO(json.dumps(config) + "\n"))
    worker["os"] = SimpleNamespace(umask=lambda _: None, fork=lambda: 0, setsid=lambda: None,
        devnull="null", O_RDWR=2, open=lambda *args: 99, dup2=lambda *args: None, _exit=child_exit)
    worker["signal"] = SimpleNamespace(SIGTERM=15, SIG_DFL=0, signal=lambda *args: None)
    worker["time"] = SimpleNamespace(sleep=lambda _: None)
    with pytest.raises(ChildExit):
        worker["main"]()
    assert bool(list(tmp_path.iterdir())) is not absent


@pytest.mark.parametrize("launch_code", [124, 125])
def test_awg_keeps_watchdog_only_when_container_launch_may_be_pending(tmp_path, launch_code):
    worker = worker_namespace()
    config = {"tag": "a" * 32, "interface": "acp1234567890", "container": "probe-test",
              "transport": "awg", "role": "exit", "inner": "198.51.100.1", "peer_inner": "198.51.100.2",
              "network": "198.51.100.0/30", "lease": 100, "awg_config": "", "images": ["test-image"],
              "xray_version": "unused"}
    events, stopped = [], []

    def command(args, required=True):
        if args[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, b'[{"Id":"test-image-id"}]', b"")
        if args[:3] == ["docker", "container", "inspect"]:
            return subprocess.CompletedProcess(args, 1, b"[]", b"error: no such object: probe-test\n")
        if args[:2] == ["docker", "run"]:
            return subprocess.CompletedProcess(args, launch_code, b"", b"")
        if args[:3] == ["ip", "-j", "-4"]:
            return subprocess.CompletedProcess(args, 0, b"[]", b"")
        assert args[0] == "ip" and args[-1] == config["interface"]
        return subprocess.CompletedProcess(args, 1, b"", b'Device "acp1234567890" does not exist.\n')

    worker["command"] = command
    worker["Path"] = lambda value: tmp_path
    worker["shutil"] = SimpleNamespace(which=lambda _: "/test/tool")
    worker["sys"] = SimpleNamespace(stdin=io.StringIO(json.dumps(config) + "\n"))
    worker["os"] = SimpleNamespace(umask=lambda _: None, fork=lambda: 123,
        kill=lambda *args: stopped.append(args), waitpid=lambda *args: (123, 0))
    worker["signal"] = SimpleNamespace(SIGTERM=15, SIGALRM=14, signal=lambda *args: None, alarm=lambda _: None)
    worker["emit"] = lambda **value: events.append(value)
    worker["main"]()
    confirmed = launch_code == 125
    assert events[-1] == {"event": "cleanup", "ok": confirmed}
    assert stopped == ([(123, 15)] if confirmed else [])
    assert bool(list(tmp_path.iterdir())) is not confirmed


class Process:
    def __init__(self, events):
        self.events = asyncio.Queue()
        for event in events:
            self.events.put_nowait(json.dumps(event) + "\n")
        self.started = asyncio.Event()
        self.stdout = SimpleNamespace(readline=self.readline)
        self.writes = []
        self.stdin = SimpleNamespace(write=self.write, write_eof=lambda: None)

    async def readline(self):
        line = await self.events.get()
        if json.loads(line).get("event") == "result":
            await self.started.wait()
        return line

    def write(self, value):
        self.writes.append(value)
        if value == "go\n":
            self.started.set()


async def test_setup_unavailable_is_not_a_fake_transport_measurement(monkeypatch):
    process = Process([{"event": "unavailable", "error": "local_image_missing"},
                       {"event": "cleanup", "ok": True}])
    async def start(*args): return process
    async def port(*args): return 43123
    async def prepare(*args): pytest.fail("ordinary checks must not prepare an image")
    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_port", port)
    monkeypatch.setattr(cascade_probe, "_prepare", prepare)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "awg")
    assert result["status"] == "unavailable" and result["ok"] is None
    assert result["secs"] is None and result["mbps"] is None
    assert result["bytes"] == 0 and "образа" in result["error"]
    assert result["reason"] == "local_image_missing"


@pytest.mark.parametrize("failed_side", ["entry", "exit"])
async def test_vless_missing_local_image_reports_actual_role_and_readiness(
    client, auth_headers, session_factory, monkeypatch, failed_side,
):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    workers = {
        role: Process([{"event": "unavailable", "error": "local_image_missing"} if role == failed_side
                       else {"event": "ready", "receiver_port": 43123}, {"event": "cleanup", "ok": True}])
        for role in ("entry", "exit")
    }
    started = []

    async def start(_conn, config):
        started.append(config["role"])
        return workers[config["role"]]

    async def port(*args): return 43123

    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_port", port)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
                                 json={"entry_id": entry, "exit_id": exit_, "transport": "vless"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["reason"] == "local_image_missing" and result["failed_side"] == failed_side
    assert result["status"] == "unavailable" and result["ok"] is None
    assert result["bytes"] == 0 and result["sent_bytes"] is None and result["receiver_secs"] is None
    assert result["receiver_reported"] is False
    assert result["diagnostics"][failed_side] == {"stage": "checking_image", "outcome": "local_image_missing"}
    expected = {"stage": "setup", "outcome": "not_started"} if failed_side == "exit" else {
        "stage": "ready", "outcome": "ok"}
    assert result["diagnostics"]["entry" if failed_side == "exit" else "exit"] == expected
    assert started == (["exit"] if failed_side == "exit" else ["exit", "entry"])
    assert all(not worker.started.is_set() for worker in workers.values())


def test_docker_daemon_error_is_not_reported_as_missing_image():
    worker = worker_namespace()
    def command(args):
        return subprocess.CompletedProcess(args, 1, b"", b"Cannot connect to the Docker daemon")
    with pytest.raises(worker["Unavailable"], match="resource operation failed"):
        worker["local_image"](["example"], "0", command, None)


@pytest.mark.parametrize("transport,purpose", [("awg", "connectivity"), ("awg", "speed"), ("vless", "connectivity")])
async def test_opt_in_prepares_both_nodes_before_starting_measurement(monkeypatch, transport, purpose):
    size = cascade_probe.AWG_CONNECTIVITY_BYTES if (transport, purpose) == ("awg", "connectivity") else cascade_probe.PAYLOAD_BYTES
    nodes = [object(), object()]
    processes = iter([
        Process([{"event": "ready", "receiver_port": 43123},
                 {"event": "result", "bytes": size, "receiver_secs": 0.15, "stage": "receive", "outcome": "ok"},
                 {"event": "cleanup", "ok": True}]),
        Process([{"event": "ready"}, {"event": "result", "bytes": size, "sent": size,
                                      "secs": 0.2, "digest_matches": True, "stage": "acknowledgement", "outcome": "ok"},
                 {"event": "cleanup", "ok": True}]),
    ])
    prepared = set()
    mirror = "registry.example.test/images/xray"
    mirror_ref = f"{mirror}@{cascade.XRAY_DIGEST}"
    monkeypatch.setattr(cascade, "get_settings", lambda: SimpleNamespace(xray_registry_mirror=mirror))

    async def prepare(node, config):
        prepared.add(node)
        if transport == "awg":
            assert cascade_probe.AWG_PROBE_IMAGE in config["images"]
            script = config["build_script"]
            assert cascade_probe.deploy.AWG3_GO_TAG in script and cascade_probe.deploy.AWG3_TOOLS_TAG in script
            assert "systemctl" not in script and "docker tag" not in script
        else:
            assert config["images"] == [cascade.XRAY_IMAGE, mirror_ref, "amnezia-xray"]
            assert config["build_script"] == ""
            pull = config["pull_script"].splitlines()[-1]
            assert pull.endswith(f"{cascade.XRAY_IMAGE} {mirror_ref}")
        return 0
    async def start(node, config):
        assert prepared == set(nodes)
        assert config["total"] == size
        if transport == "vless":
            assert config["images"][1] == mirror_ref
        return next(processes)
    async def port(*args): return 43123
    monkeypatch.setattr(cascade_probe, "_prepare", prepare)
    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_port", port)
    result = await cascade_probe.run(*nodes, "203.0.113.10", "203.0.113.20", transport,
                                     prepare_missing_image=True, purpose=purpose)
    assert result["status"] == "ok" and result["bytes"] == size
    assert result["requested_bytes"] == size and result["purpose"] == purpose
    if purpose == "speed":
        assert result["mbps"] == pytest.approx(size * 8 / 0.15 / 1e6)


@pytest.mark.parametrize("code,status,reason", [
    (2, "unavailable", "local_image_missing"),
    (4, "failed", None),
    (5, "unavailable", None),
    (8, "unavailable", "local_image_missing"),
    (13, "unavailable", "local_image_missing"),
])
async def test_failed_preparation_stops_before_measurement(monkeypatch, code, status, reason):
    async def prepare(node, config): return code if node == "exit" else 0
    async def start(*args): pytest.fail("measurement must not start after failed image preparation")
    async def port(*args): return 43123
    monkeypatch.setattr(cascade_probe, "_prepare", prepare)
    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_port", port)
    result = await cascade_probe.run("exit", "entry", "203.0.113.10", "203.0.113.20", "awg",
                                     prepare_missing_image=True)
    assert result["status"] == status and result["reason"] == reason
    assert result["error"] == cascade_probe.PREPARE_ERRORS[code][0]
    assert result["bytes"] == 0


@pytest.mark.parametrize("exit_code,entry_code,failed_side", [(2, 4, "entry"), (4, 2, "exit")])
async def test_cleanup_failure_has_priority_and_keeps_its_actual_side(
    monkeypatch, exit_code, entry_code, failed_side,
):
    async def prepare(node, config, on_stage=None):
        return exit_code if node == "exit" else entry_code

    async def port(*args): return 43123
    async def start(*args): pytest.fail("failed preparation must not start a measurement")
    events = []
    monkeypatch.setattr(cascade_probe, "_prepare", prepare)
    monkeypatch.setattr(cascade_probe, "_port", port)
    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run("exit", "entry", "203.0.113.10", "203.0.113.20", "awg",
        prepare_missing_image=True, on_progress=lambda *value: events.append(value))
    assert result["status"] == "failed" and result["failed_side"] == failed_side
    assert result["error"] == cascade_probe.PREPARE_ERRORS[4][0]
    assert ("entry", "failed", "error") in events and ("exit", "failed", "error") in events


async def test_cancelling_preparation_closes_stdin_and_waits_for_worker():
    waiting, eof, cleaned = asyncio.Event(), asyncio.Event(), asyncio.Event()
    async def wait_closed():
        waiting.set()
        await eof.wait()
        await asyncio.sleep(0)
        cleaned.set()
    async def create_process(*args):
        return SimpleNamespace(wait_closed=wait_closed, stdin=SimpleNamespace(write_eof=eof.set))
    connection = SimpleNamespace(create_process=create_process)
    task = asyncio.create_task(cascade_probe._prepare(connection, {}))
    await waiting.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cleaned.is_set()


async def test_cleanup_failure_retains_full_measurement_and_identifies_side(monkeypatch):
    size = cascade_probe.PAYLOAD_BYTES
    exit_ = Process([{"event": "ready", "receiver_port": 43123},
                     {"event": "result", "bytes": size, "stage": "receive", "outcome": "ok"},
                     {"event": "cleanup", "ok": False}])
    entry = Process([{"event": "ready"}, {"event": "result", "bytes": size,
                       "sent": size, "secs": 0.2, "digest_matches": True, "stage": "acknowledgement", "outcome": "ok"},
                     {"event": "cleanup", "ok": True}])
    writes = []
    for role, process in (("exit", exit_), ("entry", entry)):
        def write(value, role=role, process=process):
            writes.append((role, value))
            process.write(value)
        process.stdin.write = write
    processes = iter([exit_, entry])
    async def start(*args): return next(processes)
    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "gre")
    assert result["status"] == "failed" and result["ok"] is False
    assert result["error"] == cascade_probe.CLEANUP_ERROR
    assert result["transfer_ok"] is True and result["bytes"] == size
    assert result["cleanup_failed"] == ["exit"]
    assert exit_.writes[0] == "go\n"
    assert entry.writes[0] == "go\n"
    assert writes[:2] == [("exit", "go\n"), ("entry", "go\n")]


async def test_gre_probe_uses_routed_entry_address_for_exit_peer_and_firewall(monkeypatch):
    async def start(connection, config):
        assert config["role"] == "exit"
        assert config["peer_ip"] == config["peer_source"] == "203.0.113.30"
        assert config["cleanup_rules"][0][4] == "203.0.113.30"
        return Process([{"event": "unavailable"}, {"event": "cleanup", "ok": True}])

    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "gre",
                                     entry_source_ip="203.0.113.30")
    assert result["status"] == "unavailable"


async def test_cancellation_waits_for_cleanup_of_both_partially_started_workers(monkeypatch):
    exit_ = Process([{"event": "ready", "receiver_port": 43123}])
    entry = Process([])
    started = asyncio.Event()
    processes = iter([exit_, entry])
    async def start(*args):
        process = next(processes)
        if process is entry: started.set()
        return process
    closed = []
    async def close(process):
        await asyncio.sleep(0)
        closed.append(process)
        return True
    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_close", close)
    task = asyncio.create_task(cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "gre"))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError): await task
    assert set(closed) == {exit_, entry}


async def add_servers(session_factory, entry_host="203.0.113.10"):
    async with session_factory() as session:
        rows = [Server(name="entry", host=entry_host, last_check_ok=True),
                Server(name="exit", host="203.0.113.20", country="ZZ", last_check_ok=True)]
        session.add_all(rows)
        await session.commit()
        return [row.id for row in rows]


def mock_pair(monkeypatch, same_host=False, entry_source="203.0.113.10"):
    mock_unavailable_network_inventory(monkeypatch)
    @asynccontextmanager
    async def locked(*args): yield object(), object()
    async def source(*args): return entry_source
    async def ipv4(host): return "203.0.113.20" if same_host else host
    async def addrs(host): return {"203.0.113.20" if same_host else host}
    async def route(*args): return "192.168.1.10"
    async def geo(*args): raise OSError("unavailable")
    async def available(*args): return None
    monkeypatch.setattr(api, "_locked_pair", locked)
    monkeypatch.setattr(api.cascade, "entry_source_ip", source)
    monkeypatch.setattr(api, "_entry_creation_available", available)
    monkeypatch.setattr(api, "_ipv4", ipv4)
    monkeypatch.setattr(api.server_ops, "_host_addrs", addrs)
    monkeypatch.setattr(api.cascade, "_route_src", route)
    monkeypatch.setattr(api.geo, "ip_info", geo)


def measured(transport):
    size = cascade_probe.AWG_CONNECTIVITY_BYTES if transport == "awg" else cascade_probe.PAYLOAD_BYTES
    return {"transport": transport, "measurement": transport, "run_id": "f" * 32,
            "requested_bytes": size, "status": "ok", "ok": True,
            "bytes": size, "secs": 0.25, "mbps": None if transport == "awg" else 671.08864,
            "error": "", "entry_port": 43123, "exit_port": 43124}


async def test_transport_api_requires_jwt_and_rejects_unknown_transport(client, auth_headers):
    body = {"entry_id": 1, "exit_id": 2, "transport": "awg"}
    assert (await client.post("/api/cascades/probe-transport", json=body)).status_code == 401
    assert (await client.post("/api/cascades/probe-transport", json=body,
                              headers={"X-API-Key": "synthetic-test-key"})).status_code == 401
    body["transport"] = "tcp"
    assert (await client.post("/api/cascades/probe-transport", json=body,
                              headers=auth_headers)).status_code == 422
    body.update(transport="gre", prepare_missing_image=True)
    assert (await client.post("/api/cascades/probe-transport", json=body,
                              headers=auth_headers)).status_code == 422
    for transport, purpose in (("gre", "speed"), ("vless", "speed"), ("awg", "other")):
        body.update(transport=transport, purpose=purpose, prepare_missing_image=False)
        assert (await client.post("/api/cascades/probe-transport", json=body,
                                  headers=auth_headers)).status_code == 422


@pytest.mark.parametrize("missing", [False, True])
async def test_probe_support_event_uses_observed_failure(client, auth_headers, session_factory, monkeypatch, missing):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    transport = "vless" if missing else "awg"
    result = measured(transport) | {"status": "failed", "ok": False, "bytes": 12345, "error": "synthetic detail"}
    if missing:
        result.update(status="unavailable", ok=None, bytes=0, failed_side="exit", reason="local_image_missing")

    async def run(*args, **kwargs):
        return result

    monkeypatch.setattr(cascade_probe, "run", run)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
                                 json={"entry_id": entry, "exit_id": exit_, "transport": transport})
    assert response.status_code == 200, response.text
    events = (await client.get("/api/debug-logs", headers=auth_headers)).json()["events"]
    code = "dependency_missing" if missing else "partial_transfer"
    event, = [e for e in events if e["operation"] == "probe" and e["code"] == code]
    assert event["server_id"] == (exit_ if missing else entry)
    assert event["stage"] == ("prepare" if missing else "verify")
    assert event["purpose"] == "connectivity"
    assert "synthetic detail" not in str(events)


@pytest.mark.parametrize("prepare", [{}, {"prepare_missing_image": True}])
async def test_transport_api_preserves_measurement_on_geo_error_and_binds_endpoint_ports(
    client, auth_headers, session_factory, monkeypatch, prepare,
):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch, entry_source="192.168.1.10")
    # Documentation networks model public/private endpoints without real IPs.
    monkeypatch.setattr(api.cascade, "_is_public", lambda value: value.startswith("203.0.113."))
    captured = []
    async def run(*args, **kwargs):
        captured.append((args, kwargs))
        return measured("awg")
    monkeypatch.setattr(cascade_probe, "run", run)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
        json={"entry_id": entry, "exit_id": exit_, "transport": "awg", "entry_port": 43123,
              "exit_port": 43124, **prepare})
    assert response.status_code == 200
    result = response.json()
    assert result["ok"] is True and result["exit_country"] == "ZZ"
    assert result["entry_ip"] == "203.0.113.10"
    assert captured[0][0][2:7] == ("203.0.113.10", "203.0.113.20", "awg", 43123, 43124)
    assert captured[0][1]["prepare_missing_image"] == bool(prepare)
    assert api._last_probe[(entry, exit_)]["awg"]["measurement"] == "awg"
    assert "tcp" not in api._last_probe[(entry, exit_)]


@pytest.mark.parametrize("manual_source", [False, True])
async def test_awg_probe_and_install_use_nat_source_instead_of_private_ssh_host(
    client, auth_headers, session_factory, monkeypatch, manual_source,
):
    entry_host, entry_source, exit_host = "192.168.1.10", "1.1.1.1", "203.0.113.20"
    entry, exit_ = await add_servers(session_factory, entry_host)
    mock_pair(monkeypatch, entry_source="203.0.113.40" if manual_source else entry_source)
    monkeypatch.setattr(api.cascade, "_is_public", lambda value: value == entry_source or value.startswith("203.0.113."))
    monkeypatch.setattr(api, "_last_probe", {})

    async def run(exit_conn, entry_conn, entry_ip, exit_ip, transport, entry_port, exit_port, **kwargs):
        assert (entry_ip, exit_ip) == (entry_source, exit_host)
        assert (transport, entry_port, exit_port) == ("awg", 43123, 43124)
        return measured(transport)

    async def preflight(*args):
        pass

    async def port(conn, requested, reserved=None):
        return requested

    async def occupied(conn):
        return []

    monkeypatch.setattr(cascade_probe, "run", run)
    monkeypatch.setattr(api, "_awg_preflight", preflight)
    monkeypatch.setattr(api, "_awg_port", port)
    monkeypatch.setattr(api, "_operation_available", preflight)
    monkeypatch.setattr(api.cascade_exit, "occupied_networks", occupied)
    monkeypatch.setattr(api.cascadejob, "spawn", lambda *args: None)

    body = {"entry_id": entry, "exit_id": exit_, "transport": "awg", "entry_port": 43123, "exit_port": 43124}
    if manual_source:
        body["entry_ipv4_source"] = entry_source
    response = await client.post("/api/cascades/probe-transport", json=body, headers=auth_headers)
    assert response.status_code == 200, response.text
    assert response.json()["entry_nat"] is True

    response = await client.post("/api/cascades", json=body, headers=auth_headers)
    assert response.status_code == 202, response.text
    cascade_id = response.json()["id"]
    response = await client.post(f"/api/cascades/{cascade_id}/install", headers=auth_headers)
    assert response.status_code == 202, response.text
    async with session_factory() as session:
        row = await session.get(Cascade, cascade_id)
        params, probe = json.loads(row.params), json.loads(row.probe)
    assert params["entry_ip"] == probe["awg"]["entry_ip"] == entry_source

    files = {}

    def put(path, contents, mode="600"):
        files[path.rsplit("/", 1)[-1]] = contents
        return ""

    monkeypatch.setattr(cascade_awg, "_put", put)
    cascade.build_exit_script("awg", params["entry_ip"], cascade_id, params)
    assert f"Endpoint = {entry_source}:43123\n" in files["link.conf"]
    assert f"PEER={entry_source}\n" in files["node.env.next"]


@pytest.mark.parametrize("path", ["/api/cascades/probe-transport", "/api/cascades"])
async def test_nat_source_unknown_rejects_ipv4_public_exit_before_remote_transport(
    client, auth_headers, session_factory, monkeypatch, path,
):
    entry_host = "192.168.1.10"
    entry, exit_ = await add_servers(session_factory, entry_host)
    mock_pair(monkeypatch, entry_source=entry_host)
    monkeypatch.setattr(api.cascade, "_is_public", lambda value: value.startswith("203.0.113."))

    async def unexpected(*args, **kwargs):
        pytest.fail("Must stop before preparing an AWG transport")

    monkeypatch.setattr(cascade_probe, "run", unexpected)
    monkeypatch.setattr(api, "_awg_preflight", unexpected)
    response = await client.post(path, headers=auth_headers,
        json={"entry_id": entry, "exit_id": exit_, "transport": "awg"})
    assert response.status_code == 409, response.text
    assert "Укажите публичный IPv4 источника входа" in response.json()["detail"]


@pytest.mark.parametrize("options", [
    {"entry_ipv4_source": "192.168.1.10"},
    {"entry_ipv4_source": "224.0.0.1"},
    {"entry_ipv4_source": "1.1.1.1", "address_family": "ipv6"},
])
async def test_manual_ipv4_source_requires_public_unicast_in_ipv4_mode(client, auth_headers, options):
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
        json={"entry_id": 1, "exit_id": 2, "transport": "awg", **options})
    assert response.status_code == 422, response.text


async def test_transport_api_rejects_two_records_resolving_to_same_host(
    client, auth_headers, session_factory, monkeypatch,
):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch, same_host=True)
    async def run(*args, **kwargs): pytest.fail("must not mutate a node")
    monkeypatch.setattr(cascade_probe, "run", run)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
        json={"entry_id": entry, "exit_id": exit_, "transport": "gre"})
    assert response.status_code == 400


async def test_transport_api_rechecks_free_pair_after_lock(
    client, auth_headers, session_factory, monkeypatch,
):
    from fastapi import HTTPException
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    calls = []
    async def ensure(*args):
        calls.append(True)
        if len(calls) == 2: raise HTTPException(409, "busy")
    monkeypatch.setattr(api, "_ensure_free", ensure)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
        json={"entry_id": entry, "exit_id": exit_, "transport": "gre"})
    assert response.status_code == 409 and len(calls) == 2


@pytest.mark.parametrize("transport,first_purpose,next_purpose", [
    ("gre", "connectivity", "connectivity"),
    ("awg", "speed", "speed"),
    ("awg", "speed", "connectivity"),
])
async def test_repeated_transport_requests_do_not_queue_extra_probe(
    client, auth_headers, session_factory, monkeypatch, transport, first_purpose, next_purpose,
):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    started, release = asyncio.Event(), asyncio.Event()
    calls = []
    async def run(*args, **kwargs):
        calls.append(True); started.set()
        await release.wait()
        return measured(transport)
    monkeypatch.setattr(cascade_probe, "run", run)
    async def request(purpose):
        return await client.post("/api/cascades/probe-transport", headers=auth_headers,
            json={"entry_id": entry, "exit_id": exit_, "transport": transport, "purpose": purpose})
    task = asyncio.create_task(request(first_purpose))
    await started.wait()
    try:
        assert (await request(next_purpose)).status_code == 409
    finally: release.set()
    assert (await task).status_code == 200 and len(calls) == 1


async def test_legacy_gre_delegates_to_owned_adapter_without_fixed_interface(monkeypatch):
    calls = []
    async def run(*args, **kwargs):
        calls.append(args)
        return measured("gre")
    monkeypatch.setattr(cascade_probe, "run", run)
    result = await cascade.probe_gre(None, None, "203.0.113.10", "203.0.113.20")
    assert result["ok"] is True and calls[0][-1] == "gre"
    assert not hasattr(cascade, "_tmp_gre")


async def test_transport_api_disconnect_waits_for_cleanup_before_unlock(
    client, auth_headers, session_factory, monkeypatch,
):
    from uuid import uuid4
    from app import cascade_progress, nodelock
    monkeypatch.setattr(cascade_progress, "_runs", {})
    run_id = str(uuid4())
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    started, cleaned = asyncio.Event(), asyncio.Event()
    async def run(*args, **kwargs):
        started.set()
        try: await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            cleaned.set()
    async def disconnected(self): return started.is_set()
    monkeypatch.setattr(cascade_probe, "run", run)
    monkeypatch.setattr(api.Request, "is_disconnected", disconnected)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
        json={"entry_id": entry, "exit_id": exit_, "transport": "gre", "run_id": run_id})
    assert response.status_code == 499 and cleaned.is_set()
    snapshot = (await client.get(f"/api/cascades/probe-transport/{run_id}/progress",
                                 headers=auth_headers)).json()
    assert snapshot["status"] == "cancelled"
    async with nodelock.hold("cascade", entry, wait=0.1), nodelock.hold("cascade", exit_, wait=0.1):
        pass


async def test_transport_progress_polling_is_live_authenticated_and_rejects_replay(
    client, auth_headers, session_factory, monkeypatch,
):
    from uuid import uuid4
    from app import cascade_progress

    monkeypatch.setattr(cascade_progress, "_runs", {})
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    started, release = asyncio.Event(), asyncio.Event()
    run_id = str(uuid4())
    path = f"/api/cascades/probe-transport/{run_id}/progress"
    assert (await client.get(path)).status_code == 401
    assert (await client.get(path, headers={"X-API-Key": "synthetic-test-key"})).status_code == 401
    assert (await client.get(path, headers=auth_headers)).status_code == 404

    async def run(*args, on_progress, **kwargs):
        on_progress("exit", "building_image", "running")
        on_progress("entry", "ready", "running")
        started.set()
        await release.wait()
        on_progress("exit", "failed", "error")
        return measured("awg") | {"ok": None, "status": "unavailable", "failed_side": "exit",
                                  "error": "Не удалось подготовить образ для проверки"}

    monkeypatch.setattr(cascade_probe, "run", run)
    body = {"entry_id": entry, "exit_id": exit_, "transport": "awg",
            "run_id": run_id, "prepare_missing_image": True}
    task = asyncio.create_task(client.post("/api/cascades/probe-transport", headers=auth_headers, json=body))
    await asyncio.wait_for(started.wait(), timeout=3)
    try:
        response = await client.get(path, headers=auth_headers)
        assert response.status_code == 200
        snapshot = response.json()
        assert snapshot["status"] == "running"
        assert snapshot["purpose"] == "connectivity"
        assert snapshot["entry_server_id"] == entry and snapshot["exit_server_id"] == exit_
        assert snapshot["sides"]["exit"]["stage"] == "building_image"
        assert snapshot["sides"]["exit"]["started_at"]
        assert "log" not in json.dumps(snapshot)
        assert (await client.post("/api/cascades/probe-transport", headers=auth_headers,
                                  json=body)).status_code == 409
    finally:
        release.set()
    response = await task
    assert response.status_code == 200
    assert response.json()["run_id"] == run_id
    assert response.json()["failed_side"] == "exit"
    snapshot = (await client.get(path, headers=auth_headers)).json()
    assert snapshot["status"] == "error"
    assert snapshot["sides"]["exit"]["status"] == "error"
    assert snapshot["sides"]["entry"]["status"] == "done"


async def test_prepare_stream_accepts_only_fixed_stage_names():
    stages, drained = [], asyncio.Event()
    lines = iter(["not-json\n", '{"stage":["secret"]}\n', '{"stage":"remote raw output"}\n',
                  '{"stage":"checking_image"}\n', '{"stage":"building_image"}\n',
                  '{"stage":"cleanup"}\n', ""])

    async def readline():
        await asyncio.sleep(0)
        value = next(lines)
        if not value:
            drained.set()
        return value

    async def wait_closed():
        await drained.wait()

    async def create_process(command):
        assert "python3 -u -c" in command
        return SimpleNamespace(stdout=SimpleNamespace(readline=readline),
                               wait_closed=wait_closed, exit_status=0)

    result = await cascade_probe._prepare(SimpleNamespace(create_process=create_process), {}, stages.append)
    assert result == 0 and stages == ["checking_image", "building_image", "cleanup"]


async def test_pair_progress_follows_actual_sorted_ssh_connections(monkeypatch):
    events = []

    @asynccontextmanager
    async def locked(server):
        assert events[-1] == ("exit" if server.id == 10 else "entry", "connecting", "running")
        yield server.id

    monkeypatch.setattr(api, "_locked", locked)
    async with api._locked_pair(Server(id=20), Server(id=10), lambda *event: events.append(event)) as conns:
        assert conns == (20, 10)
    assert events == [("exit", "connecting", "running"), ("exit", "queued", "pending"),
                      ("entry", "connecting", "running"), ("entry", "queued", "pending")]


def test_preparation_progress_cannot_interrupt_cleanup_after_ssh_disconnect():
    import ast

    # Test the exact embedded worker function without importing Linux-only fcntl.
    definition = next(node for node in ast.parse(cascade_probe.PREPARE_WORKER).body
                      if isinstance(node, ast.FunctionDef) and node.name == "progress")

    def broken_output(*args, **kwargs):
        raise BrokenPipeError("closed channel")

    scope = {"json": json, "print": broken_output}
    exec(compile(ast.Module(body=[definition], type_ignores=[]), "prepare_progress", "exec"), scope)
    scope["progress"]("cleanup")


async def test_start_stdin_write_failure_still_drains_cleanup(monkeypatch):
    process = Process([{"event": "cleanup", "ok": True}])
    def closed_writer(value): raise BrokenPipeError()
    process.stdin.write = closed_writer
    class Connection:
        async def run(self, *args, **kwargs): return SimpleNamespace(exit_status=0)
        async def create_process(self, *args): return process
    with pytest.raises(cascade_probe.PrerequisiteError):
        await cascade_probe._start(Connection(), {"transport": "gre"})
    assert process.events.empty()


@pytest.mark.parametrize("change,stored", [(None, True), ("port", False), ("endpoint", False)])
async def test_create_binds_new_awg_measurement_to_effective_endpoints_and_ports(
    client, auth_headers, session_factory, monkeypatch, change, stored,
):
    entry, exit_ = await add_servers(session_factory)
    mock_pair(monkeypatch)
    async def preflight(*args): pass
    async def port(conn, requested, reserved=None): return requested
    async def occupied(conn): return []
    monkeypatch.setattr(api, "_awg_preflight", preflight)
    monkeypatch.setattr(api, "_awg_port", port)
    monkeypatch.setattr(api.cascade_exit, "occupied_networks", occupied)
    monkeypatch.setattr(api.cascade_awg, "new_params", lambda: {})
    monkeypatch.setattr(api.cascadejob, "spawn", lambda *args: None)
    result = measured("awg") | {"entry_ip": "203.0.113.10", "exit_ip": "203.0.113.20"}
    if change == "endpoint": result["exit_ip"] = "203.0.113.21"
    cached = {"awg": result, "tcp": {"ok": True, "bytes": 123, "secs": 1, "mbps": 0}}
    before = json.dumps(cached, sort_keys=True)
    monkeypatch.setitem(api._last_probe, (entry, exit_), cached)
    response = await client.post("/api/cascades", headers=auth_headers, json={
        "entry_id": entry, "exit_id": exit_, "transport": "awg",
        "entry_port": 43125 if change == "port" else 43123, "exit_port": 43124,
    })
    assert response.status_code == 202
    saved = response.json()["probe"]
    assert ("awg" in saved) is stored
    assert saved["tcp"] == cached["tcp"]
    assert json.dumps(cached, sort_keys=True) == before


def test_bound_vless_measurement_uses_its_own_measured_exit_port():
    result = measured("vless") | {"entry_ip": "203.0.113.10", "exit_ip": "203.0.113.20"}
    params = {"entry_ip": "203.0.113.10", "exit_ip": "203.0.113.20", "port": 43124}
    assert api._bound_probe({"vless": result}, "vless", params)["vless"] == result
    assert api._bound_probe({"vless": result}, "vless", params | {"port": 8443}) == {}


@pytest.fixture
async def awg_create_gate(client, auth_headers, session_factory, monkeypatch):
    entry, exit_ = await add_servers(session_factory)
    locked_pair = api._locked_pair
    mock_pair(monkeypatch)
    monkeypatch.setattr(api, "_locked_pair", locked_pair)
    monkeypatch.setattr(api, "_last_probe", {})
    automatic = {entry: 43123, exit_: 43124}
    jobs = []

    @asynccontextmanager
    async def locked(server):
        async with api.nodelock.hold("cascade", server.id):
            yield server.id

    async def port(server_id, requested=None, reserved=None):
        return requested if requested is not None else automatic[server_id]

    async def noop(*args):
        pass

    async def occupied(*args):
        return []

    monkeypatch.setattr(api, "_locked", locked)
    monkeypatch.setattr(api, "_awg_port", port)
    monkeypatch.setattr(api, "_vless_port", lambda server_id, reserved: port(server_id))
    monkeypatch.setattr(api, "_awg_preflight", noop)
    monkeypatch.setattr(api.cascade_exit, "occupied_networks", occupied)
    monkeypatch.setattr(api.cascadejob, "spawn", lambda app, cascade_id: jobs.append(cascade_id))

    base = {"entry_id": entry, "exit_id": exit_, "transport": "awg"}

    async def probe(**fields):
        response = await client.post("/api/cascades/probe-transport", headers=auth_headers, json=base | fields)
        assert response.status_code == 200, response.text
        return response.json()

    async def create(**fields):
        return await client.post("/api/cascades", headers=auth_headers, json=base | fields)

    return SimpleNamespace(probe=probe, create=create, jobs=jobs, automatic=automatic, entry=entry, base=base)


@pytest.mark.parametrize("outcome", ["ok", "partial", "error", "cancelled"])
async def test_awg_speed_keeps_connectivity_receipt_and_cached_measurement(
    outcome, awg_create_gate, client, auth_headers, session_factory, monkeypatch,
):
    gate = awg_create_gate
    run_id = str(uuid4())
    cancelled = asyncio.Event()

    async def run(*args, purpose, **kwargs):
        if purpose == "connectivity":
            return measured("awg")
        if outcome == "error":
            raise OSError("synthetic SSH error")
        if outcome == "cancelled":
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        total = cascade_probe.PAYLOAD_BYTES
        result = measured("awg") | {"requested_bytes": total, "bytes": total, "mbps": 600.0}
        if outcome == "partial":
            result.update(status="failed", ok=False, bytes=120_000, mbps=0.064, speed_estimated=True)
        return result

    monkeypatch.setattr(cascade_probe, "run", run)
    connectivity = await gate.probe()
    assert connectivity["purpose"] == "connectivity"
    assert connectivity["requested_bytes"] == connectivity["bytes"] == 32 * 1024
    assert connectivity["probe_receipt"] and connectivity["mbps"] is None
    key = f"cascade_awg_probe:{gate.base['entry_id']}:{gate.base['exit_id']}"
    async with session_factory() as session:
        previous = (await session.get(AppSetting, key)).value

    if outcome == "cancelled":
        async def disconnected(self): return True
        monkeypatch.setattr(api.Request, "is_disconnected", disconnected)
    response = await client.post("/api/cascades/probe-transport", headers=auth_headers,
                                 json=gate.base | {"purpose": "speed", "run_id": run_id,
                                                   "probe_receipt": connectivity["probe_receipt"]})
    if outcome in {"ok", "partial"}:
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["purpose"] == "speed"
        assert result["probe_receipt"] is result["probe_receipt_expires_at"] is None
        assert result["speed_estimated"] is (outcome == "partial")
    else:
        assert response.status_code == (499 if outcome == "cancelled" else 502), response.text
        assert cancelled.is_set() == (outcome == "cancelled")
    progress = (await client.get(f"/api/cascades/probe-transport/{run_id}/progress", headers=auth_headers)).json()
    assert progress["purpose"] == "speed"
    assert progress["status"] == {"ok": "done", "partial": "done", "error": "error", "cancelled": "cancelled"}[outcome]
    if outcome == "partial":
        events = (await client.get("/api/debug-logs", headers=auth_headers)).json()["events"]
        event, = [e for e in events if e["operation"] == "probe" and e["code"] == "partial_transfer"]
        assert event["purpose"] == "speed" and event["level"] == "info"
    async with session_factory() as session:
        assert (await session.get(AppSetting, key)).value == previous
    cached = api._last_probe[(gate.base["entry_id"], gate.base["exit_id"])]["awg"]
    assert cached["purpose"] == "connectivity" and cached["run_id"] == connectivity["run_id"]

    created = await gate.create(probe_receipt=connectivity["probe_receipt"])
    assert created.status_code == 202, created.text
    saved = created.json()["probe"]["awg"]
    assert saved["purpose"] == "connectivity" and saved["run_id"] == connectivity["run_id"]


async def test_successful_awg_speed_does_not_clear_connectivity_failure(awg_create_gate, monkeypatch):
    gate = awg_create_gate

    async def run(*args, purpose, **kwargs):
        result = measured("awg")
        if purpose == "connectivity":
            return result | {"status": "failed", "ok": False, "bytes": 0}
        return result | {"requested_bytes": cascade_probe.PAYLOAD_BYTES, "bytes": cascade_probe.PAYLOAD_BYTES}

    monkeypatch.setattr(cascade_probe, "run", run)
    assert not (await gate.probe())["ok"]
    speed = await gate.probe(purpose="speed")
    assert speed["ok"] and speed["probe_receipt"] is None
    denied = await gate.create()
    assert denied.status_code == 409 and denied.json()["detail"]["code"] == "cascade_awg_probe_failed"


@pytest.mark.parametrize("next_transport", ["vless", "gre"])
async def test_recent_awg_failure_blocks_legacy_and_receipt_after_cache_loss(
    awg_create_gate, session_factory, monkeypatch, next_transport,
):
    gate = awg_create_gate
    verdict = measured("awg")

    async def run(*args, **kwargs):
        return verdict.copy()

    monkeypatch.setattr(cascade_probe, "run", run)
    receipt = (await gate.probe())["probe_receipt"]
    assert receipt
    verdict.update(status="failed", ok=False)
    assert (await gate.probe())["probe_receipt"] is None
    api._last_probe.clear()
    for fields in ({}, {"probe_receipt": receipt}, {"entry_port": 43123, "exit_port": 43124}):
        refused = await gate.create(**fields)
        assert refused.status_code == 409, refused.text
        assert refused.json()["detail"]["code"] == "cascade_awg_probe_failed"
        assert gate.jobs == []
    async with session_factory() as session:
        assert not list(await session.scalars(select(Cascade)))
    # The failed AWG measurement has no effect on different transports.
    assert (await gate.create(transport=next_transport)).status_code == 202


async def test_awg_retry_needs_latest_receipt_but_create_request_remains_idempotent(awg_create_gate, monkeypatch):
    gate = awg_create_gate
    verdict = measured("awg")

    async def run(*args, **kwargs):
        return verdict.copy()

    monkeypatch.setattr(cascade_probe, "run", run)
    previous = (await gate.probe())["probe_receipt"]
    verdict.update(status="unavailable", ok=None)
    verdict.pop("entry_port")
    verdict.pop("exit_port")
    assert (await gate.probe())["probe_receipt"] is None
    refused = await gate.create(probe_receipt=previous)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "cascade_awg_probe_failed"

    verdict.update(measured("awg"))
    recent = await gate.probe()
    assert recent["probe_receipt_expires_at"]
    assert recent["probe_receipt"] != previous
    refused = await gate.create(probe_receipt=previous)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "cascade_awg_probe_stale"

    request_id = str(uuid4())
    first = await gate.create(request_id=request_id, probe_receipt=recent["probe_receipt"])
    assert first.status_code == 202, first.text
    saved = first.json()
    assert gate.jobs == [saved["id"]]
    assert saved["probe"]["awg"]["run_id"] == recent["run_id"]
    assert "probe_receipt" not in saved["probe"]["awg"]
    for proof in (None, previous, str(uuid4())):
        retried = await gate.create(request_id=request_id, probe_receipt=proof)
        assert retried.status_code == 202 and retried.json()["id"] == saved["id"]
    assert gate.jobs == [saved["id"]]


@pytest.mark.parametrize("change", ["request", "actual", "expiry", "invented", "superseding_alias"])
async def test_awg_receipt_rejects_changed_or_stale_measurement(awg_create_gate, monkeypatch, change):
    gate = awg_create_gate

    async def run(*args, **kwargs):
        return measured("awg")

    monkeypatch.setattr(cascade_probe, "run", run)
    if change == "expiry":
        monkeypatch.setattr(cascade_awg_probe_state, "RECEIPT_TTL", timedelta(0))
    receipt = (await gate.probe())["probe_receipt"]
    create_fields = {}
    if change == "request":
        create_fields.update(entry_port=43123, exit_port=43124)
    elif change == "actual":
        gate.automatic[gate.entry] = 43125
    elif change == "invented":
        receipt = str(uuid4())
    elif change == "superseding_alias":
        await gate.probe(entry_port=43123, exit_port=43124)

    refused = await gate.create(probe_receipt=receipt, **create_fields)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "cascade_awg_probe_stale"
    assert gate.jobs == []


@pytest.mark.parametrize("failure", ["ssh", "inventory"])
async def test_awg_probe_error_supersedes_receipt_after_recovery(
    awg_create_gate, client, auth_headers, session_factory, monkeypatch, failure,
):
    gate = awg_create_gate

    async def run(*args, **kwargs):
        return measured("awg")

    @asynccontextmanager
    async def disconnected(*args, **kwargs):
        raise OSError("test: disconnected")
        yield

    async def inventory(ok):
        async with session_factory() as session:
            entry = await session.get(Server, gate.entry)
            entry.last_check_ok = ok
            await session.commit()

    monkeypatch.setattr(cascade_probe, "run", run)
    first = await gate.probe()
    if failure == "inventory":
        await inventory(False)
    with monkeypatch.context() as patch:
        if failure == "ssh":
            patch.setattr(api, "_locked_pair", disconnected)
        failed = await client.post("/api/cascades/probe-transport", json=gate.base, headers=auth_headers)
        assert failed.status_code == (502 if failure == "ssh" else 409), failed.text
    if failure == "inventory":
        await inventory(True)
    refused = await gate.create(probe_receipt=first["probe_receipt"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "cascade_awg_probe_failed"
    aliased = await gate.create(entry_port=43123, exit_port=43124)
    assert aliased.status_code == 409 and aliased.json()["detail"]["code"] == "cascade_awg_probe_failed"
    assert gate.jobs == []


@pytest.mark.parametrize("expired", [False, True])
async def test_evicted_awg_failure_only_blocks_matching_settings_until_expiry(awg_create_gate, monkeypatch, expired):
    gate = awg_create_gate
    passed = False

    async def run(_exit, _entry, _entry_ip, _exit_ip, _transport, entry_port, exit_port, **kwargs):
        return measured("awg") | {
            "status": "ok" if passed else "failed", "ok": passed,
            "entry_port": entry_port or 43123, "exit_port": exit_port or 43124,
        }

    monkeypatch.setattr(cascade_probe, "run", run)
    monkeypatch.setattr(cascade_awg_probe_state, "MAX_RESULTS", 2)
    if expired:
        monkeypatch.setattr(cascade_awg_probe_state, "FAILURE_TOMBSTONE_TTL", timedelta(0))
    await gate.probe()
    passed = True
    for port in (43125, 43126):
        await gate.probe(entry_port=port)
    refused = await gate.create()
    if expired:
        assert refused.status_code == 202
        return
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "cascade_awg_probe_failed"
    current = await gate.probe()
    assert (await gate.create(probe_receipt=current["probe_receipt"])).status_code == 202


@pytest.mark.parametrize("independent", ["family", "port"])
async def test_evicted_awg_failure_does_not_block_other_profiles(awg_create_gate, monkeypatch, independent):
    gate = awg_create_gate
    passed = False

    async def addresses(_ec, _xc, _entry, _exit, body):
        if body.address_family == "ipv6":
            return "2001:db8::10", "2001:db8::20"
        return "203.0.113.10", "203.0.113.20"

    async def run(_exit, _entry, _entry_ip, _exit_ip, _transport, entry_port, exit_port, **kwargs):
        return measured("awg") | {
            "status": "ok" if passed else "failed", "ok": passed,
            "entry_port": entry_port or 43123, "exit_port": exit_port or 43124,
        }

    monkeypatch.setattr(api, "_pair_addresses", addresses)
    monkeypatch.setattr(cascade_probe, "run", run)
    monkeypatch.setattr(cascade_awg_probe_state, "MAX_RESULTS", 2)
    family = "ipv6" if independent == "family" else "ipv4"
    await gate.probe(address_family=family)
    passed = True
    for port in (43125, 43126):
        await gate.probe(address_family=family, entry_port=port)
    independent_profile = {"entry_port": 43127} if independent == "port" else {"address_family": "ipv4"}
    response = await gate.create(**independent_profile)
    assert response.status_code == 202, response.text


async def test_declined_awg_probe_for_occupied_pair_keeps_legacy_create(
    awg_create_gate, client, auth_headers, session_factory, monkeypatch,
):
    gate = awg_create_gate
    async with session_factory() as session:
        previous = Cascade(entry_server_id=gate.entry, exit_server_id=gate.base["exit_id"],
                           transport="vless", status="ready")
        session.add(previous)
        await session.commit()
        previous_id = previous.id

    async def no_probe(*args, **kwargs):
        pytest.fail("A probe on an occupied entry must never start")

    monkeypatch.setattr(cascade_probe, "run", no_probe)
    declined = await client.post("/api/cascades/probe-transport", json=gate.base, headers=auth_headers)
    assert declined.status_code == 409
    async with session_factory() as session:
        await session.delete(await session.get(Cascade, previous_id))
        await session.commit()
    response = await gate.create()
    assert response.status_code == 202, response.text


async def test_slow_awg_success_response_cannot_restore_receipt_after_new_failure(awg_create_gate, monkeypatch):
    gate = awg_create_gate
    geo_started, release_geo = asyncio.Event(), asyncio.Event()
    measurement_started, release_failure = asyncio.Event(), asyncio.Event()
    count = 0

    async def run(*args, **kwargs):
        nonlocal count
        count += 1
        if count == 1:
            return measured("awg")
        measurement_started.set()
        await release_failure.wait()
        return measured("awg") | {"status": "failed", "ok": False}

    async def geo(*args):
        if count == 1:
            geo_started.set()
            await release_geo.wait()
        return "", ""

    monkeypatch.setattr(cascade_probe, "run", run)
    monkeypatch.setattr(api.geo, "ip_info", geo)
    first = asyncio.create_task(gate.probe())
    await asyncio.wait_for(geo_started.wait(), timeout=3)
    second = asyncio.create_task(gate.probe(entry_port=43123, exit_port=43124))
    await asyncio.wait_for(measurement_started.wait(), timeout=3)
    create = asyncio.create_task(gate.create())
    release_failure.set()
    assert not (await second)["ok"]
    release_geo.set()
    receipt = (await first)["probe_receipt"]
    assert receipt
    denied = await create
    assert denied.status_code == 409 and denied.json()["detail"]["code"] == "cascade_awg_probe_failed"
    denied = await gate.create(probe_receipt=receipt)
    assert denied.status_code == 409 and denied.json()["detail"]["code"] == "cascade_awg_probe_failed"
    assert gate.jobs == []


async def test_occupied_requested_port_is_unavailable_without_starting_resources(monkeypatch):
    async def owner(*args, **kwargs): return "existing-service"
    async def start(*args): pytest.fail("occupied port must not create temporary resources")
    monkeypatch.setattr(cascade_probe.deploy, "port_owner", owner)
    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "awg", 43123, 43124)
    assert result["status"] == "unavailable" and result["ok"] is None
    assert result["error"] == "Для проверки нет свободного порта"
    assert result["secs"] is None and result["mbps"] is None


async def test_occupied_exit_port_keeps_successfully_checked_entry_pending(monkeypatch):
    from app import cascade_progress

    monkeypatch.setattr(cascade_progress, "_runs", {})
    cascade_progress.start("port-test", 1, 10, 20, "awg")

    async def owner(conn, *args):
        return "existing-service" if conn == "exit" else None

    async def start(*args): pytest.fail("occupied port must not create temporary resources")
    monkeypatch.setattr(cascade_probe.deploy, "port_owner", owner)
    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run("exit", "entry", "203.0.113.10", "203.0.113.20", "awg",
        43123, 43124, on_progress=lambda *value: cascade_progress.event("port-test", *value))
    cascade_progress.finish("port-test", "error")
    snapshot = cascade_progress.snapshot("port-test", 1)
    assert result["status"] == "unavailable" and result["failed_side"] == "exit"
    assert snapshot["sides"]["exit"]["status"] == "error"
    assert snapshot["sides"]["entry"]["status"] == "pending"
    assert snapshot["sides"]["entry"]["stage"] == "queued"


@pytest.mark.parametrize("failure", [TimeoutError, OSError, RuntimeError])
async def test_transfer_exception_does_not_report_successful_sides_after_cleanup(monkeypatch, failure):
    from app import cascade_progress

    monkeypatch.setattr(cascade_progress, "_runs", {})
    cascade_progress.start("transfer-test", 1, 10, 20, "gre")
    processes = [Process([]), Process([])]
    pending = iter(processes)
    closed = []

    async def start(*args): return next(pending)

    async def event(process):
        if process.started.is_set():
            raise failure("synthetic transfer failure")
        return {"event": "ready", "receiver_port": 43123}

    async def close(process):
        closed.append(process)
        return True

    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_event", event)
    monkeypatch.setattr(cascade_probe, "_close", close)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "gre",
        on_progress=lambda *value: cascade_progress.event("transfer-test", *value))
    cascade_progress.finish("transfer-test", "error")
    snapshot = cascade_progress.snapshot("transfer-test", 1)
    assert result["ok"] is None and result["status"] == "unavailable"
    assert result.get("failed_side") is None
    assert closed == processes
    assert all(process.started.is_set() for process in processes)
    assert all(side["status"] == "error" and side["stage"] == "failed"
               for side in snapshot["sides"].values())


@pytest.mark.parametrize("cleanup_ok", [True, False])
async def test_awg_speed_timeout_can_finish_with_exit_rate_after_confirmed_cleanup(monkeypatch, cleanup_ok):
    processes = iter([
        Process([{"event": "ready", "receiver_port": 43123},
                 {"event": "result", "bytes": 120_000, "receiver_secs": 15.0,
                  "stage": "receive", "outcome": "transfer_window_elapsed"},
                 {"event": "cleanup", "ok": cleanup_ok}]),
        Process([{"event": "ready"},
                 {"event": "result", "sent": 1_000_000, "secs": 19.0, "stage": "send", "outcome": "unknown"},
                 {"event": "cleanup", "ok": True}]),
    ])

    async def start(*args): return next(processes)
    async def port(*args): return 43123

    stages = []
    monkeypatch.setattr(cascade_probe, "_start", start)
    monkeypatch.setattr(cascade_probe, "_port", port)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "awg", purpose="speed",
                                     on_progress=lambda *event: stages.append(event))
    assert result["ok"] is False and result["bytes"] == 120_000
    assert result["speed_estimated"] is cleanup_ok
    assert result["mbps"] == (0.064 if cleanup_ok else None)
    exit_result = ("exit", "completed", "done") if cleanup_ok else ("exit", "failed", "error")
    assert stages[-2:] == [exit_result, ("entry", "completed", "done")]


@pytest.mark.parametrize("missing_side,missing_outcome,acknowledged", [
    ("entry", "timeout", None), ("exit", "eof", 4096), ("exit", "eof", None),
])
async def test_transfer_keeps_other_worker_observations_after_result_is_lost(
    monkeypatch, missing_side, missing_outcome, acknowledged,
):
    workers = {
        "entry": Process([{"event": "ready"}, {"event": "result", "stage": "acknowledgement",
                          "outcome": "ok" if acknowledged is not None else "eof", "sent": 8192,
                          "bytes": acknowledged, "secs": 19, "receiver_secs": 15 if acknowledged else None},
                          {"event": "cleanup", "ok": True}]),
        "exit": Process([{"event": "ready", "receiver_port": 43123}, {"event": "result", "stage": "receive",
                         "outcome": "timeout", "bytes": 4096, "receiver_secs": 15}, {"event": "cleanup", "ok": True}]),
    }
    worker = workers[missing_side]

    async def read_with_failure():
        line = await worker.readline()
        if json.loads(line).get("event") == "result":
            if missing_outcome == "timeout":
                raise TimeoutError("private detail")
            return ""
        return line

    worker.stdout.readline = read_with_failure

    async def start(_, config):
        return workers[config["role"]]

    monkeypatch.setattr(cascade_probe, "_start", start)
    result = await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "gre")
    observed = missing_side == "entry" or acknowledged is not None
    assert result["diagnostics"][missing_side] == {"stage": "worker_result", "outcome": missing_outcome}
    assert result["ok"] is False and result["status"] == "failed"
    assert result["receiver_reported"] is observed
    assert result["bytes"] == (4096 if observed else 0)
    assert result["receiver_secs"] == (15 if observed else None)
    assert result["sent_bytes"] == (8192 if missing_side == "exit" else None)
    assert "cleanup_failed" not in result and "private detail" not in str(result)


async def test_unknown_worker_diagnostic_cannot_pass_or_expose_untrusted_printed_fields():
    size = cascade_probe.PAYLOAD_BYTES
    process = Process([{"event": "result", "stage": "private stage", "outcome": "ok", "bytes": size,
                       "sent": size, "digest_matches": True, "printed": "private log"}])
    process.started.set()
    record, diagnostic = await cascade_probe._transfer_result(process, "entry")
    assert diagnostic == {"stage": "worker_result", "outcome": "unknown"}
    assert "private" not in str((record, diagnostic))
    assert cascade_probe.verdict(record, {"bytes": size, "outcome": "ok"})["ok"] is False


@pytest.mark.parametrize("reserved_exit", [False, True])
async def test_awg_auto_ports_match_installer_candidates(monkeypatch, reserved_exit):
    choices = []
    async def owner(conn, port, protocol):
        choices.append((port, protocol)); return None
    process = Process([{"event": "unavailable"}, {"event": "cleanup", "ok": True}])
    async def start(*args): return process
    monkeypatch.setattr(cascade_probe.deploy, "port_owner", owner)
    monkeypatch.setattr(cascade_probe, "_start", start)
    ports = cascade_probe.cascade_awg.PORTS
    reserved = {ports[0]} if reserved_exit else set()
    await cascade_probe.run(None, None, "203.0.113.10", "203.0.113.20", "awg",
                            reserved_exit_ports=reserved)
    assert choices == [(ports[0], "udp"), (ports[int(reserved_exit)], "udp")]


async def test_close_terminates_blocked_receiver_but_waits_for_confirmed_cleanup(monkeypatch):
    process = Process([])
    terminated = []
    process.terminate = lambda: terminated.append(True)
    events = iter([TimeoutError(), {"event": "failed"}, {"event": "cleaning"},
                   {"event": "cleanup", "ok": True}])
    async def event(process):
        item = next(events)
        if isinstance(item, Exception): raise item
        return item
    monkeypatch.setattr(cascade_probe, "_event", event)
    assert await cascade_probe._close(process) is True
    assert terminated == [True]


def test_socket_timeout_of_old_python_on_a_node_counts_as_timeout() -> None:
    import re
    import types

    source = re.search(r"^def socket_outcome\(exc\):\n(?:    .*\n)+", cascade_probe.WORKER, re.M).group(0)

    class OldTimeout(OSError):  # socket.timeout before Python 3.10
        pass

    namespace = {"socket": types.SimpleNamespace(timeout=OldTimeout), "PeerEOF": type("PeerEOF", (OSError,), {})}
    exec(source, namespace)
    assert namespace["socket_outcome"](OldTimeout()) == "timeout"
    assert namespace["socket_outcome"](TimeoutError()) == "timeout"
    assert namespace["socket_outcome"](ConnectionResetError()) == "unknown"
