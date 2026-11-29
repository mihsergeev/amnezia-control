import json
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import client_diagnostic_observation as observation
from app.models import Cascade, PausedClient, Server


PEER = "A" * 43 + "="
CONTAINER_ID = "0" * 64
EXIT = "8.8.4.4"
DIRECT = "9.9.9.9"
IDENTITY = observation.Identity(1, "awg3", PEER, "example-awg3", ())


def wg_sample(**changes):
    sample = observation.Sample(
        "awg3", monotonic_at=100.0, generation=("a", "b", "awg0", 7),
        node_at=1000, handshake=990, counters=(100, 200), egress=EXIT, route=(),
    )
    return replace(sample, **changes)


def test_observes_new_handshake_and_directional_bytes():
    initial = wg_sample()
    final = replace(initial, monotonic_at=106.0, node_at=1006, handshake=1004, counters=(110, 207))
    assert observation.assess(initial, final) == {
        "handshake": "observed", "traffic": "observed", "rx_bytes": 10, "tx_bytes": 7,
    }
    quiet = replace(initial, monotonic_at=106.0, node_at=1006)
    assert observation.assess(initial, quiet) == {
        "handshake": "not_observed", "traffic": "not_observed", "rx_bytes": 0, "tx_bytes": 0,
    }


@pytest.mark.parametrize("changes", [
    {"generation": ("new", "start", "awg0", 2)},
    {"node_at": 1015},
    {"node_at": 999},
    {"monotonic_at": 200},
    {"protocol": "wireguard"},
])
def test_different_generation_or_unreliable_time_is_unknown(changes):
    final = wg_sample(monotonic_at=106.0, node_at=1006, handshake=1005, counters=(110, 210))
    assert observation.assess(wg_sample(), replace(final, **changes)) == {
        "handshake": "unknown", "traffic": "unknown", "rx_bytes": None, "tx_bytes": None,
    }


@pytest.mark.parametrize("handshake", [0, 998, 1000, 1007])
def test_handshake_outside_window_and_counter_reset_are_unknown(handshake):
    final = wg_sample(monotonic_at=106.0, node_at=1006, handshake=handshake, counters=(95, 210))
    assert observation.assess(wg_sample(), final) == {
        "handshake": "unknown", "traffic": "unknown", "rx_bytes": None, "tx_bytes": None,
    }


def test_openvpn_fresh_connection_counters_and_duplicate_or_stale_status():
    initial = observation.Sample("openvpn-native", monotonic_at=100.0, generation=("same",),
                                node_at=1000)
    final = replace(initial, monotonic_at=106.0, node_at=1006, status_at=1005,
                    counters=(700, 500), connection="unique", connected_at=1003)
    assert observation.assess(initial, final) == {
        "handshake": "unsupported", "traffic": "observed", "rx_bytes": 700, "tx_bytes": 500,
    }
    assert observation.assess(initial, replace(final, status_at=999))["traffic"] == "unknown"
    assert observation.assess(initial, replace(final, connected_at=None))["traffic"] == "unknown"
    assert observation.assess(initial, replace(final, counters=None))["traffic"] == "unknown"
    current = replace(final, status_at=1004, counters=(690, 500), connected_at=995)
    assert observation.assess(current, replace(final, monotonic_at=111.0, node_at=1011,
                                              status_at=1010, connected_at=995))["rx_bytes"] == 10


@pytest.mark.parametrize(("browser", "source", "initial_source", "route", "expected"), [
    (EXIT, DIRECT, None, (), "matches"),
    (DIRECT, DIRECT, None, (), "different"),
    ("::ffff:8.8.4.4", DIRECT, None, (), "matches"),
    (EXIT, EXIT, None, (), "unknown"),
    (EXIT, DIRECT, EXIT, (), "unknown"),
    ("10.1.2.3", DIRECT, None, (), "unknown"),
    ("2606:4700:4700::1111", DIRECT, None, (), "unknown"),
    (EXIT, DIRECT, None, None, "unknown"),
    (EXIT, DIRECT, None, (2, 3, datetime.now(timezone.utc), EXIT), "unknown"),
])
def test_egress_address_indication(browser, source, initial_source, route, expected):
    initial = wg_sample(source=initial_source)
    final = replace(initial, monotonic_at=103.0, node_at=1003, source=source, route=route)
    assert observation.assess_egress(IDENTITY, initial, final, browser) == expected
    assert observation.assess_egress(IDENTITY, initial, None, browser) == "unknown"
    assert observation.assess_egress(IDENTITY, replace(initial, egress=None), final, browser) == "unknown"


@pytest.mark.parametrize("changes", [
    {}, {"direct": EXIT}, {"client": DIRECT}, {"checked_at": "2020-01-01T00:00:00+00:00"},
    {"egress": "10.0.0.2"}, {"client": {"ip": EXIT}},
])
async def test_cascade_requires_recent_distinct_confirmed_exit(session_factory, changes):
    checked = datetime.now(timezone.utc) - timedelta(seconds=5)
    data = {"direct": DIRECT, "client": EXIT, "egress": EXIT, "checked_at": checked.isoformat()}
    async with session_factory() as session:
        session.add(Cascade(entry_server_id=1, exit_server_id=2, transport="awg", status="ready",
                            result=json.dumps(data | changes)))
        await session.commit()
        route = await observation._route(session, 1)
        assert (route and route[-1] == EXIT) if not changes else route is None
        assert await observation._route(session, 2) == ()


@pytest.mark.parametrize(("protocol", "name"), [
    ("awg", "demo-awg2"), ("awg3", "demo-awg3"),
    ("awglegacy", "demo-old"), ("wireguard", "acontrol-wireguard"),
])
async def test_capture_selects_profile_and_uses_only_read_only_commands(
    session_factory, monkeypatch, protocol, name,
):
    commands = []
    samples = iter(["awg0\n8\n0\n0 0\n(none)\n1000\n", "awg0\n8\n1001\n3 7\n9.9.9.9:7100\n1002\n"])

    class Connection:
        async def run(self, cmd, *, check):
            commands.append(cmd)
            if "container inspect" in cmd:
                assert cmd.endswith(name)
                out = f"{CONTAINER_ID}|example-start|123|bridge|{protocol}\n"
            elif "https://api.ipify.org" in cmd:
                assert "--noproxy" in cmd
                out = EXIT
            else:
                assert CONTAINER_ID in cmd and f"key={PEER}" in cmd
                assert 'latest-handshakes' in cmd and 'transfer' in cmd
                assert " dump" not in cmd and "clientsTable" not in cmd and "private-key" not in cmd
                out = next(samples)
            return SimpleNamespace(exit_status=0, stdout=out)

    conn = Connection()

    @asynccontextmanager
    async def connection(server, chosen, options):
        assert server.id == 1 and chosen == protocol and options == {}
        yield conn

    async def awg_names(_):
        return {"new": "demo-awg2", "legacy": "demo-old"}

    async def awg3_names(_):
        return ["demo-awg3"]

    monkeypatch.setattr(observation, "_connection", connection)
    monkeypatch.setattr(observation.awg, "detect_awg_containers", awg_names)
    monkeypatch.setattr(observation.deploy, "awg3_containers", awg3_names)
    async with session_factory() as session:
        session.add(Server(id=1, name="test", host="node.invalid"))
        await session.commit()
        identity, initial = await observation.capture_baseline(session, 1, protocol, PEER)
        final = await observation.capture_current(session, identity)

    final = replace(final, monotonic_at=initial.monotonic_at + 2.0)
    assert observation.assess(initial, final) == {
        "handshake": "observed", "traffic": "observed", "rx_bytes": 3, "tx_bytes": 7,
    }
    assert commands.count(next(cmd for cmd in commands if "curl" in cmd)) == 1
    assert "curl" in commands[1]
    assert observation.assess_egress(identity, initial, final, EXIT) == "matches"


async def test_wrong_profile_and_paused_peer_rejected_without_ssh(session_factory):
    async with session_factory() as session:
        session.add(Server(id=1, name="test", host="node.invalid"))
        session.add(PausedClient(server_id=1, protocol="awg3", client_id=PEER))
        await session.commit()
        with pytest.raises(observation.TargetNotFound):
            await observation.capture_baseline(session, 1, "awg3", PEER)
        with pytest.raises(observation.TargetNotFound):
            await observation.capture_baseline(session, 2, "awg3", PEER)
        with pytest.raises(observation.TargetNotFound):
            await observation.capture_baseline(session, 1, "unknown", PEER)
        with pytest.raises(observation.TargetNotFound):
            await observation.capture_baseline(session, 1, "awg3", "invalid")
