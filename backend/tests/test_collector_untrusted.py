"""One node with broken data must not stop monitoring of the others."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import alerts, awg, collector, config, expiry, openvpn, torrent
from app.models import AwgSettingsChange, ClientLimit, ClientTrafficSample, Server, TrafficSample
from app.nodestat import NodeResources


def _raw(sid, rx, client_id="peer"):
    return {
        "server_id": sid, "rx_total": rx, "tx_total": 1, "clients_total": 1, "clients_online": 0,
        "xray_counters": {client_id: (rx, 1)}, "xray_stats_missing": False,
        "resources": NodeResources(1, 0.1, rx, 1, 1, 1, 1),
        "clients": [{"protocol": "awg", "client_id": client_id, "rx": rx, "tx": 1, "name": "a\x00b"}],
        "parts": frozenset({"awg"}), "known": [("awg", client_id)], "check": None, "egress": None,
        "host_egress": "", "torrent": [{"protocol": "awg", "client_id": client_id, "name": "", "hits": 1}],
    }


async def test_huge_counter_of_one_node_does_not_stop_the_others(client, session_factory, monkeypatch):
    for name in ("_last_parts", "_last_clients", "_pending", "_last_xray_counters", "_pending_xray_active"):
        monkeypatch.setattr(collector, name, {})
    async with session_factory() as session:
        servers = [Server(name=n, host=f"192.0.2.{i}", country="FI") for i, n in enumerate(("bad", "good"), 1)]
        session.add_all(servers)
        await session.commit()
        bad, good = (s.id for s in servers)
    seen = []

    async def reconcile(session, settings, online, names):
        seen.append(online)

    async def sample(server, *args, **kwargs):
        return collector._sanitize(_raw(server.id, 10**23, "x" * 65) if server.id == bad else _raw(server.id, 5))

    monkeypatch.setattr(collector.alerts, "reconcile", reconcile)
    monkeypatch.setattr(collector, "_sample_server", sample)
    await collector.collect_once(session_factory, config.get_settings())
    assert seen == [{bad: True, good: True}]
    async with session_factory() as session:
        assert {r.server_id for r in await session.scalars(select(TrafficSample))} == {bad, good}
        assert [r.server_id for r in await session.scalars(select(ClientTrafficSample))] == [good]


def test_sanitize_drops_only_impossible_values():
    out = collector._sanitize(_raw(1, 10**23))
    assert out["clients"] == [{"protocol": "awg", "client_id": "peer", "rx": 0, "tx": 1, "name": "ab"}]
    assert out["rx_total"] == 2**63 - 1 and out["resources"] is None
    normal = _raw(1, 5)
    assert collector._sanitize(_raw(1, 5))["resources"] == normal["resources"]


@pytest.mark.parametrize("table", ['{"clientId": "x"}', '[{"clientId": "k", "userData": null}]', '[1, null]', '"x"'])
def test_unexpected_clients_table_does_not_break_the_tab(table):
    assert awg._names_from_table(table) == {}


async def test_unfinished_awg_settings_are_recovered_without_torrent_block(client, session_factory, monkeypatch):
    from app.api import awg_settings
    async with session_factory() as session:
        server = Server(name="n", host="192.0.2.1")
        session.add(server)
        await session.commit()
        session.add(AwgSettingsChange(id="a" * 32, server_id=server.id, protocol="awg3", phase="applied", payload={}))
        await session.commit()
    recovered = []

    async def recover(server, session):
        recovered.append(server.id)

    monkeypatch.setattr(awg_settings, "recover", recover)
    monkeypatch.setattr(torrent, "_cleared", {server.id})
    assert await torrent.sample(None, server, [], session_factory) == []
    assert recovered == [server.id]


# ---- CRL ----

class _Conn:
    def __init__(self, days, live):
        until = datetime.now(timezone.utc) + timedelta(days=days)
        self.reply = f"nextUpdate={until:%b} {until.day:2d} {until:%H:%M:%S %Y} GMT\n" + ("CRL_LIVE\n" if live else "")
        self.commands = []

    async def run(self, command, input=None, check=False):
        self.commands.append(command)
        out = self.reply if "-nextupdate" in command else "CRL_RENEWED\namnezia-openvpn-cloak\n"
        return SimpleNamespace(stdout=out, stderr="", exit_status=0)


@pytest.mark.parametrize("days, live, renewed, restarted", [
    (170, True, False, False), (59, True, True, False), (59, False, False, False),
    (13, False, True, True), (-5, False, True, True),
])
async def test_crl_is_renewed_before_it_expires(days, live, renewed, restarted):
    conn = _Conn(days, live)
    assert await openvpn.renew_crl(conn, "amnezia-openvpn-cloak") is renewed
    assert any("EASYRSA_CRL_DAYS=3650" in c and "gen-crl" in c for c in conn.commands) is renewed
    assert any("DOCKER restart" in c for c in conn.commands) is restarted


# ---- expiry alerts ----

async def _due(session_factory, ids, when):
    async with session_factory() as session:
        server = Server(name="n", host="192.0.2.1", alerts_enabled=True)
        session.add(server)
        await session.commit()
        session.add_all(ClientLimit(server_id=server.id, protocol="xray", client_id=i, name=i, expires_at=when)
                        for i in ids)
        await session.commit()


async def test_hanging_node_is_reported_once_a_day(client, session_factory, monkeypatch):
    await _due(session_factory, ["a", "b"], datetime.now(timezone.utc) - timedelta(hours=1))
    cards, delivered = [], [False, True]

    async def alert(factory, settings, card, **kwargs):
        cards.append(card)
        return delivered[min(len(cards), 2) - 1]

    async def nothing(server, protocol, ids, *args):
        return {cid: expiry.RevokeDeferred("x") for cid in ids}

    monkeypatch.setattr(expiry.alerts, "maybe_alert", alert)
    monkeypatch.setattr(expiry, "revoke_many_on_node", nothing)
    for _ in range(4):
        assert await expiry.expiry_once(session_factory, config.get_settings()) == 0
    # the first one was not delivered, so it is repeated; then silence until tomorrow
    assert len(cards) == 2
    assert cards[0].detail.text == "{client}: отзыв не удался, повторю позже"


async def test_warning_is_kept_until_a_channel_accepts_it(client, session_factory, monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "expiry_warn_days", 3)
    await _due(session_factory, ["a"], datetime.now(timezone.utc) + timedelta(days=1))
    assert await expiry.warn_expiring(session_factory, settings) == 0  # no channel yet
    sent, errors = [], [["Webhook: HTTP 500"], []]

    async def cfg(session, settings):
        return {"webhook": "https://hooks.example/x"}

    async def send(cfg, settings, card):
        sent.append(card)
        return errors[len(sent) - 1]

    monkeypatch.setattr(alerts.settings_store, "get_alert_config", cfg)
    monkeypatch.setattr(alerts, "send_card", send)
    assert await expiry.warn_expiring(session_factory, settings) == 0
    assert await expiry.warn_expiring(session_factory, settings) == 1
    assert await expiry.warn_expiring(session_factory, settings) == 0
    assert len(sent) == 2


def test_half_of_an_emoji_in_a_node_name_is_readable():
    from app import nodejson

    table = '[{"clientId": "k", "userData": {"clientName": "a\\ud83d"}}]'
    assert awg._names_from_table(table) == {"k": "a?"}
    assert nodejson.loads('"\\ud83d\\ude00"') == "\U0001f600"
    raw = _raw(1, 5)
    raw["clients"][0]["name"] = "a\ud83d"
    raw["clients"].append({"protocol": "awg", "client_id": "x\ud83d", "rx": 1, "tx": 1, "name": ""})
    out = collector._sanitize(raw)
    assert [(c["client_id"], c["name"]) for c in out["clients"]] == [("peer", "a?")]


async def test_slow_optional_probe_keeps_the_sample():
    import asyncio

    async def hang():
        await asyncio.sleep(60)

    async def answer():
        return "198.51.100.1"

    async with asyncio.timeout(30) as budget:
        assert await collector._optional(budget, 0.01, hang(), "") == ""
        assert await collector._optional(budget, 5, answer(), "") == "198.51.100.1"
    async with asyncio.timeout(5) as budget:  # nothing left for optional work
        assert await collector._optional(budget, 5, answer(), "none") == "none"


async def test_hostkey_alert_is_repeated_until_delivered(client, session_factory, monkeypatch):
    from app.models import AuditLog

    monkeypatch.setattr(collector, "_hostkey_alerted", set())
    monkeypatch.setattr(collector, "_hostkey_audited", set())
    answers = [False, True]
    calls = []

    async def alert(session, settings, card, **kwargs):
        calls.append(card)
        return answers[len(calls) - 1]

    monkeypatch.setattr(collector.alerts, "security_alert", alert)
    for _ in range(3):
        await collector._handle_hostkey_alerts(session_factory, config.get_settings(), {1}, {1: False}, {1: "n"})
    assert len(calls) == 2
    async with session_factory() as session:
        assert len(list(await session.scalars(select(AuditLog).where(AuditLog.action == "host_key_changed")))) == 1


async def test_request_does_not_hold_a_database_connection_while_it_waits(client, auth_headers, session_factory):
    """Fifteen requests waiting for one node used to take the whole pool."""
    from fastapi.security import HTTPAuthorizationCredentials

    from app import deps
    from app.api import awg as awg_api

    async with session_factory() as session:
        server = Server(name="n", host="192.0.2.1", country="FI")
        session.add(server)
        await session.commit()
        sid = server.id
    token = HTTPAuthorizationCredentials(
        scheme="Bearer", credentials=auth_headers["Authorization"].removeprefix("Bearer "))
    async with session_factory() as session:
        await deps.get_current_user(token, session, SimpleNamespace(state=SimpleNamespace()))
        assert not session.in_transaction()
        await awg_api._get_or_404(sid, session)
        assert not session.in_transaction()
