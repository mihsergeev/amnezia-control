import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import config, expiry
from app.db import Base, create_engine_and_factory
from app.models import AwgConfig, ClientLimit, Server


@pytest.fixture
async def factory(tmp_path, monkeypatch):
    db_path = (tmp_path / "exp.db").as_posix()
    monkeypatch.setenv("VPNPANEL_DATA_DIR", (tmp_path / "data").as_posix())
    config.get_settings.cache_clear()
    engine, session_factory = create_engine_and_factory(
        f"sqlite+aiosqlite:///{db_path}"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield session_factory
    await engine.dispose()
    config.get_settings.cache_clear()


async def _seed(session_factory, expires_at, *, alerts_enabled=True):
    async with session_factory() as session:
        server = Server(
            name="n1", host="10.0.0.1", ssh_port=22, ssh_user="acontrol",
            alerts_enabled=alerts_enabled,
        )
        session.add(server)
        await session.commit()
        await session.refresh(server)
        session.add(
            AwgConfig(
                server_id=server.id, public_key="PUB=", name="c1", config="cfg"
            )
        )
        session.add(
            ClientLimit(
                server_id=server.id, protocol="awg", client_id="PUB=",
                name="c1", expires_at=expires_at,
            )
        )
        await session.commit()
        return server.id


async def test_expired_client_is_revoked(factory, monkeypatch):
    settings = config.get_settings()
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    server_id = await _seed(factory, past)

    calls = []

    async def fake_revoke(server, protocol, client_ids, key_path, timeout):
        calls.extend((server.id, protocol, cid) for cid in client_ids)
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", fake_revoke)

    n = await expiry.expiry_once(factory, settings)

    assert n == 1
    assert calls == [(server_id, "awg", "PUB=")]
    async with factory() as session:
        assert (await session.get(ClientLimit, 1)) is None
        cfg = await session.scalars(AwgConfig.__table__.select())
        assert list(cfg) == []


async def test_future_client_is_kept(factory, monkeypatch):
    settings = config.get_settings()
    future = datetime.now(timezone.utc) + timedelta(days=7)
    await _seed(factory, future)

    monkeypatch.setattr(
        expiry, "revoke_many_on_node",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("не должно вызываться")),
    )

    n = await expiry.expiry_once(factory, settings)

    assert n == 0
    async with factory() as session:
        assert (await session.get(ClientLimit, 1)) is not None


async def test_expiry_preserves_same_key_note_of_other_awg_protocol(factory):
    from app.models import AwgNote

    async with factory() as session:
        session.add_all([
            AwgNote(server_id=1, protocol="awg", public_key="SAME-KEY", note="expired"),
            AwgNote(server_id=1, protocol="awg3", public_key="SAME-KEY", note="keep"),
        ])
        await session.commit()
        await expiry.cleanup_client_db(session, 1, "awg", "SAME-KEY")
        await session.commit()
        left = list(await session.scalars(select(AwgNote)))
    assert [(row.protocol, row.note) for row in left] == [("awg3", "keep")]


async def test_unreachable_node_keeps_limit(factory, monkeypatch):
    settings = config.get_settings()
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    await _seed(factory, past)

    async def boom(*a, **k):
        raise OSError("нода недоступна")

    monkeypatch.setattr(expiry, "revoke_many_on_node", boom)

    n = await expiry.expiry_once(factory, settings)

    assert n == 0
    async with factory() as session:
        # лимит остаётся — повторим на следующем цикле
        assert (await session.get(ClientLimit, 1)) is not None


async def test_protocol_gone_drops_limit(factory, monkeypatch):
    """Протокол удалили с ноды: срок снимаем, а не откладываем каждый день."""
    settings = config.get_settings()
    await _seed(factory, datetime.now(timezone.utc) - timedelta(hours=1))

    async def gone(*a, **k):
        raise expiry.ProtocolGone("контейнер AmneziaWG 2.0 не запущен")

    monkeypatch.setattr(expiry, "revoke_many_on_node", gone)
    assert await expiry.expiry_once(factory, settings) == 1
    async with factory() as session:
        assert (await session.get(ClientLimit, 1)) is None


class _PsConn:
    def __init__(self, names: str):
        self.names = names

    async def run(self, cmd, check=False):  # noqa: A002
        return type("R", (), {"exit_status": 0, "stdout": self.names})()


async def test_not_ready_vs_gone():
    # остановленный контейнер поднимется и вернет клиента: отзыв только откладываем
    err = await expiry._not_ready(_PsConn("amnezia-awg2\n"), "awg", "x")
    assert isinstance(err, expiry.NodeNotReady)
    err = await expiry._not_ready(_PsConn("amnezia-awg3\namnezia-xray\n"), "awg", "x")
    assert isinstance(err, expiry.ProtocolGone)
    err = await expiry._not_ready(_PsConn("amnezia-awg2\n"), "awg3", "x")
    assert isinstance(err, expiry.ProtocolGone)


async def test_awg_revoke_on_legacy_only_node(monkeypatch):
    """Нода только со старым AmneziaWG: клиент "awg" живет в legacy-контейнере."""
    from app import awg

    async def detect(conn):
        return {"new": None, "legacy": "amnezia-awg"}

    async def state(conn, host, container=None):
        return type("S", (), {"container": container, "interface": "wg0"})()

    revoked = []

    async def revoke(conn, container, iface, key):
        revoked.append((container, iface, key))

    monkeypatch.setattr(awg, "detect_awg_containers", detect)
    monkeypatch.setattr(awg, "read_state", state)
    monkeypatch.setattr(awg, "revoke_client", revoke)
    srv = Server(id=1, name="vpn-a", host="203.0.113.10", ssh_port=22, ssh_user="acontrol")
    revoke_one = await expiry._revoker(object(), srv, "awg")
    await revoke_one("PUB=")
    assert revoked == [("amnezia-awg", "wg0", "PUB=")]


async def test_expired_grouped_per_node_and_dead_node_skipped(factory, monkeypatch):
    settings = config.get_settings()
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    async with factory() as session:
        a = Server(name="vpn-a", host="203.0.113.1", ssh_port=22, ssh_user="acontrol")
        b = Server(name="vpn-b", host="203.0.113.2", ssh_port=22, ssh_user="acontrol")
        session.add_all([a, b])
        await session.commit()
        rows = [
            (a.id, "awg", "A1="), (a.id, "awg", "A2="), (a.id, "xray", "AX"),
            (b.id, "awg", "B1="),
        ]
        session.add_all(
            ClientLimit(server_id=sid, protocol=p, client_id=c, expires_at=past)
            for sid, p, c in rows
        )
        await session.commit()
        a_id, b_id = a.id, b.id

    calls = []

    async def fake_many(server, protocol, client_ids, key_path, timeout):
        calls.append((server.id, protocol, list(client_ids)))
        if server.id == a_id:
            raise OSError("connect timeout")
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", fake_many)
    assert await expiry.expiry_once(factory, settings) == 1
    # одна пачка на (сервер, протокол); после ошибки подключения к vpn-a его
    # xray в этот проход уже не пробуем
    assert calls == [(a_id, "awg", ["A1=", "A2="]), (b_id, "awg", ["B1="])]
    async with factory() as session:
        left = set(await session.scalars(select(ClientLimit.client_id)))
    assert left == {"A1=", "A2=", "AX"}


async def test_expiry_rechecks_due_limits_after_waiting_on_other_node(factory, monkeypatch):
    from app import limits

    first_id = await _seed(factory, datetime.now(timezone.utc) - timedelta(hours=1))
    second_id = await _seed(factory, datetime.now(timezone.utc) - timedelta(hours=1))
    future = datetime.now(timezone.utc) + timedelta(days=10)
    revoked = []

    async def revoke_many(server, protocol, client_ids, key_path, timeout):
        revoked.extend((server.id, cid) for cid in client_ids)
        if server.id == first_id:
            # Пользователь продлил второй сервер, пока первый ждал SSH.
            async with factory() as session:
                await limits.set_limit(session, second_id, "awg", "PUB=", "c1", future)
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", revoke_many)
    assert await expiry.expiry_once(factory, config.get_settings()) == 1
    assert revoked == [(first_id, "PUB=")]
    async with factory() as session:
        assert await session.scalar(select(AwgConfig).where(AwgConfig.server_id == second_id))
        row = await session.scalar(select(ClientLimit).where(ClientLimit.server_id == second_id))
        assert row is not None and row.expires_at.date() == future.date()


async def test_limit_update_waits_until_expiry_cleanup_is_committed(factory, monkeypatch):
    import asyncio
    from app import limits

    sid = await _seed(factory, datetime.now(timezone.utc) - timedelta(hours=1))
    inside_ssh, finish_ssh = asyncio.Event(), asyncio.Event()

    async def revoke_many(*args):
        inside_ssh.set()
        await finish_ssh.wait()
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", revoke_many)
    expiration = asyncio.create_task(expiry.expiry_once(factory, config.get_settings()))
    await asyncio.wait_for(inside_ssh.wait(), 3)
    future = datetime.now(timezone.utc) + timedelta(days=10)

    async def extend():
        async with factory() as session:
            await limits.set_limit(session, sid, "awg", "PUB=", "c1", future)

    extension = asyncio.create_task(extend())
    await asyncio.sleep(0.02)
    was_waiting = not extension.done()
    finish_ssh.set()
    assert await asyncio.wait_for(expiration, 3) == 1
    await asyncio.wait_for(extension, 3)
    assert was_waiting
    async with factory() as session:
        row = await session.scalar(select(ClientLimit).where(ClientLimit.server_id == sid))
        assert row is not None and row.expires_at.date() == future.date()


async def test_warn_expiring_on_sqlite(factory, monkeypatch):
    """SQLite отдает наивный expires_at: вычитание не должно падать."""
    settings = config.get_settings()
    monkeypatch.setattr(settings, "expiry_warn_days", 3)
    await _seed(factory, datetime.now(timezone.utc) + timedelta(days=1))
    cards = []

    async def fake_alert(session_factory, settings, card, **_kwargs):
        cards.append(card)
        return True

    monkeypatch.setattr(expiry.alerts, "maybe_alert", fake_alert)
    assert await expiry.warn_expiring(factory, settings) == 1
    assert len(cards) == 1


async def test_warn_expiring_disabled_server_is_silent(factory, monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "expiry_warn_days", 3)
    await _seed(
        factory, datetime.now(timezone.utc) + timedelta(days=1), alerts_enabled=False
    )
    cards = []

    async def fake_alert(session_factory, settings, card, **_kwargs):
        cards.append(card)
        return True

    monkeypatch.setattr(expiry.alerts, "maybe_alert", fake_alert)
    assert await expiry.warn_expiring(factory, settings) == 0
    assert cards == []


class _NodeConn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _fake_node(monkeypatch, one=None, batch=None):
    """SSH и контейнер протокола подменены: проверяем только логику прохода."""
    from app import sshops

    monkeypatch.setattr(sshops, "connect", lambda *a, **k: _NodeConn())

    async def revoker(conn, server, protocol):
        return expiry._Revoker(one, batch)

    monkeypatch.setattr(expiry, "_revoker", revoker)


async def _seed_many(session_factory, protocol, ids, *, past=True):
    when = datetime.now(timezone.utc) + (timedelta(hours=-1) if past else timedelta(days=1))
    async with session_factory() as session:
        server = Server(name="vpn-a", host="203.0.113.1", ssh_port=22, ssh_user="acontrol",
                        alerts_enabled=True)
        session.add(server)
        await session.commit()
        session.add_all(
            ClientLimit(server_id=server.id, protocol=protocol, client_id=cid, name=cid,
                        expires_at=when)
            for cid in ids
        )
        await session.commit()
        return server.id


async def _left(session_factory) -> list[str]:
    async with session_factory() as session:
        return sorted(await session.scalars(select(ClientLimit.client_id)))


def _capture_alerts(monkeypatch):
    cards = []

    async def fake_alert(session_factory, settings, card, **_kwargs):
        cards.append(card)
        return True

    monkeypatch.setattr(expiry.alerts, "maybe_alert", fake_alert)
    return cards


async def test_timeout_mid_batch_keeps_revoked_and_is_not_unreachable(factory, monkeypatch):
    """Таймаут посреди пачки: отозванные на ноде фиксируются в БД, нода не
    считается недоступной, алерта нет, следующий проход дорабатывает хвост."""
    import asyncio

    from app import nodelock

    monkeypatch.setattr(nodelock, "OP_TIMEOUT", 0.3)
    await _seed_many(factory, "openvpn", ["c1", "c2", "c3", "c4"])
    cards = _capture_alerts(monkeypatch)
    hang = {"c3"}
    order = []

    async def one(cid):
        order.append(cid)
        if cid in hang:
            await asyncio.sleep(10)

    _fake_node(monkeypatch, one=one)
    settings = config.get_settings()
    assert await expiry.expiry_once(factory, settings) == 2
    assert await _left(factory) == ["c3", "c4"]
    assert cards == []

    hang.clear()
    order.clear()
    assert await expiry.expiry_once(factory, settings) == 2
    assert order == ["c3", "c4"]  # следующий проход начинает с неотозванных
    assert await _left(factory) == []


async def test_large_batch_is_finished_over_several_passes(factory, monkeypatch):
    """Большая пачка не обрывается целиком: проход останавливается по мягкому
    пределу, каждый следующий продолжает с хвоста."""
    import asyncio

    from app import nodelock

    monkeypatch.setattr(nodelock, "OP_TIMEOUT", 0.2)
    ids = [f"c{i:02d}" for i in range(12)]
    await _seed_many(factory, "openvpn", ids)
    cards = _capture_alerts(monkeypatch)

    async def one(cid):
        await asyncio.sleep(0.03)

    _fake_node(monkeypatch, one=one)
    settings = config.get_settings()
    passes = []
    while await _left(factory) and len(passes) < 20:
        passes.append(await expiry.expiry_once(factory, settings))
    assert await _left(factory) == []
    assert len(passes) > 1 and sum(passes) == len(ids)
    assert cards == []


async def test_batch_chunks_and_partial_failure(factory, monkeypatch):
    """Пакетный путь: порции по _CHUNK, неподтвержденная порция остается на
    следующий проход, подтвержденные отзываются."""
    monkeypatch.setattr(expiry, "_CHUNK", 2)
    await _seed_many(factory, "awg", ["k1", "k2", "k3", "k4", "k5"])
    cards = _capture_alerts(monkeypatch)
    chunks = []

    async def batch(ids):
        chunks.append(list(ids))
        if "k3" in ids:
            raise RuntimeError("не подтвердилось")
        return {}

    async def one(cid):
        raise AssertionError("пакетный путь доступен")

    _fake_node(monkeypatch, one=one, batch=batch)
    assert await expiry.expiry_once(factory, config.get_settings()) == 3
    assert chunks == [["k1", "k2"], ["k3", "k4"], ["k5"]]
    assert await _left(factory) == ["k3", "k4"]
    assert len(cards) == 1 and "k3, k4" in str(cards[0].detail.kw["client"])


async def test_batch_unavailable_falls_back_to_one_by_one(monkeypatch):
    calls = []

    async def batch(ids):
        calls.append(("batch", list(ids)))
        return None

    async def one(cid):
        calls.append(("one", cid))

    _fake_node(monkeypatch, one=one, batch=batch)
    srv = Server(id=1, name="vpn-a", host="203.0.113.10", ssh_port=22, ssh_user="acontrol")
    assert await expiry.revoke_many_on_node(srv, "awg", ["a", "b"], None, 5) == {}
    assert calls == [("batch", ["a", "b"]), ("one", "a"), ("one", "b")]


async def test_awg_uses_bulk_revoke(monkeypatch):
    from app import awg, wg_bulk

    async def detect(conn):
        return {"new": "amnezia-awg2", "legacy": None}

    async def state(conn, host, container=None):
        return type("S", (), {"container": container, "interface": "awg0"})()

    async def read(conn, st):
        return "node"

    revoked = []

    async def revoke(conn, node, ids):
        revoked.append((node, list(ids)))

    async def single(*a):
        raise AssertionError("по одному не нужно")

    monkeypatch.setattr(awg, "detect_awg_containers", detect)
    monkeypatch.setattr(awg, "read_state", state)
    monkeypatch.setattr(awg, "revoke_client", single)
    monkeypatch.setattr(wg_bulk, "read", read)
    monkeypatch.setattr(wg_bulk, "revoke", revoke)
    from app import sshops

    monkeypatch.setattr(sshops, "connect", lambda *a, **k: _NodeConn())
    srv = Server(id=1, name="vpn-a", host="203.0.113.10", ssh_port=22, ssh_user="acontrol")
    assert await expiry.revoke_many_on_node(srv, "awg", ["A=", "B=", "C="], None, 5) == {}
    assert revoked == [("node", ["A=", "B=", "C="])]


def _xray_node(monkeypatch, server_json):
    from app import sshops, xray

    restarts, writes = [], []

    async def detect(conn):
        return "amnezia-xray"

    async def read_server(conn, container):
        return json.loads(json.dumps(server_json))

    async def write_server(conn, container, server):
        writes.append(server)

    async def read_table(conn, container):
        return [{"clientId": c["id"]} for c in server_json["inbounds"][0]["settings"]["clients"]]

    async def write_table(conn, container, table):
        writes.append(table)

    async def restart(conn, container):
        restarts.append(container)

    monkeypatch.setattr(sshops, "connect", lambda *a, **k: _NodeConn())
    monkeypatch.setattr(xray, "detect_container", detect)
    monkeypatch.setattr(xray, "_read_server", read_server)
    monkeypatch.setattr(xray, "_write_server", write_server)
    monkeypatch.setattr(xray, "_read_table", read_table)
    monkeypatch.setattr(xray, "_write_table", write_table)
    monkeypatch.setattr(xray, "_restart", restart)
    return restarts, writes


async def test_xray_without_api_restarts_once_per_batch(monkeypatch):
    """Без API управления Xray перезапускается один раз на порцию, а не на
    каждого отзываемого клиента."""
    from app import xray_bulk

    server_json = {"inbounds": [{"protocol": "vless", "settings": {"clients": [
        {"id": "u1"}, {"id": "u2"}, {"id": "u3"}, {"id": "keep"},
    ]}}]}
    restarts, writes = _xray_node(monkeypatch, server_json)

    async def no_api(conn, container):
        raise xray_bulk.ManagementUnavailable("нет API")

    monkeypatch.setattr(xray_bulk, "read", no_api)
    srv = Server(id=1, name="vpn-a", host="203.0.113.10", ssh_port=22, ssh_user="acontrol")
    assert await expiry.revoke_many_on_node(srv, "xray", ["u1", "u2", "u3"], None, 5) == {}
    assert restarts == ["amnezia-xray"]
    server, table = writes
    assert [c["id"] for c in server["inbounds"][0]["settings"]["clients"]] == ["keep"]
    assert table == [{"clientId": "keep"}]


async def test_xray_api_revokes_without_restart_and_rest_restarts_once(monkeypatch):
    from app import xray_bulk

    server_json = {"inbounds": [{"protocol": "vless", "settings": {"clients": [
        {"id": "custom-id"}, {"id": "keep"},
    ]}}]}
    restarts, _writes = _xray_node(monkeypatch, server_json)
    api_calls = []

    async def read(conn, container):
        return "node"

    async def revoke(conn, node, ids):
        api_calls.append(list(ids))
        return {"custom-id": "Групповой отзыв Xray требует UUID клиента"}

    monkeypatch.setattr(xray_bulk, "read", read)
    monkeypatch.setattr(xray_bulk, "revoke", revoke)
    srv = Server(id=1, name="vpn-a", host="203.0.113.10", ssh_port=22, ssh_user="acontrol")
    ids = ["11111111-1111-4111-8111-111111111111", "custom-id"]
    assert await expiry.revoke_many_on_node(srv, "xray", ids, None, 5) == {}
    assert api_calls == [ids]
    assert restarts == ["amnezia-xray"]  # только для того, кого API не взял


async def test_failed_alerts_are_one_per_server_outside_lock_and_survive_restart(
    factory, monkeypatch
):
    """Неотозванные: одно сообщение на сервер, после снятия блокировки ноды;
    отметка в БД, поэтому после перезапуска панели в тот же день повтора нет."""
    from app import nodelock

    sid = await _seed_many(factory, "awg", ["a1", "a2", "a3"])
    async with factory() as session:
        session.add(ClientLimit(server_id=sid, protocol="xray", client_id="x1", name="x1",
                                expires_at=datetime.now(timezone.utc) - timedelta(hours=1)))
        await session.commit()
    cards, locked = [], []

    async def fake_alert(session_factory, settings, card, **_kwargs):
        locked.append(any(lk.lock.locked() for lk in nodelock._locks.values()))
        cards.append(card)
        return True

    monkeypatch.setattr(expiry.alerts, "maybe_alert", fake_alert)

    async def boom(*a, **k):
        raise OSError("connect timeout")

    monkeypatch.setattr(expiry, "revoke_many_on_node", boom)
    settings = config.get_settings()
    assert await expiry.expiry_once(factory, settings) == 0
    assert len(cards) == 1 and locked == [False]
    assert cards[0].title.kw == {"n": 4}
    assert cards[0].detail.text == "{client}: сервер недоступен, повторю позже"
    assert cards[0].detail.kw["client"] == "a1, a2, a3, x1"

    assert await expiry.expiry_once(factory, settings) == 0
    assert len(cards) == 1


async def test_warnings_are_aggregated_and_persisted(factory, monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "expiry_warn_days", 3)
    await _seed_many(factory, "awg", ["w1", "w2", "w3"], past=False)
    cards = _capture_alerts(monkeypatch)

    assert await expiry.warn_expiring(factory, settings) == 3
    assert len(cards) == 1 and cards[0].title.kw == {"n": 3}
    # повторный проход (в т.ч. после перезапуска панели) молчит
    assert await expiry.warn_expiring(factory, settings) == 0
    assert len(cards) == 1

    # продлили одного: о новом сроке предупредим отдельно, когда он подойдет
    async with factory() as session:
        row = await session.scalar(select(ClientLimit).where(ClientLimit.client_id == "w2"))
        row.expires_at = datetime.now(timezone.utc) + timedelta(days=2)
        await session.commit()
    assert await expiry.warn_expiring(factory, settings) == 1
    assert cards[-1].title.text == "Клиент истекает через {days} дн."


@pytest.mark.parametrize("pending", [True, False])
async def test_unfinished_awg_recovery_is_reported_but_a_busy_node_is_not(factory, monkeypatch, pending):
    from fastapi import HTTPException

    from app.api.awg_settings import RecoveryPending

    await _seed(factory, datetime.now(timezone.utc) - timedelta(hours=1))
    reported = []

    async def refuse(*a, **k):  # recover() and the node lock both answer 409
        raise RecoveryPending("x") if pending else HTTPException(409, "busy")

    async def capture(session_factory, settings, failed, now):
        reported.extend(failed)

    monkeypatch.setattr(expiry, "_expire_group", refuse)
    monkeypatch.setattr(expiry, "_alert_failed", capture)
    assert await expiry.expiry_once(factory, config.get_settings()) == 0
    assert bool(reported) is pending


async def test_terms_from_an_archive_wait_a_week_before_a_revoke(factory, monkeypatch):
    from app.models import AppSetting

    now = datetime.now(timezone.utc)
    await _seed(factory, now - timedelta(days=3))
    async with factory() as s:
        for lim in await s.scalars(select(ClientLimit)):
            lim.created_at = now - timedelta(days=30)
        s.add(AppSetting(key=expiry.RESTORED_KEY, value=(now - timedelta(hours=1)).isoformat()))
        await s.commit()
    revoked, sent = [], _capture_alerts(monkeypatch)

    async def revoke(server, protocol, client_ids, key_path, timeout):
        revoked.extend(client_ids)
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", revoke)
    for _ in range(2):
        await expiry.expiry_once(factory, config.get_settings())
    assert await _left(factory) and revoked == []
    assert len(sent) == 1  # one alert a day
    async with factory() as s:
        (await s.get(AppSetting, expiry.RESTORED_KEY)).value = (now - timedelta(days=8)).isoformat()
        await s.commit()
    await expiry.expiry_once(factory, config.get_settings())
    assert revoked == ["PUB="] and await _left(factory) == []
