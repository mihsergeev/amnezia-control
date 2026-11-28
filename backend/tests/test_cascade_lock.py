"""Создание каскада под блокировкой обеих нод.

Проверка "сервер уже в каскаде" шла до блокировки: двойной клик проходил ее
дважды и создавал два каскада на одной паре. А блокировки брались в порядке
вход, выход - встречные пары A-B и B-A ждали друг друга.
"""

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
from sqlalchemy import select

from app import cascadejob, nodelock, sshops
from app.api import cascades as cascades_api
from app.models import Cascade, Server
from test_cascade_address_family import mock_ssh, network


async def _servers(session_factory, n=2) -> list[int]:
    async with session_factory() as session:
        rows = [Server(name=f"vpn-{i}", host=f"203.0.113.{20 + i}", last_check_ok=True)
                for i in range(n)]
        session.add_all(rows)
        await session.commit()
        return [r.id for r in rows]


async def test_locked_pair_takes_locks_by_id(monkeypatch) -> None:
    order: list[int] = []

    @asynccontextmanager
    async def fake_locked(server):
        order.append(server.id)
        yield f"conn-{server.id}"

    monkeypatch.setattr(cascades_api, "_locked", fake_locked)
    entry, exit_ = Server(id=7, name="a", host="203.0.113.7"), Server(id=3, name="b", host="203.0.113.3")
    async with cascades_api._locked_pair(entry, exit_) as (ec, xc):
        assert (ec, xc) == ("conn-7", "conn-3")
    assert order == [3, 7]


async def test_double_click_creates_one_cascade(
    client: httpx.AsyncClient, auth_headers, session_factory, monkeypatch
) -> None:
    a, b = await _servers(session_factory)
    checked = 0
    both_checked = asyncio.Event()
    spawned = []
    real_pair = cascades_api._pair

    async def pair_after_both_checks(body, session):
        nonlocal checked
        pair = await real_pair(body, session)
        # Both requests pass the initial role check before either can install.
        checked += 1
        if checked == 2:
            both_checked.set()
        await asyncio.wait_for(both_checked.wait(), 5)
        return pair

    async def addresses(conn, entry, exit_, entry_ipv4_source=""):
        assert all(nodelock._locks[("cascade", node)].owner is asyncio.current_task() for node in (a, b))
        return entry.host, exit_.host

    async def occupied(_conn):
        return []

    reads = mock_ssh(monkeypatch, {a: network("203.0.113.20"), b: network("203.0.113.21")})
    monkeypatch.setattr(cascades_api, "_pair", pair_after_both_checks)
    monkeypatch.setattr(cascades_api, "_addresses", addresses)
    monkeypatch.setattr(cascades_api.cascade_exit, "occupied_networks", occupied)
    monkeypatch.setattr(cascadejob, "spawn", lambda app, cid: spawned.append(cid))

    body = {"entry_id": a, "exit_id": b, "transport": "gre"}
    r1, r2 = await asyncio.gather(
        client.post("/api/cascades", json=body, headers=auth_headers),
        client.post("/api/cascades", json=body, headers=auth_headers),
    )
    assert sorted([r1.status_code, r2.status_code]) == [202, 409], (r1.text, r2.text)
    assert sorted(reads) == [a, b]
    async with session_factory() as session:
        rows = (await session.execute(select(Cascade))).scalars().all()
    assert len(rows) == 1
    assert spawned == [rows[0].id]


async def test_cascade_is_ready_only_after_installation_releases_the_pair(
    client, auth_headers, session_factory, monkeypatch,
):
    entry, exit_ = await _servers(session_factory)
    async with session_factory() as session:
        row = Cascade(entry_server_id=entry, exit_server_id=exit_, transport="gre", status="installing",
                      params=json.dumps({"entry_ip": "203.0.113.20", "exit_ip": "203.0.113.21",
                                         "entry_country": "US", "entry_country_override": "US"}))
        session.add(row)
        await session.commit()
        cid = row.id

    entered_refresh = asyncio.Event()
    finish_refresh = asyncio.Event()

    async def side(*args, **kwargs):
        return "done", "DEPLOY_DONE"

    async def refresh(*args):
        entered_refresh.set()
        await finish_refresh.wait()

    class Conn:
        async def run(self, *args, **kwargs):
            return SimpleNamespace(exit_status=0, stdout="[]")

    @asynccontextmanager
    async def locked(server):
        async with nodelock.hold("cascade", server.id):
            yield Conn()

    monkeypatch.setattr(cascadejob, "_tasks", {})
    monkeypatch.setattr(cascadejob, "_progress", {})
    monkeypatch.setattr(cascadejob, "_side", side)
    monkeypatch.setattr(cascadejob.server_ops, "run_check", refresh)
    monkeypatch.setattr(cascades_api, "_locked", locked)
    cascadejob.spawn(client._transport.app, cid)
    job = cascadejob._tasks[cid]
    path = f"/api/cascades/{cid}"
    try:
        await asyncio.wait_for(entered_refresh.wait(), 3)
        async with session_factory() as session:
            assert (await session.get(Cascade, cid)).status == "ready"
        shown = await client.get(path, headers=auth_headers)
        listed = await client.get("/api/cascades", headers=auth_headers)
        assert shown.json()["status"] == listed.json()[0]["status"] == "installing"
        for method, endpoint in (("GET", path + "/routes/state"), ("DELETE", path)):
            response = await client.request(method, endpoint, headers=auth_headers)
            assert response.status_code == 409
            assert "еще устанавливает каскад" in response.json()["detail"]
    finally:
        finish_refresh.set()
        await asyncio.wait_for(job, 3)

    assert (await client.get(path, headers=auth_headers)).json()["status"] == "ready"
    assert (await client.get(path + "/routes/state", headers=auth_headers)).status_code == 200


async def test_delete_refreshes_cards_after_releasing_nodes_and_preserves_new_egress(
    client, auth_headers, session_factory, monkeypatch,
):
    entry, exit_ = await _servers(session_factory)
    async with session_factory() as session:
        for server_id in (entry, exit_):
            (await session.get(Server, server_id)).country = "US"
        row = Cascade(entry_server_id=entry, exit_server_id=exit_, transport="gre", status="ready")
        session.add(row)
        await session.commit()
        cid = row.id

    both_refreshing = asyncio.Event()
    finish_refresh = asyncio.Event()
    dismantled, refreshed = [], set()

    async def dismantle(server, _script, cascade_id, _side):
        assert cascade_id == cid
        assert all(nodelock._locks[("cascade", node)].owner is asyncio.current_task() for node in (entry, exit_))
        dismantled.append(server.id)
        return ""

    async def check_server(host, *args, **kwargs):
        assert all(not nodelock._locks[("cascade", node)].lock.locked() for node in (entry, exit_))
        refreshed.add(host)
        if len(refreshed) == 2:
            both_refreshing.set()
        await finish_refresh.wait()
        return sshops.CheckResult(ok=True)

    monkeypatch.setattr(cascades_api, "_dismantle", dismantle)
    monkeypatch.setattr(sshops, "check_server", check_server)
    path = f"/api/cascades/{cid}"
    deletion = asyncio.create_task(client.delete(path, headers=auth_headers))
    try:
        await asyncio.wait_for(both_refreshing.wait(), 3)
        assert not deletion.done()
        assert dismantled == [entry, exit_]
        assert (await client.get(path, headers=auth_headers)).status_code == 404
        # A new install can acquire the same pair and publish its egress while
        # the old observation is in flight. Its result must survive the CAS.
        async with nodelock.hold("cascade", entry), nodelock.hold("cascade", exit_):
            async with session_factory() as session:
                server = await session.get(Server, entry)
                server.egress_ip = "198.51.100.10"
                server.egress_at = datetime.now(timezone.utc)
                await session.commit()
    finally:
        finish_refresh.set()
        response = await asyncio.wait_for(deletion, 3)

    assert response.status_code == 204
    inventory = await client.get("/api/servers", headers=auth_headers)
    cards = {server["id"]: server for server in inventory.json()}
    assert cards[entry]["egress_ip"] == "198.51.100.10"
    assert cards[exit_]["last_check_at"] is not None
