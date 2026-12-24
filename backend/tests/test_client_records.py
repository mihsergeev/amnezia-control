"""Node change and panel records of a client land together, or not at all."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import quote

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app import awg, client_records, limits, native_vpn, notes, openvpn, xray
from app.api import awg as awg_api
from app.api import awg_legacy
from app.api import native_vpn as native_api
from app.api import openvpn as ovpn_api
from app.api import xray as xray_api
from app.db import create_engine_and_factory
from app.models import AwgConfig, ClientLimit, PausedClient, User
from app.security import hash_password

SOON = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
SECRET = "synthetic-private-profile"


@asynccontextmanager
async def _connection(*args):
    yield object()


async def _server(client, headers):
    r = await client.post("/api/servers", json={"name": "vpn-a", "host": "203.0.113.10"}, headers=headers)
    return r.json()["id"]


def _fail_commit_with(monkeypatch, model):
    """The commit that carries a new row of this model fails."""
    original, add = AsyncSession.commit, AsyncSession.add

    def remember(session, row, **kwargs):
        if isinstance(row, model):
            session.info["fail"] = True
        return add(session, row, **kwargs)

    async def commit(session):
        if session.info.pop("fail", False):
            raise SQLAlchemyError("synthetic " + SECRET)
        return await original(session)

    monkeypatch.setattr(AsyncSession, "add", remember)

    monkeypatch.setattr(AsyncSession, "commit", commit)


def _node(monkeypatch, protocol):
    """Fake node of one protocol: the set of client ids that work on it."""
    alive = {"old"}
    created = {"client_id": "new", "name": "phone", "creation_date": ""}

    async def issue(*args, **kwargs):
        alive.add("new")
        if protocol == "xray":
            return SimpleNamespace(**created), [{"key": "vision", "label": "Vision", "amnezia": SECRET, "uri": "vless://x"}]
        return (created.copy() if protocol == "openvpn-native" else SimpleNamespace(**created)), SECRET

    async def revoke(*args, **kwargs):
        alive.discard(args[-1])

    old = {"client_id": "old", "name": "phone", "creation_date": ""}
    if protocol == "xray":
        module = xray
        monkeypatch.setattr(xray_api, "_connect", _connection)
        monkeypatch.setattr(xray, "read_clients", AsyncMock(return_value=[SimpleNamespace(**old)]))
        monkeypatch.setattr(xray, "detect_container", AsyncMock(return_value="amnezia-xray"))
    elif protocol == "openvpn":
        module = openvpn
        monkeypatch.setattr(ovpn_api, "_connect", _connection)
        monkeypatch.setattr(ovpn_api, "_torrent_after_restart", AsyncMock())
        monkeypatch.setattr(openvpn, "read_clients", AsyncMock(return_value=[SimpleNamespace(**old)]))
        monkeypatch.setattr(openvpn, "detect_container", AsyncMock(return_value="amnezia-openvpn-cloak"))
    else:
        module = native_vpn
        monkeypatch.setattr(native_api, "connection", _connection)
        monkeypatch.setattr(native_api.deploy, "ensure_idle", AsyncMock())
        monkeypatch.setattr(native_api, "identifier", lambda protocol, body: body.client_id)
        monkeypatch.setattr(native_vpn, "state", AsyncMock(return_value={"clients": [old]}))
    suffix = "" if protocol == "openvpn-native" else "_client"
    monkeypatch.setattr(module, "issue" + suffix, issue)
    monkeypatch.setattr(module, "revoke" + suffix, revoke)
    return alive, module, suffix


PROTOCOLS = ("xray", "openvpn", "openvpn-native")


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_issue_is_undone_when_the_expiry_is_not_saved(client, auth_headers, session_factory, monkeypatch, protocol):
    sid = await _server(client, auth_headers)
    alive, _, _ = _node(monkeypatch, protocol)
    with monkeypatch.context() as patch:
        _fail_commit_with(patch, ClientLimit)
        r = await client.post(f"/api/servers/{sid}/{protocol}/clients", headers=auth_headers,
                              json={"name": "phone", "expires_at": SOON})
    assert r.status_code == 500 and SECRET not in r.text
    assert alive == {"old"}
    async with session_factory() as session:
        assert not list(await session.scalars(select(ClientLimit)))
    r = await client.post(f"/api/servers/{sid}/{protocol}/clients", headers=auth_headers,
                          json={"name": "phone", "expires_at": SOON})
    assert r.status_code == 201, r.text
    async with session_factory() as session:
        assert [row.client_id for row in await session.scalars(select(ClientLimit))] == ["new"]


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_reissue_moves_records_and_never_leaves_a_client_without_expiry(
    client, auth_headers, session_factory, monkeypatch, protocol
):
    sid = await _server(client, auth_headers)
    alive, module, suffix = _node(monkeypatch, protocol)
    until = datetime.now(timezone.utc) + timedelta(days=5)
    async with session_factory() as session:
        await limits.set_limit(session, sid, protocol, "old", "phone", until)
        await notes.set_note(session, sid, protocol, "old", "note")
    url, body = f"/api/servers/{sid}/{protocol}/reissue", {"client_id": "old"}

    # the records are not saved: the old client keeps working, the new one is gone
    with monkeypatch.context() as patch:
        _fail_commit_with(patch, ClientLimit)
        r = await client.post(url, headers=auth_headers, json=body)
    assert r.status_code == 500 and alive == {"old"}

    # the old client cannot be revoked now: it is expired, so auto-revoke finishes it
    good = getattr(module, "revoke" + suffix)
    with monkeypatch.context() as patch:
        patch.setattr(module, "revoke" + suffix, AsyncMock(side_effect=OSError("lost")))
        r = await client.post(url, headers=auth_headers, json=body)
    assert r.status_code == 502 and "повторит отзыв" in r.json()["detail"]
    assert alive == {"old", "new"}
    async with session_factory() as session:
        found = await limits.limits_map(session, sid, protocol)
        assert found["new"].replace(tzinfo=timezone.utc) == until
        assert found["old"].replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
        assert (await notes.notes_map(session, sid, protocol)).get("new") == "note"

    assert getattr(module, "revoke" + suffix) is good
    r = await client.post(url, headers=auth_headers, json=body)
    assert r.status_code == 201, r.text
    assert alive == {"new"}
    async with session_factory() as session:
        assert "old" not in await limits.limits_map(session, sid, protocol)
        assert "old" not in await notes.notes_map(session, sid, protocol)


@pytest.mark.parametrize("protocol", ["xray", "openvpn-native"])
async def test_pause_is_undone_when_it_is_not_recorded(client, auth_headers, session_factory, monkeypatch, protocol):
    sid = await _server(client, auth_headers)
    alive, module, suffix = _node(monkeypatch, protocol)

    async def pause(*args):
        alive.discard("old")
        return {"id": "old"}

    async def resume(*args):
        alive.add("old")

    monkeypatch.setattr(module, "pause" + suffix, pause)
    monkeypatch.setattr(module, "resume" + suffix, resume)
    url = f"/api/servers/{sid}/{protocol}/pause"
    with monkeypatch.context() as patch:
        _fail_commit_with(patch, PausedClient)
        r = await client.post(url, headers=auth_headers, json={"client_id": "old"})
    assert r.status_code == 500 and alive == {"old"}
    r = await client.post(url, headers=auth_headers, json={"client_id": "old"})
    assert r.status_code == 204 and alive == set()


@pytest.mark.parametrize("path, module, reader", [
    ("awg", awg_api, "read_state"), ("awg-legacy", awg_legacy, "_legacy_state"),
])
async def test_awg_issue_and_pause_restore_the_node(
    client, auth_headers, session_factory, monkeypatch, path, module, reader
):
    sid = await _server(client, auth_headers)
    peers, undone = {"old"}, []
    old = awg.AwgClient(name="old", public_key="old", address="10.8.1.2/32")
    state = awg.AwgState(container="amnezia-awg2", interface="awg0", listen_port=47180, server_public_key="k",
                         endpoint="203.0.113.10:47180", address="10.8.1.0/24", clients=[old])

    @asynccontextmanager
    async def changes(conn, st):
        before = set(peers)
        try:
            yield
        except BaseException:
            peers.clear()
            peers.update(before)
            undone.append(True)
            raise

    async def create(*args, **kwargs):
        peers.add("new")
        return awg.AwgClient(name="new", public_key="new", address="10.8.1.3/32"), SECRET

    async def pause(*args):
        peers.discard("old")
        return {"ip": "10.8.1.2"}

    monkeypatch.setattr(module, "_connect", _connection)
    monkeypatch.setattr(awg if reader == "read_state" else module, reader, AsyncMock(return_value=state))
    monkeypatch.setattr(awg, "client_changes", changes)
    monkeypatch.setattr(awg, "create_client", create)
    monkeypatch.setattr(awg, "pause_client", pause)
    base = f"/api/servers/{sid}/{path}"
    with monkeypatch.context() as patch:
        _fail_commit_with(patch, AwgConfig)
        r = await client.post(base + "/clients", headers=auth_headers, json={"name": "new", "expires_at": SOON})
        assert r.status_code == 500 and SECRET not in r.text
    with monkeypatch.context() as patch:
        _fail_commit_with(patch, PausedClient)
        r = await client.post(base + "/pause", headers=auth_headers, json={"public_key": "old"})
        assert r.status_code == 500
    assert peers == {"old"} and len(undone) == 2
    async with session_factory() as session:
        assert not list(await session.scalars(select(ClientLimit)))
        assert not list(await session.scalars(select(AwgConfig)))
        assert not list(await session.scalars(select(PausedClient)))


async def test_undo_failure_is_reported_without_node_output(session_factory, caplog):
    async def undo():
        raise RuntimeError(SECRET)

    async with session_factory() as session:
        with pytest.raises(Exception) as caught:
            async with client_records.committed(session, undo):
                raise SQLAlchemyError("x")
    assert caught.value.status_code == 500 and SECRET not in caplog.text


async def test_database_errors_do_not_carry_client_configs(tmp_path):
    from app.db import Base
    engine, factory = create_engine_and_factory(f"sqlite+aiosqlite:///{(tmp_path / 'x.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as session:
        session.add(AwgConfig(server_id=1, public_key=None, name="x", config=SECRET))
        with pytest.raises(IntegrityError) as caught:
            await session.commit()
    await engine.dispose()
    assert SECRET not in str(caught.value)
    assert awg_api._ssh_error(caught.value).detail == client_records.DB_ERROR
    assert xray_api._xray_error(caught.value).detail == client_records.DB_ERROR
    assert ovpn_api._ovpn_error(caught.value).detail == client_records.DB_ERROR


async def test_non_latin_password_works_in_the_confirm_header(client, auth_headers, session_factory):
    sid = await _server(client, auth_headers)
    password = "Пароль 100% +"
    async with session_factory() as session:
        user = await session.scalar(select(User))
        user.password_hash = hash_password(password)
        await session.commit()
    url = f"/api/servers/{sid}/export"
    encoded = auth_headers | {"X-Confirm-Password": quote(password, safe="")}
    assert (await client.get(url, headers=encoded)).status_code == 403  # a password may look encoded
    assert (await client.get(url, headers=encoded | {"X-Confirm-Encoding": "percent"})).status_code == 200


async def test_archive_password_is_checked_before_the_node_queue(client, auth_headers):
    from app import nodelock
    sid = await _server(client, auth_headers)
    async with nodelock.hold("xray", sid):
        r = await client.post(f"/api/servers/{sid}/bulk-clients/xray/export",
                              headers=auth_headers | {"X-Confirm-Password": "nope"}, json={"client_ids": ["x"]})
    assert r.status_code == 403
