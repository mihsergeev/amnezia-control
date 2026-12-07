import base64
import json
import zlib
from contextlib import asynccontextmanager
from datetime import datetime

import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app import awg, client_metadata, deploy, limits, nodelock, notes, pausestore, sshops
from app.models import AuditLog, AwgConfig


PUBLIC_KEY = base64.b64encode(b"\xfb\xff" * 16).decode()
PARAMS = {"public_key": PUBLIC_KEY}
EXPIRY = "2099-01-01T00:00:00Z"
OPERATIONS = (
    ("GET", "", {}),
    ("POST", "", {"json": {"name": "phone"}}),
    ("GET", "/config", {"params": PARAMS}),
    ("POST", "/pause", {"params": PARAMS}),
    ("POST", "/resume", {"params": PARAMS}),
    ("DELETE", "", {"params": PARAMS}),
)


async def _server(client, headers, host="192.0.2.10"):
    response = await client.post("/api/servers", headers=headers, json={
        "name": host, "host": host, "client_endpoint": "198.51.100.10",
    })
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def _api_key(client, headers, scope="clients"):
    response = await client.post("/api/apikeys", headers=headers, json={
        "name": "integration", "password": "testpass", "scope": scope,
    })
    assert response.status_code == 201, response.text
    return response.json()["id"], {"X-API-Key": response.json()["key"]}


def _path(server_id):
    return f"/api/v1/servers/{server_id}/awg3/clients"


@pytest.fixture
def node(monkeypatch):
    """Exercise application routing and persistence against a dual-protocol node."""
    states = {
        deploy.CONTAINER: awg.AwgState(
            container=deploy.CONTAINER, interface="awg0", address="10.8.1.0/24",
            listen_port=47180, server_public_key="", endpoint="192.0.2.10:47180",
            clients=[],
        ),
        deploy.CONTAINER_V3: awg.AwgState(
            container=deploy.CONTAINER_V3, interface="awg0", address="10.8.3.0/24",
            listen_port=47300, server_public_key="", endpoint="192.0.2.10:47300",
            clients=[],
        ),
    }

    @asynccontextmanager
    async def connect(*args, **kwargs):
        yield object()

    async def detect(conn):
        return [deploy.CONTAINER_V3] if deploy.CONTAINER_V3 in states else []

    @asynccontextmanager
    async def client_changes(conn, state):
        previous = list(state.clients)
        try:
            yield
        except BaseException:
            state.clients[:] = previous
            raise

    async def read(conn, host, container=None):
        return states[container or deploy.CONTAINER]

    async def revoke(conn, container, interface, public_key):
        state = states[container]
        assert interface == state.interface
        state.clients[:] = [peer for peer in state.clients if peer.public_key != public_key]

    async def resume(conn, state, public_key, name, ip):
        state.clients.append(awg.AwgClient(name=name, public_key=public_key, address=f"{ip}/32"))

    monkeypatch.setattr(sshops, "connect", connect)
    monkeypatch.setattr(deploy, "awg3_containers", detect)
    monkeypatch.setattr(awg, "read_state", read)
    monkeypatch.setattr(awg, "client_changes", client_changes)
    monkeypatch.setattr(awg, "revoke_client", revoke)
    monkeypatch.setattr(awg, "resume_client", resume)
    return states


async def test_awg3_routes_enforce_api_scope_and_server_access(client, auth_headers, monkeypatch):
    allowed = await _server(client, auth_headers)
    other = await _server(client, auth_headers, "192.0.2.11")
    _, stats_headers = await _api_key(client, auth_headers, "stats")
    key_id, headers = await _api_key(client, auth_headers)
    limited = await client.put(f"/api/apikeys/{key_id}", headers=auth_headers, json={
        "password": "testpass", "server_ids": [allowed], "all_servers": False,
    })
    assert limited.status_code == 200, limited.text

    def unexpected_connect(*args, **kwargs):
        pytest.fail("Rejected request reached SSH")

    monkeypatch.setattr(sshops, "connect", unexpected_connect)
    # Include a saved config on both nodes. Retrieving one normally needs no SSH.
    async with client.session_factory() as session:
        session.add_all([AwgConfig(
            server_id=server_id, protocol="awg3", public_key=PUBLIC_KEY,
            name="phone", config="[Interface]\n",
        ) for server_id in (allowed, other)])
        await session.commit()

    def unexpected_lock(*args, **kwargs):
        pytest.fail("Rejected request tried to lock a node")

    with monkeypatch.context() as patch:
        patch.setattr(nodelock, "hold", unexpected_lock)
        for server_id, denied_headers, code in (
            (allowed, {}, 401),
            (allowed, auth_headers, 401),
            (allowed, stats_headers, 403),
            (other, headers, 404),
        ):
            for method, suffix, kwargs in OPERATIONS:
                response = await client.request(method, _path(server_id) + suffix, headers=denied_headers, **kwargs)
                assert response.status_code == code, (method, suffix, response.text)

    config = await client.get(_path(allowed) + "/config", headers=headers, params=PARAMS)
    assert config.status_code == 200, config.text
    assert config.json()["config"] == "[Interface]\n"
    assert config.headers["cache-control"] == "no-store"
    revoked = await client.delete(f"/api/apikeys/{key_id}", headers=auth_headers)
    assert revoked.status_code == 204
    for method, suffix, kwargs in OPERATIONS:
        response = await client.request(method, _path(allowed) + suffix, headers=headers, **kwargs)
        assert response.status_code == 401, (method, suffix, response.text)


async def test_awg3_operations_are_published_in_openapi(client):
    response = await client.get("/api/openapi.json")
    assert response.status_code == 200, response.text
    spec = response.json()
    path = _path("{server_id}")
    assert spec["components"]["securitySchemes"]["APIKeyHeader"]["name"] == "X-API-Key"
    for method, suffix, code, schema in (
        ("get", "", "200", {"type": "array", "items": {"$ref": "#/components/schemas/AwgClientOut"}}),
        ("post", "", "201", {"$ref": "#/components/schemas/CreateClientResponse"}),
        ("get", "/config", "200", {"$ref": "#/components/schemas/ConfigTextResponse"}),
        ("post", "/pause", "204", None),
        ("post", "/resume", "204", None),
        ("delete", "", "204", None),
    ):
        operation = spec["paths"][path + suffix][method]
        assert operation["security"] == [{"APIKeyHeader": []}]
        if suffix or method == "delete":
            public_key, = [param for param in operation["parameters"] if param["name"] == "public_key"]
            assert public_key["in"] == "query" and public_key["required"] is True
        content = operation["responses"][code].get("content")
        if schema is None:
            assert content is None
        else:
            actual = content["application/json"]["schema"]
            assert {key: actual[key] for key in schema} == schema


@pytest.mark.parametrize("version", ["3", "3.1"])
async def test_awg3_client_lifecycle(client, auth_headers, monkeypatch, node, version):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    path = _path(sid)
    state = node[deploy.CONTAINER_V3]
    await _seed_paused(client, sid)

    async def create(conn, target, name, dns, reserved):
        assert target is state
        assert reserved == {"10.8.3.2"}
        assert dns == "192.0.2.53, 192.0.2.54"
        params = "HeaderProtectionKey = fixture\n"
        if version == "3.1":
            params += "RandomTrailers = 1\nDisableCookies = 1\n"
        config = (
            f"[Interface]\nAddress = 10.8.3.3/32\nDNS = {dns}\n{params}"
            f"[Peer]\nEndpoint = {state.endpoint}\n"
        )
        peer = awg.AwgClient(
            name=name, public_key=PUBLIC_KEY, address="10.8.3.3/32",
            latest_handshake=123, rx_bytes=456, tx_bytes=789,
        )
        target.clients.append(peer)
        return peer, config

    monkeypatch.setattr(awg, "create_client", create)
    metadata = {"note": "office phone", "group_name": "Office", "device_name": "Phone"}
    issued = await client.post(path, headers=headers, json={
        "name": "phone", "dns": "192.0.2.53, 192.0.2.54", "expires_at": EXPIRY, **metadata,
    })
    assert issued.status_code == 201, issued.text
    assert issued.headers["cache-control"] == "no-store"
    body = issued.json()
    assert body["client"]["public_key"] == PUBLIC_KEY
    assert body["client"]["has_config"] is True
    assert "Endpoint = 198.51.100.10:47300\n" in body["config"]
    assert body["config_amnezia"].startswith("vpn://")
    link = body["config_amnezia"].removeprefix("vpn://")
    payload = json.loads(zlib.decompress(base64.urlsafe_b64decode(link + "=" * (-len(link) % 4))[4:]))
    assert payload["containers"][0]["awg"]["protocol_version"] == version
    assert payload["hostName"] == "198.51.100.10"

    for paused in (False, True):
        if paused:
            response = await client.post(path + "/pause", headers=headers, params=PARAMS)
            assert response.status_code == 204, response.text
            assert not state.clients
        listed = await client.get(path, headers=headers)
        assert listed.status_code == 200, listed.text
        rows = {peer["public_key"]: peer for peer in listed.json()}
        assert set(rows) == {PUBLIC_KEY, "reserved-awg3"}
        phone = rows[PUBLIC_KEY]
        assert {key: phone[key] for key in metadata} == metadata
        assert phone["has_config"] is True
        assert datetime.fromisoformat(phone["expires_at"]).date().isoformat() == "2099-01-01"
        assert phone["address"] == "10.8.3.3/32"
        assert phone["paused"] is paused
        assert (phone["latest_handshake"], phone["rx_bytes"], phone["tx_bytes"]) == (123, 456, 789)
        saved = await client.get(path + "/config", headers=headers, params=PARAMS)
        assert saved.status_code == 200, saved.text
        assert saved.json() == {
            "name": "phone", "config": body["config"], "config_amnezia": body["config_amnezia"],
        }

    resumed = await client.post(path + "/resume", headers=headers, params=PARAMS)
    assert resumed.status_code == 204, resumed.text
    assert [(peer.public_key, peer.address) for peer in state.clients] == [(PUBLIC_KEY, "10.8.3.3/32")]
    assert (await client.post(path + "/resume", headers=headers, params=PARAMS)).status_code == 404
    assert (await client.delete(path, headers=headers, params=PARAMS)).status_code == 204
    assert not state.clients
    assert (await client.get(path + "/config", headers=headers, params=PARAMS)).status_code == 404

    async with client.session_factory() as session:
        assert PUBLIC_KEY not in await limits.limits_map(session, sid, "awg3")
        assert PUBLIC_KEY not in await notes.notes_map(session, sid, "awg3")
        assert PUBLIC_KEY not in await client_metadata.labels_map(session, sid, "awg3")
        actions = (await session.scalars(select(AuditLog).where(AuditLog.username == "apikey:integration")
                                         .order_by(AuditLog.id))).all()
        assert [row.action for row in actions] == ["awg3_issue", "awg3_pause", "awg3_resume", "awg3_revoke"]
        assert {row.target for row in actions} == {"192.0.2.10"}
    assert (await client.delete(path, headers=headers, params=PARAMS)).status_code == 204


async def test_awg3_failed_issue_commit_leaves_no_client_and_can_retry(client, auth_headers, node, monkeypatch):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    state = node[deploy.CONTAINER_V3]
    path = _path(sid)

    async def create(conn, target, name, dns, reserved):
        assert target is state
        peer = awg.AwgClient(name=name, public_key=PUBLIC_KEY, address="10.8.3.2/32")
        target.clients.append(peer)
        return peer, "[Interface]\nAddress = 10.8.3.2/32\n"

    commit = AsyncSession.commit

    async def failed_commit(session):
        if any(isinstance(row, AuditLog) and row.action == "awg3_issue" for row in session.new):
            assert len(state.clients) == 1
            raise SQLAlchemyError("commit unavailable")
        await commit(session)

    monkeypatch.setattr(awg, "create_client", create)
    body = {"name": "phone", "note": "office phone", "group_name": "office", "expires_at": EXPIRY}
    with monkeypatch.context() as patch:
        patch.setattr(AsyncSession, "commit", failed_commit)
        failed = await client.post(path, headers=headers, json=body)
        assert failed.status_code == 500, failed.text

    assert not state.clients
    assert (await client.get(path + "/config", headers=headers, params=PARAMS)).status_code == 404
    async with client.session_factory() as session:
        assert PUBLIC_KEY not in await notes.notes_map(session, sid, "awg3")
        assert PUBLIC_KEY not in await limits.limits_map(session, sid, "awg3")
        assert PUBLIC_KEY not in await client_metadata.labels_map(session, sid, "awg3")
        assert await session.scalar(select(AuditLog).where(AuditLog.action == "awg3_issue")) is None

    retried = await client.post(path, headers=headers, json=body)
    assert retried.status_code == 201, retried.text
    assert [peer.public_key for peer in state.clients] == [PUBLIC_KEY]


async def _seed_paused(client, sid):
    async with client.session_factory() as session:
        await pausestore.add(session, sid, "awg3", "reserved-awg3", "paused phone", {"ip": "10.8.3.2"})
        await pausestore.add(session, sid, "awg", "reserved-awg", "old paused phone", {"ip": "10.8.1.2"})


async def test_awg3_operations_are_isolated_from_awg2_with_same_public_key(client, auth_headers, node):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    path = _path(sid)
    old_path = f"/api/v1/servers/{sid}/clients"
    old = awg.AwgClient(name="awg2 phone", public_key=PUBLIC_KEY, address="10.8.1.3/32")
    new = awg.AwgClient(name="awg3 phone", public_key=PUBLIC_KEY, address="10.8.3.3/32")
    node[deploy.CONTAINER].clients.append(old)
    node[deploy.CONTAINER_V3].clients.append(new)
    async with client.session_factory() as session:
        session.add(AwgConfig(server_id=sid, protocol="awg", public_key=PUBLIC_KEY,
                              name=old.name, config="[Interface]\n"))
        await pausestore.add(session, sid, "awg", PUBLIC_KEY, "old paused", {"ip": "10.8.1.3"})
        await notes.set_note(session, sid, "awg", PUBLIC_KEY, "old note")
        await notes.set_note(session, sid, "awg3", PUBLIC_KEY, "new note")
        await client_metadata.set_labels(session, sid, "awg", PUBLIC_KEY, "old group")
        await client_metadata.set_labels(session, sid, "awg3", PUBLIC_KEY, "new group")
        await limits.set_limit(session, sid, "awg", PUBLIC_KEY, old.name, datetime.fromisoformat(EXPIRY))

    listed = await client.get(path, headers=headers)
    assert listed.status_code == 200, listed.text
    new_row, = listed.json()
    assert new_row["name"] == new.name
    assert new_row["note"] == "new note" and new_row["group_name"] == "new group"
    assert new_row["expires_at"] is None
    assert new_row["has_config"] is False and new_row["paused"] is False
    assert (await client.get(path + "/config", headers=headers, params=PARAMS)).status_code == 404
    assert (await client.post(path + "/resume", headers=headers, params=PARAMS)).status_code == 404
    assert (await client.post(path + "/pause", headers=headers, params=PARAMS)).status_code == 204
    assert node[deploy.CONTAINER].clients == [old]
    assert not node[deploy.CONTAINER_V3].clients
    assert (await client.delete(path, headers=headers, params=PARAMS)).status_code == 204
    assert (await client.post(path + "/pause", headers=headers, params=PARAMS)).status_code == 404
    assert (await client.post(path + "/resume", headers=headers, params=PARAMS)).status_code == 404
    assert node[deploy.CONTAINER].clients == [old]

    old_config = await client.get(old_path + "/config", headers=headers, params=PARAMS)
    assert old_config.status_code == 200, old_config.text
    assert old_config.json()["name"] == old.name
    old_list = await client.get(old_path, headers=headers)
    assert old_list.status_code == 200, old_list.text
    old_row, = old_list.json()
    assert old_row["name"] == old.name and old_row["has_config"] is True
    assert old_row["note"] == "old note" and old_row["group_name"] == "old group"
    assert old_row["expires_at"] is not None
    async with client.session_factory() as session:
        assert PUBLIC_KEY in await pausestore.list_paused(session, sid, "awg")
        assert PUBLIC_KEY not in await pausestore.list_paused(session, sid, "awg3")


async def test_awg3_does_not_fall_back_on_awg2_only_node(client, auth_headers, node, monkeypatch):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    node.pop(deploy.CONTAINER_V3)
    await _seed_paused(client, sid)

    async def unexpected_read(*args, **kwargs):
        pytest.fail("AWG3 request fell back to reading AWG2 state")

    monkeypatch.setattr(awg, "read_state", unexpected_read)
    for method, suffix, kwargs in OPERATIONS:
        if suffix == "/config":
            continue
        if suffix == "/resume":
            kwargs = {"params": {"public_key": "reserved-awg3"}}
        response = await client.request(method, _path(sid) + suffix, headers=headers, **kwargs)
        assert response.status_code == 409, (method, suffix, response.text)
    async with client.session_factory() as session:
        assert "reserved-awg3" in await pausestore.list_paused(session, sid, "awg3")


async def test_awg3_failed_revoke_preserves_config_and_pause_for_retry(client, auth_headers, node, monkeypatch):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    path = _path(sid)
    await _seed_paused(client, sid)
    key = "reserved-awg3"
    params = {"public_key": key}
    async with client.session_factory() as session:
        session.add(AwgConfig(server_id=sid, protocol="awg3", public_key=key,
                              name="paused phone", config="[Interface]\n"))
        await notes.set_note(session, sid, "awg3", key, "keep until revoked")

    async def failed_revoke(*args):
        raise awg.AwgError("peer removal failed")

    with monkeypatch.context() as patch:
        patch.setattr(awg, "revoke_client", failed_revoke)
        failed = await client.delete(path, headers=headers, params=params)
        assert failed.status_code == 502, failed.text

    saved = await client.get(path + "/config", headers=headers, params=params)
    assert saved.status_code == 200, saved.text
    listed = await client.get(path, headers=headers)
    assert listed.status_code == 200, listed.text
    paused, = listed.json()
    assert paused["public_key"] == key and paused["paused"] is True
    assert paused["note"] == "keep until revoked"

    retried = await client.delete(path, headers=headers, params=params)
    assert retried.status_code == 204, retried.text
    assert (await client.get(path + "/config", headers=headers, params=params)).status_code == 404
    assert (await client.get(path, headers=headers)).json() == []
    async with client.session_factory() as session:
        actions = (await session.scalars(select(AuditLog.action)
                                         .where(AuditLog.username == "apikey:integration"))).all()
        assert actions == ["awg3_revoke"]


async def test_awg2_v1_failed_issue_commit_removes_the_peer(client, auth_headers, node, monkeypatch):
    sid = await _server(client, auth_headers)
    _, headers = await _api_key(client, auth_headers)
    state = node[deploy.CONTAINER]
    path = f"/api/v1/servers/{sid}/clients"

    async def create(conn, target, name, dns, reserved):
        assert target is state
        peer = awg.AwgClient(name=name, public_key=PUBLIC_KEY, address="10.8.1.2/32")
        target.clients.append(peer)
        return peer, "[Interface]\nAddress = 10.8.1.2/32\n"

    commit = AsyncSession.commit

    async def failed_commit(session):
        if any(isinstance(row, AuditLog) and row.action == "awg_issue" for row in session.new):
            raise SQLAlchemyError("commit unavailable")
        await commit(session)

    monkeypatch.setattr(awg, "create_client", create)
    body = {"name": "phone", "note": "office phone", "expires_at": EXPIRY}
    with monkeypatch.context() as patch:
        patch.setattr(AsyncSession, "commit", failed_commit)
        failed = await client.post(path, headers=headers, json=body)
        assert failed.status_code == 500, failed.text
    assert not state.clients
    async with client.session_factory() as session:
        assert PUBLIC_KEY not in await notes.notes_map(session, sid, "awg")
        assert PUBLIC_KEY not in await limits.limits_map(session, sid, "awg")

    issued = await client.post(path, headers=headers, json=body)
    assert issued.status_code == 201, issued.text
    assert issued.headers["cache-control"] == "no-store"
    saved = await client.get(path + "/config", headers=headers, params=PARAMS)
    assert saved.status_code == 200 and saved.headers["cache-control"] == "no-store"

    # a repeated pause is a no-op, revoke clears the note with the client
    for _ in range(2):
        assert (await client.post(path + "/pause", headers=headers, params=PARAMS)).status_code == 204
    assert not state.clients
    assert (await client.delete(path, headers=headers, params=PARAMS)).status_code == 204
    async with client.session_factory() as session:
        assert PUBLIC_KEY not in await notes.notes_map(session, sid, "awg")
        assert PUBLIC_KEY not in await pausestore.list_paused(session, sid, "awg")
