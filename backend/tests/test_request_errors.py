"""Bad input and an unreachable node get an answer the owner can read, not a bare 500."""

import json
from datetime import datetime

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from app import awg, debug_context, deploy, schemas, stepup
from app.api import awg as awg_api
from app.models import AuditLog, Server

SERVER = {"name": "n1", "host": "203.0.113.1", "ssh_port": 22, "ssh_user": "acontrol"}


async def _server(client, headers) -> int:
    return (await client.post("/api/servers", json=SERVER, headers=headers)).json()["id"]


@pytest.mark.parametrize("error,code", [
    (ConnectionRefusedError("synthetic"), 502), (awg.AwgError("нет контейнера"), 502),
    (deploy.DeployBusy("Установка уже идет"), 409),
])
async def test_awg_settings_explain_the_failure(client, auth_headers, monkeypatch, error, code):
    sid = await _server(client, auth_headers)

    class Conn:
        async def __aenter__(self):
            raise error

        async def __aexit__(self, *args):
            return False

    monkeypatch.setattr(awg_api, "_connect", lambda server: Conn())
    for protocol in ("awg", "awg3"):
        r = await client.get(f"/api/servers/{sid}/{protocol}/settings", headers=auth_headers)
        assert r.status_code == code and r.json()["detail"]


@pytest.mark.parametrize("body", ['{"name": NaN}', '{"name": "\\ud800", "host": 5}', '{"ssh_port": Infinity}'])
async def test_validation_answer_never_repeats_the_input(client, auth_headers, body):
    r = await client.post("/api/servers", content=body, headers=auth_headers | {"Content-Type": "application/json"})
    assert r.status_code == 422
    assert all(set(e) == {"loc", "msg", "type"} for e in r.json()["detail"])


def test_date_out_of_range_is_a_validation_error():
    with pytest.raises(ValueError):
        schemas._utc(datetime.fromisoformat("9999-12-31T23:59:59-14:00"))


@pytest.mark.parametrize("state,code", [("22003", 422), ("22021", 422), ("40001", None)])
async def test_database_refusal_of_a_value(state, code):
    exc = DBAPIError("select 1", {}, Exception("x"))
    exc.orig.__cause__ = type("PgError", (Exception,), {"sqlstate": state})()
    if code:
        assert (await debug_context.database_exception(None, exc)).status_code == code
    else:
        with pytest.raises(DBAPIError):
            await debug_context.database_exception(None, exc)


async def test_null_keeps_the_field_and_a_new_address_is_audited(client, auth_headers, session_factory):
    sid = await _server(client, auth_headers)
    url = f"/api/servers/{sid}"
    nulls = dict.fromkeys(("name", "host", "ssh_port", "ssh_user", "note", "group_name"))
    assert (await client.patch(url, json=nulls, headers=auth_headers)).status_code == 200
    r = await client.patch(url, json={"host": "203.0.113.9", "client_endpoint": "192.0.2.7"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["name"] == "n1"
    async with session_factory() as s:
        rows = list(await s.scalars(select(AuditLog).where(AuditLog.action == "server_update")))
    assert len(rows) == 1
    assert "host: 203.0.113.1 -> 203.0.113.9" in rows[0].detail and "client_endpoint: - -> 192.0.2.7" in rows[0].detail


async def test_protocol_removal_checks_the_code_before_the_queue(client, auth_headers, monkeypatch):
    from app.api import protocols

    sid = await _server(client, auth_headers)
    order = []

    async def verify(user, password, request):
        order.append("verify")

    async def remove(server_id, protocol, user, session):
        order.append("node")
        return {"container": "c", "snapshot": "", "moved": [], "image": "", "closed_ports": []}

    monkeypatch.setattr(stepup, "verify", verify)
    monkeypatch.setattr(protocols, "_remove_protocol", remove)
    r = await client.post(f"/api/servers/{sid}/protocols/xray/remove", json={"password": "x"}, headers=auth_headers)
    assert r.status_code == 200 and order == ["verify", "node"]


async def test_one_bad_server_does_not_stop_the_import(client, auth_headers, session_factory, monkeypatch):
    from app.api import importer

    add = importer._add_server

    async def flaky(session, spec, confirmed):
        if spec.host == "203.0.113.2":
            await session.scalar(select(Server))
            raise DBAPIError("insert", {}, Exception("x"))
        return await add(session, spec, confirmed)

    monkeypatch.setattr(importer, "_add_server", flaky)
    text = "\n".join(f"203.0.113.{n}:22 root" for n in (1, 2, 3, 4))
    r = await client.post("/api/import/bulk", json={"text": text}, headers=auth_headers)
    assert r.status_code == 200 and [x["ok"] for x in r.json()["results"]] == [True, False, True, True]
    async with session_factory() as session:
        assert sorted(await session.scalars(select(Server.host))) == ["203.0.113.1", "203.0.113.3", "203.0.113.4"]
        assert len(list(await session.scalars(select(AuditLog).where(AuditLog.action == "server_import")))) == 3


def test_name_from_a_link_is_storable():
    import base64
    import zlib

    from app.amnezia_import import parse_amnezia_link

    data = json.dumps({"hostName": "203.0.113.5", "description": "a\x00b\ud800c", "userName": "root", "port": 22}).encode()
    link = "vpn://" + base64.urlsafe_b64encode(len(data).to_bytes(4, "big") + zlib.compress(data)).decode().rstrip("=")
    assert parse_amnezia_link(link).name == "abc"
