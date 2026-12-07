import asyncio

import httpx
import pytest

from app import fullaccess

NEW_SERVER = {
    "name": "kz-admin",
    "host": "203.0.113.10",
    "ssh_port": 2221,
    "ssh_user": "ms-dev",
    "note": "тестовый стенд",
}


async def test_list_requires_auth(client: httpx.AsyncClient) -> None:
    response = await client.get("/api/servers")
    assert response.status_code == 401


async def test_crud_flow(client: httpx.AsyncClient, auth_headers) -> None:
    # создание
    response = await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)
    assert response.status_code == 201
    created = response.json()
    assert created["name"] == "kz-admin"
    assert created["ssh_port"] == 2221
    server_id = created["id"]

    # список
    response = await client.get("/api/servers", headers=auth_headers)
    assert response.status_code == 200
    servers = response.json()
    assert len(servers) == 1
    assert servers[0]["id"] == server_id

    # чтение одного
    response = await client.get(f"/api/servers/{server_id}", headers=auth_headers)
    assert response.status_code == 200

    # обновление
    response = await client.patch(
        f"/api/servers/{server_id}",
        json={"name": "kz-admin-2", "note": ""},
        headers=auth_headers,
    )
    assert response.status_code == 200
    updated = response.json()
    assert updated["name"] == "kz-admin-2"
    assert updated["host"] == "203.0.113.10"

    # удаление
    response = await client.delete(f"/api/servers/{server_id}", headers=auth_headers)
    assert response.status_code == 200

    response = await client.get("/api/servers", headers=auth_headers)
    assert response.json() == []


def test_delete_covers_all_server_scoped_tables() -> None:
    """Удаление сервера должно чистить ВСЕ таблицы с server_id — иначе секреты
    (OvpnConfig с приватным ключом клиента), паузы и кэши остаются сиротами."""
    from app import models
    from app.api.servers import _server_scoped_models

    names = {m.__tablename__ for m in _server_scoped_models()}
    # критично: конфиг с приватным ключом + пауза + кэш имён + история трафика
    assert "ovpn_configs" in names
    assert "paused_clients" in names
    assert "client_names" in names
    assert "traffic_samples" in names
    # не-серверные таблицы НЕ трогаем
    assert names.isdisjoint({"users", "servers", "app_settings", "audit_log"})
    # ровно все модели с колонкой server_id (авто-сверка — новые таблицы попадут)
    expected = {
        m.__tablename__
        for m in [
            models.AwgConfig, models.AwgNote, models.OvpnConfig, models.NativeVpnConfig, models.TrafficSample,
            models.ClientLimit, models.ClientName, models.ServerStatus,
            models.ClientTrafficSample, models.NodeMetric, models.NodeResourceSample, models.PausedClient,
            models.TorrentHit, models.BulkClientIssue, models.ClientMetadata, models.AwgSettingsChange, models.SshAccessChange,
        ]
    }
    assert names == expected


async def test_reorder_sets_position_and_group(
    client: httpx.AsyncClient, auth_headers
) -> None:
    ids = []
    for i in range(3):
        r = await client.post(
            "/api/servers",
            json={"name": f"srv-{i}", "host": f"203.0.113.{i}", "ssh_user": "acontrol"},
            headers=auth_headers,
        )
        ids.append(r.json()["id"])
    # новый порядок: третий, первый, второй; двоим задаём группу
    order = [
        {"id": ids[2], "group_name": "prod"},
        {"id": ids[0], "group_name": "prod"},
        {"id": ids[1], "group_name": ""},
    ]
    r = await client.post(
        "/api/servers/order", json={"order": order}, headers=auth_headers
    )
    assert r.status_code == 204

    servers = (await client.get("/api/servers", headers=auth_headers)).json()
    # список приходит в порядке position
    assert [s["id"] for s in servers] == [ids[2], ids[0], ids[1]]
    by_id = {s["id"]: s for s in servers}
    assert by_id[ids[2]]["position"] == 0 and by_id[ids[2]]["group_name"] == "prod"
    assert by_id[ids[0]]["position"] == 1
    assert by_id[ids[1]]["position"] == 2 and by_id[ids[1]]["group_name"] == ""


async def test_get_missing_returns_404(client: httpx.AsyncClient, auth_headers) -> None:
    response = await client.get("/api/servers/9999", headers=auth_headers)
    assert response.status_code == 404


@pytest.mark.parametrize("phase", ["done", "rolledback", "finalizing"])
async def test_recover_returns_current_ssh_state(client, auth_headers, monkeypatch, phase):
    from app import ssh_access
    from app.models import Server, SshAccessChange

    old = {"ssh_source_mode": "panel", "ssh_source_ips": []}
    proposed = {"ssh_source_mode": "custom", "ssh_source_ips": ["192.0.2.12"]}
    journal_id = "a" * 32
    async with client.session_factory() as session:
        server = Server(id=1, name="example", host="192.0.2.10", **proposed)
        change = SshAccessChange(id=journal_id, server_id=server.id, phase="finalizing",
                                 payload={"old": old, "proposed": proposed})
        session.add_all((server, change))
        await session.commit()

    async def recover(session, settings, server_id):
        assert server_id == 1
        if phase == "finalizing":
            return
        change = await session.get(SshAccessChange, journal_id)
        server = await session.get(Server, server_id)
        for field, value in change.payload["old" if phase == "rolledback" else "proposed"].items():
            setattr(server, field, value)
        change.phase = phase
        await session.commit()

    monkeypatch.setattr(ssh_access, "recover", recover)
    url = "/api/servers/1"
    before = await client.get(url, headers=auth_headers)
    assert before.json()["ssh_access_pending"] is True

    response = await client.post(url + "/ssh-access/recover", headers=auth_headers)
    current = await client.get(url, headers=auth_headers)
    assert current.status_code == 200
    assert current.json()["ssh_access_pending"] is (phase == "finalizing")
    expected_policy = old if phase == "rolledback" else proposed
    assert {field: current.json()[field] for field in expected_policy} == expected_policy
    async with client.session_factory() as session:
        assert (await session.get(SshAccessChange, journal_id)).phase == phase
    if phase == "finalizing":
        assert response.status_code == 409
    else:
        assert response.status_code == 200
        assert response.json() == current.json()


async def test_create_validates_port(client: httpx.AsyncClient, auth_headers) -> None:
    bad = dict(NEW_SERVER, ssh_port=99999)
    response = await client.post("/api/servers", json=bad, headers=auth_headers)
    assert response.status_code == 422


# адрес попадает в SSH, скрипты нод и конфиги клиентов: пробелы, переводы строк,
# порт и синтаксис shell или опций ssh не проходят
BAD_HOSTS = ["a b", "$(id)", "203.0.113.10\nPostUp = id", "-oProxyCommand=id", "node.example.test:22",
             "[2001:db8::1]", "node;id", "", "x" * 256]


@pytest.mark.parametrize("host", BAD_HOSTS)
async def test_create_rejects_unsafe_host(client: httpx.AsyncClient, auth_headers, host) -> None:
    response = await client.post("/api/servers", json=dict(NEW_SERVER, host=host), headers=auth_headers)
    assert response.status_code == 422
    assert (await client.get("/api/servers", headers=auth_headers)).json() == []


@pytest.mark.parametrize("host, stored", [("203.0.113.11", "203.0.113.11"), ("2001:db8::11", "2001:db8::11"),
                                          ("node.example.test", "node.example.test"), ("local_alias", "local_alias"),
                                          (" 203.0.113.12 ", "203.0.113.12")])
async def test_create_accepts_ip_and_dns_host(client: httpx.AsyncClient, auth_headers, host, stored) -> None:
    response = await client.post("/api/servers", json=dict(NEW_SERVER, host=host), headers=auth_headers)
    assert response.status_code == 201
    assert response.json()["host"] == stored


@pytest.mark.parametrize("host", BAD_HOSTS)
async def test_update_rejects_unsafe_host_and_keeps_address(client: httpx.AsyncClient, auth_headers, host) -> None:
    created = (await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)).json()
    response = await client.patch(f"/api/servers/{created['id']}", json={"host": host}, headers=auth_headers)
    assert response.status_code == 422
    current = await client.get(f"/api/servers/{created['id']}", headers=auth_headers)
    assert current.json()["host"] == NEW_SERVER["host"]


async def test_cascade_onboarding_reuses_one_exact_ssh_endpoint(client: httpx.AsyncClient, auth_headers) -> None:
    url = "/api/servers?reuse_ssh_endpoint=true"
    original = dict(NEW_SERVER, host="node.example.com")
    retry = dict(original, host="NODE.EXAMPLE.COM", group_name="Another group")
    first, second = await asyncio.gather(
        client.post(url, json=original, headers=auth_headers),
        client.post(url, json=retry, headers=auth_headers),
    )
    assert sorted((first.status_code, second.status_code)) == [200, 201]
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["group_name"] == second.json()["group_name"]
    for changes in ({"ssh_port": 2222}, {"ssh_user": "operator"}):
        response = await client.post(url, json=original | changes, headers=auth_headers)
        assert response.status_code == 201
        assert response.json()["id"] != first.json()["id"]


async def test_cascade_onboarding_refuses_ambiguous_legacy_endpoints(client: httpx.AsyncClient, auth_headers) -> None:
    for name in ("Node one", "Node two"):
        created = await client.post("/api/servers", json=dict(NEW_SERVER, name=name), headers=auth_headers)
        assert created.status_code == 201
    response = await client.post("/api/servers?reuse_ssh_endpoint=true", json=NEW_SERVER, headers=auth_headers)
    assert response.status_code == 409
    listed = await client.get("/api/servers", headers=auth_headers)
    assert [server["name"] for server in listed.json()] == ["Node one", "Node two"]


async def test_delete_default_keeps_key(client: httpx.AsyncClient, auth_headers) -> None:
    created = await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)
    sid = created.json()["id"]
    response = await client.delete(f"/api/servers/{sid}", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["key_removed"] is None  # снятие ключа не запрашивали
    listing = await client.get("/api/servers", headers=auth_headers)
    assert all(s["id"] != sid for s in listing.json())


async def test_delete_with_key_removal(
    client: httpx.AsyncClient, auth_headers, monkeypatch
) -> None:
    from app import sshops

    class _Dummy:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    captured = {}

    async def fake_remove(conn, public_key):
        captured["key"] = public_key

    async def fake_revoke(conn):
        captured["desktop"] = True
        return 1

    monkeypatch.setattr(sshops, "connect", lambda *a, **k: _Dummy())
    monkeypatch.setattr(sshops, "remove_authorized_key", fake_remove)
    monkeypatch.setattr(fullaccess, "revoke_desktop_key", fake_revoke)

    created = await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)
    sid = created.json()["id"]
    response = await client.delete(
        f"/api/servers/{sid}?remove_key=true", headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["key_removed"] is True
    assert captured["key"].startswith("ssh-ed25519")
    # ключ полного доступа выдан панелью и снимается вместе с ее ключом
    assert captured["desktop"] is True
    assert "полного доступа" in response.json()["message"]


async def test_delete_removes_panel_key_even_if_desktop_key_fails(
    client: httpx.AsyncClient, auth_headers, monkeypatch
) -> None:
    from app import sshops

    class _Dummy:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    removed = []

    async def fake_remove(conn, public_key):
        removed.append(public_key)

    async def broken_revoke(conn):
        raise fullaccess.FullAccessError("authorized_keys: символическая ссылка не поддерживается")

    monkeypatch.setattr(sshops, "connect", lambda *a, **k: _Dummy())
    monkeypatch.setattr(sshops, "remove_authorized_key", fake_remove)
    monkeypatch.setattr(fullaccess, "revoke_desktop_key", broken_revoke)
    sid = (await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)).json()["id"]
    response = await client.delete(f"/api/servers/{sid}?remove_key=true", headers=auth_headers)
    assert response.status_code == 200 and response.json()["key_removed"] is True
    assert removed and "снять не удалось" in response.json()["message"]


async def test_delete_key_removal_failure_still_deletes(
    client: httpx.AsyncClient, auth_headers, monkeypatch
) -> None:
    from app import sshops

    def boom(*a, **k):
        raise OSError("сервер недоступен")

    monkeypatch.setattr(sshops, "connect", boom)

    created = await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)
    sid = created.json()["id"]
    response = await client.delete(
        f"/api/servers/{sid}?remove_key=true", headers=auth_headers
    )
    assert response.status_code == 200
    assert response.json()["key_removed"] is False  # не вышло, но сервер удалён
    listing = await client.get("/api/servers", headers=auth_headers)
    assert all(s["id"] != sid for s in listing.json())


async def test_delete_waits_for_a_running_cascade_job(client: httpx.AsyncClient, auth_headers, monkeypatch) -> None:
    from app import cascadejob
    from app.models import Cascade

    sid = (await client.post("/api/servers", json=NEW_SERVER, headers=auth_headers)).json()["id"]
    async with client.session_factory() as session:
        session.add(Cascade(id=7, entry_server_id=sid, exit_server_id=sid + 100, transport="vless"))
        await session.commit()
    monkeypatch.setattr(cascadejob, "running", lambda cascade_id: cascade_id == 7)
    response = await client.delete(f"/api/servers/{sid}", headers=auth_headers)
    assert response.status_code == 409
    monkeypatch.setattr(cascadejob, "running", lambda cascade_id: False)
    assert (await client.delete(f"/api/servers/{sid}", headers=auth_headers)).status_code == 200
