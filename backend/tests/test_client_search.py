"""Глобальный поиск клиентов по парку и массовый отзыв."""

import httpx

from app.models import AwgConfig, AwgNote, ClientName


async def _seed(client: httpx.AsyncClient, headers: dict) -> dict:
    """Два сервера с клиентами одного человека на разных протоколах."""
    ids = {}
    for name, host in (("srv-a", "203.0.113.10"), ("srv-b", "203.0.113.11")):
        r = await client.post(
            "/api/servers",
            json={"name": name, "host": host, "ssh_port": 22, "ssh_user": "acontrol"},
            headers=headers,
        )
        ids[name] = r.json()["id"]
    return ids


async def test_search_finds_client_across_servers(client, auth_headers, session_factory):
    """Поиск обязан покрывать ВЕСЬ парк и разные источники имени: кэш имён с
    ноды, панельные заметки и сохранённые конфиги."""
    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        # имя пришло с ноды (клиент заведён мимо панели)
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="KEY_A=", name="Петров ноутбук"))
        # на другом сервере — только заметка
        s.add(AwgNote(server_id=ids["srv-b"], protocol="xray",
                      public_key="KEY_B=", note="петров, отдел продаж"))
        # и выданный панелью конфиг
        s.add(AwgConfig(server_id=ids["srv-b"], public_key="KEY_C=",
                        name="Петров телефон", config="[Interface]"))
        await s.commit()

    r = await client.get("/api/clients/search?q=петров", headers=auth_headers)
    assert r.status_code == 200
    hits = r.json()
    assert len(hits) == 3, hits
    # найдено на ОБОИХ серверах и в разных протоколах
    assert {h["server_name"] for h in hits} == {"srv-a", "srv-b"}
    assert {h["protocol"] for h in hits} == {"awg", "xray"}
    # конфиг, выданный панелью, помечен
    assert any(h["has_config"] for h in hits)


async def test_search_name_case_insensitive_key_case_sensitive(
    client, auth_headers, session_factory
):
    """Имя ищем без учёта регистра (человек не помнит, как записан), а ключ —
    строго: base64 регистрозависим, и вольный поиск по нему даёт ложные хиты."""
    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="AbCdEf123456=", name="Иванов"))
        await s.commit()
    for q in ("иванов", "ИВАНОВ", "Иванов"):
        r = await client.get(f"/api/clients/search?q={q}", headers=auth_headers)
        assert len(r.json()) == 1, f"не нашлось по имени «{q}»"
    # ключ: точный фрагмент от 8 символов находит
    r = await client.get("/api/clients/search?q=AbCdEf1234", headers=auth_headers)
    assert len(r.json()) == 1
    # тот же фрагмент в другом регистре — нет
    r = await client.get("/api/clients/search?q=abcdef1234", headers=auth_headers)
    assert r.json() == []
    # короткий фрагмент ключа не ищем вовсе (это почти всегда имя)
    r = await client.get("/api/clients/search?q=AbCd", headers=auth_headers)
    assert r.json() == []


async def test_search_ignores_orphans_of_deleted_servers(client, auth_headers, session_factory):
    """Хвосты удалённых серверов не должны всплывать в выдаче — отзывать их
    негде, а в списке они только путают."""
    async with session_factory() as s:
        s.add(ClientName(server_id=99999, protocol="awg",
                         client_id="X=", name="Сидоров"))
        await s.commit()
    r = await client.get("/api/clients/search?q=сидоров", headers=auth_headers)
    assert r.json() == []


async def test_search_requires_auth(client):
    assert (await client.get("/api/clients/search?q=abc")).status_code == 401


async def test_bulk_revoke_keeps_traces_when_node_unreachable(
    client, auth_headers, session_factory, monkeypatch
):
    """КЛЮЧЕВОЕ: если нода недоступна, клиент на ней остался — значит стирать его
    следы в панели НЕЛЬЗЯ. Иначе он исчезнет из поиска и повторить отзыв будет
    нечем, а доступ у человека сохранится."""
    from app import expiry

    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="KEY_A=", name="Петров"))
        await s.commit()

    async def boom(*a, **kw):
        raise OSError("нода недоступна")

    monkeypatch.setattr(expiry, "revoke_many_on_node", boom)
    r = await client.post(
        "/api/clients/revoke-bulk",
        json={"items": [{"server_id": ids["srv-a"], "protocol": "awg",
                         "client_id": "KEY_A="}], "query": "петров"},
        headers=auth_headers,
    )
    body = r.json()
    assert body["revoked"] == 0 and body["failed"] == 1
    assert "недоступна" in body["items"][0]["error"]
    # клиент по-прежнему находится поиском — отзыв можно повторить
    assert len((await client.get("/api/clients/search?q=петров", headers=auth_headers)).json()) == 1


async def test_bulk_revoke_cleans_panel_data_on_success(
    client, auth_headers, session_factory, monkeypatch
):
    """Успешный отзыв убирает клиента из панели: он больше не должен находиться."""
    from app import expiry

    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="KEY_A=", name="Петров"))
        s.add(AwgConfig(server_id=ids["srv-a"], public_key="KEY_A=",
                        name="Петров", config="[Interface]"))
        await s.commit()

    async def ok(*a, **kw):
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", ok)
    r = await client.post(
        "/api/clients/revoke-bulk",
        json={"items": [{"server_id": ids["srv-a"], "protocol": "awg",
                         "client_id": "KEY_A="}]},
        headers=auth_headers,
    )
    assert r.json()["revoked"] == 1
    assert (await client.get("/api/clients/search?q=петров", headers=auth_headers)).json() == []


async def test_bulk_revoke_reports_each_item(client, auth_headers, session_factory, monkeypatch):
    """Одна недоступная нода не срывает остальные: ответ поимённый."""
    from app import expiry

    ids = await _seed(client, auth_headers)

    async def selective(server, protocol, client_ids, *a, **kw):
        if server.name == "srv-b":
            raise OSError("таймаут")
        return {}

    monkeypatch.setattr(expiry, "revoke_many_on_node", selective)
    r = await client.post(
        "/api/clients/revoke-bulk",
        json={"items": [
            {"server_id": ids["srv-a"], "protocol": "awg", "client_id": "A="},
            {"server_id": ids["srv-b"], "protocol": "xray", "client_id": "B="},
        ]},
        headers=auth_headers,
    )
    body = r.json()
    assert body["revoked"] == 1 and body["failed"] == 1
    by_srv = {i["server_name"]: i for i in body["items"]}
    assert by_srv["srv-a"]["ok"] is True
    assert by_srv["srv-b"]["ok"] is False


async def test_search_does_not_match_random_key_substring(
    client, auth_headers, session_factory
):
    """Регресс с боевого парка: запрос "alic" (начало имени) вытащил ЧУЖОГО клиента
    bob - в его случайном base64-ключе оказалось "AliC". Строки в выдаче
    отмечены по умолчанию, поэтому такой ложный хит вёл прямо к отзыву доступа
    постороннему. По ключу ищем с учётом регистра и только от 8 символов."""
    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="z6rcBnx9/AliC757abcdef=", name="bob"))
        s.add(ClientName(server_id=ids["srv-b"], protocol="awg",
                         client_id="WJtHmYYBiH77JXJaZZ=", name="alice"))
        await s.commit()

    hits = (await client.get("/api/clients/search?q=alic", headers=auth_headers)).json()
    assert [h["name"] for h in hits] == ["alice"], hits

    # поиск ПО КЛЮЧУ по-прежнему работает: точный фрагмент с регистром
    hits = (await client.get(
        "/api/clients/search?q=z6rcBnx9/AliC", headers=auth_headers
    )).json()
    assert [h["name"] for h in hits] == ["bob"]

    # а тот же фрагмент в другом регистре — не совпадение (ключи регистрозависимы)
    hits = (await client.get(
        "/api/clients/search?q=Z6RCBNX9/IFED", headers=auth_headers
    )).json()
    assert hits == []


async def test_paused_list_and_mark(client, auth_headers, session_factory):
    """Список клиентов на паузе по всему парку (без запроса), пометка паузы в
    обычном поиске. Живые клиенты в список пауз не попадают."""
    from app.models import PausedClient

    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        # на паузе: AWG (имя только в записи паузы) и OpenVPN с заметкой и конфигом
        s.add(PausedClient(server_id=ids["srv-a"], protocol="awg", client_id="KEY_P1=",
                           name="Сидоров ноутбук", data='{"ip": "10.8.1.5"}'))
        s.add(PausedClient(server_id=ids["srv-b"], protocol="awg3", client_id="KEY_P2=",
                           name="Иванов телефон", data="{}"))
        s.add(AwgNote(server_id=ids["srv-b"], protocol="awg3",
                      public_key="KEY_P2=", note="уволен"))
        s.add(AwgConfig(server_id=ids["srv-b"], public_key="KEY_P2=", protocol="awg3",
                        name="Иванов телефон", config="[Interface]"))
        # живой клиент - не на паузе
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg",
                         client_id="KEY_LIVE=", name="Сидоров телефон"))
        await s.commit()

    r = await client.get("/api/clients/search?paused=true", headers=auth_headers)
    assert r.status_code == 200, r.text
    hits = {h["client_id"]: h for h in r.json()}
    assert set(hits) == {"KEY_P1=", "KEY_P2="}
    assert all(h["paused"] and h["paused_at"] for h in hits.values())
    # заметка и конфиг подтянулись к клиенту на паузе
    assert hits["KEY_P2="]["note"] == "уволен" and hits["KEY_P2="]["has_config"]

    # запрос сужает список пауз
    r = await client.get("/api/clients/search?paused=true&q=сидоров", headers=auth_headers)
    assert [h["client_id"] for h in r.json()] == ["KEY_P1="]

    # обычный поиск находит и живого, и на паузе, пауза помечена
    r = await client.get("/api/clients/search?q=сидоров", headers=auth_headers)
    found = {h["client_id"]: h["paused"] for h in r.json()}
    assert found == {"KEY_P1=": True, "KEY_LIVE=": False}

    # без режима паузы короткий запрос по-прежнему отклоняется
    r = await client.get("/api/clients/search?q=a", headers=auth_headers)
    assert r.status_code == 422


async def test_hit_found_by_note_gets_its_name(client, auth_headers, session_factory):
    """Совпала только заметка - имя с ноды и выданный конфиг все равно подтягиваются
    (раньше такие клиенты выходили "без имени")."""
    ids = await _seed(client, auth_headers)
    async with session_factory() as s:
        s.add(AwgNote(server_id=ids["srv-a"], protocol="awg3", public_key="KEY_N=",
                      note="Болгар Иван"))
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg3", client_id="KEY_N=",
                         name="bolgar-phone"))
        s.add(AwgConfig(server_id=ids["srv-a"], protocol="awg3", public_key="KEY_N=",
                        name="bolgar-phone", config="[Interface]"))
        # чужой клиент без совпадений в выдачу не попадает
        s.add(ClientName(server_id=ids["srv-a"], protocol="awg3", client_id="KEY_X=",
                         name="someone"))
        await s.commit()

    r = await client.get("/api/clients/search?q=иван", headers=auth_headers)
    assert r.status_code == 200
    hits = r.json()
    assert [(h["client_id"], h["name"], h["note"], h["has_config"]) for h in hits] == [
        ("KEY_N=", "bolgar-phone", "Болгар Иван", True)
    ]


async def test_bulk_revoke_timeout_keeps_partial_result(
    client, auth_headers, session_factory, monkeypatch
):
    """Таймаут посреди группы: кого уже отозвали на ноде, тот отозван и в
    панели, остальные помечены поимённо, чтобы повторить только их."""
    import asyncio

    from sqlalchemy import select

    from app import expiry, nodelock, sshops

    ids = await _seed(client, auth_headers)
    sid = ids["srv-a"]
    async with session_factory() as s:
        s.add_all(ClientName(server_id=sid, protocol="openvpn", client_id=c, name=c)
                  for c in ("c1", "c2", "c3"))
        await s.commit()

    class Conn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    async def one(cid):
        if cid == "c2":
            await asyncio.sleep(10)

    async def revoker(conn, server, protocol):
        return expiry._Revoker(one)

    monkeypatch.setattr(nodelock, "OP_TIMEOUT", 0.3)
    monkeypatch.setattr(sshops, "connect", lambda *a, **k: Conn())
    monkeypatch.setattr(expiry, "_revoker", revoker)
    r = await client.post(
        "/api/clients/revoke-bulk",
        json={"items": [{"server_id": sid, "protocol": "openvpn", "client_id": c}
                        for c in ("c1", "c2", "c3")]},
        headers=auth_headers,
    )
    body = r.json()
    assert body["revoked"] == 1 and body["failed"] == 2
    assert {i["client_id"]: i["ok"] for i in body["items"]} == {"c1": True, "c2": False, "c3": False}
    async with session_factory() as s:
        left = set(await s.scalars(select(ClientName.client_id).where(ClientName.server_id == sid)))
    assert left == {"c2", "c3"}
