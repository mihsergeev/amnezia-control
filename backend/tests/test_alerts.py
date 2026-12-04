import asyncio
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import httpx
import pytest

from app import alerts, config, settings_store
from app.db import Base, create_engine_and_factory
from app.models import AppSetting, Server, ServerStatus

# «сейчас» и момент заведомо позже порога недоступности — антидребезг теперь
# ВРЕМЕННОЙ (server_down_minutes), состояние в БД, а не в памяти модуля
NOW = datetime(2026, 7, 17, 12, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(minutes=31)


async def test_checkbox_resets_old_cascade_alert(client, auth_headers):
    import json

    from app.models import Cascade

    created = await client.post(
        "/api/servers", headers=auth_headers,
        json={"name": "vpn-a", "host": "203.0.113.10"},
    )
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    assert created.json()["alerts_enabled"] is False
    async with client.session_factory() as s:
        s.add(Cascade(
            entry_server_id=sid, exit_server_id=999, transport="gre", status="ready",
            result=json.dumps({"health": {"alerted": True}, "egress": "198.51.100.1"}),
        ))
        await s.commit()
    response = await client.patch(
        f"/api/servers/{sid}", headers=auth_headers, json={"alerts_enabled": True},
    )
    assert response.status_code == 200
    async with client.session_factory() as s:
        result = json.loads((await s.get(Cascade, 1)).result)
    assert "health" not in result
    assert result["egress"] == "198.51.100.1"


@pytest.fixture
async def session(tmp_path, monkeypatch):
    db_path = (tmp_path / "al.db").as_posix()
    config.get_settings.cache_clear()
    engine, factory = create_engine_and_factory(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as s:
        s.add_all([
            Server(id=1, name="vpn-a", host="203.0.113.10", alerts_enabled=True),
            Server(id=2, name="vpn-b", host="203.0.113.11", alerts_enabled=True),
        ])
        await s.commit()
        yield s
    await engine.dispose()
    config.get_settings.cache_clear()


async def test_reconcile_alerts_on_transition(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")

    sent: list[str] = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)

    names = {1: "n1"}
    # первое наблюдение — только фиксируем статус, без алерта
    assert await alerts.reconcile(session, settings, {1: True}, names, now=NOW) == []
    assert sent == []
    # офлайн замечен, но порог (30 мин) ещё не выбран — молчим
    assert await alerts.reconcile(session, settings, {1: False}, names, now=NOW) == []
    assert sent == []
    # всё ещё офлайн через минуту — по-прежнему блип, не алертим
    assert await alerts.reconcile(
        session, settings, {1: False}, names, now=NOW + timedelta(minutes=1)
    ) == []
    assert sent == []
    # недоступен непрерывно дольше порога — вот теперь падение
    assert await alerts.reconcile(
        session, settings, {1: False}, names, now=LATER
    ) == [(1, False)]
    assert len(sent) == 1 and "недоступен" in sent[0]
    # восстановился — алерт сразу (без задержки)
    assert await alerts.reconcile(session, settings, {1: True}, names, now=LATER) == [
        (1, True)
    ]
    assert len(sent) == 2 and "онлайн" in sent[1]


async def test_reconcile_debounces_flapping_offline(session, monkeypatch):
    """Регресс на спам: нода «моргает» (офлайн 2 мин → онлайн) часами — ни одного
    алерта, т.к. непрерывной недоступности дольше порога так и не набралось."""
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    sent: list[str] = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)

    names = {1: "n1"}
    await alerts.reconcile(session, settings, {1: True}, names, now=NOW)
    # 10 циклов «упал на 2 минуты и вернулся» подряд — таймер каждый раз обнуляется
    t = NOW
    for _ in range(10):
        t += timedelta(minutes=9)
        assert await alerts.reconcile(session, settings, {1: False}, names, now=t) == []
        t += timedelta(minutes=2)
        assert await alerts.reconcile(session, settings, {1: True}, names, now=t) == []
    assert sent == []  # за полтора часа моргания — тишина, дежурного не будим


async def test_availability_retries_only_failed_channel_after_new_session(session, monkeypatch):
    from sqlalchemy.ext.asyncio import AsyncSession

    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "https://hooks.example/test")
    telegram_attempts = []
    webhook_messages = []

    def receive(request):
        import json

        payload = json.loads(request.content)
        if request.url.host == "api.telegram.org":
            telegram_attempts.append(payload["text"])
            if len(telegram_attempts) in (1, 3):
                raise httpx.ReadTimeout("temporary delivery failure", request=request)
        else:
            webhook_messages.append(payload["text"])
        return httpx.Response(200)

    client = httpx.AsyncClient
    transport = httpx.MockTransport(receive)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))

    names = {1: "vpn-a"}
    await alerts.reconcile(session, settings, {1: False}, names, now=NOW)
    assert await alerts.reconcile(session, settings, {1: False}, names, now=LATER) == [(1, False)]
    assert len(telegram_attempts) == len(webhook_messages) == 1
    engine = session.bind
    await session.close()

    async with AsyncSession(engine, expire_on_commit=False) as restarted:
        assert await alerts.reconcile(restarted, settings, {1: False}, names, now=LATER) == []
        await alerts.reconcile(restarted, settings, {1: False}, names, now=LATER)
        assert len(telegram_attempts) == 2 and len(webhook_messages) == 1
        assert all("недоступен" in msg for msg in [*telegram_attempts, *webhook_messages])
        recovered = LATER + timedelta(minutes=1)
        assert await alerts.reconcile(restarted, settings, {1: True}, names, now=recovered) == [(1, True)]
        assert await alerts.reconcile(restarted, settings, {1: True}, names, now=recovered) == []
        await alerts.reconcile(restarted, settings, {1: True}, names, now=recovered)
        assert len(telegram_attempts) == 4 and len(webhook_messages) == 2
        assert all("снова онлайн" in msg for msg in [*telegram_attempts[2:], webhook_messages[-1]])


async def test_recovery_discards_undelivered_outage(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "https://hooks.example/test")
    sent = []

    async def fake_send(cfg, text, *, html_text=None):
        channel = "telegram" if cfg["telegram_token"] else "webhook"
        sent.append((channel, text))
        return ["failed"] if channel == "telegram" else []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    names = {1: "vpn-a"}
    await alerts.reconcile(session, settings, {1: False}, names, now=NOW)
    await alerts.reconcile(session, settings, {1: False}, names, now=LATER)
    await alerts.reconcile(session, settings, {1: True}, names, now=LATER)
    await alerts.reconcile(session, settings, {1: True}, names, now=LATER)
    assert [channel for channel, _ in sent] == ["telegram", "webhook", "webhook"]
    assert "снова онлайн" in sent[-1][1]


@pytest.mark.parametrize("delivery_errors", [[], ["timeout"]])
async def test_disabling_alerts_stops_delivery_to_next_channel(
    client, auth_headers, monkeypatch, delivery_errors,
):
    settings = config.get_settings()
    created = await client.post(
        "/api/servers", headers=auth_headers,
        json={"name": "vpn-a", "host": "203.0.113.10"},
    )
    assert created.status_code == 201
    sid = created.json()["id"]
    response = await client.patch(
        f"/api/servers/{sid}", headers=auth_headers, json={"alerts_enabled": True},
    )
    assert response.status_code == 200 and response.json()["alerts_enabled"] is True
    sent = []

    async def fake_send(cfg, text, *, html_text=None):
        if cfg["telegram_token"]:
            sent.append("telegram")
            response = await client.patch(
                f"/api/servers/{sid}", headers=auth_headers, json={"alerts_enabled": False},
            )
            assert response.status_code == 200
            return delivery_errors
        sent.append("webhook")
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    async with client.session_factory() as session:
        await settings_store.set_alert_config(session, "TOKEN", "123", "https://hooks.example/test")
        await alerts.reconcile(session, settings, {sid: False}, {sid: "vpn-a"}, now=NOW)
        await alerts.reconcile(session, settings, {sid: False}, {sid: "vpn-a"}, now=LATER)
        await alerts.reconcile(session, settings, {sid: False}, {sid: "vpn-a"}, now=LATER)

    assert sent == ["telegram"]


async def test_webhook_error_does_not_disclose_url(monkeypatch, caplog):
    client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(401))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))

    url = "https://hooks.example/test?token=example-credential"
    errors = await alerts.send_alert({"webhook": url}, "test")

    assert errors == ["Webhook: HTTP 401"]
    assert "HTTP 401" in caplog.text
    assert "example-credential" not in caplog.text


async def test_opt_out_before_final_settings_snapshot_stops_delivery(
    client, auth_headers, monkeypatch,
):
    created = await client.post(
        "/api/servers", headers=auth_headers,
        json={"name": "vpn-a", "host": "203.0.113.10"},
    )
    assert created.status_code == 201
    sid = created.json()["id"]
    response = await client.patch(
        f"/api/servers/{sid}", headers=auth_headers, json={"alerts_enabled": True},
    )
    assert response.status_code == 200
    sent = AsyncMock(return_value=[])
    monkeypatch.setattr(alerts, "send_card", sent)

    async with client.session_factory() as session:
        settings = config.get_settings()
        await settings_store.set_alert_config(session, "TOKEN", "123", "")
        await alerts.reconcile(session, settings, {sid: False}, {}, now=NOW)
        reads = 0

        async def revoke_before_settings_read(statement):
            nonlocal reads
            if AppSetting.__tablename__ not in str(statement):
                return
            reads += 1
            if reads == 2:
                response = await client.patch(
                    f"/api/servers/{sid}", headers=auth_headers,
                    json={"alerts_enabled": False},
                )
                assert response.status_code == 200
                assert response.json()["alerts_enabled"] is False

        execute = session.execute
        scalar = session.scalar

        async def execute_after_revoke(statement, *args, **kwargs):
            await revoke_before_settings_read(statement)
            return await execute(statement, *args, **kwargs)

        async def scalar_after_revoke(statement, *args, **kwargs):
            await revoke_before_settings_read(statement)
            return await scalar(statement, *args, **kwargs)

        monkeypatch.setattr(session, "execute", execute_after_revoke)
        monkeypatch.setattr(session, "scalar", scalar_after_revoke)
        await alerts.reconcile(session, settings, {sid: False}, {}, now=LATER)
        assert reads == 2
    sent.assert_not_awaited()


async def test_concurrent_alert_puts_preserve_other_masked_secret_changes(
    client, auth_headers, monkeypatch,
):
    async with client.session_factory() as session:
        await settings_store.set_alert_config(
            session, "old-token", "123", "https://example.org/old-hook",
        )
    monkeypatch.setattr(alerts, "send_card", AsyncMock(return_value=[]))
    first_read = asyncio.Event()
    second_started = asyncio.Event()
    writers = set()
    snapshot = None
    read_raw = settings_store._get_raw
    write_raw = settings_store._set_raw
    save_config = settings_store.set_alert_config

    async def concurrent_read(session, key):
        nonlocal snapshot
        if key != settings_store.ALERTS_KEY or asyncio.current_task() not in writers:
            return await read_raw(session, key)
        if snapshot is not None:
            # Concurrent raw reads can observe the first writer's old snapshot.
            return snapshot
        raw = await read_raw(session, key)
        snapshot = raw
        first_read.set()
        await second_started.wait()
        return raw

    async def committed_write(session, key, value):
        nonlocal snapshot
        await write_raw(session, key, value)
        snapshot = None

    async def concurrent_save(*args, **kwargs):
        task = asyncio.current_task()
        writers.add(task)
        if len(writers) == 2:
            second_started.set()
        try:
            return await save_config(*args, **kwargs)
        finally:
            writers.remove(task)

    monkeypatch.setattr(settings_store, "_get_raw", concurrent_read)
    monkeypatch.setattr(settings_store, "_set_raw", committed_write)
    monkeypatch.setattr(settings_store, "set_alert_config", concurrent_save)
    async with asyncio.timeout(30):
        first = asyncio.create_task(client.put(
            "/api/alerts", headers=auth_headers,
            json={"telegram_token": "new-token", "telegram_chat": "123", "password": "testpass"},
        ))
        await first_read.wait()
        second = asyncio.create_task(client.put(
            "/api/alerts", headers=auth_headers,
            json={"webhook": "", "telegram_chat": "123", "password": "testpass"},
        ))
        responses = await asyncio.gather(first, second)
    assert [response.status_code for response in responses] == [200, 200]
    async with client.session_factory() as session:
        cfg = await settings_store.get_alert_config(session, config.get_settings())
        assert cfg["telegram_token"] == "new-token"
        assert cfg["webhook"] == ""
        raw = json.loads((await session.get(AppSetting, settings_store.ALERTS_KEY)).value)
        assert "webhook" in raw["empty_overrides"]


@pytest.mark.parametrize("legacy_blanks", [False, True])
@pytest.mark.parametrize("null_secrets", [False, True])
async def test_masked_settings_preserve_env_rotation_and_explicit_clear(
    client, auth_headers, monkeypatch, legacy_blanks, null_secrets,
):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "alert_telegram_token", "environment-token")
    monkeypatch.setattr(settings, "alert_telegram_chat", "42")
    monkeypatch.setattr(settings, "alert_webhook", "https://example.org/environment-hook")
    monkeypatch.setattr(alerts, "send_card", AsyncMock(return_value=[]))
    if legacy_blanks:
        async with client.session_factory() as session:
            session.add(AppSetting(key=settings_store.ALERTS_KEY, value=json.dumps({
                "telegram_token": "", "telegram_chat": "", "webhook": "",
            })))
            await session.commit()

    response = await client.get("/api/alerts", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["telegram_token_set"] and response.json()["webhook_set"]
    assert response.json()["telegram_chat"] == "42"

    body = {"telegram_chat": "42", "lang": "en", "password": "testpass"}
    if null_secrets:
        body.update(telegram_token=None, webhook=None)
    response = await client.put("/api/alerts", headers=auth_headers, json=body)
    assert response.status_code == 200
    async with client.session_factory() as session:
        raw = json.loads((await session.get(AppSetting, settings_store.ALERTS_KEY)).value)
        for key in ("telegram_token", "webhook"):
            if legacy_blanks:
                assert raw[key] == ""
            else:
                assert key not in raw

    settings.alert_telegram_token = "rotated-token"
    settings.alert_webhook = "https://example.org/rotated-hook"
    async with client.session_factory() as session:
        cfg = await settings_store.get_alert_config(session, settings)
        assert cfg["telegram_token"] == settings.alert_telegram_token
        assert cfg["webhook"] == settings.alert_webhook

    response = await client.put("/api/alerts", headers=auth_headers, json={
        "telegram_token": "", "telegram_chat": "", "webhook": "", "password": "testpass",
    })
    assert response.status_code == 200 and response.json()["enabled"] is False
    body["telegram_chat"] = ""
    response = await client.put("/api/alerts", headers=auth_headers, json=body)
    assert response.status_code == 200 and response.json()["enabled"] is False
    response = await client.get("/api/alerts", headers=auth_headers)
    assert response.status_code == 200 and response.json()["enabled"] is False
    async with client.session_factory() as session:
        cfg = await settings_store.get_alert_config(session, settings)
        assert cfg["telegram_token"] == cfg["telegram_chat"] == cfg["webhook"] == ""


async def test_recipient_change_does_not_reuse_delivery_receipt(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "https://hooks.example/test")
    sent = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append((cfg.get("telegram_chat") or cfg["webhook"], text))
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    await alerts.reconcile(session, settings, {1: False}, {}, now=NOW)
    await alerts.reconcile(session, settings, {1: False}, {}, now=LATER)
    await settings_store.set_alert_config(session, "TOKEN", "456", "https://hooks.example/test")
    await alerts.reconcile(session, settings, {1: True}, {}, now=LATER)
    assert [dest for dest, _ in sent] == ["123", "https://hooks.example/test", "https://hooks.example/test"]
    assert "снова онлайн" in sent[-1][1]


async def test_config_change_during_send_skips_old_pending_destination(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "https://hooks.example/test")
    sent = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(cfg)
        await settings_store.set_alert_config(session, "TOKEN", "123", "")
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    await alerts.reconcile(session, settings, {1: False}, {}, now=NOW)
    await alerts.reconcile(session, settings, {1: False}, {}, now=LATER)
    assert len(sent) == 1 and sent[0]["telegram_token"]


async def test_partial_observation_preserves_other_server_outage(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    sent = AsyncMock(return_value=[])
    monkeypatch.setattr(alerts, "send_card", sent)
    await alerts.reconcile(session, settings, {1: False, 2: False}, {}, now=NOW)
    await alerts.reconcile(session, settings, {1: False}, {}, now=LATER)
    assert await session.get(ServerStatus, 2) is not None
    await alerts.reconcile(session, settings, {2: False}, {}, now=LATER)
    assert sent.await_count == 2


@pytest.mark.parametrize("receipt", [None, {"telegram": True}])
async def test_legacy_receipt_does_not_notify_unknown_recipient(session, monkeypatch, receipt):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    session.add(ServerStatus(server_id=1, online=False, changed_at=NOW, availability_alerts=receipt))
    await session.commit()
    sent = AsyncMock(return_value=[])
    monkeypatch.setattr(alerts, "send_card", sent)
    await alerts.reconcile(session, settings, {1: True}, {}, now=LATER)
    sent.assert_not_awaited()


async def test_reconcile_no_alert_when_unconfigured(session, monkeypatch):
    settings = config.get_settings()

    sent: list[str] = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)

    names = {1: "n1"}
    await alerts.reconcile(session, settings, {1: True}, names, now=NOW)
    # переход (после порога недоступности) есть, но каналы не настроены → send не зовём
    await alerts.reconcile(session, settings, {1: False}, names, now=NOW)
    assert await alerts.reconcile(
        session, settings, {1: False}, names, now=LATER
    ) == [(1, False)]
    assert sent == []


async def test_disabled_server_stays_neutral_until_checkbox_enabled(session, monkeypatch):
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    sent = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    names = {1: "vpn-a"}
    server = await session.get(Server, 1)
    server.alerts_enabled = False
    await session.commit()
    assert await alerts.reconcile(session, settings, {1: False}, names, now=NOW) == []
    assert await alerts.reconcile(session, settings, {1: False}, names, now=LATER) == []
    row = await session.get(ServerStatus, 1)
    assert row.online is True and row.down_since is None
    assert sent == []

    # После включения полный порог начинается заново.
    start = LATER + timedelta(minutes=1)
    server.alerts_enabled = True
    await session.commit()
    assert await alerts.reconcile(session, settings, {1: False}, names, now=start) == []
    assert await alerts.reconcile(
        session, settings, {1: False}, names,
        now=start + timedelta(minutes=31),
    ) == [(1, False)]
    assert len(sent) == 1 and "недоступен" in sent[0]


async def test_down_alert_carries_panel_link(session, monkeypatch):
    """В алерте должна быть ссылка на панель: в Telegram — кликабельным именем
    (HTML), вебхуку — отдельной строкой. Имя экранируется."""
    settings = config.get_settings()
    settings.panel_url = "https://acontrol.example/"
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    sent: list[tuple[str, str | None]] = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append((text, html_text))
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)

    names = {1: "srv<&>"}
    await alerts.reconcile(session, settings, {1: True}, names, now=NOW)
    await alerts.reconcile(session, settings, {1: False}, names, now=NOW)
    assert await alerts.reconcile(
        session, settings, {1: False}, names, now=LATER
    ) == [(1, False)]

    plain, html_text = sent[0]
    assert "https://acontrol.example" in plain  # вебхуку — ссылка строкой
    assert '<a href="https://acontrol.example">' in html_text  # TG — кликабельно
    assert "srv&lt;&amp;&gt;" in html_text  # имя экранировано
    assert "больше 30 мин" in plain  # видно, что это не блип


async def test_alerts_api_roundtrip(
    client: httpx.AsyncClient, auth_headers: dict[str, str], monkeypatch
):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "alert_telegram_token", "environment-token")
    monkeypatch.setattr(settings, "alert_telegram_chat", "42")
    monkeypatch.setattr(settings, "alert_webhook", "https://example.org/environment-hook")
    monkeypatch.setattr(alerts, "send_card", AsyncMock(return_value=[]))

    r = await client.get("/api/alerts", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["enabled"] is True

    r = await client.put(
        "/api/alerts",
        headers=auth_headers,
        json={"telegram_token": "test-token", "telegram_chat": "42", "webhook": "https://example.org/test-hook",
              "password": "testpass"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is True
    assert body["telegram_token_set"] and body["webhook_set"]
    assert "telegram_token" not in body and "webhook" not in body

    r = await client.get("/api/alerts", headers=auth_headers)
    assert r.json() == body

    r = await client.put(
        "/api/alerts", headers=auth_headers,
        json={"telegram_chat": "42", "lang": "en", "password": "testpass"},
    )
    assert r.status_code == 200
    assert r.json()["telegram_token_set"] and r.json()["webhook_set"]
    assert (await client.post("/api/alerts/test", headers=auth_headers)).status_code == 200
    config = alerts.send_card.await_args.args[0]
    assert config["telegram_token"] == "test-token"
    assert config["webhook"] == "https://example.org/test-hook"

    r = await client.put(
        "/api/alerts", headers=auth_headers,
        json={"telegram_token": "", "webhook": "", "password": "testpass"},
    )
    assert r.status_code == 200
    assert not r.json()["telegram_token_set"] and not r.json()["webhook_set"]
    assert not r.json()["enabled"]


async def test_alerts_test_requires_config(
    client: httpx.AsyncClient, auth_headers: dict[str, str]
):
    r = await client.post("/api/alerts/test", headers=auth_headers)
    assert r.status_code == 400


def test_card_layout() -> None:
    card = alerts.Card("crit", "🖥", "Сервер недоступен больше 30 мин", "детали", subject="vpn<a>")
    plain, html_text = card.render("https://panel.example/")
    assert plain.splitlines() == [
        "🔴🖥 vpn<a>", "Сервер недоступен больше 30 мин", "детали", "https://panel.example",
    ]
    assert html_text.splitlines() == [
        '🔴🖥 <a href="https://panel.example">vpn&lt;a&gt;</a>',
        "<b>Сервер недоступен больше 30 мин</b>", "детали",
    ]
    # алерт самой панели подписан ее доменом: в общем чате видно, какая панель
    panel_card = alerts.Card("warn", "🔑", "Сменен пароль «admin»", "с 203.0.113.5")
    assert panel_card.render("https://acontrol.example.org")[0].splitlines()[0] == "⚠️🔑 acontrol.example.org"
    assert panel_card.render("")[0].splitlines()[0] == "⚠️🔑 Amnezia Control"


def test_every_alert_text_has_english() -> None:
    """Каждый шаблон alerts.t(...) в коде есть в словаре EN: иначе при английских
    алертах строка уйдет по-русски."""
    import ast
    import pathlib

    from app import cascade

    missing = []
    for path in pathlib.Path("app").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            f = node.func
            is_t = (isinstance(f, ast.Attribute) and f.attr == "t"
                    and isinstance(f.value, ast.Name) and f.value.id == "alerts") or (
                isinstance(f, ast.Name) and f.id == "t" and path.name in ("alerts.py", "cascadewatch.py"))
            arg = node.args[0]
            if is_t and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if arg.value not in alerts.EN:
                    missing.append(f"{path}: {arg.value}")
    for kv in ({"gw": "no"}, {"gw": "yes"}, {"gw": "yes", "tun": "UP"},
               {"gw": "yes", "tun": "UP", "tproxy": "active"}):
        ok, reason = cascade.health("gre", kv, {"egress": ""})
        if reason and reason not in alerts.EN:
            missing.append(f"cascade.health: {reason}")
    assert missing == []


def test_card_in_english() -> None:
    card = alerts.Card(
        "crit", "", alerts.t("Каскад не работает больше {mins} мин", mins=10),
        alerts.t("{reason}, выход {exit}", reason=alerts.t("нет GRE-туннеля"), exit="fi-exit"),
        subject="vpn-b",
    )
    assert card.render("", "en")[0].splitlines() == [
        "🔴 vpn-b", "Cascade down for over 10 min", "no GRE tunnel, exit fi-exit",
    ]
    assert card.render("", "ru")[0].splitlines()[1] == "Каскад не работает больше 10 мин"
    # обычная строка с фигурными скобками идет как есть
    raw = alerts.Card("crit", "", alerts.t("Авто-бэкап не создан"), "OSError: {x}")
    assert raw.render("", "en")[0].splitlines()[1:] == ["Auto-backup failed", "OSError: {x}"]


async def test_first_seen_offline_then_online_is_silent(session, monkeypatch):
    """Сервер только добавили и он сначала офлайн: поднялся - "снова онлайн"
    без падения не шлем; молчит дольше порога - обычный алерт о падении."""
    settings = config.get_settings()
    await settings_store.set_alert_config(session, "TOKEN", "123", "")
    sent: list[str] = []

    async def fake_send(cfg, text, *, html_text=None):
        sent.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    names = {1: "vpn-a", 2: "vpn-b"}
    assert await alerts.reconcile(session, settings, {1: False, 2: False}, names, now=NOW) == []
    assert await alerts.reconcile(
        session, settings, {1: True, 2: False}, names, now=NOW + timedelta(minutes=5)
    ) == []
    assert sent == []
    assert await alerts.reconcile(
        session, settings, {1: True, 2: False}, names, now=LATER
    ) == [(2, False)]
    assert len(sent) == 1 and "недоступен" in sent[0]


@pytest.mark.parametrize("topic, thread", [("", None), ("17", 17), (" 17 ", 17), ("abc", None)])
async def test_telegram_topic_goes_to_message_thread(monkeypatch, topic, thread):
    client = httpx.AsyncClient
    payloads = []

    def handler(request):
        payloads.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))
    cfg = {"telegram_token": "fixture-token", "telegram_chat": "-100123", "telegram_topic": topic}

    assert await alerts.send_alert(cfg, "test") == []
    assert payloads[0]["chat_id"] == "-100123"
    assert payloads[0].get("message_thread_id") == thread


def test_topic_keeps_delivery_identity_of_panels_without_topics():
    base = {"telegram_token": "fixture-token", "telegram_chat": "42", "telegram_api": "", "webhook": ""}
    without = alerts._availability_channels(base)
    assert alerts._availability_channels({**base, "telegram_topic": ""}).keys() == without.keys()
    assert alerts._availability_channels({**base, "telegram_topic": "7"}).keys() != without.keys()


async def test_alert_settings_store_topic(client, auth_headers, monkeypatch):
    settings = config.get_settings()
    monkeypatch.setattr(settings, "alert_telegram_topic", "5")
    monkeypatch.setattr(alerts, "send_card", AsyncMock(return_value=[]))

    response = await client.get("/api/alerts", headers=auth_headers)
    assert response.status_code == 200 and response.json()["telegram_topic"] == "5"

    body = {"telegram_token": "fixture-token", "telegram_chat": "-100123", "password": "testpass"}
    response = await client.put("/api/alerts", headers=auth_headers, json={**body, "telegram_topic": " 17 "})
    assert response.status_code == 200 and response.json()["telegram_topic"] == "17"

    # a client that does not send the field keeps the saved topic
    response = await client.put("/api/alerts", headers=auth_headers, json=body)
    assert response.status_code == 200 and response.json()["telegram_topic"] == "17"

    response = await client.put("/api/alerts", headers=auth_headers, json={**body, "telegram_topic": "general"})
    assert response.status_code == 422

    # cleared in the form: the main chat, not the env default
    response = await client.put("/api/alerts", headers=auth_headers, json={**body, "telegram_topic": ""})
    assert response.status_code == 200 and response.json()["telegram_topic"] == ""
    async with client.session_factory() as session:
        cfg = await settings_store.get_alert_config(session, settings)
        assert cfg["telegram_topic"] == ""
