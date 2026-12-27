import json
import os
import shutil
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest

from app import alerts, cascade, cascade_awg, cascade_observations, cascadewatch, config, settings_store
from app.api import cascades
from app.db import Base, create_engine_and_factory
from app.models import Cascade, Server

NOW = datetime(2026, 10, 28, 12, 0, tzinfo=timezone.utc)
OK = "CASCADE_GW=yes\nCASCADE_TPROXY=active\nCASCADE_TUN=UNKNOWN\nCASCADE_EGRESS=198.51.100.3\nCASCADE_RU=203.0.113.2\n"
OK += "CASCADE_CLIENT=198.51.100.3\nCASCADE_DIRECT=203.0.113.2\n"
NO_EXIT = "CASCADE_GW=yes\nCASCADE_TPROXY=active\nCASCADE_TUN=UNKNOWN\nCASCADE_EGRESS=\nCASCADE_RU=203.0.113.2\n"


@pytest.fixture
async def factory(tmp_path):
    config.get_settings.cache_clear()
    engine, factory = create_engine_and_factory(
        f"sqlite+aiosqlite:///{(tmp_path / 'w.db').as_posix()}"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as s:
        for sid, name in ((1, "vpn-b"), (2, "fi-exit")):
            s.add(Server(id=sid, name=name, host=f"203.0.113.{sid}", ssh_port=22,
                         ssh_user="acontrol", alerts_enabled=True))
        s.add(Cascade(id=1, entry_server_id=1, exit_server_id=2, transport="gre", status="ready"))
        await s.commit()
        await settings_store.set_alert_config(s, "TOKEN", "123", "")
    yield factory
    await engine.dispose()
    config.get_settings.cache_clear()


@pytest.fixture
def sent(monkeypatch):
    out: list[str] = []

    async def fake_send(cfg, text, *, html_text=None):
        out.append(text)
        return []

    monkeypatch.setattr(alerts, "send_alert", fake_send)
    return out


def _check(text):
    async def run(entry):
        if isinstance(text, Exception):
            raise text
        return text
    return run


async def _health(factory) -> dict:
    async with factory() as s:
        return json.loads((await s.get(Cascade, 1)).result or "{}").get("health", {})


def test_health_reasons() -> None:
    kv = cascade.parse_kv(OK)
    assert cascade.health("gre", kv, cascade.check_result(kv)) == (True, "")
    kv = cascade.parse_kv(NO_EXIT)
    assert cascade.health("gre", kv, cascade.check_result(kv))[1] == "шлюз не получил внешний адрес от сервисов проверки"
    kv = cascade.parse_kv(OK.replace("CASCADE_TUN=UNKNOWN", "CASCADE_TUN="))
    assert cascade.health("gre", kv, cascade.check_result(kv)) == (False, "нет GRE-туннеля")
    assert cascade.health("vless", kv, cascade.check_result(kv)) == (True, "")
    kv = cascade.parse_kv(OK.replace("CASCADE_TUN=UNKNOWN", "CASCADE_TUN=DOWN"))
    assert cascade.health("gre", kv, cascade.check_result(kv)) == (False, "GRE-туннель выключен")


async def test_awg_watcher_rechecks_exit_after_independent_rollback(factory, monkeypatch):
    async with factory() as session:
        row = await session.get(Cascade, 1)
        row.transport = "awg"
        row.params = json.dumps({"runtime_layout": 2, "runtime_owner": "a" * 32})
        await session.commit()
    sides = []
    revisions = {}
    exit_checks = {}

    @asynccontextmanager
    async def connect(_family, server_id, _manager, **_options):
        class Conn:
            async def run(self, command, *, check, timeout):
                assert check and timeout == 25
                sides.append((server_id, command))
                revisions[server_id] = cascade_awg.RUNTIME_REV

        yield Conn()

    monkeypatch.setattr(cascadewatch.cascadejob, "connect", lambda *_: None)
    monkeypatch.setattr(cascadewatch.nodelock, "connect", connect)
    settings = config.get_settings()
    async def check(entry):
        return OK + f"CASCADE_ENCRYPTION=awg\nCASCADE_AWG=yes\nCASCADE_AWGREV={revisions.get(entry.id, '')}\n"

    async def cycle(now):
        await cascadewatch.watch_once(factory, settings, now=now, check=check, awg_exit_checks=exit_checks)

    await cycle(NOW)
    assert [server_id for server_id, _ in sides] == [2, 1]
    assert cascade_awg.resources(1)["script"] in sides[0][1]
    assert cascade_awg.SCRIPT in sides[1][1]
    assert "org.amnezia.control.owner" in sides[0][1] and "a" * 32 in sides[0][1]

    revisions[2] = "1"
    await cycle(NOW + timedelta(minutes=2))
    assert len(sides) == 2
    assert revisions[2] == "1"

    await cycle(NOW + cascadewatch.AWG_EXIT_RECHECK)
    assert [server_id for server_id, _ in sides] == [2, 1, 2]
    assert revisions[2] == cascade_awg.RUNTIME_REV

    revisions[1] = "1"
    await cycle(NOW + cascadewatch.AWG_EXIT_RECHECK + timedelta(minutes=2))
    assert [server_id for server_id, _ in sides] == [2, 1, 2, 2, 1]


async def test_awg_watcher_dates_paths_before_runtime_work(factory, monkeypatch):
    observed_at = NOW
    updated_at = NOW + timedelta(seconds=1)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return observed_at

    async def update_runtime(*_args, **_kwargs):
        nonlocal observed_at
        observed_at = updated_at + timedelta(seconds=1)
        async with factory() as s:
            c = await s.get(Cascade, 1)
            c.result = json.dumps({"egress": "198.51.100.9", "checked_at": updated_at.isoformat()})
            await s.commit()
        return True

    async with factory() as s:
        (await s.get(Cascade, 1)).transport = "awg"
        await s.commit()
    monkeypatch.setattr(cascadewatch, "datetime", Clock)
    monkeypatch.setattr(cascadewatch, "ensure_awg_runtime", update_runtime)
    await cascadewatch.watch_once(factory, config.get_settings(), check=_check(OK + "CASCADE_AWG=yes\n"))
    async with factory() as s:
        result = json.loads((await s.get(Cascade, 1)).result)
    assert result["checked_at"] == updated_at.isoformat() and result["egress"] == "198.51.100.9"
    assert result["health"]["checked_at"] == NOW.isoformat()


async def test_alert_only_after_grace_and_once(factory, sent) -> None:
    settings = config.get_settings()
    grace = settings.cascade_down_minutes
    for minutes in (0, 4, grace - 1):
        await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=minutes),
                                      check=_check(NO_EXIT))
    assert sent == []  # короткий отказ дежурного не будит
    h = await _health(factory)
    assert h["ok"] is False and h["since"] == NOW.isoformat()
    for minutes in (grace, grace + 2, grace + 30):
        await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=minutes),
                                      check=_check(NO_EXIT))
    assert len(sent) == 1
    assert sent[0].splitlines()[:3] == [
        "🔴 vpn-b", "Каскад не работает больше 10 мин",
        "шлюз не получил внешний адрес от сервисов проверки, выход fi-exit",
    ]
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=50),
                                  check=_check(OK.replace("CASCADE_CLIENT=198.51.100.3", "CASCADE_CLIENT=")))
    assert len(sent) == 1 and (await _health(factory))["ok"] is False
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=60), check=_check(OK))
    assert len(sent) == 2 and "снова работает" in sent[1]
    assert (await _health(factory))["ok"] is True


async def test_short_failure_resets_and_ssh_errors_are_ignored(factory, sent) -> None:
    settings = config.get_settings()
    grace = settings.cascade_down_minutes
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(NO_EXIT))
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=2), check=_check(OK))
    # серия прервалась: отсчет заново, восстановления без аварии тоже не шлем
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=grace + 1),
                                  check=_check(NO_EXIT))
    assert sent == []
    assert (await _health(factory))["since"] == (NOW + timedelta(minutes=grace + 1)).isoformat()
    # вход недоступен по SSH: состояние не трогаем, алерта о каскаде нет
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(hours=5),
                                  check=_check(OSError("timed out")))
    assert sent == [] and (await _health(factory))["ok"] is False


async def test_cascade_alerts_require_checkbox_on_either_server(factory, sent) -> None:
    async with factory() as s:
        (await s.get(Server, 1)).alerts_enabled = False
        (await s.get(Server, 2)).alerts_enabled = False
        await s.commit()
    settings = config.get_settings()
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(NO_EXIT))
    await cascadewatch.watch_once(
        factory, settings,
        now=NOW + timedelta(minutes=settings.cascade_down_minutes + 1),
        check=_check(NO_EXIT),
    )
    assert sent == []
    health = await _health(factory)
    assert health["alerted"] is False


async def test_checkbox_disabled_during_ssh_check_stays_silent(factory, sent) -> None:
    settings = config.get_settings()
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(NO_EXIT))

    async def check(entry):
        async with factory() as s:
            (await s.get(Server, 1)).alerts_enabled = False
            (await s.get(Server, 2)).alerts_enabled = False
            await s.commit()
        return NO_EXIT

    await cascadewatch.watch_once(
        factory, settings,
        now=NOW + timedelta(minutes=settings.cascade_down_minutes + 1), check=check,
    )
    assert sent == []
    assert (await _health(factory))["alerted"] is False


async def test_not_ready_cascade_is_not_checked(factory, sent) -> None:
    async with factory() as s:
        (await s.get(Cascade, 1)).status = "installing"
        await s.commit()
    calls = []

    async def check(entry):
        calls.append(entry.id)
        return NO_EXIT

    await cascadewatch.watch_once(factory, config.get_settings(), now=NOW, check=check)
    assert calls == []


@pytest.mark.parametrize(("installed_country", "expected_country"), [("RU", "RU"), ("", "FI")])
async def test_watch_checks_the_installed_entry_country(factory, monkeypatch, installed_country, expected_country):
    async with factory() as session:
        row = await session.get(Cascade, 1)
        row.params = json.dumps({"entry_country": installed_country} if installed_country else {})
        (await session.get(Server, 1)).country = "FI"
        await session.commit()

    @asynccontextmanager
    async def connect(*_args):
        yield object()

    countries = []

    async def run_check(_conn, country, **_kwargs):
        countries.append(country)
        return OK

    monkeypatch.setattr(cascadewatch.cascadejob, "connect", connect)
    monkeypatch.setattr(cascade, "run_check", run_check)
    await cascadewatch.watch_once(factory, config.get_settings(), now=NOW)
    assert countries == [expected_country]
    assert (await _health(factory))["ok"] is True


async def test_missing_crypto_proof_is_cleared_even_when_egress_fails(factory, sent) -> None:
    async with factory() as session:
        c = await session.get(Cascade, 1)
        c.result = json.dumps({"encryption": "awg", "encrypted": True, "handshake_age": 10})
        await session.commit()
    await cascadewatch.watch_once(factory, config.get_settings(), now=NOW, check=_check(NO_EXIT))
    async with factory() as session:
        result = json.loads((await session.get(Cascade, 1)).result)
    assert result["encryption"] == "unknown"
    assert result["encrypted"] is None and result["handshake_age"] is None


async def test_cascade_changed_during_check(factory, sent) -> None:
    """Пока шла SSH-проверка, второй каскад удалили, а у третьего прошла ручная
    проверка: удаленный пропускаем, свежий result не затираем."""
    from sqlalchemy import delete

    newer = (NOW + timedelta(seconds=1)).isoformat()
    manual = {"egress": "198.51.100.9", "client": "198.51.100.9", "checked_at": newer,
              "manual_check": {"ok": True, "checked_at": newer}}
    async with factory() as s:
        for sid in (3, 4, 5, 6):
            s.add(Server(id=sid, name=f"vpn-{sid}", host=f"203.0.113.{sid}",
                         ssh_port=22, ssh_user="acontrol"))
        s.add(Cascade(id=2, entry_server_id=3, exit_server_id=4, transport="gre", status="ready"))
        s.add(Cascade(id=3, entry_server_id=5, exit_server_id=6, transport="gre", status="ready",
                      result=json.dumps({"egress": "old"})))
        await s.commit()

    async def check(entry):
        if entry.id == 1:
            async with factory() as s:
                await s.execute(delete(Cascade).where(Cascade.id == 2))
                c = await s.get(Cascade, 3)
                c.result = json.dumps(manual)
                await s.commit()
        return NO_EXIT if entry.id == 5 else OK

    await cascadewatch.watch_once(factory, config.get_settings(), now=NOW, check=check)
    async with factory() as s:
        assert await s.get(Cascade, 2) is None
        res = json.loads((await s.get(Cascade, 3)).result)
    assert res["health"]["ok"] is False and res["health"]["checked_at"] == NOW.isoformat()
    assert {key: res[key] for key in manual} == manual


async def test_manual_check_preserves_watchdog_transitions(factory, sent, monkeypatch):
    settings = config.get_settings()
    start = datetime.now(timezone.utc) - timedelta(minutes=settings.cascade_down_minutes + 1)
    await cascadewatch.watch_once(factory, settings, now=start, check=_check(NO_EXIT))

    @asynccontextmanager
    async def locked(_server):
        yield object()

    async def no_geo(_host, _ip):
        return None

    async def run_check(_conn, _country):
        # A periodic probe reached the DB after the manual request read the row.
        await cascadewatch.watch_once(factory, settings, check=_check(NO_EXIT))
        return OK

    monkeypatch.setattr(cascades, "_locked", locked)
    monkeypatch.setattr(cascade, "run_check", run_check)
    monkeypatch.setattr(cascades.server_ops, "describe_egress", no_geo)
    async with factory() as s:
        response = await cascades.check(1, None, s)
        item = (await cascades.list_cascades(None, s))[0]
    assert response.ok is True and item.result["manual_check"]["ok"] is True
    assert item.result["health"]["alerted"] is True and len(sent) == 1
    await cascadewatch.watch_once(factory, settings, check=_check(NO_EXIT))
    assert len(sent) == 1
    await cascadewatch.watch_once(factory, settings, check=_check(OK))
    assert len(sent) == 2 and "снова работает" in sent[1]

    async def failed_check(_conn, _country):
        return NO_EXIT

    monkeypatch.setattr(cascade, "run_check", failed_check)
    async with factory() as s:
        response = await cascades.check(1, None, s)
        item = (await cascades.list_cascades(None, s))[0]
    assert response.ok is False and item.result["manual_check"]["ok"] is False
    assert item.result["health"]["ok"] is True and len(sent) == 2


async def test_watchdog_cas_retries_without_losing_concurrent_manual_result(factory, sent, monkeypatch):
    save = cascade_observations.save
    attempts = 0
    newer = (NOW + timedelta(seconds=1)).isoformat()
    manual = {"ok": True, "checked_at": newer}

    async def race(session, generation, old, result):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            async with factory() as other:
                c = await other.get(Cascade, 1)
                c.result = json.dumps({"manual_check": manual, "checked_at": newer, "egress": "198.51.100.9"})
                await other.commit()
        return await save(session, generation, old, result)

    monkeypatch.setattr(cascade_observations, "save", race)
    await cascadewatch.watch_once(factory, config.get_settings(), now=NOW, check=_check(NO_EXIT))
    async with factory() as s:
        item = (await cascades.list_cascades(None, s))[0]
    assert attempts == 2
    assert item.result["manual_check"] == manual and item.result["egress"] == "198.51.100.9"
    assert item.result["health"]["ok"] is False


async def test_manual_check_rejects_result_after_route_change(factory, monkeypatch):
    from fastapi import HTTPException

    @asynccontextmanager
    async def locked(_server):
        yield object()

    async def run_check(_conn, _country):
        async with factory() as s:
            c = await s.get(Cascade, 1)
            c.params = json.dumps({"routes": [{"destination": "example.test", "via": "entry"}]})
            await s.commit()
        return NO_EXIT

    monkeypatch.setattr(cascades, "_locked", locked)
    monkeypatch.setattr(cascade, "run_check", run_check)
    async with factory() as s:
        with pytest.raises(HTTPException) as error:
            await cascades.check(1, None, s)
    assert error.value.status_code == 409
    async with factory() as s:
        item = (await cascades.list_cascades(None, s))[0]
    assert item.result == {} and item.routes[0].destination == "example.test"


async def test_gateway_on_the_old_dns_strategy_is_moved_once(factory, sent) -> None:
    """An entry on IPIfNonMatch resolved unmatched client site names with its own
    system resolver. The watch moves such a gateway; an AsIs gateway is left alone."""
    settings = config.get_settings()
    moved = []

    async def move(c, entry, settings):
        moved.append((c.id, entry.id))

    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(OK + "CASCADE_DNSSTRATEGY=IPIfNonMatch\n"),
                                  move_strategy=move)
    assert moved == [(1, 1)]
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(OK + "CASCADE_DNSSTRATEGY=AsIs\n"),
                                  move_strategy=move)
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(OK), move_strategy=move)
    assert moved == [(1, 1)]

    async def broken(c, entry, settings):
        raise OSError("entry unreachable")

    # A failed move never breaks the health check; the next round tries again.
    await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=1),
                                  check=_check(OK + "CASCADE_DNSSTRATEGY=IPIfNonMatch\n"), move_strategy=broken)
    assert (await _health(factory)).get("ok") is True


async def test_gateway_on_geoip_private_is_moved(factory, sent) -> None:
    """geoip:private came from the downloaded geo databases. A gateway still on it
    is moved to the explicit list; one already on the list is left alone."""
    settings = config.get_settings()
    moved = []

    async def move(c, entry, settings):
        moved.append(c.id)

    await cascadewatch.watch_once(factory, settings, now=NOW,
                                  check=_check(OK + "CASCADE_DNSSTRATEGY=AsIs\nCASCADE_PRIVATERULE=geoip\n"),
                                  move_strategy=move)
    assert moved == [1]
    await cascadewatch.watch_once(factory, settings, now=NOW,
                                  check=_check(OK + "CASCADE_DNSSTRATEGY=AsIs\nCASCADE_PRIVATERULE=explicit\n"),
                                  move_strategy=move)
    assert moved == [1]


async def test_watch_hands_the_accepted_geo_pin_to_gateways(factory, sent) -> None:
    settings = config.get_settings()
    pushed = []

    async def push(c, entry, pin, settings, first):
        pushed.append((c.id, pin.split()[0]))

    current = OK + "CASCADE_REV=8\n"
    # nothing accepted yet: gateways keep their own databases
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(current), push_pin=push)
    assert pushed == []
    pin = {"tag": "202611241408", "sha256": {"geoip.dat": "a" * 64, "geosite.dat": "b" * 64}}
    async with factory() as s:
        await settings_store.set_cascade_geo(s, {"accepted": pin})
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(current + "CASCADE_GEOPIN=\n"), push_pin=push)
    assert pushed == [(1, "202611241408")]
    await cascadewatch.watch_once(factory, settings, now=NOW,
                                  check=_check(current + "CASCADE_GEOPIN=202611230154\n"), push_pin=push)
    assert pushed[-1] == (1, "202611241408") and len(pushed) == 2
    await cascadewatch.watch_once(factory, settings, now=NOW,
                                  check=_check(current + "CASCADE_GEOPIN=202611241408\n"), push_pin=push)
    assert len(pushed) == 2
    # a gateway that is not running gets the pin with its next install or heal, not now
    await cascadewatch.watch_once(factory, settings, now=NOW,
                                  check=_check(current.replace("CASCADE_GW=yes", "CASCADE_GW=no")), push_pin=push)
    assert len(pushed) == 2


def test_new_gateways_never_resolve_names_themselves() -> None:
    from app import cascade_routes

    for transport in ("gre", "awg"):
        cfg = json.loads(cascade.entry_gateway_config(transport, "203.0.113.9", {}, country="ru"))
        assert cfg["routing"]["domainStrategy"] == "AsIs" and "dns" not in cfg
        assert cfg["inbounds"][0]["sniffing"]["routeOnly"] is True
    assert "CASCADE_DNSSTRATEGY=" in cascade.build_check_command("ru")
    assert "config['routing']['domainStrategy'] = 'AsIs'" in cascade_routes._UPDATE


async def test_awg_runtime_upgrade_does_not_wait_for_a_busy_exit(monkeypatch):
    """An install on a shared exit holds its lock for many minutes. The helper
    upgrade is postponed to the next check instead of stalling the check."""
    import asyncio

    from app import cascadejob, nodelock

    def no_ssh(server, settings):
        raise AssertionError("must not connect to a busy node")

    monkeypatch.setattr(cascadejob, "connect", lambda server, settings: no_ssh_cm())

    @asynccontextmanager
    async def no_ssh_cm():
        no_ssh(None, None)
        yield

    c = Cascade(id=5, entry_server_id=1, exit_server_id=2, transport="awg", status="ready",
                params=json.dumps({"runtime_owner": "0" * 32}))
    entry, exit_ = Server(id=1, host="192.0.2.1"), Server(id=2, host="192.0.2.2")
    kv = {"encryption": "awg", "awgrev": "old"}
    held, release = asyncio.Event(), asyncio.Event()

    async def install_on_exit():
        async with nodelock.hold("cascade", exit_.id):
            held.set()
            await release.wait()

    holder = asyncio.create_task(install_on_exit())
    await held.wait()
    try:
        async with asyncio.timeout(5):
            assert await cascadewatch.ensure_awg_runtime(
                c, entry, exit_, config.get_settings(), kv, manual=True) is False
    finally:
        release.set()
        await holder


async def test_undelivered_cascade_alert_is_repeated(factory, monkeypatch) -> None:
    calls = []

    async def send(cfg, text, *, html_text=None):
        calls.append(text)
        return ["Telegram: HTTP 502"] if len(calls) in (1, 3) else []

    monkeypatch.setattr(alerts, "send_alert", send)
    settings = config.get_settings()
    grace = settings.cascade_down_minutes
    for minutes in (0, grace, grace + 2, grace + 4):
        await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=minutes), check=_check(NO_EXIT))
    assert len(calls) == 2  # down: refused, delivered, then silence
    for minutes in (40, 42, 44):
        await cascadewatch.watch_once(factory, settings, now=NOW + timedelta(minutes=minutes), check=_check(OK))
    assert len(calls) == 4 and "снова работает" in calls[-1]


async def test_working_gateway_after_a_failed_reinstall_is_watched_again(factory, sent) -> None:
    async def state(status, result):
        async with factory() as s:
            row = await s.get(Cascade, 1)
            row.status, row.error, row.result = status, "boom", json.dumps(result)
            await s.commit()

    async def status():
        async with factory() as s:
            return (await s.get(Cascade, 1)).status

    settings = config.get_settings()
    await state("error", {"failed_phase": "exit"})
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(NO_EXIT))
    assert await status() == "error"
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(OK))
    assert await status() == "ready" and (await _health(factory))["ok"] is True
    await state("error", {})
    await cascadewatch.watch_once(factory, settings, now=NOW, check=_check(OK))
    assert await status() == "error"


@pytest.mark.parametrize("owner,status", [("a" * 32, "ready"), ("b" * 32, "error"), ("", "error")])
async def test_only_the_own_gateway_brings_a_failed_cascade_back(factory, owner, status):
    async with factory() as s:
        c = await s.get(Cascade, 1)
        c.status, c.result = "error", json.dumps({"failed_phase": "entry"})
        c.params = json.dumps({"runtime_layout": 2, "runtime_owner": "a" * 32})
        await s.commit()
    await cascadewatch.watch_once(factory, config.get_settings(), check=_check(OK + f"CASCADE_OWNER={owner}\n"))
    async with factory() as s:
        assert (await s.get(Cascade, 1)).status == status


async def test_install_cut_by_a_restart_stays_under_watch(factory):
    async with factory() as s:
        (await s.get(Cascade, 1)).status = "installing"
        await s.commit()
    await cascadewatch.settle_interrupted(factory)
    async with factory() as s:
        c = await s.get(Cascade, 1)
        assert c.status == "error" and json.loads(c.result)["failed_phase"]
    await cascadewatch.watch_once(factory, config.get_settings(), check=_check(OK))
    async with factory() as s:
        assert (await s.get(Cascade, 1)).status == "ready"


async def test_hanging_check_is_a_failure_of_the_cascade(factory, sent):
    import asyncssh

    hang = asyncssh.TimeoutError(None, "check", None, None, None, None, "", "")
    now = datetime.now(timezone.utc)
    for at in (now, now + timedelta(hours=1)):
        await cascadewatch.watch_once(factory, config.get_settings(), now=at, check=_check(hang))
    assert (await _health(factory))["reason"] == "проверка каскада на входе не завершается вовремя"
    assert len(sent) == 1


def test_another_protocol_past_the_gateway_is_a_leak():
    direct = cascade.parse_kv(OK)["direct"]
    kv = cascade.parse_kv(OK + f"CASCADE_OTHERS=198.51.100.3 {direct}\n")
    assert cascade.health("gre", kv, cascade.check_result(kv)) == (
        False, "часть протоколов выходит в интернет мимо выхода")
    kv = cascade.parse_kv(OK + "CASCADE_OTHERS=198.51.100.3\n")
    assert cascade.health("gre", kv, cascade.check_result(kv)) == (True, "")


def test_foreign_containers_are_not_checked_for_a_bypass():
    import re

    text = "\n".join(cascade._other_clients("example.com"))
    names = re.compile(re.search(r"grep -E '([^']+)'", text)[1])
    for name in ("amnezia-awg", "amnezia-awg3", "amnezia-xray", "amnezia-openvpn-cloak", "acontrol-wireguard"):
        assert names.search(name), name
    for name in ("amnezia-control-backend-1", "amnezia-wg-easy", "amnezia-dns", "acontrol-cascade"):
        assert not names.search(name), name
    assert '{{if ne .HostConfig.NetworkMode "host"}}' in text


async def test_watch_starts_after_an_error_on_the_first_step(monkeypatch):
    import asyncio

    async def broken(factory):
        raise OSError("synthetic")

    async def once(*args, **kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(cascadewatch, "settle_interrupted", broken)
    monkeypatch.setattr(cascadewatch, "START_DELAY", 0)
    monkeypatch.setattr(cascadewatch, "watch_once", once)
    with pytest.raises(asyncio.CancelledError):
        await cascadewatch.cascade_watch_loop(None, config.get_settings())


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="needs bash")
def test_addresses_of_other_containers_do_not_stick_together():
    fakes = """sudo() { [ "$1" != -n ] || shift; "$@"; }
docker() { case "$1" in ps) printf 'amnezia-xray\\namnezia-awg3\\nacontrol-wireguard\\n' ;; *) echo 7 ;; esac; }
nsenter() { printf 198.51.100.7; sleep 0.3; }
timeout() { shift; "$@"; }
getent() { echo '192.0.2.1 STREAM'; }
C=amnezia-awg2
"""
    result = subprocess.run(["bash", "-s"], input=fakes + "\n".join(cascade._other_clients("example.com")) + "\nwait\n",
                            capture_output=True, text=True, timeout=20)
    assert result.stdout.strip() == "CASCADE_OTHERS=" + " ".join(["198.51.100.7"] * 3), result.stderr
