"""Ротация авто-бэкапов по дням и пропуск бэкапа на старте при свежей копии."""

import os
from datetime import datetime, timedelta, timezone

from app import autobackup

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)


def _name(t: datetime) -> str:
    return f"acontrol-backup-{t:%Y%m%d-%H%M%S}.tar.gz"


def _touch(d, t: datetime) -> str:
    n = _name(t)
    (d / n).write_bytes(b"x")
    return n


def test_prune_keeps_daily_and_weekly(tmp_path):
    names = []
    # 120 дней по копии в день + 10 копий за последний день (частые релизы)
    for i in range(120):
        names.append(_touch(tmp_path, NOW - timedelta(days=i)))
    for h in range(1, 11):
        _touch(tmp_path, NOW - timedelta(minutes=10 * h))
    (tmp_path / "other.txt").write_bytes(b"x")
    autobackup._prune(str(tmp_path), 14)
    left = sorted(os.listdir(tmp_path))
    assert "other.txt" in left
    left.remove("other.txt")
    # за 14 дней - по последней копии за день, частые релизы не вытеснили старые
    for i in range(14):
        assert _name(NOW - timedelta(days=i)) in left
    days = {n[16:24] for n in left}
    assert len(left) == len(days)  # по одной на день
    # недельные: всего 8 недель, старше - удалены
    weeks = {datetime.strptime(n[16:24], "%Y%m%d").isocalendar()[:2] for n in left}
    assert len(weeks) == autobackup.WEEKLY_KEEP
    assert _name(NOW - timedelta(days=119)) not in left


def test_prune_counts_from_newest_copy(tmp_path):
    """Панель долго была выключена: ротация считает от последней копии."""
    old = NOW - timedelta(days=60)
    for i in range(5):
        _touch(tmp_path, old - timedelta(days=i))
    autobackup._prune(str(tmp_path), 14)
    assert len(os.listdir(tmp_path)) == 5


def test_until_due_skips_backup_after_restart(tmp_path):
    data = tmp_path / "data"
    d = data / "backups"
    d.mkdir(parents=True)
    assert autobackup._until_due(str(data), 86400, now=NOW) == 0
    _touch(d, NOW - timedelta(hours=2))
    assert autobackup._until_due(str(data), 86400, now=NOW) == 22 * 3600
    _touch(d, NOW + timedelta(hours=1))  # часы сбились - не ждем
    assert autobackup._until_due(str(data), 86400, now=NOW) == 0
    (d / _name(NOW + timedelta(hours=1))).unlink()
    _touch(d, NOW - timedelta(days=2))
    assert autobackup._until_due(str(data), 86400, now=NOW) == 22 * 3600


async def test_blocked_backup_alert_names_the_real_reason(tmp_path, monkeypatch):
    """Открытый журнал SSH останавливает бэкап сознательно: алерт говорит об
    этом, а не советует проверить место на диске."""
    import asyncio

    from fastapi import HTTPException

    cards = []
    sleeps = []

    async def blocked(session_factory, settings):
        raise HTTPException(409, "Завершите восстановление незавершенной настройки SSH перед резервным копированием или восстановлением панели")

    async def capture(session_factory, settings, card):
        cards.append(card)
        return True

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if seconds == autobackup.FAILED_RETRY:
            raise asyncio.CancelledError

    settings = type("S", (), {"backup_interval_hours": 24, "data_dir": str(tmp_path)})()
    monkeypatch.setattr(autobackup, "write_backup", blocked)
    monkeypatch.setattr(autobackup.alerts, "maybe_alert", capture)
    monkeypatch.setattr(autobackup.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(autobackup, "_last_backup_ok", True)
    try:
        await autobackup.backup_loop(None, settings)
    except asyncio.CancelledError:
        pass
    # a refusal that lasts is retried for an hour, then reported once
    assert sleeps.count(autobackup.BUSY_RETRY) == autobackup.BUSY_TRIES - 1
    assert len(cards) == 1
    rendered = cards[0].render()[0]
    assert "настройки SSH" in rendered and "место на диске" not in rendered
    assert "waiting for another operation" in cards[0].render(lang="en")[0]


async def test_backup_refused_by_a_short_operation_is_retried_without_an_alert(tmp_path, monkeypatch):
    """A client operation holds the backup guard for seconds: the backup waits a
    few minutes and is written, instead of being skipped for the whole interval."""
    import asyncio

    from fastapi import HTTPException

    calls, cards, sleeps = [], [], []

    async def busy_once(session_factory, settings):
        calls.append(1)
        if len(calls) == 1:
            raise HTTPException(409, "busy")
        return "backup.tar.gz", []

    async def capture(session_factory, settings, card):
        cards.append(card)

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if seconds == 24 * 3600:
            raise asyncio.CancelledError

    settings = type("S", (), {"backup_interval_hours": 24, "data_dir": str(tmp_path)})()
    monkeypatch.setattr(autobackup, "write_backup", busy_once)
    monkeypatch.setattr(autobackup.alerts, "maybe_alert", capture)
    monkeypatch.setattr(autobackup.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(autobackup, "_last_backup_ok", True)
    try:
        await autobackup.backup_loop(None, settings)
    except asyncio.CancelledError:
        pass
    assert len(calls) == 2 and sleeps.count(autobackup.BUSY_RETRY) == 1
    assert cards == []


async def test_unreadable_last_copy_does_not_kill_the_backup_task(tmp_path, monkeypatch):
    """Имя копии с невозможной датой (или нечитаемый каталог) раньше роняло
    задачу авто-бэкапа навсегда: теперь бэкап просто пишется сразу."""
    import asyncio

    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / "acontrol-backup-20261399-250000.tar.gz").write_bytes(b"x")
    calls, sleeps = [], []

    async def ok(session_factory, settings):
        calls.append(1)
        return "backup.tar.gz", []

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if seconds == 24 * 3600:
            raise asyncio.CancelledError

    settings = type("S", (), {"backup_interval_hours": 24, "data_dir": str(tmp_path)})()
    monkeypatch.setattr(autobackup, "backups_dir", lambda data_dir: str(backups))
    monkeypatch.setattr(autobackup, "write_backup", ok)
    monkeypatch.setattr(autobackup.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(autobackup, "_last_backup_ok", True)
    try:
        await autobackup.backup_loop(None, settings)
    except asyncio.CancelledError:
        pass
    assert calls == [1] and sleeps == [30, 24 * 3600]


async def test_unfinished_copies_are_removed_on_start(tmp_path, monkeypatch):
    import asyncio

    backups = tmp_path / "backups"
    backups.mkdir()
    part, done = backups / "acontrol-backup-20261226-030000.tar.gz.part", backups / "acontrol-backup-20261225-030000.tar.gz"
    part.write_bytes(b"x")
    done.write_bytes(b"x")

    async def stop(seconds):
        raise asyncio.CancelledError

    monkeypatch.setattr(autobackup.asyncio, "sleep", stop)
    settings = type("S", (), {"backup_interval_hours": 24, "data_dir": str(tmp_path)})()
    try:
        await autobackup.backup_loop(None, settings)
    except asyncio.CancelledError:
        pass
    assert done.exists() and not part.exists()


def test_a_copy_from_the_future_does_not_push_out_the_real_ones(tmp_path):
    now = datetime.now(timezone.utc)
    future = _touch(tmp_path, now + timedelta(days=900))
    real = [_touch(tmp_path, now - timedelta(days=i)) for i in range(5)]
    autobackup._prune(str(tmp_path), 14)
    assert {future, *real} >= set(os.listdir(tmp_path)) >= set(real)
