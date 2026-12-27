from datetime import datetime, timezone
from types import SimpleNamespace

from app import stats_calc


def _smp(server_id, ts, rx, tx, online, total=0):
    return SimpleNamespace(
        server_id=server_id,
        ts=ts,
        rx_total=rx,
        tx_total=tx,
        clients_online=online,
        clients_total=total,
    )


def test_build_overview_online_and_offline() -> None:
    servers = [(1, "srv-a"), (2, "srv-b")]
    s1 = _smp(1, None, 100, 200, 2, total=3)
    latest = {1: s1}  # сервер 2 без свежего снимка → офлайн
    ov = stats_calc.build_overview(servers, latest)
    assert ov["servers_total"] == 2
    assert ov["servers_online"] == 1
    assert ov["clients_total"] == 3
    assert ov["clients_online"] == 2
    assert ov["rx_total"] == 100 and ov["tx_total"] == 200
    by_id = {p["id"]: p for p in ov["per_server"]}
    assert by_id[1]["online"] is True
    assert by_id[2]["online"] is False and by_id[2]["clients_total"] == 0


def test_aggregate_history_sums_servers_and_throughput() -> None:
    t0 = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 7, 6, 12, 5, tzinfo=timezone.utc)
    samples = [
        _smp(1, t0, 100, 100, 1),
        _smp(2, t0, 50, 50, 2),
        _smp(1, t1, 300, 300, 1),  # +400 суммарно к своему прошлому
        _smp(2, t1, 50, 50, 0),
    ]
    points = stats_calc.aggregate_history(samples, interval=300)
    assert len(points) == 2
    # bucket t0: rx=150, tx=150, online=3
    assert points[0]["rx_total"] == 150 and points[0]["clients_online"] == 3
    assert points[0]["throughput"] == 0  # первая точка
    # bucket t1: total = (300+300)+(50+50)=700, prev total=(150+150)=300 → 400
    assert points[1]["throughput"] == 700 - 300
    assert points[1]["clients_online"] == 1


def test_aggregate_history_clamps_reset() -> None:
    t0 = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 7, 6, 12, 5, tzinfo=timezone.utc)
    # счётчики сбросились (рестарт контейнера) → отрицательной дельты быть не должно
    samples = [_smp(1, t0, 1000, 1000, 1), _smp(1, t1, 10, 10, 1)]
    points = stats_calc.aggregate_history(samples, interval=300)
    assert points[1]["throughput"] == 0


def test_aggregate_history_empty() -> None:
    assert stats_calc.aggregate_history([], interval=300) == []


def test_pick_bucket_seconds_scales_with_range() -> None:
    base = 300
    # короткие окна: шаг = интервалу сбора (5 мин), без укрупнения
    assert stats_calc.pick_bucket_seconds(3 * 3600, base) == 300
    assert stats_calc.pick_bucket_seconds(24 * 3600, base) == 300
    # неделя укрупняется до получаса, месяц — до 3 часов
    assert stats_calc.pick_bucket_seconds(7 * 86400, base) == 1800
    assert stats_calc.pick_bucket_seconds(30 * 86400, base) == 10800
    # 90 дней — до 12 часов; при этом точек ≤ 350
    step = stats_calc.pick_bucket_seconds(90 * 86400, base)
    assert step == 43200
    assert (90 * 86400) / step <= 350


def test_pick_bucket_seconds_never_below_interval() -> None:
    # даже узкое окно не даёт бакет мельче интервала сбора
    assert stats_calc.pick_bucket_seconds(60, base_interval=600) == 600


def _csmp(ts, rx, tx):
    return SimpleNamespace(ts=ts, rx=rx, tx=tx)


def test_aggregate_client_history_throughput() -> None:
    t0 = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 7, 6, 12, 5, tzinfo=timezone.utc)
    t2 = datetime(2026, 7, 6, 12, 10, tzinfo=timezone.utc)
    samples = [
        _csmp(t0, 100, 100),
        _csmp(t1, 300, 500),  # total 800, prev 200 → 600
        _csmp(t2, 50, 50),  # сброс (перевыпуск) → clamp 0
    ]
    points = stats_calc.aggregate_client_history(samples, interval=300)
    assert len(points) == 3
    assert points[0]["throughput"] == 0
    assert points[1]["rx_total"] == 300 and points[1]["throughput"] == 600
    assert points[2]["throughput"] == 0


def test_aggregate_client_history_empty() -> None:
    assert stats_calc.aggregate_client_history([], interval=300) == []


def test_aggregate_history_ignores_missed_collection() -> None:
    # Сервер пропустил один сбор. Раньше он выпадал из суммы, а в следующем
    # бакете возвращался всем счетчиком с запуска - на графике рос пик в сотни
    # гигабайт. Считаем по серверу отдельно: вернулся - только его прирост.
    t = [datetime(2026, 7, 6, 12, m, tzinfo=timezone.utc) for m in (0, 5, 10)]
    samples = [
        _smp(1, t[0], 10, 100, 1),
        _smp(2, t[0], 5_000_000, 90_000_000, 5),
        _smp(1, t[1], 20, 200, 1),  # у второго сервера сбор пропал
        _smp(1, t[2], 30, 300, 1),
        _smp(2, t[2], 5_000_600, 90_006_000, 5),
    ]
    points = stats_calc.aggregate_history(samples, interval=300)
    assert [p["throughput"] for p in points] == [0, 110, 110 + 6600]
    # Скорость второго сервера - по ЕГО промежутку (10 минут), а не по шагу
    # точки: вернувшись, он не дает горб вдвое выше своей настоящей скорости.
    assert points[2]["tx_rate"] == round(100 / 300 + 6000 / 600, 1)
    assert points[2]["rx_rate"] == round(10 / 300 + 600 / 600, 1)


def test_aggregate_history_splits_directions() -> None:
    t0 = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 7, 6, 12, 5, tzinfo=timezone.utc)
    points = stats_calc.aggregate_history(
        [_smp(1, t0, 100, 1000, 1), _smp(1, t1, 400, 7000, 1)], interval=300
    )
    assert points[0]["rx_rate"] == 0 and points[0]["tx_rate"] == 0  # не с чем сравнить
    assert points[1]["rx_rate"] == 1.0 and points[1]["tx_rate"] == 20.0


def test_clients_by_server_aligned_with_gaps() -> None:
    # ряды выровнены по точкам общей истории; нет снимка - None, а не ноль
    t0 = datetime(2026, 7, 6, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 7, 6, 12, 5, tzinfo=timezone.utc)
    samples = [_smp(1, t0, 0, 0, 4), _smp(2, t0, 0, 0, 7), _smp(1, t1, 0, 0, 3)]
    per = stats_calc.clients_by_server(samples, interval=300)
    assert per == {1: [4, 3], 2: [7, None]}
    assert len(stats_calc.aggregate_history(samples, interval=300)) == 2


def test_aggregate_history_uses_client_deltas() -> None:
    """Прирост по клиентам (rx_delta) важнее разности сумм: отзыв клиента со
    100 ГБ не обнуляет 2 ГБ, которые за интервал скачал другой."""
    gb = 1024 ** 3
    t0 = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
    rows = [
        _smp(1, t0, 101 * gb, 0, 2),
        _smp(1, t0.replace(minute=5), 102 * gb, 0, 2),
        _smp(1, t0.replace(minute=10), 4 * gb, 0, 1),
    ]
    rows[1].rx_delta, rows[1].tx_delta = gb, 0
    rows[2].rx_delta, rows[2].tx_delta = 2 * gb, 0
    pts = stats_calc.aggregate_history(rows, 300)
    assert [p["throughput"] for p in pts] == [0, gb, 2 * gb]


def test_naive_sqlite_ts_is_utc() -> None:
    """SQLite отдает наивные datetime: это UTC, а не местное время."""
    t0 = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
    naive = _smp(1, t0.replace(tzinfo=None), 0, 0, 0)
    assert stats_calc.aggregate_history([naive], 300)[0]["ts"] == t0.isoformat()
    c = SimpleNamespace(ts=t0.replace(tzinfo=None), rx=1, tx=1)
    assert stats_calc.aggregate_client_history([c], 300)[0]["ts"] == t0.isoformat()


def test_bucket_with_a_panel_restart_keeps_its_traffic():
    def smp(minute, total, delta, complete):
        return SimpleNamespace(server_id=1, ts=datetime(2026, 12, 27, 10, minute, tzinfo=timezone.utc), rx_total=total,
                               tx_total=0, clients_online=1, rx_delta=delta, tx_delta=0, complete=complete)

    def traffic(total, delta, complete=False):
        return stats_calc.aggregate_history([smp(0, 1000, 0, True), smp(30, total, delta, complete)], 1800)[-1]["throughput"]

    assert traffic(1600, 500) == 600  # one increment was lost with the restart
    assert traffic(300, 500) == 500  # a counter was reset
    assert traffic(1600, 500, True) == 500
