"""Фоновый сборщик метрик: периодически снимает статистику со всех серверов."""

import asyncio
import logging
import math
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import (
    alerts, audit, awg, awg_heal, deploy, geo, native_vpn, nodelock, nodestat, onlinedrop, openvpn, server_ops,
    settings_store, sshops, torrent, xray,
)
from app.config import Settings
from app.models import (
    AuditLog,
    Cascade,
    ClientName,
    ClientTrafficSample,
    NodeMetric,
    NodeResourceSample,
    Server,
    TrafficSample,
)
from app.sshkeys import ensure_panel_key, key_paths

log = logging.getLogger("acontrol.collector")

ONLINE_WINDOW = 180  # секунд — пир считается онлайн, если хендшейк свежее

# server_id нод, по которым уже отправлен алерт о смене host-ключа (чтобы не
# спамить каждый цикл); снимается, когда нода снова успешно подключается
_hostkey_alerted: set[int] = set()
_hostkey_audited: set[int] = set()

_ZERO = {"rx": 0, "tx": 0, "total": 0, "online": 0}

# Какие протоколы сервера прочитались в прошлом цикле. Счетчик сервера - сумма
# по протоколам: если один не прочитался, сумма падает (дельта обрезается до 0),
# а в следующем цикле весь накопленный счетчик протокола уходил бы как прирост.
# Поэтому, пока набор протоколов не повторился два цикла подряд, общий снимок
# сервера не пишем: дельта считается между двумя снимками с одним набором.
_last_parts: dict[int, frozenset[str]] = {}

# Прошлые счетчики клиентов: server_id -> протокол -> {client_id: (rx, tx)}.
# Прирост сервера (TrafficSample.rx_delta/tx_delta) считаем по каждому клиенту:
# дельта суммы обнуляла трафик всех за интервал, стоило счетчику одного
# клиента сброситься (отзыв, пауза, рестарт xray, отключение в OpenVPN).
# Пропавших клиентов не забываем: вернувшийся сравнивается со своим счетчиком.
_last_clients: dict[int, dict[str, dict[str, tuple[int, int]]]] = {}
# прирост циклов, в которые общий снимок сервера не писался (см. _last_parts)
_pending: dict[int, tuple[int, int]] = {}

# Для онлайна Xray нужны два подряд успешных опроса. Историю трафика
# (_last_clients) храним дольше, поэтому она для этого не подходит.
_last_xray_counters: dict[int, dict[str, tuple[int, int]]] = {}
# Activity from the last two polls while another protocol blocks the aggregate.
_pending_xray_active: dict[int, tuple[set[str], set[str]]] = {}


def _xray_active(server_id: int, counters: dict[str, tuple[int, int]] | None) -> set[str]:
    previous = _last_xray_counters.pop(server_id, None)
    if counters is None:
        _pending_xray_active.pop(server_id, None)
        return set()
    _last_xray_counters[server_id] = counters
    if previous is None:
        return set()
    active = set()
    for uid, (rx, tx) in counters.items():
        old_rx, old_tx = previous.get(uid, (0, 0))
        # После рестарта счетчик может уменьшиться: ненулевые байты после
        # сброса тоже означают трафик, а сам сброс до нуля — нет.
        if (rx > 0 and rx != old_rx) or (tx > 0 and tx != old_tx):
            active.add(uid)
    return active


_GONE_KEEP = 20_000  # counters remembered for clients missing from the last poll


def _client_delta(sample: dict) -> tuple[int, int] | None:
    """Прирост rx/tx сервера с прошлого цикла по клиентам. None - сравнивать
    не с чем (первый цикл после старта панели)."""
    sid = sample["server_id"]
    prev = _last_clients.get(sid)
    cur: dict[str, dict[str, tuple[int, int]]] = {
        p.split(":", 1)[0]: {} for p in sample.get("parts", ())
    }
    for c in sample.get("clients", []):
        counters = cur.setdefault(c["protocol"], {})
        if "sessions" in c:
            for session, value in c["sessions"].items():
                counters[f"{c['client_id']} {session}"] = value
        else:
            counters[c["client_id"]] = (c["rx"], c["tx"])
    drx = dtx = 0
    merged = dict(prev or {})
    for proto, clients in cur.items():
        before = merged.get(proto)
        if prev is not None and before is not None:
            for cid, (rx, tx) in clients.items():
                prx, ptx = before.get(cid, (0, 0))
                # счетчик меньше прошлого - сбросился, прирост считаем с нуля
                drx += rx - prx if rx >= prx else rx
                dtx += tx - ptx if tx >= ptx else tx
        # протокол прочитался впервые - только запоминаем, прирост со следующего
        merged[proto] = {**(before or {}), **clients}
        if len(merged[proto]) > len(clients) + _GONE_KEEP:
            # ended sessions never come back: keep the newest ones only
            merged[proto] = {**dict(list((before or {}).items())[-_GONE_KEEP:]), **clients}
    _last_clients[sid] = merged
    return None if prev is None else (drx, dtx)

# Список контейнеров и версии протоколов (sshops.CHECK_COMMAND: docker ps и
# exec в каждый контейнер) меняются редко, а на ноде с 1 vCPU эти вызовы заметно
# грузят dockerd. При частом сборе (VPNPANEL_STATS_INTERVAL=60) проверяем их не
# чаще CHECK_EVERY секунд; ручная "Проверить" идет мимо этого.
CHECK_EVERY = 300
_checked_at: dict[int, float] = {}


async def _awg_part(conn, host) -> tuple[dict, list[dict]]:
    """Собирает клиентов ВСЕХ версий AmneziaWG на ноде, каждую под своим
    протоколом. Раньше читался только основной контейнер и всё помечалось как
    «awg»: клиенты 3.0 не попадали в статистику и в глобальный поиск вовсе, а
    legacy рядом с новым сливался с ним. Ключ протокола важен и для отзыва —
    по нему выбирается контейнер."""
    targets: list[tuple[str, str]] = []  # (контейнер, протокол)
    conts = await awg.detect_awg_containers(conn)  # awg3 сюда не попадает
    if conts["new"]:
        targets.append((conts["new"], "awg"))
    if conts["legacy"]:
        targets.append((conts["legacy"], "awglegacy"))
    for name in await deploy.awg3_containers(conn):
        targets.append((name, "awg3"))
    if not targets:
        targets.append((await awg.detect_container(conn), "awg"))

    now = datetime.now(timezone.utc).timestamp()
    totals = {"rx": 0, "tx": 0, "total": 0, "online": 0}
    clients: list[dict] = []
    parts: list[str] = []
    nets: list[dict] = []
    for container, proto in targets:
        try:
            state = await awg.read_state(conn, host, container=container)
        except Exception:  # noqa: BLE001 — один протокол не должен ронять сбор
            continue
        parts.append(f"{proto}:{container}")
        nets.append({"container": container, "protocol": proto,
                     "ips": torrent.awg_ipmap(state.clients)})
        totals["rx"] += sum(c.rx_bytes for c in state.clients)
        totals["tx"] += sum(c.tx_bytes for c in state.clients)
        totals["total"] += len(state.clients)
        totals["online"] += sum(
            1
            for c in state.clients
            if c.latest_handshake and now - c.latest_handshake < ONLINE_WINDOW
        )
        clients += [
            {"protocol": proto, "client_id": c.public_key, "rx": c.rx_bytes,
             "tx": c.tx_bytes, "name": c.name}
            for c in state.clients
        ]
    totals["parts"] = parts
    totals["known"] = [(c["protocol"], c["client_id"]) for c in clients]
    totals["nets"] = nets
    return totals, clients


async def _openvpn_part(conn, host) -> tuple[dict, list[dict]]:
    # total — из clientsTable; online + трафик — из openvpn-status.log (v1, CSV)
    container = await openvpn.detect_container(conn)
    try:
        table = await openvpn._read_table(conn, container)
    except openvpn.OpenVpnError:
        table = []  # metrics only read it: a broken table must not stop them
    total = len(table)
    ovpn_names = {
        e.get("clientId"): (e.get("userData", {}) or {}).get("clientName", "")
        for e in table
        if isinstance(e, dict)
    }
    # из того же лога и адреса клиентов в туннеле (для блокировки торрентов)
    status_text = await openvpn.read_status_text(conn, container)
    status_map = openvpn.parse_status_log(status_text)
    ips = {ip: (cid, ovpn_names.get(cid, ""))
           for ip, cid in torrent.parse_ovpn_routes(status_text).items()}
    rx = tx = online = 0
    clients: list[dict] = []
    for cid, st in status_map.items():
        rx += st["rx"]
        tx += st["tx"]
        online += 1
        clients.append(
            {"protocol": "openvpn", "client_id": cid,
             "rx": st["rx"], "tx": st["tx"], "name": ovpn_names.get(cid, ""),
             "sessions": st["sessions"]}
        )
    known = [("openvpn", e.get("clientId")) for e in table
             if isinstance(e, dict) and e.get("clientId")]
    return {"rx": rx, "tx": tx, "total": total, "online": online,
            "parts": ["openvpn"], "known": known,
            "nets": [{"container": container, "protocol": "openvpn", "ips": ips}]}, clients


async def _xray_part(conn, host) -> tuple[dict, list[dict]]:
    # трафик по клиентам — из xray StatsService (если включён на сервере)
    container = await xray.detect_container(conn)
    clients, stats, stats_enabled = await xray.read_clients_and_stats(conn, container)
    names = {c.client_id: c.name for c in clients}
    rows: list[dict] = []
    rx = tx = 0
    for uid, st in xray.client_stats_by_id(clients, stats).items():
        rx += st["up"]
        tx += st["down"]
        rows.append(
            {"protocol": "xray", "client_id": uid,
             "rx": st["up"], "tx": st["down"], "name": names[uid]}
        )
    counters = {c["client_id"]: (c["rx"], c["tx"]) for c in rows} if stats is not None else None
    return {"rx": rx, "tx": tx, "total": len(clients), "online": 0, "xray_counters": counters,
            "xray_stats_missing": bool(clients) and stats_enabled and stats is None,
            "parts": ["xray"], "known": [("xray", c.client_id) for c in clients]}, rows


async def _native_part(conn, host) -> tuple[dict, list[dict]]:
    totals = dict(_ZERO)
    rows, parts, known, nets = [], [], [], []
    now = datetime.now(timezone.utc).timestamp()
    for protocol in native_vpn.PROTOCOLS:
        try:
            state = await native_vpn.state(conn, protocol, host)
        except native_vpn.NativeNotDeployed:
            continue
        except Exception:
            continue
        parts.append(protocol)
        ipmap = {}
        for client in state["clients"]:
            cid = client.get("public_key") or client["client_id"]
            known.append((protocol, cid))
            totals["total"] += 1
            rx, tx = client.get("rx_bytes", 0), client.get("tx_bytes", 0)
            totals["rx"] += rx
            totals["tx"] += tx
            connected = client.get("connected", False)
            handshake = client.get("latest_handshake")
            if handshake and 0 <= now - handshake < ONLINE_WINDOW:
                connected = True
            totals["online"] += int(connected)
            rows.append({"protocol": protocol, "client_id": cid, "name": client["name"],
                         "rx": rx, "tx": tx})
            if client.get("address"):
                ipmap[client["address"].split("/")[0]] = (cid, client["name"])
        if protocol == "openvpn-native":
            try:
                raw = await openvpn.read_status_text(conn, state["container"])
                names = {client["client_id"]: client["name"] for client in state["clients"]}
                ipmap = {ip: (cid, names.get(cid, "")) for ip, cid in torrent.parse_ovpn_routes(raw).items()}
            except Exception:
                pass
        nets.append({"container": state["container"], "protocol": protocol, "ips": ipmap})
    if not parts:
        raise native_vpn.NativeNotDeployed("Нативные протоколы не установлены")
    return totals | {"parts": parts, "known": known, "nets": nets}, rows


# больше этого счетчик клиента быть не может (эксабайт); колонки - bigint
_MAX_COUNTER = 2**60
_MAX_TOTAL = 2**63 - 1


def _counter(value) -> int:
    return value if isinstance(value, int) and 0 <= value <= _MAX_COUNTER else 0


def _known_id(cid) -> bool:
    return isinstance(cid, str) and 0 < len(cid) <= 64 and cid == _text(cid)


def _text(value) -> str:
    """Строка, которую примет база: без NUL и половинок эмодзи."""
    return str(value or "").replace("\x00", "").encode("utf-8", "replace").decode()


def _sanitize(sample: dict) -> dict:
    """Данные приходят от ноды: одно кривое значение срывало общую запись снимков,
    и мониторинг с алертами останавливался для всех серверов."""
    rows = [c for c in sample["clients"] if _known_id(c["client_id"])]
    for c in rows:
        c["rx"], c["tx"] = _counter(c["rx"]), _counter(c["tx"])
        c["name"] = _text(c.get("name"))[:128]
        if "sessions" in c:
            c["sessions"] = {key: (_counter(rx), _counter(tx)) for key, (rx, tx) in c["sessions"].items()}
    sample["clients"] = rows
    sample["known"] = [(proto, cid) for proto, cid in sample["known"] if _known_id(cid)]
    sample["torrent"] = [
        h | {"hits": min(_counter(h["hits"]), 10**6), "name": _text(h.get("name"))}
        for h in sample["torrent"] if _known_id(h["client_id"])
    ]
    for key in ("rx_total", "tx_total"):
        sample[key] = min(max(int(sample[key]), 0), _MAX_TOTAL)
    if sample["xray_counters"] is not None:
        sample["xray_counters"] = {
            cid: (_counter(rx), _counter(tx)) for cid, (rx, tx) in sample["xray_counters"].items()
        }
    res = sample["resources"]
    if res is not None and (res.cpu_count > 2**31 - 1 or any(
        isinstance(v, int) and not 0 <= v <= _MAX_TOTAL or isinstance(v, float) and not math.isfinite(v)
        for v in vars(res).values()
    )):
        sample["resources"] = None
    return sample


# раз в сутки на сервер: CRL живет месяцами, а проверка - лишний docker exec
_CRL_EVERY = 86400
_crl_checked: dict[tuple[int, str], float] = {}


# OpenVPN server certificate: read together with the CRL, reported from CERT_WARN
# before the end and repeated weekly until it is replaced
CERT_WARN = timedelta(days=30)
_CERT_REPEAT = 7 * 86400
# when it was read (monotonic) and the date; not read for two days - the protocol
# was removed or the node is offline, nothing to report
_cert_expires: dict[tuple[int, str], tuple[float, datetime]] = {}
_cert_alerted: dict[tuple[int, str], float] = {}


async def _certificate_alerts(session_factory, settings: Settings, names: dict[int, str]) -> None:
    now, mono = datetime.now(timezone.utc), time.monotonic()
    for key, (seen, expires) in list(_cert_expires.items()):
        sid, protocol = key
        if sid not in names or mono - seen > 2 * _CRL_EVERY:
            _cert_expires.pop(key, None)
            _cert_alerted.pop(key, None)
            continue
        if expires - now > CERT_WARN:
            _cert_alerted.pop(key, None)
            continue
        if mono - _cert_alerted.get(key, -_CERT_REPEAT) < _CERT_REPEAT:
            continue
        over = expires <= now
        label = "OpenVPN" if protocol == "openvpn-native" else "OpenVPN over Cloak"
        if await alerts.maybe_alert(session_factory, settings, alerts.Card(
            "crit" if over else "warn", "🔑",
            alerts.t("Сертификат сервера OpenVPN истек") if over
            else alerts.t("Истекает сертификат сервера OpenVPN"),
            alerts.t("{proto}: срок вышел {at} UTC, клиенты не подключаются" if over
                     else "{proto}: действует до {at} UTC, потом не подключится ни один клиент. Как заменить - в README",
                     proto=label, at=expires.strftime("%d.%m.%Y %H:%M")),
            subject=names[sid],
        ), server_id=sid):
            _cert_alerted[key] = mono


# A changed egress address is stored after two equal answers in a row: a single one can
# come from a failover that is already over. server_id -> the address waiting for the second.
_egress_candidate: dict[int, str] = {}
# server_id -> (address known to the administrator, current address, when it changed)
_egress_moved: dict[int, tuple[str, str, float]] = {}
_egress_alerted: dict[int, float] = {}
_EGRESS_REPEAT = 6 * 3600
_EGRESS_KEEP = 24 * 3600  # undelivered alerts older than this are dropped


def _egress_settled(srv: Server, desc: dict[str, str] | None) -> bool:
    """Whether the answer may be stored. Remembers a confirmed change for the alert."""
    if desc is None or srv.egress_at is None or desc["egress_ip"] == srv.egress_ip:
        if desc is not None:
            _egress_candidate.pop(srv.id, None)
        return True
    new, waiting = desc["egress_ip"], _egress_candidate.get(srv.id)
    if waiting is None:
        _egress_candidate[srv.id] = new
        return False  # egress_at stays old, so the next check asks again
    del _egress_candidate[srv.id]
    if waiting == new:
        # an empty address means the server's own one
        old = _egress_moved.get(srv.id, (srv.egress_ip or srv.host,))[0]
        _egress_moved[srv.id] = old, new or srv.host, time.monotonic()
    return True  # a third address in a row is a rotating pool, not a move


async def _egress_alerts(session_factory, settings: Settings, names: dict[int, str], enabled: set[int]) -> None:
    for state in (_egress_candidate, _egress_moved, _egress_alerted):
        for sid in [k for k in state if k not in names]:
            del state[sid]
    if not _egress_moved:
        return
    async with session_factory() as session:
        # the cascade monitor reports a wrong exit of its own cascades
        cascades = set(await session.scalars(select(Cascade.entry_server_id)))
    mono = time.monotonic()
    for sid, (old, new, at) in list(_egress_moved.items()):
        if old == new or sid not in enabled or sid in cascades or mono - at > _EGRESS_KEEP:
            del _egress_moved[sid]
            continue
        if mono - _egress_alerted.get(sid, -_EGRESS_REPEAT) < _EGRESS_REPEAT:
            continue
        if await alerts.maybe_alert(session_factory, settings, alerts.Card(
            "warn", "🌐", alerts.t("Сменился внешний адрес клиентов VPN"),
            alerts.t("было {old}, стало {new}", old=old, new=new), subject=names[sid],
        ), server_id=sid):
            _egress_alerted[sid] = mono
            del _egress_moved[sid]


# servers whose old installation scripts were removed by this process
_scripts_cleaned: set[int] = set()


async def _renew_crl(conn, server: Server, nets: list[dict]) -> None:
    for net in nets:
        protocol = net["protocol"]
        if protocol not in ("openvpn", "openvpn-native"):
            continue
        key, mono = (server.id, protocol), time.monotonic()
        if mono - _crl_checked.get(key, -_CRL_EVERY) < _CRL_EVERY:
            continue
        try:
            async with nodelock.hold(protocol, server.id, wait=torrent.LOCK_WAIT):
                _crl_checked[key] = mono
                if await openvpn.renew_crl(conn, net["container"], native=protocol == "openvpn-native"):
                    log.info("CRL %s на %s перевыпущен", protocol, server.name)
        except Exception as exc:  # noqa: BLE001 - до срока еще будут попытки
            log.warning("CRL %s на %s не проверен: %s", protocol, server.name, type(exc).__name__)
            continue
        try:
            _cert_expires[key] = mono, await openvpn.server_cert_expiry(conn, net["container"])
        except Exception as exc:  # noqa: BLE001 - next try in a day
            _cert_expires.pop(key, None)
            log.warning("certificate of %s on %s was not read: %s", protocol, server.name, type(exc).__name__)


async def _optional(budget: asyncio.Timeout, limit: float, probe, fallback):
    """Необязательная проба через внешний сервис. Не уложилась в остаток времени -
    отдаем fallback: раньше общий предел терял весь снимок, и нода без доступа к
    этим сервисам (вход каскада с мертвым выходом) выглядела офлайн."""
    left = budget.when() - asyncio.get_running_loop().time() - 5
    if left <= 0:
        probe.close()
        return fallback
    try:
        async with asyncio.timeout(min(limit, left)):
            return await probe
    except Exception:  # noqa: BLE001 - не критично
        return fallback


# Some routes drop an established connection silently, new ones work at the same time.
# sshd answers keepalive even while a command is slow, so this much silence means the
# connection is lost: sample again over a new one instead of waiting for the whole limit.
_KEEPALIVE = (3, 2)  # interval and unanswered requests: lost after 9 seconds
_SAMPLE_TRIES = 3


class _ConnectionLost(Exception):
    pass


def _check_alive(conn) -> None:
    """After a loss every command fails or returns cut output, and the readers below take
    that for a missing protocol."""
    if conn.output_exceeded:
        raise sshops.NodeOutputError
    if conn.is_closed():
        raise _ConnectionLost


async def _sample_server(
    server: Server, key_path, timeout: int, hostkey_changed: set[int], session_factory=None
) -> dict | None:
    try:
        # ЖЁСТКИЙ таймаут на весь сбор с ноды: connect_timeout покрывает только
        # TCP-хендшейк, а последующие docker exec/wg show могут зависнуть (I/O-
        # сталл, зависший докер) и без таймаута заморозить весь gather — одна
        # плохая нода парализовала бы мониторинг всех остальных.
        async with asyncio.timeout(max(timeout * 4, 30)) as budget:
            for left in reversed(range(_SAMPLE_TRIES)):
                try:
                    return await _sample_once(server, key_path, timeout, budget, session_factory)
                except _ConnectionLost:
                    log.info("connection to %s was lost during sampling, tries left: %s", server.name, left)
    except sshops.HostKeyChangedError:
        # host-ключ ноды не совпал — сигналим наверх (возможен MITM/подмена)
        hostkey_changed.add(server.id)
        return None
    except sshops.NodeOutputError:
        log.warning("%s: a command printed more than %s MB, the sample is dropped", server.name,
                    sshops.MAX_NODE_OUTPUT >> 20)
        return None
    except Exception:  # noqa: BLE001 — сервер офлайн/завис, пропускаем
        return None
    return None


async def _sample_once(server: Server, key_path, timeout: int, budget: asyncio.Timeout, session_factory) -> dict:
    async with sshops.connect(
        server.host, server.ssh_port, server.ssh_user, key_path, timeout, **sshops.route_options(server)
    ) as conn:
        conn.set_keepalive(*_KEEPALIVE)
        agg = dict(_ZERO)
        client_rows: list[dict] = []
        parts: set[str] = set()
        known: list[tuple[str, str]] = []
        nets: list[dict] = []
        xray_counters = None
        xray_stats_missing = False
        for part in (_awg_part, _openvpn_part, _xray_part, _native_part):
            try:
                totals, cl = await part(conn, server.host)
            except Exception:  # noqa: BLE001 — протокола нет / ошибка чтения
                _check_alive(conn)
                continue
            _check_alive(conn)
            for k in agg:
                agg[k] += totals[k]
            parts.update(totals.get("parts") or [part.__name__])
            known.extend(totals.get("known") or [])
            nets.extend(totals.get("nets") or [])
            client_rows.extend(cl)
            if part is _xray_part:
                xray_counters = totals["xray_counters"]
                xray_stats_missing = totals["xray_stats_missing"]
        # блокировка торрентов: правила в контейнерах и кто попался
        try:
            torrent_hits = await torrent.sample(conn, server, nets, session_factory)
        except Exception:  # noqa: BLE001 - не критично для метрик
            log.warning("торренты на %s не проверены", server.name, exc_info=True)
            torrent_hits = []
        _check_alive(conn)
        await _renew_crl(conn, server, nets)
        try:
            res = await nodestat.read_resources(conn)
        except Exception:  # noqa: BLE001 — ресурсы не критичны
            res = None
        _check_alive(conn)
        # живой список контейнеров — чтобы удаление протокола извне
        # (через десктоп-клиент/руками) отражалось без ручной «Проверки»
        check = None
        mono = time.monotonic()
        if mono - _checked_at.get(server.id, -CHECK_EVERY) >= CHECK_EVERY:
            try:
                check = await sshops.probe_containers(conn)
            except Exception:  # noqa: BLE001 - список не критичен
                check = None
            _check_alive(conn)
            if check is not None:
                _checked_at[server.id] = mono
            if server.id not in _scripts_cleaned:
                try:
                    await conn.run(deploy.CLEAN_OLD_SCRIPTS, check=False, timeout=10)
                    _scripts_cleaned.add(server.id)
                except Exception:  # noqa: BLE001 - the next check tries again
                    pass
        # адрес выхода клиентов - раз в EGRESS_TTL (ходит во внешний сервис)
        host_egress = ""
        if not server.country and not server.country_override:
            host_egress = await _optional(budget, 12, sshops.probe_host_egress(conn), "")
        egress = None
        if (
            check is not None
            and check.amnezia_containers
            and server_ops.egress_due(server, datetime.now(timezone.utc))
        ):
            egress = await _optional(budget, 30, sshops.probe_egress(conn), "")
    return _sanitize({
        "server_id": server.id,
        "rx_total": agg["rx"],
        "tx_total": agg["tx"],
        "clients_total": agg["total"],
        "clients_online": agg["online"],
        "xray_counters": xray_counters,
        "xray_stats_missing": xray_stats_missing,
        "resources": res,
        "clients": client_rows,
        "parts": frozenset(parts),
        "known": known,  # все клиенты на ноде, не только с трафиком
        "check": check,  # CheckResult | None (None = docker не ответил, не трогаем список)
        "egress": egress,  # str | None (None = в этот раз не спрашивали)
        "host_egress": host_egress,
        "torrent": torrent_hits,  # [{protocol, client_id, name, hits}]
    })


async def collect_once(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> int:
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    async with session_factory() as session:
        servers = list(await session.scalars(select(Server)))

    hostkey_changed: set[int] = set()
    results = await asyncio.gather(
        *[
            _sample_server(s, key_path, settings.ssh_connect_timeout, hostkey_changed, session_factory)
            for s in servers
        ]
    )
    # сервер могли удалить, пока шел сбор: его снимки, метрики, имена клиентов
    # и статус остались бы в БД сиротами
    async with session_factory() as session:
        alive = set(await session.scalars(select(Server.id)))
    kept = [(s, r) for s, r in zip(servers, results) if s.id in alive]
    servers = [s for s, _r in kept]
    results = [r for _s, r in kept]
    hostkey_changed &= alive
    for state in (_last_parts, _last_clients, _pending, _last_xray_counters, _pending_xray_active):
        for sid in [k for k in state if k not in alive]:
            del state[sid]
    names = {s.id: s.name for s in servers}
    enabled_server_ids = {s.id for s in servers if s.alerts_enabled}
    samples = []
    for server, sample in zip(servers, results):
        if sample is None:
            _xray_active(server.id, None)
            continue
        samples.append(sample)
    stable = []
    for s in samples:
        sid = s["server_id"]
        delta = _client_delta(s)
        prev = _last_parts.get(sid)
        parts = s.get("parts", frozenset())
        _last_parts[sid] = parts
        xray_active = _xray_active(sid, s.get("xray_counters"))
        recent_xray, older_xray = _pending_xray_active.pop(sid, (set(), set()))
        if recent_xray or older_xray:
            known_xray = {cid for protocol, cid in s["known"] if protocol == "xray"}
            recent_xray &= known_xray
            older_xray &= known_xray
        # A temporary StatsService failure isn't a fresh observation of zero
        # Xray activity. Keep the last complete snapshot and carry other deltas.
        if not s.get("xray_stats_missing") and (prev is None or prev == parts):
            pend = _pending.pop(sid, None)
            if delta is not None and pend:
                delta = (delta[0] + pend[0], delta[1] + pend[1])
            s["delta"] = delta
            s["clients_online"] += len(xray_active | recent_xray | older_xray)
            stable.append(s)
        else:
            if xray_active or recent_xray:
                _pending_xray_active[sid] = (xray_active, recent_xray)
            if delta is not None:
                # снимок не пишем, но прирост не теряем - уйдет в следующий
                pend = _pending.get(sid, (0, 0))
                _pending[sid] = (pend[0] + delta[0], pend[1] + delta[1])
    if samples:
        if stable:
            try:
                async with session_factory() as session:
                    session.add_all(
                        TrafficSample(
                            server_id=s["server_id"],
                            rx_total=s["rx_total"],
                            tx_total=s["tx_total"],
                            clients_total=s["clients_total"],
                            clients_online=s["clients_online"],
                            rx_delta=min(s["delta"][0], _MAX_TOTAL) if s["delta"] else None,
                            tx_delta=min(s["delta"][1], _MAX_TOTAL) if s["delta"] else None,
                        )
                        for s in stable
                    )
                    await session.commit()
            except Exception:  # noqa: BLE001 - статусы и алерты важнее снимка
                log.exception("ошибка сохранения трафика серверов")
                # счетчики уже сдвинуты: прирост уйдет в следующий снимок
                for s in stable:
                    if s["delta"]:
                        _pending[s["server_id"]] = s["delta"]
        try:
            await _store_node_metrics(
                session_factory, settings, samples, names, enabled_server_ids
            )
        except Exception:  # noqa: BLE001 — метрики нод не критичны
            log.exception("ошибка сохранения ресурсов нод")
        try:
            await _store_client_samples(session_factory, samples)
        except Exception:  # noqa: BLE001 — пер-клиентская стата не критична
            log.exception("ошибка сохранения трафика клиентов")
        try:
            await _store_client_names(session_factory, samples)
        except Exception:  # noqa: BLE001 — кэш имён не критичен
            log.exception("ошибка сохранения имён клиентов")
        try:
            await torrent.record(
                session_factory, settings, samples, {s.id: s for s in servers}
            )
        except Exception:  # noqa: BLE001
            log.exception("ошибка записи торрент-попаданий")

    # страна по IP (для флажка на карточке) — разово для серверов без country
    need_geo = [s for s in servers if not (s.country or "") and not s.country_override]
    public_hosts = {sample["server_id"]: sample.get("host_egress", "") for sample in samples}

    async def detect_country(server):
        return await geo.country_code(server.host) or (
            await geo.country_code(public_hosts[server.id]) if public_hosts.get(server.id) else ""
        )
    geo_map: dict[int, str] = {}
    if need_geo:
        codes = await asyncio.gather(
            *[detect_country(s) for s in need_geo], return_exceptions=True
        )
        geo_map = {
            s.id: c for s, c in zip(need_geo, codes) if isinstance(c, str) and c
        }

    # адрес выхода клиентов (схема каскада на карточке) - только где спрашивали
    host_of = {s.id: s.host for s in servers}
    asked = [r for r in samples if r.get("egress") is not None]
    egress_map: dict[int, dict[str, str] | None] = {}
    if asked:
        descs = await asyncio.gather(
            *[server_ops.describe_egress(host_of[r["server_id"]], r["egress"]) for r in asked],
            return_exceptions=True,
        )
        egress_map = {
            r["server_id"]: (d if not isinstance(d, BaseException) else None)
            for r, d in zip(asked, descs)
        }

    # алерты о падении/восстановлении: online = удалось снять метрики
    online_map = {s.id: r is not None for s, r in zip(servers, results)}
    # свежий список контейнеров по каждому серверу, где docker надёжно ответил
    # (check.docker=True). Пустой список — валидное «протоколов нет» (контейнер
    # удалили извне). None/docker=False — не трогаем прежний список (транзиентный
    # сбой не должен спрятать вкладки протоколов).
    check_map: dict[int, dict] = {}
    for s, r in zip(servers, results):
        chk = r.get("check") if r else None
        if chk is not None and chk.docker:
            check_map[s.id] = chk.as_dict()
    # отражаем живой online/offline прямо на карточке сервера, чтобы упавшая нода
    # краснела без ручной «Проверки», и обновляем список контейнеров (вкладки
    # протоколов), чтобы удалённый извне протокол пропадал автоматически.
    if online_map:
        try:
            now = datetime.now(timezone.utc)
            async with session_factory() as session:
                rows = await session.scalars(
                    select(Server).where(Server.id.in_(online_map))
                )
                for srv in rows:
                    srv.last_check_ok = online_map[srv.id]
                    srv.last_check_at = now
                    if (geo_map.get(srv.id) and not srv.country_override and not srv.country
                            and srv.host == host_of.get(srv.id)):
                        srv.country = geo_map[srv.id]
                    if srv.id in check_map:
                        await server_ops.store_check_info(session, srv, check_map[srv.id])
                    if srv.id in egress_map and _egress_settled(srv, egress_map[srv.id]):
                        server_ops.apply_egress(srv, egress_map[srv.id], now)
                await session.commit()
        except Exception:  # noqa: BLE001 — статус карточки не критичен
            log.exception("ошибка обновления статуса серверов")
    try:
        await _awg_interface_alerts(session_factory, settings, check_map, names, enabled_server_ids)
    except Exception:  # noqa: BLE001 — алерты не должны ронять сбор метрик
        log.exception("ошибка алертов интерфейса AWG")
    try:
        await _egress_alerts(session_factory, settings, names, enabled_server_ids)
    except Exception:  # noqa: BLE001 — алерты не должны ронять сбор метрик
        log.exception("egress address alerts failed")
    try:
        await _certificate_alerts(session_factory, settings, names)
    except Exception:  # noqa: BLE001 — алерты не должны ронять сбор метрик
        log.exception("OpenVPN certificate alerts failed")
    if online_map:
        try:
            async with session_factory() as session:
                await alerts.reconcile(session, settings, online_map, names)
        except Exception:  # noqa: BLE001 — алерты не должны ронять сбор метрик
            log.exception("ошибка сверки статусов серверов")
        try:
            await onlinedrop.check(
                session_factory, settings, online_map, names,
                enabled_server_ids=enabled_server_ids,
            )
        except Exception:  # noqa: BLE001
            log.exception("ошибка проверки просадки онлайна")
    try:
        await _handle_hostkey_alerts(
            session_factory, settings, hostkey_changed, online_map, names,
            enabled_server_ids,
        )
    except Exception:  # noqa: BLE001
        log.exception("ошибка обработки смены host-ключей")
    return len(samples)


async def _awg_interface_alerts(session_factory, settings: Settings, check_map: dict[int, dict],
                                names: dict[int, str], enabled_server_ids: set[int]) -> None:
    """Dead AWG interface on a node (the engine died, the container is Up)."""
    cards = []
    for sid, info in check_map.items():
        found = awg_heal.alert_cards(sid, names.get(sid, str(sid)), info)
        if sid in enabled_server_ids:
            cards += [(sid, card) for card in found]
    if not cards:
        return
    async with session_factory() as session:
        cfg = await settings_store.get_alert_config(session, settings)
    if alerts.alerts_enabled(cfg):
        for sid, card in cards:
            if not await alerts.deliver(cfg, settings, card):
                awg_heal.alert_not_sent(sid, card)


async def _handle_hostkey_alerts(
    session_factory, settings: Settings, hostkey_changed: set[int],
    online_map: dict[int, bool], names: dict[int, str],
    enabled_server_ids: set[int] | None = None,
) -> None:
    """Однократный security-алерт о смене host-ключа ноды (возможен MITM)."""
    # нода снова успешно подключилась (ключ совпал) — разрешаем алертить заново
    for sid, online in online_map.items():
        if online:
            _hostkey_alerted.discard(sid)
            _hostkey_audited.discard(sid)
    fresh = [
        sid for sid in hostkey_changed
        if sid not in _hostkey_alerted
        and (enabled_server_ids is None or sid in enabled_server_ids)
    ]
    if not fresh:
        return
    async with session_factory() as session:
        for sid in fresh:
            name = names.get(sid, str(sid))
            if sid not in _hostkey_audited:
                _hostkey_audited.add(sid)
                await audit.record(session, "система", "host_key_changed", name)
            # не ушло - повторим следующим циклом
            if await alerts.security_alert(
                session, settings,
                alerts.Card(
                    "crit", "🔑", alerts.t("Сменился SSH-ключ сервера"),
                    alerts.t(
                        "возможна подмена. Если сервер пересоздавали, откройте в его карточке «Заменить ключ SSH»"
                    ),
                    subject=name,
                ),
                server_id=sid,
            ):
                _hostkey_alerted.add(sid)


async def _store_client_samples(session_factory, samples) -> None:
    """Пишет снимок трафика по каждому клиенту (там, где протокол его отдаёт)."""
    now = datetime.now(timezone.utc)
    rows = []
    for s in samples:
        for c in s.get("clients", []):
            rows.append(
                ClientTrafficSample(
                    server_id=s["server_id"],
                    protocol=c["protocol"],
                    client_id=c["client_id"],
                    rx=c["rx"],
                    tx=c["tx"],
                    ts=now,
                )
            )
    if rows:
        async with session_factory() as session:
            session.add_all(rows)
            await session.commit()


async def _store_client_names(session_factory, samples) -> None:
    """Апсертит имена клиентов (из clientsTable ноды) в кэш ClientName — чтобы
    статистика показывала имена и для клиентов, созданных не через панель.
    Имена клиентов, которых больше нет на ноде, удаляет: иначе поиск показывал
    давно отозванных. Удаляем только по протоколам, которые прочитались."""
    wanted: dict[tuple[int, str, str], str] = {}
    present: set[tuple[int, str, str]] = set()
    read_ok: set[tuple[int, str]] = set()
    for s in samples:
        sid = s["server_id"]
        for part in s.get("parts", ()):
            read_ok.add((sid, part.split(":", 1)[0]))
        for proto, cid in s.get("known", ()):
            present.add((sid, proto, cid))
        for c in s.get("clients", []):
            present.add((sid, c["protocol"], c["client_id"]))
            name = (c.get("name") or "").strip()
            if not name or name == "—":
                continue
            wanted[(sid, c["protocol"], c["client_id"])] = name[:128]
    server_ids = {k[0] for k in wanted} | {k[0] for k in read_ok}
    if not server_ids:
        return
    async with session_factory() as session:
        existing = {
            (r.server_id, r.protocol, r.client_id): r
            for r in await session.scalars(
                select(ClientName).where(ClientName.server_id.in_(server_ids))
            )
        }
        for key, row in existing.items():
            if (key[0], key[1]) in read_ok and key not in present:
                await session.delete(row)
        for (sid, proto, cid), name in wanted.items():
            row = existing.get((sid, proto, cid))
            if row is None:
                session.add(
                    ClientName(
                        server_id=sid, protocol=proto, client_id=cid, name=name
                    )
                )
            elif row.name != name:
                row.name = name
        await session.commit()


def cpu_percent(row, res, now: datetime, interval: int) -> float | None:
    """Загрузка CPU, %, между прошлым снимком (row) и новым (res). None, если
    сравнивать не с чем: первый снимок, счетчики сбросились (перезагрузка) или
    прошлый снимок слишком старый (нода долго не отвечала - вышло бы среднее за часы)."""
    if row is None or not row.cpu_total or not res.cpu_total:
        return None
    total = res.cpu_total - row.cpu_total
    busy = res.cpu_busy - row.cpu_busy
    if total <= 0 or busy < 0:
        return None
    if row.ts is not None and interval > 0:
        ts = row.ts if row.ts.tzinfo else row.ts.replace(tzinfo=timezone.utc)
        if (now - ts).total_seconds() > interval * 3 + 60:
            return None
    return round(min(100.0, busy * 100 / total), 1)


async def _store_node_metrics(
    session_factory, settings: Settings, samples, names,
    enabled_server_ids: set[int] | None = None,
):
    """Апсерт снимка ресурсов нод + алерт о нехватке места (с гистерезисом)."""
    now = datetime.now(timezone.utc)
    disk_alerts: list[tuple[int, bool, int]] = []  # (server_id, over_threshold, pct)
    th = settings.disk_alert_percent
    async with session_factory() as session:
        for s in samples:
            res = s.get("resources")
            if res is None:
                continue
            sid = s["server_id"]
            pct = round(res.disk_used / res.disk_total * 100) if res.disk_total else 0
            row = await session.get(NodeMetric, sid)
            prev_alerted = row.disk_alerted if row else False
            enabled = enabled_server_ids is None or sid in enabled_server_ids
            new_alerted = prev_alerted if enabled else False
            if enabled and th > 0 and pct >= th and not prev_alerted:
                new_alerted = True
                disk_alerts.append((sid, True, pct))
            elif enabled and prev_alerted and (th <= 0 or pct < th - 5):
                new_alerted = False
                disk_alerts.append((sid, False, pct))
            if row is None:
                row = NodeMetric(server_id=sid)
                session.add(row)
            row.cpu_pct = cpu_percent(row, res, now, settings.stats_interval)
            row.cpu_busy = res.cpu_busy
            row.cpu_total = res.cpu_total
            row.psi_cpu = res.psi_cpu
            row.cpu_count = res.cpu_count
            row.load1 = res.load1
            row.mem_total = res.mem_total
            row.mem_used = res.mem_used
            row.disk_total = res.disk_total
            row.disk_used = res.disk_used
            row.uptime_seconds = res.uptime_seconds
            row.disk_alerted = new_alerted
            row.ts = now
            session.add(NodeResourceSample(
                server_id=sid,
                ts=now,
                cpu_pct=row.cpu_pct,
                mem_pct=round(res.mem_used / res.mem_total * 100, 1) if res.mem_total else None,
                load1=res.load1,
            ))
        await session.commit()

    if not disk_alerts:
        return
    async with session_factory() as session:
        cfg = await settings_store.get_alert_config(session, settings)
    if not alerts.alerts_enabled(cfg):
        return
    channels = bool(cfg.get("telegram_token") and cfg.get("telegram_chat")) + bool(cfg.get("webhook"))
    undelivered = []
    for sid, over, pct in disk_alerts:
        name = names.get(sid, str(sid))
        card = (
            alerts.Card("warn", "💾", alerts.t("Мало места: диск занят на {pct}%", pct=pct),
                        subject=name)
            if over
            else alerts.Card("ok", "💾", alerts.t("Место на диске снова есть"),
                             alerts.t("занято {pct}%", pct=pct), subject=name)
        )
        if len(await alerts.send_card(cfg, settings, card)) >= channels:
            undelivered.append((sid, over))
    if undelivered:
        # No channel took it: the flag goes back so the next pass sends it again
        # instead of the change being recorded as reported.
        async with session_factory() as session:
            for sid, over in undelivered:
                row = await session.get(NodeMetric, sid)
                if row is not None and row.disk_alerted == over:
                    row.disk_alerted = not over
            await session.commit()


async def _prune(session_factory, settings: Settings) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.stats_retention_days)
    client_cutoff = datetime.now(timezone.utc) - timedelta(
        days=settings.client_stats_retention_days
    )
    async with session_factory() as session:
        await session.execute(
            delete(TrafficSample).where(TrafficSample.ts < cutoff)
        )
        await session.execute(
            delete(NodeResourceSample).where(NodeResourceSample.ts < cutoff)
        )
        await session.execute(
            delete(ClientTrafficSample).where(ClientTrafficSample.ts < client_cutoff)
        )
        # журнал пишут и неудачные входы без авторизации, без срока он растет
        if settings.audit_retention_days > 0:
            audit_cutoff = datetime.now(timezone.utc) - timedelta(
                days=settings.audit_retention_days
            )
            await session.execute(delete(AuditLog).where(AuditLog.ts < audit_cutoff))
        await torrent.prune(session)
        await session.commit()


async def collector_loop(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    if settings.stats_interval <= 0:
        log.info("сбор метрик выключен (stats_interval=0)")
        return
    # первый снимок сразу, потом по интервалу
    while True:
        try:
            n = await collect_once(session_factory, settings)
            log.info("собрано метрик с %d серверов", n)
            await _prune(session_factory, settings)
        except Exception:  # noqa: BLE001 — цикл не должен падать
            log.exception("ошибка сбора метрик")
        await asyncio.sleep(settings.stats_interval)
