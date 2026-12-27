"""Авто-отзыв истёкших клиентов по сроку действия (ClientLimit.expires_at)."""

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import asyncssh
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import (
    alerts, audit, awg, bulk_issue_state, deploy, native_vpn, nodelock, openvpn, pausestore,
    settings_store, sshops, wg_bulk, xray, xray_bulk,
)
from app.config import Settings
from app.models import AwgConfig, AwgNote, ClientLimit, NativeVpnConfig, OvpnConfig, Server
from app.sshkeys import ensure_panel_key, key_paths

log = logging.getLogger("acontrol.expiry")

# Отметки об отправленных алертах хранятся в БД (app_settings), а не в памяти:
# иначе каждый перезапуск панели (обновление) повторял все предупреждения.
# {"deferred": {limit_id: "YYYY-MM-DD"}, "warned": {limit_id: expires_at-iso}}
_MARKS_KEY = "expiry_alert_marks"
# сколько клиентов отзываем одной пакетной командой (один рестарт Xray,
# одна запись конфига AWG)
_CHUNK = 50
# в алерте перечисляем столько имен, остальные - числом
_ALERT_NAMES = 10


class RevokeDeferred(Exception):
    """Клиента не успели отозвать в этом проходе (истек срок операции или
    соединение оборвалось уже после подключения). Нода доступна, хвост
    дорабатывает следующий проход."""


class NodeNotReady(Exception):
    """Контейнер протокола не запущен: отзыв нельзя считать выполненным."""


class ProtocolGone(Exception):
    """Контейнера протокола на ноде нет совсем, даже остановленного: клиент
    исчез вместе с протоколом, откладывать отзыв бессмысленно."""


async def _not_ready(conn, protocol: str, msg: str) -> Exception:
    """NodeNotReady, если контейнер протокола есть хотя бы остановленным
    (поднимется и вернет клиента), иначе ProtocolGone."""
    out = await conn.run(
        awg._DOCKER + "$DOCKER ps -a --format '{{.Names}}'", check=False
    )
    if out.exit_status != 0:
        return NodeNotReady(msg)
    names = [n.strip().lower() for n in (out.stdout or "").splitlines() if n.strip()]
    if protocol == "awg3":
        present = any("awg3" in n for n in names)
    else:
        present = any(n.startswith("amnezia-awg") and "awg3" not in n for n in names)
    return NodeNotReady(msg) if present else ProtocolGone(msg)


async def revoke_on_node(server: Server, protocol: str, client_id: str, key_path, timeout):
    errors = await revoke_many_on_node(server, protocol, [client_id], key_path, timeout)
    if client_id in errors:
        raise errors[client_id]


async def revoke_many_on_node(
    server: Server, protocol: str, client_ids: list[str], key_path, timeout
) -> dict[str, Exception]:
    """Отзывает клиентов одного протокола за одно SSH-соединение. Возвращает
    ошибки по клиентам (пусто = все отозваны). Ошибка подключения или
    незапущенный контейнер касаются всех сразу и поднимаются исключением.

    После подключения результат частичный: кого уже отозвали на ноде, в
    ошибках нет, даже если проход оборвался по таймауту. Не начатых и
    прерванных клиентов возвращаем как RevokeDeferred - раньше таймаут
    посреди большой пачки терял все сделанное, и каждый следующий проход
    начинал ту же пачку заново и снова не успевал."""
    # жёсткий таймаут: без него зависший docker exec на одной ноде застопорил бы
    # весь последовательный проход expiry — остальные истёкшие не отозвались бы.
    # Пачке даем запас на каждого клиента.
    limit = max(timeout * 4, 30) + 5 * max(len(client_ids) - 1, 0)
    errors: dict[str, Exception] = {}
    done: set[str] = set()
    ready = False
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(limit):
            async with nodelock.connect(protocol, server.id, sshops.connect(
                server.host, server.ssh_port, server.ssh_user, key_path, timeout, **sshops.route_options(server)
            )) as conn:
                revoker = await _revoker(conn, server, protocol)
                ready = True
                # Новую порцию после половины срока не начинаем: хвост доделает
                # следующий проход, а не жесткий таймаут посреди команды.
                soft_deadline = loop.time() + min(limit, nodelock.OP_TIMEOUT) / 2
                pending = list(dict.fromkeys(client_ids))
                while pending and loop.time() < soft_deadline:
                    if revoker.batch is not None:
                        chunk = pending[:_CHUNK]
                        try:
                            failed = await revoker.batch(chunk)
                        except Exception as exc:  # noqa: BLE001 - порция целиком не подтверждена
                            failed = dict.fromkeys(chunk, exc)
                        if failed is None:  # пакетный путь на этой ноде недоступен
                            revoker.batch = None
                            continue
                    else:
                        chunk = pending[:1]
                        try:
                            await revoker.one(chunk[0])
                            failed = {}
                        except Exception as exc:  # noqa: BLE001 - остальных отзываем дальше
                            failed = {chunk[0]: exc}
                    del pending[:len(chunk)]
                    errors.update(failed)
                    done.update(cid for cid in chunk if cid not in failed)
    except Exception as exc:  # noqa: BLE001 - после подключения результат частичный
        if not ready:
            raise
        log.warning("отзыв %s на %s прерван: %s; отозвано %d из %d", protocol,
                    server.name, type(exc).__name__, len(done), len(set(client_ids)))
    for cid in client_ids:
        if cid not in done and cid not in errors:
            errors[cid] = RevokeDeferred("Не успели отозвать за этот проход, повторите")
    return errors


@dataclass
class _Revoker:
    """Отзыв в контейнере протокола: one - по одному клиенту, batch - порцией.
    batch возвращает ошибки по клиентам или None, если пакетный путь на этой
    ноде недоступен (тогда дальше идем по одному)."""

    one: Callable[[str], Awaitable[None]]
    batch: Callable[[list[str]], Awaitable[dict[str, Exception] | None]] | None = None

    async def __call__(self, client_id: str) -> None:
        await self.one(client_id)


def _wg_batch(conn, state):
    """Порция AWG/WireGuard: одна запись конфига и clientsTable, одна
    команда wg set. Если строгое чтение состояния не прошло (нестандартный
    конфиг, старые утилиты), отзываем по одному, как раньше."""
    async def batch(ids: list[str]) -> dict[str, Exception] | None:
        try:
            node = await wg_bulk.read(conn, state)
        except Exception:  # noqa: BLE001 - запасной путь по одному клиенту
            log.info("пакетный отзыв %s недоступен, отзываю по одному", state.container,
                     exc_info=True)
            return None
        await wg_bulk.revoke(conn, node, ids)
        return {}
    return batch


def _native_wg_batch(conn, server: Server):
    """Порция нативного WireGuard: ключи проверяем как native_vpn.revoke."""
    async def batch(ids: list[str]) -> dict[str, Exception] | None:
        errors: dict[str, Exception] = {}
        valid = []
        for cid in ids:
            try:
                native_vpn.client_id("wireguard", cid)
                valid.append(cid)
            except ValueError as exc:
                errors[cid] = exc
        try:
            state = await native_vpn.wg_state(conn, server.host)
        except native_vpn.NativeError:
            return None
        if valid and await _wg_batch(conn, state)(valid) is None:
            return None
        return errors
    return batch


def _xray_batch(conn, container: str):
    """Порция Xray: через локальный API управления без перезапуска, а кого
    API не берет (нет API, не UUID, нет email) - правкой server.json с одним
    перезапуском на порцию. Раньше Xray перезапускался на каждого клиента."""
    api = {"available": True}

    async def batch(ids: list[str]) -> dict[str, Exception]:
        rest = list(ids)
        if api["available"]:
            try:
                node = await xray_bulk.read(conn, container)
            except xray.XrayError:  # в т.ч. ManagementUnavailable
                api["available"] = False
            else:
                try:
                    rest = list(await xray_bulk.revoke(conn, node, ids))
                except xray.XrayError:
                    # не подтвердилось через API - перезапуск применит server.json
                    log.info("отзыв Xray через API не подтвержден, перезапускаю", exc_info=True)
        if rest:
            try:
                await _xray_revoke_restart(conn, container, rest)
            except Exception as exc:  # noqa: BLE001 - отозванные через API уже сняты
                return dict.fromkeys(rest, exc)
        return {}
    return batch


async def _xray_revoke_restart(conn, container: str, client_ids: list[str]) -> None:
    """Как xray.revoke_client, но порцией: одна правка server.json и
    clientsTable и один перезапуск Xray."""
    if not all(client_ids):
        raise xray.XrayError("некорректный clientId")
    selected = set(client_ids)

    def chosen(value) -> bool:
        # id с ноды может оказаться списком или объектом: такие не хешируются
        return isinstance(value, str) and value in selected

    server = await xray._read_server(conn, container)
    table = await xray._read_table(conn, container)
    clients = xray._client_list(server, create=True)
    clients[:] = [c for c in clients if not (isinstance(c, dict) and chosen(c.get("id")))]
    for client_id in selected:
        xray._update_extra_client(server, client_id)
    xray.ensure_stats_config(server)  # самолечение статистики при любой правке клиентов
    await xray._write_server(conn, container, server)
    await xray._write_table(conn, container, [e for e in table if not chosen(e.get("clientId"))])
    await xray._restart(conn, container)


async def _revoker(conn, server: Server, protocol: str) -> _Revoker:
    """Отзыв клиентов в контейнере протокола на ноде."""
    # Контейнер протокола не запущен (упал, рестартует) - это НЕ успешный
    # отзыв: раньше ветка тихо ничего не делала, срок и конфиг удалялись из
    # БД, а поднявшийся контейнер оставлял истекшего клиента бессрочным.
    # Исключение откладывает отзыв до следующего прохода.
    if protocol in native_vpn.PROTOCOLS:
        await deploy.ensure_idle(conn, tag=protocol)
        try:
            await native_vpn.detect(conn, protocol)
        except native_vpn.NativeNotDeployed:
            # Absence is proven by an exact-name/ownership inspect. A stopped
            # existing container raises NativeError and is never treated as gone.
            raise ProtocolGone("Нативный протокол удален с сервера") from None
        one = _Revoker(lambda cid: native_vpn.revoke(conn, protocol, cid))
        if protocol == "wireguard":
            one.batch = _native_wg_batch(conn, server)
        return one
    if protocol in ("awg", "awg3", "awglegacy"):
        if protocol == "awg":
            # на ноде только со старым AmneziaWG клиенты "awg" живут в legacy-
            # контейнере (как в awg.detect_container), иначе отзыв не шел никогда
            conts = await awg.detect_awg_containers(conn)
            cont = conts["new"] or conts["legacy"]
            missing = "контейнер AmneziaWG 2.0 не запущен"
        elif protocol == "awg3":
            # у 3.0 свой контейнер — читаем состояние именно из него, иначе
            # истёкший клиент 3.0 остался бы на сервере вопреки сроку
            names = await deploy.awg3_containers(conn)
            cont = names[0] if names else None
            missing = "контейнер AmneziaWG 3.1 не запущен"
        else:
            # старый AmneziaWG живёт в своём контейнере (wg0) рядом с новым —
            # без этой ветки массовый отзыв молча пропускал бы legacy-клиентов
            cont = (await awg.detect_awg_containers(conn))["legacy"]
            missing = "контейнер AmneziaWG Legacy не запущен"
        if not cont:
            raise await _not_ready(conn, protocol, missing)
        state = await awg.read_state(conn, server.host, container=cont)
        return _Revoker(
            lambda cid: awg.revoke_client(conn, state.container, state.interface, cid),
            _wg_batch(conn, state),
        )
    if protocol == "openvpn":
        container = await openvpn.detect_container(conn)
        return _Revoker(lambda cid: openvpn.revoke_client(conn, container, cid))
    if protocol == "xray":
        container = await xray.detect_container(conn)
        return _Revoker(
            lambda cid: xray.revoke_client(conn, container, cid), _xray_batch(conn, container),
        )

    async def _noop(_cid: str) -> None:
        return None

    return _Revoker(_noop)


async def cleanup_client_db(session: AsyncSession, server_id, protocol, client_id) -> None:
    from app import client_metadata
    await client_metadata.clear(session, server_id, protocol, client_id)
    await bulk_issue_state.cancel_clients(session, server_id, protocol, [client_id])
    if protocol in native_vpn.PROTOCOLS:
        await session.execute(delete(NativeVpnConfig).where(
            NativeVpnConfig.server_id == server_id, NativeVpnConfig.protocol == protocol,
            NativeVpnConfig.client_id == client_id))
        await session.execute(delete(AwgNote).where(
            AwgNote.server_id == server_id, AwgNote.protocol == protocol,
            AwgNote.public_key == client_id))
    if protocol in ("awg", "awg3", "awglegacy"):
        await session.execute(
            delete(AwgConfig).where(
                AwgConfig.server_id == server_id, AwgConfig.public_key == client_id,
                AwgConfig.protocol == protocol,
            )
        )
        await session.execute(
            delete(AwgNote).where(
                AwgNote.server_id == server_id, AwgNote.public_key == client_id,
                AwgNote.protocol == protocol,
            )
        )
    elif protocol == "xray":
        await session.execute(delete(AwgNote).where(
            AwgNote.server_id == server_id, AwgNote.protocol == protocol,
            AwgNote.public_key == client_id,
        ))
    elif protocol == "openvpn":
        await session.execute(
            delete(OvpnConfig).where(
                OvpnConfig.server_id == server_id, OvpnConfig.client_id == client_id
            )
        )
    await session.execute(
        delete(ClientLimit).where(
            ClientLimit.server_id == server_id,
            ClientLimit.protocol == protocol,
            ClientLimit.client_id == client_id,
        )
    )
    # клиент мог быть на паузе: без этого он висел в списке на паузе без срока,
    # и "Возобновить" возвращал истекшего клиента бессрочным
    await pausestore.drop(session, server_id, protocol, client_id)


@dataclass
class _Failed:
    """Неотозванные истекшие клиенты одного сервера за проход."""

    name: str
    alerts_enabled: bool
    unreachable: bool = False
    items: list[tuple[int, str]] = field(default_factory=list)  # (limit_id, имя для алерта)


RESTORED_KEY = "panel_restored_at"
# An archive carries old expiry dates: a client extended after the backup looks
# expired again, and a revoke deletes its keys for good. For this long after a
# restore the dates from the archive only alert, so the owner can renew them.
RESTORE_HOLD = timedelta(days=7)


async def _restored_at(session, now: datetime) -> datetime | None:
    raw = await settings_store._get_raw(session, RESTORED_KEY)
    try:
        at = alerts._aware(datetime.fromisoformat(raw)) if raw else None
    except ValueError:
        return None
    return at if at and at <= now < at + RESTORE_HOLD else None


async def _load_marks(session_factory) -> dict[str, dict[str, str]]:
    async with session_factory() as session:
        raw = await settings_store._get_raw(session, _MARKS_KEY)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {
        kind: {str(k): str(v) for k, v in data[kind].items()}
        if isinstance(data.get(kind), dict) else {}
        for kind in ("deferred", "warned", "held")
    }


async def _save_marks(session_factory, marks: dict[str, dict[str, str]]) -> None:
    async with session_factory() as session:
        await settings_store._set_raw(session, _MARKS_KEY, json.dumps(marks, sort_keys=True))


def _names(labels: list[str]) -> str:
    shown = ", ".join(labels[:_ALERT_NAMES])
    more = len(labels) - _ALERT_NAMES
    return f"{shown} +{more}" if more > 0 else shown


async def expiry_once(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> int:
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        expired = list(
            await session.scalars(
                select(ClientLimit).where(
                    ClientLimit.expires_at.is_not(None),
                    ClientLimit.expires_at < now,
                ).order_by(ClientLimit.id)
            )
        )
        restored_at = await _restored_at(session, now)
    if restored_at:
        # a changed expiry is a new row, so an older one came from the archive
        held = [lim for lim in expired if alerts._aware(lim.created_at) < restored_at]
        kept = {lim.id for lim in held}
        expired = [lim for lim in expired if lim.id not in kept]
        try:
            await _alert_held(session_factory, settings, held, restored_at + RESTORE_HOLD, now)
        except Exception:  # noqa: BLE001 - алерт не должен ронять проход
            log.exception("алерт о сроках из бэкапа не отправлен")
    # одно SSH-соединение на (сервер, протокол): раньше шел отдельный SSH на
    # каждого клиента подряд, и зависшая нода тормозила отзыв всех остальных
    groups: dict[tuple[int, str], list[ClientLimit]] = {}
    for lim in expired:
        groups.setdefault((lim.server_id, lim.protocol), []).append(lim)
    revoked = 0
    unreachable: set[int] = set()  # ноды, к которым в этом проходе не подключились
    # Неотозванные по серверам. Алерт уходит одним сообщением на сервер и уже
    # после снятия блокировки ноды: раньше шло по сообщению на клиента (лавина,
    # 429 от Telegram), и все это время нода оставалась заблокированной.
    failed: dict[int, _Failed] = {}
    for (server_id, protocol), lims in groups.items():
        try:
            # Срок могли продлить, пока предыдущая нода ждала SSH или эта
            # операция ждала блокировку. Держим ее до записи результата в БД,
            # иначе cleanup удалил бы новый срок, сохраненный во время SSH.
            async with nodelock.hold(protocol, server_id):
                revoked += await _expire_group(
                    session_factory, settings, server_id, protocol,
                    [lim.id for lim in lims], key_path, unreachable, failed,
                )
        except Exception as exc:  # noqa: BLE001 - занятая/плохая нода не задерживает остальные
            log.exception("ошибка отзыва истекших %s на сервере %s", protocol, server_id)
            # 409 - нода занята другой операцией, это пройдет само. Остальное
            # повторялось каждый проход, а владелец об этом не узнавал
            from app.api.awg_settings import RecoveryPending
            if isinstance(exc, RecoveryPending) or not (
                    isinstance(exc, HTTPException) and exc.status_code == 409):
                await _note_failed_group(session_factory, server_id, lims, failed)
    if revoked:
        log.info("авто-отзыв истёкших клиентов: %d", revoked)
    if failed:
        try:
            await _alert_failed(session_factory, settings, failed, now)
        except Exception:  # noqa: BLE001 - алерт не должен ронять проход
            log.exception("алерт о неотозванных истекших не отправлен")
    return revoked


async def _note_failed_group(session_factory, server_id, lims, failed: dict[int, _Failed]) -> None:
    try:
        async with session_factory() as session:
            server = await session.get(Server, server_id)
    except Exception:  # noqa: BLE001 - БД недоступна, скажет следующий проход
        return
    if server is None:
        return
    entry = failed.setdefault(server_id, _Failed(server.name, server.alerts_enabled))
    known = {limit_id for limit_id, _ in entry.items}
    entry.items.extend((lim.id, lim.name or lim.client_id[:12]) for lim in lims if lim.id not in known)


async def _alert_failed(session_factory, settings, failed: dict[int, _Failed], now) -> None:
    """Один алерт на сервер, о каждом клиенте не чаще раза в день (отметки
    в БД переживают перезапуск панели)."""
    today = now.strftime("%Y-%m-%d")
    marks = await _load_marks(session_factory)
    # отметки прошлых дней больше не нужны
    deferred = {k: v for k, v in marks["deferred"].items() if v == today}
    cards = []
    for server_id, entry in failed.items():
        if not entry.alerts_enabled:
            continue
        new = [(str(limit_id), label) for limit_id, label in entry.items if str(limit_id) not in deferred]
        fresh = [label for _, label in new]
        if not fresh:
            continue
        if len(fresh) == 1:
            title = alerts.t("Клиент истек, но не отозван")
        else:
            title = alerts.t("Истекшие клиенты не отозваны: {n}", n=len(fresh))
        if entry.unreachable:
            detail = alerts.t("{client}: сервер недоступен, повторю позже", client=_names(fresh))
        else:
            detail = alerts.t("{client}: отзыв не удался, повторю позже", client=_names(fresh))
        cards.append((server_id, [key for key, _ in new],
                      alerts.Card("warn", "⏳", title, detail, subject=entry.name)))
    # отметку ставим только после доставки: без канала или при сбое Telegram
    # предупреждение повторится следующим проходом, а не пропадет
    for server_id, keys, card in cards:
        if await alerts.maybe_alert(session_factory, settings, card, server_id=server_id):
            deferred.update(dict.fromkeys(keys, today))
    if deferred != marks["deferred"]:
        marks["deferred"] = deferred
        await _save_marks(session_factory, marks)


async def _alert_held(session_factory, settings, held: list[ClientLimit], until: datetime, now) -> None:
    """Раз в день на сервер: кого панель отзовет, когда кончится отсрочка после восстановления."""
    today = now.strftime("%Y-%m-%d")
    marks = await _load_marks(session_factory)
    told = {k: v for k, v in marks["held"].items() if v == today}
    groups: dict[int, list[ClientLimit]] = {}
    for lim in held:
        if str(lim.id) not in told:
            groups.setdefault(lim.server_id, []).append(lim)
    for server_id, lims in groups.items():
        async with session_factory() as session:
            server = await session.get(Server, server_id)
        if server is None:
            continue
        card = alerts.Card(
            "warn", "⏳", alerts.t("Срок клиентов из бэкапа истек: {n}", n=len(lims)),
            alerts.t("{clients}. Продлите нужных, остальных панель отзовет {at} UTC",
                     clients=_names([lim.name or lim.client_id[:12] for lim in lims]),
                     at=f"{until:%d.%m %H:%M}"),
            subject=server.name,
        )
        if await alerts.maybe_alert(session_factory, settings, card, server_id=server_id):
            told.update({str(lim.id): today for lim in lims})
    if told != marks["held"]:
        marks["held"] = told
        await _save_marks(session_factory, marks)


async def _expire_group(session_factory, settings, server_id, protocol, limit_ids,
                        key_path, unreachable: set[int], failed: dict[int, _Failed]) -> int:
    """Одна пачка под nodelock.hold, с актуальными сроками после захвата."""
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        server = await session.get(Server, server_id)
        if server is not None and protocol.startswith("awg"):
            from app.api.awg_settings import recover
            await recover(server, session)
        lims = list(await session.scalars(select(ClientLimit).where(
            ClientLimit.id.in_(limit_ids), ClientLimit.server_id == server_id,
            ClientLimit.protocol == protocol, ClientLimit.expires_at.is_not(None),
            ClientLimit.expires_at < now,
        ).order_by(ClientLimit.id)))
        if server is None:
            await session.execute(delete(ClientLimit).where(
                ClientLimit.id.in_(limit_ids), ClientLimit.server_id == server_id,
            ))
            await session.commit()
            return 0
        if lims and server_id not in unreachable:
            await bulk_issue_state.request_cancel(session, server_id, protocol, [lim.client_id for lim in lims])
    if not lims:
        return 0
    gone = False
    if server_id in unreachable:
        errors: dict[str, Exception] = {
            lim.client_id: NodeNotReady("нода недоступна") for lim in lims
        }
    else:
        try:
            errors = await revoke_many_on_node(
                server, protocol, [lim.client_id for lim in lims], key_path,
                settings.ssh_connect_timeout,
            )
        except ProtocolGone:
            log.info("истекшие %s: протокола на %s нет, снимаю сроки", protocol, server.name)
            errors, gone = {}, True
        except Exception as exc:  # noqa: BLE001 - оставим срок, повторим позже
            errors = {lim.client_id: exc for lim in lims}
            # до подключения: таймаут после него revoke_many_on_node отдает
            # как RevokeDeferred, и нода недоступной не считается
            if isinstance(exc, (OSError, asyncssh.Error)):
                unreachable.add(server_id)
    revoked = 0
    deferred: list[tuple[int, str]] = []
    for lim in lims:
        detail = lim.name or lim.client_id
        exc = errors.get(lim.client_id)
        if isinstance(exc, RevokeDeferred):
            deferred.append((lim.id, detail))
            continue
        if exc is not None:
            log.warning("истёкший %s/%s на %s не отозван, отложил: %s",
                        lim.protocol, lim.client_id, server.name, exc)
            entry = failed.setdefault(server_id, _Failed(server.name, server.alerts_enabled))
            entry.items.append((lim.id, detail))
            entry.unreachable = entry.unreachable or server_id in unreachable
            continue
        if gone:
            detail += " (протокола на ноде нет)"
        async with session_factory() as session:
            await cleanup_client_db(session, lim.server_id, lim.protocol, lim.client_id)
            await audit.record(
                session, "система", f"{lim.protocol}_expired", server.name, detail,
            )
        revoked += 1
    if deferred:
        log.info("истекшие %s на %s: не успели %d, продолжу следующим проходом",
                 protocol, server.name, len(deferred))
        if not revoked:
            # Проход не отозвал никого (команда на ноде зависает): следующий
            # кончится тем же, и без алерта клиенты работали бы бессрочно
            entry = failed.setdefault(server_id, _Failed(server.name, server.alerts_enabled))
            entry.items.extend(deferred)
    return revoked


async def warn_expiring(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> int:
    """Предупреждает (раз на клиента и срок) о клиентах, истекающих в ближайшие
    expiry_warn_days дней — чтобы успеть продлить до авто-отзыва. Одно
    сообщение на сервер за проход."""
    days = settings.expiry_warn_days
    if days <= 0:
        return 0
    now = datetime.now(timezone.utc)
    horizon = now + timedelta(days=days)
    async with session_factory() as session:
        soon = list(
            await session.scalars(
                select(ClientLimit).where(
                    ClientLimit.expires_at.is_not(None),
                    ClientLimit.expires_at > now,
                    ClientLimit.expires_at <= horizon,
                ).order_by(ClientLimit.expires_at, ClientLimit.id)
            )
        )
        servers = {
            s.id: s
            for s in await session.scalars(
                select(Server).where(
                    Server.id.in_({lim.server_id for lim in soon})
                )
            )
        } if soon else {}
    marks = await _load_marks(session_factory)
    # храним только актуальные отметки: продленные, истекшие и удаленные выпадают
    current: dict[str, str] = {}
    stamps: dict[int, str] = {}
    pending: dict[int, list[ClientLimit]] = {}
    for lim in soon:
        server = servers.get(lim.server_id)
        if server is None or not server.alerts_enabled:
            continue
        key, stamp = str(lim.id), lim.expires_at.isoformat()
        if marks["warned"].get(key) == stamp:
            current[key] = stamp
        else:
            stamps[lim.id] = stamp
            pending.setdefault(server.id, []).append(lim)
    warned = 0
    for server_id, lims in pending.items():
        server = servers[server_id]
        if len(lims) == 1:
            lim = lims[0]
            left = alerts._aware(lim.expires_at) - now
            left_days = max(1, round(left.total_seconds() / 86400))
            card = alerts.Card(
                "warn", "⏳", alerts.t("Клиент истекает через {days} дн.", days=left_days),
                alerts.t("{client}, {at} UTC. Не продлить - отключится сам",
                         client=lim.name or lim.client_id, at=f"{lim.expires_at:%d.%m %H:%M}"),
                subject=server.name,
            )
        else:
            card = alerts.Card(
                "warn", "⏳", alerts.t("Скоро истекают клиенты: {n}", n=len(lims)),
                alerts.t("{clients} (UTC). Не продлить - отключатся сами", clients=_names([
                    f"{lim.name or lim.client_id} {lim.expires_at:%d.%m %H:%M}" for lim in lims
                ])),
                subject=server.name,
            )
        # как в _alert_failed: недоставленное предупреждение повторит следующий проход
        if await alerts.maybe_alert(session_factory, settings, card, server_id=server.id):
            current.update((str(lim.id), stamps[lim.id]) for lim in lims)
            warned += len(lims)
    if current != marks["warned"]:
        marks["warned"] = current
        await _save_marks(session_factory, marks)
    return warned


async def expiry_loop(
    session_factory: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    if settings.expiry_interval <= 0:
        log.info("авто-отзыв по сроку выключен (expiry_interval=0)")
        return
    while True:
        try:
            await expiry_once(session_factory, settings)
        except Exception:  # noqa: BLE001 — цикл не должен падать
            log.exception("ошибка авто-отзыва по сроку")
        try:
            await warn_expiring(session_factory, settings)
        except Exception:  # noqa: BLE001 — предупреждения не должны ронять цикл
            log.exception("ошибка предупреждений об истечении")
        await asyncio.sleep(settings.expiry_interval)
