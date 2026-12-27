import asyncio

import asyncssh
from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app import amnezia_import, audit, server_ops, sshops
from app.amnezia_import import ImportParseError, ServerSpec
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import Server
from app.schemas import (
    ConfirmedHostKey,
    ImportAmneziaRequest,
    ImportBulkRequest,
    ImportHostKey,
    ImportHostKeysRequest,
    ImportLinkRequest,
    ImportPreview,
    ImportResponse,
    ImportResult,
)
from app.sshkeys import key_paths

router = APIRouter(prefix="/import", tags=["import"])


def _confirmed(keys: list[ConfirmedHostKey]) -> dict[tuple[str, int], str]:
    return {(k.host, k.port): k.fingerprint for k in keys}


async def _import_spec(
    session: SessionDep, spec: ServerSpec, confirmed: dict[tuple[str, int], str]
) -> ImportResult:
    """Один сервер из списка: ошибка базы на нем не обрывает остальные."""
    try:
        return await _add_server(session, spec, confirmed)
    except SQLAlchemyError:
        await session.rollback()
        return ImportResult(name=spec.name, host=spec.host, ok=False, message="не удалось записать в базу панели")


async def _add_server(
    session: SessionDep, spec: ServerSpec, confirmed: dict[tuple[str, int], str]
) -> ImportResult:
    settings = get_settings()
    # не заводим дубль по (host, ssh_port)
    existing = await session.scalar(
        select(Server).where(
            Server.host == spec.host, Server.ssh_port == spec.ssh_port
        )
    )
    if existing is not None:
        return ImportResult(
            name=spec.name, host=spec.host, ok=False,
            server_id=existing.id, message="уже есть в панели",
        )

    server = Server(
        name=spec.name,
        host=spec.host,
        ssh_port=spec.ssh_port,
        ssh_user=spec.ssh_user,
        # Заметку с перечнем протоколов больше НЕ пишем. Она фиксировала то, что
        # было в ссылке в момент импорта, и навсегда застывала: сервер потом
        # менялся (протокол сняли, добавили AmneziaWG 3.0), а карточка продолжала
        # показывать старый список рядом с живыми бейджами — и противоречила им.
        # Актуальные протоколы панель определяет проверкой ноды и рисует бейджами.
        note="",
    )
    session.add(server)
    await session.commit()
    await session.refresh(server)

    if not spec.password:
        return ImportResult(
            name=spec.name, host=spec.host, ok=True, server_id=server.id,
            bootstrapped=False,
            message="добавлен; нет пароля для автонастройки — запустите «Скрипт»",
        )

    fingerprint = confirmed.get((spec.host, spec.ssh_port))
    # Закрепленного ключа мало: фоновая проверка запоминает ключ при первом
    # подключении сама, человек его мог и не видеть.
    if fingerprint is None:
        return ImportResult(
            name=spec.name, host=spec.host, ok=True, server_id=server.id,
            bootstrapped=False,
            message="добавлен; отпечаток ключа SSH не подтвержден, пароль не отправлен — запустите «Скрипт»",
        )

    detail = ""
    try:
        ok, detail = await server_ops.bootstrap_and_check(
            session, server, spec.password, settings, host_key_fingerprint=fingerprint
        )
    except Exception:  # noqa: BLE001
        ok = False

    if ok:
        return ImportResult(
            name=spec.name, host=spec.host, ok=True, server_id=server.id,
            bootstrapped=True, message="добавлен и настроен",
        )
    if sshops.KEY_MISMATCH in detail:
        return ImportResult(
            name=spec.name, host=spec.host, ok=True, server_id=server.id,
            bootstrapped=False,
            message="добавлен; ключ SSH сервера не совпал с подтвержденным, пароль не отправлен",
        )
    return ImportResult(
        name=spec.name, host=spec.host, ok=True, server_id=server.id,
        bootstrapped=False,
        # Диагностика включает вывод удаленного сервера и может содержать пароль.
        message="добавлен, но автонастройка не удалась — запустите «Скрипт»",
    )


async def _record(session: SessionDep, username: str, result: ImportResult) -> None:
    if result.ok:
        await audit.record(session, username, "server_import", result.name, result.host)


@router.post("/amnezia/preview", response_model=ImportPreview)
async def preview_amnezia(
    body: ImportLinkRequest, _: CurrentUser
) -> ImportPreview:
    try:
        spec = amnezia_import.parse_amnezia_link(body.link)
    except ImportParseError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    return ImportPreview(
        name=spec.name,
        host=spec.host,
        ssh_port=spec.ssh_port,
        ssh_user=spec.ssh_user,
        protocols=spec.protocols,
        has_password=spec.password is not None,
    )


async def _probe_key(host: str, port: int, limit: asyncio.Semaphore) -> ImportHostKey:
    settings = get_settings()
    key_path, _pub = key_paths(settings.data_dir)
    out = ImportHostKey(host=host, port=port)
    async with limit:
        try:
            key, out.known = await sshops.fetch_host_key(
                host, port, key_path, settings.ssh_connect_timeout)
        except sshops.HostKeyChangedError:
            out.error = "ключ не совпадает с закрепленным в панели, возможна подмена"
            return out
        except (OSError, asyncssh.Error, TimeoutError, ValueError, RuntimeError):
            out.error = "сервер не показал ключ SSH"
            return out
    out.fingerprint, out.key_type = sshops.fingerprint(key), key.get_algorithm()
    return out


@router.post("/host-keys", response_model=list[ImportHostKey])
async def import_host_keys(
    body: ImportHostKeysRequest, _: CurrentUser, session: SessionDep
) -> list[ImportHostKey]:
    """Ключи SSH серверов до импорта, без входа: пароль уходит только серверу, чей
    отпечаток подтвердил человек. Серверы без пароля и уже добавленные пропускаются:
    на них импорт не входит."""
    specs: list[ServerSpec] = []
    for link in body.links:
        try:
            specs.append(amnezia_import.parse_amnezia_link(link.strip()))
        except ImportParseError:
            continue  # саму ошибку покажет импорт в строке этой ссылки
    if body.text.strip():
        try:
            specs += amnezia_import.parse_bulk(
                body.text, default_user=get_settings().default_ssh_user)
        except ImportParseError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    present = {(host, port) for host, port in await session.execute(select(Server.host, Server.ssh_port))}
    targets = dict.fromkeys((s.host, s.ssh_port) for s in specs if s.password)
    # the slow part does not need the database
    await session.rollback()
    limit = asyncio.Semaphore(10)
    return list(await asyncio.gather(
        *(_probe_key(host, port, limit) for host, port in targets if (host, port) not in present)))


@router.post("/amnezia", response_model=ImportResponse)
async def import_amnezia(
    body: ImportAmneziaRequest, user: CurrentUser, session: SessionDep
) -> ImportResponse:
    results: list[ImportResult] = []
    confirmed = _confirmed(body.host_keys)
    username = user.username  # a rollback in the loop expires the object
    for link_no, link in enumerate(body.links, start=1):
        link = link.strip()
        if not link:
            continue
        try:
            spec = amnezia_import.parse_amnezia_link(link)
        except ImportParseError as exc:
            results.append(
                ImportResult(name=f"Ссылка {link_no}", host="?", ok=False, message=str(exc))
            )
            continue
        results.append(await _import_spec(session, spec, confirmed))
        await _record(session, username, results[-1])
    return ImportResponse(results=results)


@router.post("/bulk", response_model=ImportResponse)
async def import_bulk(
    body: ImportBulkRequest, user: CurrentUser, session: SessionDep
) -> ImportResponse:
    try:
        specs = amnezia_import.parse_bulk(
            body.text, default_user=get_settings().default_ssh_user
        )
    except ImportParseError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    results = []
    confirmed = _confirmed(body.host_keys)
    username = user.username  # a rollback in the loop expires the object
    for spec in specs:
        results.append(await _import_spec(session, spec, confirmed))
        await _record(session, username, results[-1])
    return ImportResponse(results=results)
