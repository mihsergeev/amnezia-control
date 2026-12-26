"""Управление AmneziaWG 3.x (сейчас 3.1) — третья версия протокола как ОТДЕЛЬНЫЙ
протокол рядом с 2.0 (amnezia-awg2) и legacy (wg0), как их развели между собой.

У 3.x свой контейнер (amnezia-awg3), свой порт, своя подсеть (10.8.3.0/24) и свой
каталог конфига, поэтому обе версии спокойно живут на одной ноде и операции над
одной не задевают клиентов другой.

Метаданные (заметки, сроки, пауза) — под protocol="awg3". Конфиги клиентов лежат
в общей таблице awg_configs: пары ключей глобально уникальны, коллизий нет.
"""

import re
from contextlib import asynccontextmanager

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app import (
    audit, awg, awg_settings, bulk_issue_state, client_endpoint, client_metadata,
    deploy, deploywatch, expiry, limits, nodelock, notes, pausestore,
)
from app.api.awg import (
    _amnezia_link,
    _connect,
    _get_or_404,
    _reissue_peer,
    _ssh_error,
    build_client_list,
)
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import AuditLog, AwgConfig, ClientName, Server
from app.schemas import (
    AwgStateOut,
    ConfigTextResponse,
    CreateClientRequest,
    CreateClientResponse,
    DeployRequest,
    DeployStatusOut,
    NoteRequest,
    PublicKeyRequest,
    RevokeClientRequest,
    SnapshotOut,
    SnapshotRestoreRequest,
)

router = APIRouter(prefix="/servers/{server_id}/awg3", tags=["awg3"])

# метаданные клиентов 3.x — под своим протоколом, чтобы не смешивать с 2.0
PROTO = "awg3"


async def _state(conn, host: str):
    """Состояние контейнера 3.x. 409, если он на сервере не развёрнут."""
    names = await deploy.awg3_containers(conn)
    if not names:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "AmneziaWG 3.1 на сервере не развёрнут — сначала разверните его.",
        )
    return await awg.read_state(conn, host, container=names[0])


def _link_version(conf_text: str) -> str:
    """Версия протокола для ссылки — по РЕАЛЬНОМУ конфигу, а не по тому, что
    панель умеет разворачивать сегодня.

    На ноде может стоять и раньше развёрнутая 3.0 (без RandomTrailers /
    DisableCookies). Помечать её ссылку как «3.1» было бы враньём: приложение
    сочло бы сервер актуальным, хотя ключей третьей-с-половиной версии там нет.
    Для такого сервера отдаём «3» — приложение эту константу не знает, покажет
    протокол без номера и предложит обновиться, что и требуется: ноду надо
    пересобрать (кнопка «Пересобрать» мигрирует конфиг до 3.1).
    """
    has31 = all(
        re.search(rf"^{key} = ", conf_text, re.M)
        for key in ("RandomTrailers", "DisableCookies")
    )
    return deploy.AWG3_PROTOCOL_VERSION if has31 else "3"


async def _set_note(session, server_id: int, pk: str, note: str) -> None:
    await notes.set_note(session, server_id, PROTO, pk, note)


@asynccontextmanager
async def _connection_with_state(server: Server):
    try:
        async with _connect(server) as conn:
            yield conn, await _state(conn, server.host)
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        raise HTTPException(500, "Ошибка базы данных при обработке клиента AmneziaWG") from exc
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc


@asynccontextmanager
async def _client_change(conn, state: awg.AwgState, session: SessionDep):
    async with awg.client_changes(conn, state):
        try:
            yield
            await session.commit()
        except BaseException:
            await session.rollback()
            raise


def _audit_client_change(session, actor, action, server, detail):
    session.add(AuditLog(
        username=actor[:64], action=f"{PROTO}_{action}", target=server.name[:255], detail=detail[:2000]
    ))


async def read_clients(server: Server, session: SessionDep) -> tuple[awg.AwgState, list[dict]]:
    async with _connection_with_state(server) as (_, state):
        clients = await build_client_list(session, server.id, state, PROTO)
    return state, clients


@router.get("", response_model=AwgStateOut)
async def get_awg3(
    server_id: int, _: CurrentUser, session: SessionDep
) -> AwgStateOut:
    server = await _get_or_404(server_id, session)
    state, clients = await read_clients(server, session)
    # конфиг ноды может быть ещё трёхнулевым (развёрнут до появления 3.1) —
    # интерфейс покажет подсказку о пересборке
    return AwgStateOut(
        params_v31=all(k in state.params for k in ("RandomTrailers", "DisableCookies")),
        container=state.container,
        interface=state.interface,
        listen_port=state.listen_port,
        server_public_key=state.server_public_key,
        endpoint=state.endpoint,
        address=state.address,
        clients=clients,
    )


@router.post("/clients", response_model=CreateClientResponse, status_code=201)
@nodelock.operation(PROTO)
async def create_client(
    server_id: int, body: CreateClientRequest, user: CurrentUser, session: SessionDep
) -> CreateClientResponse:
    server = await _get_or_404(server_id, session)
    return await issue_client(server, body, user.username, session)


@bulk_issue_state.guard()
async def issue_client(
    server: Server, body: CreateClientRequest, actor: str, session: SessionDep
) -> CreateClientResponse:
    await client_endpoint.require_resolvable(server.client_endpoint)
    dns = body.dns or get_settings().awg_client_dns
    async with _connection_with_state(server) as (conn, state):
        reserved = await pausestore.paused_ips(session, server.id, PROTO)
        async with _client_change(conn, state, session):
            client, config = await awg.create_client(
                conn, state, body.name, dns, reserved=reserved
            )
            session.add(AwgConfig(
                server_id=server.id, public_key=client.public_key, name=client.name,
                config=config, protocol=PROTO,
            ))
            if body.note:
                await notes.set_note(
                    session, server.id, PROTO, client.public_key, body.note, commit=False
                )
            if body.expires_at:
                await limits.set_limit(
                    session, server.id, PROTO, client.public_key, client.name, body.expires_at, commit=False
                )
            await client_metadata.set_labels(
                session, server.id, PROTO, client.public_key, body.group_name, body.device_name
            )
            _audit_client_change(session, actor, "issue", server, client.name)
            config = client_endpoint.peer_config(config, server.client_endpoint)
            return CreateClientResponse(
                client=client.__dict__ | {
                    "has_config": True, "note": body.note, "expires_at": body.expires_at,
                    "group_name": body.group_name, "device_name": body.device_name,
                },
                config=config,
                config_amnezia=_amnezia_link(config, server),
            )


@router.post("/note", status_code=status.HTTP_204_NO_CONTENT)
async def set_note(
    server_id: int, body: NoteRequest, _: CurrentUser, session: SessionDep
) -> None:
    await _get_or_404(server_id, session)
    await _set_note(session, server_id, body.public_key, body.note.strip())


@router.post("/config", response_model=ConfigTextResponse)
@nodelock.operation(PROTO)
async def get_stored_config(
    server_id: int, body: PublicKeyRequest, _: CurrentUser, session: SessionDep
) -> ConfigTextResponse:
    server = await _get_or_404(server_id, session)
    return await stored_config(server, body.public_key, session)


async def stored_config(server: Server, public_key: str, session: SessionDep) -> ConfigTextResponse:
    row = await session.scalar(
        select(AwgConfig).where(
            AwgConfig.server_id == server.id,
            AwgConfig.public_key == public_key,
            AwgConfig.protocol == PROTO,
        )
    )
    if row is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "Конфиг не сохранён в панели (клиент создан не через неё) — перевыпустите",
        )
    await client_endpoint.require_resolvable(server.client_endpoint)
    config = client_endpoint.peer_config(row.config, server.client_endpoint)
    return ConfigTextResponse(
        config=config,
        config_amnezia=_amnezia_link(config, server),
        name=row.name,
    )


@router.post("/reissue", response_model=CreateClientResponse, status_code=201)
@nodelock.operation("awg")
async def reissue_client(
    server_id: int, body: PublicKeyRequest, user: CurrentUser, session: SessionDep
) -> CreateClientResponse:
    """Перевыпуск конфига. Клиенту на паузе выделяется свободный адрес."""
    server = await _get_or_404(server_id, session)
    await client_endpoint.require_resolvable(server.client_endpoint)
    dns = get_settings().awg_client_dns
    note = (await notes.notes_map(session, server_id, PROTO)).get(body.public_key, "")
    old_exp = (await limits.limits_map(session, server_id, PROTO)).get(body.public_key)
    try:
        async with _connect(server) as conn:
            state = await _state(conn, server.host)
            client, config = await _reissue_peer(
                session, server_id, PROTO, conn, state, body.public_key, dns
            )
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(session, user.username, "awg3_reissue", server.name, client.name)
    config = client_endpoint.peer_config(config, server.client_endpoint)
    return CreateClientResponse(
        client=client.__dict__
        | {"has_config": True, "note": note, "expires_at": old_exp, **(await client_metadata.labels_map(session, server_id, PROTO)).get(client.public_key, {})},
        config=config,
        config_amnezia=_amnezia_link(config, server, protocol_version=None),
    )


@router.post("/pause", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation(PROTO)
async def pause_client(
    server_id: int, body: PublicKeyRequest, user: CurrentUser, session: SessionDep
) -> None:
    server = await _get_or_404(server_id, session)
    await pause_peer(server, body.public_key, user.username, session)


@bulk_issue_state.guard()
async def pause_peer(server: Server, public_key: str, actor: str, session: SessionDep) -> None:
    async with _connection_with_state(server) as (conn, state):
        target = next((c for c in state.clients if c.public_key == public_key), None)
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
        async with _client_change(conn, state, session):
            data = await awg.pause_client(conn, state, public_key)
            await pausestore.add(session, server.id, PROTO, public_key, target.name, data, commit=False)
            _audit_client_change(session, actor, "pause", server, target.name or public_key)


@router.post("/resume", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation(PROTO)
async def resume_client(
    server_id: int, body: PublicKeyRequest, user: CurrentUser, session: SessionDep
) -> None:
    server = await _get_or_404(server_id, session)
    await resume_peer(server, body.public_key, user.username, session)


@bulk_issue_state.guard()
async def resume_peer(server: Server, public_key: str, actor: str, session: SessionDep) -> None:
    rec = (await pausestore.list_paused(session, server.id, PROTO)).get(public_key)
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не на паузе")
    async with _connection_with_state(server) as (conn, state):
        async with _client_change(conn, state, session):
            await awg.resume_client(
                conn, state, public_key, rec["name"], rec["data"].get("ip", "")
            )
            await pausestore.drop(session, server.id, PROTO, public_key)
            _audit_client_change(session, actor, "resume", server, rec["name"])


@router.post("/revoke", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation(PROTO)
async def revoke_client(
    server_id: int, body: RevokeClientRequest, user: CurrentUser, session: SessionDep
) -> None:
    server = await _get_or_404(server_id, session)
    await revoke_peer(server, body.public_key, user.username, session)


@bulk_issue_state.guard()
async def revoke_peer(server: Server, public_key: str, actor: str, session: SessionDep) -> None:
    # клиент на паузе снят с сервера, но пира снимаем все равно (это
    # идемпотентно): после отката снимка он мог ожить, и отзыв по одной
    # записи о паузе оставлял его работать. Ошибка ноды не подтверждает отзыв:
    # сохраняем метаданные и возвращаем ошибку, чтобы можно было повторить.
    async with _connection_with_state(server) as (conn, state):
        async with _client_change(conn, state, session):
            await bulk_issue_state.request_cancel(session, server.id, PROTO, [public_key])
            await awg.revoke_client(conn, state.container, state.interface, public_key)
            await expiry.cleanup_client_db(session, server.id, PROTO, public_key)
            await session.execute(delete(ClientName).where(
                ClientName.server_id == server.id, ClientName.protocol == PROTO,
                ClientName.client_id == public_key,
            ))
            _audit_client_change(session, actor, "revoke", server, public_key)


@router.post("/deploy", status_code=status.HTTP_202_ACCEPTED)
async def deploy_awg3(
    server_id: int, body: DeployRequest, user: CurrentUser, session: SessionDep,
    request: Request,
) -> dict:
    """Разворачивает AmneziaWG 3.1. Движок и тулзы собираются на ноде из
    исходников по закреплённым тегам — готового образа с бинарями 3.0 пока нет,
    поэтому первая сборка занимает несколько минут."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag=PROTO)
            current = await deploy.existing_port(conn, v3=True)
            if current and any(v is not None for v in (body.subnet, body.server_address, body.params)):
                raise HTTPException(409, "Для изменения установленного протокола откройте настройки AmneziaWG")
            body = body.model_copy(update={"port": body.port or current})
            if current and current != body.port:
                raise HTTPException(
                    status.HTTP_409_CONFLICT, deploy.port_mismatch_detail(current, body.port)
                )
            if current:
                port, address, params = current, deploy.SUBNET_V3, None
            else:
                port, _subnet, address, params = await awg_settings.choose(conn, body, "3.1")
            body = body.model_copy(update={"port": port})
            cfg = deploy.generate_server_config_v3(port, address, params)
            script = deploy.build_script_v3("deploy", port, cfg)
            # Порт занят ЧУЖИМ контейнером — отказываемся: скрипт деплоя сносит
            # того, кто держит целевой порт (так он заменяет свой же при
            # пересборке), и рабочий протокол на этом порту погиб бы вместе с
            # клиентами. Лучше явная ошибка, чем «успешный» деплой ценой чужого.
            owner = await deploy.port_owner(
                conn, body.port, "udp", own=deploy.CONTAINER_V3
            )
            if owner:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    deploy.port_busy_detail(body.port, "udp", owner, "AmneziaWG 3.1"),
                )
            # Пре-оп бэкап ВСЕХ протоколов AmneziaWG на ноде (2.0/legacy и, если
            # уже есть, 3.0) — точка отката на случай, если что-то пойдёт не так.
            await deploy.snapshot_all(conn, "awg")
            await deploy.snapshot_all(conn, PROTO)
            await deploy.launch(conn, script, tag=PROTO)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, PROTO)
    await audit.record(
        session, user.username, "awg3_deploy", server.name, f"port {body.port}"
    )
    return {"started": True}


@router.post("/update", status_code=status.HTTP_202_ACCEPTED)
async def update_awg3(
    server_id: int, user: CurrentUser, session: SessionDep, request: Request
) -> dict:
    """Пересборка образа 3.x из тех же закреплённых тегов. Конфиг и клиенты
    сохраняются (скрипт не перезаписывает существующий awg0.conf)."""
    server = await _get_or_404(server_id, session)
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("update", 47300, cfg)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag=PROTO)
            await deploy.snapshot_all(conn, PROTO)
            await deploy.launch(conn, script, tag=PROTO)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, PROTO)
    await audit.record(session, user.username, "awg3_update", server.name)
    return {"started": True}


@router.get("/deploy/status", response_model=DeployStatusOut)
async def deploy_status(
    server_id: int, _: CurrentUser, session: SessionDep
) -> DeployStatusOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            result = await deploy.read_status(conn, tag=PROTO)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    return DeployStatusOut(**result)


@router.get("/config-backups", response_model=list[SnapshotOut])
async def config_backups(
    server_id: int, _: CurrentUser, session: SessionDep
) -> list[SnapshotOut]:
    """Снимки конфига 3.x на ноде (снимаются перед каждой пересборкой) — для отката."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            snaps = await deploy.list_snapshots(conn, PROTO)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    return [SnapshotOut(**s) for s in snaps]


@router.post("/config-restore", status_code=status.HTTP_202_ACCEPTED)
async def config_restore(
    server_id: int, body: SnapshotRestoreRequest, user: CurrentUser, session: SessionDep
) -> dict:
    """Откат конфига 3.x к снимку (возвращает клиентов и ключи из снимка)."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            # пре-оп бэкап: снимок текущего состояния ДО отката — откат тоже обратим
            await deploy.ensure_idle(conn, tag=PROTO)
            await deploy.snapshot_all(conn, PROTO)
            ok = await deploy.restore_snapshot(conn, PROTO, body.id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    if not ok:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Снимок не найден или повреждён")
    await audit.record(
        session, user.username, "awg3_config_restore", server.name, body.id
    )
    return {"restored": True}
