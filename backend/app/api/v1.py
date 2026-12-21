"""Интеграционный API v1 — стабильный контракт для внешних систем.

Отдельный контур от UI-эндпойнтов намеренно: те заточены под фронт и меняются
вместе с ним, а здесь контракт versioned и ломать его нельзя. Аутентификация —
API-ключ в заголовке `X-API-Key` (см. app/apikeys.py), НЕ пользовательский JWT.

Права ключа узкие: клиентские операции AmneziaWG + чтение списка серверов.
Развернуть/удалить сервер, сменить настройки или забрать full-access ключом
НЕЛЬЗЯ — это осталось под пользовательским JWT.

Идентификатор клиента — его WireGuard public key. Он base64 и содержит «/», «+»,
«=», поэтому передаётся ПАРАМЕТРОМ ЗАПРОСА (url-encoded), а не в пути: в пути
слэш из ключа развалил бы маршрут.
"""

from contextlib import asynccontextmanager

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app import client_metadata, audit, awg, client_endpoint, limits, nodelock, notes, pausestore
from app.api import awg3
from app.api.awg import (
    _amnezia_link,
    _connect,
    _get_or_404,
    _ssh_error,
    build_client_list,
)
from app.config import get_settings
from app.deps import ApiClient, SessionDep
from app.models import AuditLog, AwgConfig, Server
from app.schemas import (
    CLIENT_ID_MAX,
    AwgClientOut,
    ConfigTextResponse,
    CreateClientRequest,
    CreateClientResponse,
    V1ServerOut,
)

router = APIRouter(prefix="/v1", tags=["integration-v1"])

_PK = Query(
    ...,
    min_length=1,
    max_length=CLIENT_ID_MAX,
    description="WireGuard public key клиента (url-encoded: «/» → %2F, «+» → %2B, «=» → %3D)",
)


def _actor(client) -> str:
    """Кто в журнале аудита: имя ключа, чтобы действия интеграции были отличимы."""
    return f"apikey:{client.name}"


@router.get("/servers", response_model=list[V1ServerOut], summary="Список серверов")
async def list_servers(client: ApiClient, session: SessionDep) -> list[Server]:
    """Серверы панели, доступные ключу. `last_check_ok` - результат последней
    проверки доступности (`null` - еще не проверялся)."""
    rows = await session.scalars(select(Server).order_by(Server.position, Server.id))
    return [s for s in rows if client.allows(s.id)]


def _require_server_access(client, server_id: int) -> None:
    """Одинаковый ответ 404 для недоступного и отсутствующего сервера."""
    if not client.allows(server_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")


async def _server(client, server_id: int, session) -> Server:
    _require_server_access(client, server_id)
    return await _get_or_404(server_id, session)


@asynccontextmanager
async def _awg_server(client, server_id: int, session):
    """Check the key's access before waiting for the node lock."""
    _require_server_access(client, server_id)
    async with nodelock.hold("awg", server_id):
        yield await _get_or_404(server_id, session)


@router.get(
    "/servers/{server_id}/clients",
    response_model=list[AwgClientOut],
    summary="Список клиентов AmneziaWG",
)
async def list_clients(
    server_id: int, client: ApiClient, session: SessionDep
) -> list[dict]:
    """Живые пиры ноды + клиенты на паузе. `has_config=true` — конфиг сохранён в
    панели и его можно забрать через `/clients/config`."""
    server = await _server(client, server_id, session)
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    return await build_client_list(session, server_id, state)


@router.post(
    "/servers/{server_id}/clients",
    response_model=CreateClientResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Выдать клиента (создать конфиг)",
)
async def issue_client(
    server_id: int,
    body: CreateClientRequest,
    client: ApiClient,
    session: SessionDep,
    response: Response,
) -> CreateClientResponse:
    """Создаёт пира на ноде и возвращает конфиг: `config` — текст .conf,
    `config_amnezia` — ссылка `vpn://` для приложения AmneziaVPN. Конфиг
    сохраняется в панели, поэтому его можно забрать повторно."""
    response.headers["Cache-Control"] = "no-store"
    async with _awg_server(client, server_id, session) as server:
        await client_endpoint.require_resolvable(server.client_endpoint)
        dns = body.dns or get_settings().awg_client_dns
        reserved = await pausestore.paused_ips(session, server_id, "awg")
        try:
            async with _connect(server) as conn:
                state = await awg.read_state(conn, server.host)
                # The peer and the panel records land together: a failed commit
                # removes the peer, otherwise it would work with no config saved.
                async with awg.client_changes(conn, state):
                    try:
                        created, config = await awg.create_client(
                            conn, state, body.name, dns, reserved=reserved
                        )
                        session.add(AwgConfig(
                            server_id=server_id, public_key=created.public_key,
                            name=created.name, config=config, protocol="awg",
                        ))
                        if body.note:
                            await notes.set_note(
                                session, server_id, "awg", created.public_key, body.note, commit=False
                            )
                        if body.expires_at:
                            await limits.set_limit(
                                session, server_id, "awg", created.public_key, created.name,
                                body.expires_at, commit=False,
                            )
                        await client_metadata.set_labels(
                            session, server_id, "awg", created.public_key, body.group_name, body.device_name
                        )
                        session.add(AuditLog(
                            username=_actor(client)[:64], action="awg_issue",
                            target=server.name[:255], detail=body.name[:2000],
                        ))
                        await session.commit()
                    except BaseException:
                        await session.rollback()
                        raise
        except HTTPException:
            raise
        except SQLAlchemyError as exc:
            raise HTTPException(500, "Ошибка базы данных при выдаче клиента AmneziaWG") from exc
        except Exception as exc:  # noqa: BLE001
            raise _ssh_error(exc) from exc
    config = client_endpoint.peer_config(config, server.client_endpoint)
    return CreateClientResponse(
        client=created.__dict__
        | {"has_config": True, "note": body.note, "expires_at": body.expires_at, "group_name": body.group_name, "device_name": body.device_name},
        config=config,
        config_amnezia=_amnezia_link(config, server),
    )


@router.get(
    "/servers/{server_id}/clients/config",
    response_model=ConfigTextResponse,
    summary="Забрать выданный конфиг",
)
async def get_config(
    server_id: int,
    client: ApiClient,
    session: SessionDep,
    response: Response,
    public_key: str = _PK,
) -> ConfigTextResponse:
    """404, если конфиг в панели не сохранён (клиент заведён мимо неё) — тогда
    его текст восстановить нельзя, нужен перевыпуск."""
    response.headers["Cache-Control"] = "no-store"
    server = await _server(client, server_id, session)
    row = await session.scalar(
        select(AwgConfig).where(
            AwgConfig.server_id == server_id, AwgConfig.public_key == public_key,
            AwgConfig.protocol == "awg",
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


@router.delete(
    "/servers/{server_id}/clients",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Отозвать клиента",
)
async def revoke_client(
    server_id: int,
    client: ApiClient,
    session: SessionDep,
    public_key: str = _PK,
) -> None:
    """Снимает пира с ноды и чистит его данные в панели. Идемпотентно: повторный
    вызов на уже отозванном клиенте тоже вернёт 204."""
    async with _awg_server(client, server_id, session) as server:
        await _revoke(server, client, session, public_key)


async def _revoke(server, client, session, public_key) -> None:
    server_id = server.id
    # клиент на паузе снят с сервера, но пира снимаем все равно (это
    # идемпотентно): после отката снимка он мог ожить, и отзыв по одной
    # записи о паузе оставлял его работать. При ошибке ноды сохраняем метаданные,
    # чтобы отзыв не выглядел успешным и его можно было повторить.
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            await awg.revoke_client(
                conn, state.container, state.interface, public_key
            )
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(session, _actor(client), "awg_revoke", server.name, public_key)
    await pausestore.drop(session, server_id, "awg", public_key)
    await session.execute(
        delete(AwgConfig).where(
            AwgConfig.server_id == server_id, AwgConfig.public_key == public_key,
            AwgConfig.protocol == "awg",
        )
    )
    await notes.clear_note(session, server_id, "awg", public_key)
    await limits.drop_limit(session, server_id, "awg", public_key)
    await session.commit()


@router.post(
    "/servers/{server_id}/clients/pause",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Приостановить клиента",
)
async def pause_client(
    server_id: int,
    client: ApiClient,
    session: SessionDep,
    public_key: str = _PK,
) -> None:
    """Снимает пира с ноды, запомнив его IP: подключиться он не сможет, но
    возобновляется тем же ключом без перевыпуска конфига. Повторный вызов для
    клиента на паузе тоже вернёт 204."""
    async with _awg_server(client, server_id, session) as server:
        await _pause(server, client, session, public_key)


async def _pause(server, client, session, public_key) -> None:
    server_id = server.id
    if public_key in await pausestore.list_paused(session, server_id, "awg"):
        return
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            target = next(
                (c for c in state.clients if c.public_key == public_key), None
            )
            if target is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
            name = target.name
            data = await awg.pause_client(conn, state, public_key)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await pausestore.add(session, server_id, "awg", public_key, name, data)
    await audit.record(
        session, _actor(client), "awg_pause", server.name, name or public_key
    )


@router.post(
    "/servers/{server_id}/clients/resume",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Возобновить клиента",
)
async def resume_client(
    server_id: int,
    client: ApiClient,
    session: SessionDep,
    public_key: str = _PK,
) -> None:
    """Возвращает пира на ноду с прежними ключом и IP — выданный ранее конфиг
    продолжает работать."""
    async with _awg_server(client, server_id, session) as server:
        await _resume(server, client, session, public_key)


async def _resume(server, client, session, public_key) -> None:
    server_id = server.id
    paused = await pausestore.list_paused(session, server_id, "awg")
    rec = paused.get(public_key)
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не на паузе")
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            await awg.resume_client(
                conn, state, public_key, rec["name"], rec["data"].get("ip", "")
            )
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await pausestore.drop(session, server_id, "awg", public_key)
    await session.commit()
    await audit.record(session, _actor(client), "awg_resume", server.name, rec["name"])


@asynccontextmanager
async def _awg3_server(client, server_id: int, session):
    _require_server_access(client, server_id)
    async with nodelock.hold(awg3.PROTO, server_id):
        yield await _get_or_404(server_id, session)


@router.get(
    "/servers/{server_id}/awg3/clients",
    response_model=list[AwgClientOut],
    summary="Список клиентов AmneziaWG 3.x",
)
async def list_awg3_clients(server_id: int, client: ApiClient, session: SessionDep) -> list[dict]:
    """Живые пиры AmneziaWG 3.x и клиенты на паузе."""
    async with _awg3_server(client, server_id, session) as server:
        _, clients = await awg3.read_clients(server, session)
    return clients


@router.post(
    "/servers/{server_id}/awg3/clients",
    response_model=CreateClientResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Выдать клиента AmneziaWG 3.x",
)
async def issue_awg3_client(
    server_id: int, body: CreateClientRequest, client: ApiClient, session: SessionDep, response: Response,
) -> CreateClientResponse:
    """Создаёт пира и возвращает .conf и ссылку `vpn://`. Конфиг хранится в панели."""
    response.headers["Cache-Control"] = "no-store"
    async with _awg3_server(client, server_id, session) as server:
        return await awg3.issue_client(server, body, _actor(client), session)


@router.get(
    "/servers/{server_id}/awg3/clients/config",
    response_model=ConfigTextResponse,
    summary="Забрать выданный конфиг AmneziaWG 3.x",
)
async def get_awg3_config(
    server_id: int, client: ApiClient, session: SessionDep, response: Response, public_key: str = _PK,
) -> ConfigTextResponse:
    """Возвращает сохранённый конфиг AmneziaWG 3.x. Если конфиг отсутствует, возвращает 404."""
    response.headers["Cache-Control"] = "no-store"
    async with _awg3_server(client, server_id, session) as server:
        return await awg3.stored_config(server, public_key, session)


@router.delete(
    "/servers/{server_id}/awg3/clients",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Отозвать клиента AmneziaWG 3.x",
)
async def revoke_awg3_client(server_id: int, client: ApiClient, session: SessionDep, public_key: str = _PK) -> None:
    """Снимает пира и удаляет сохранённый конфиг. Повторный вызов возвращает 204."""
    async with _awg3_server(client, server_id, session) as server:
        await awg3.revoke_peer(server, public_key, _actor(client), session)


@router.post(
    "/servers/{server_id}/awg3/clients/pause",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Приостановить клиента AmneziaWG 3.x",
)
async def pause_awg3_client(server_id: int, client: ApiClient, session: SessionDep, public_key: str = _PK) -> None:
    """Снимает пира с ноды и сохраняет за ним конфиг и IP."""
    async with _awg3_server(client, server_id, session) as server:
        await awg3.pause_peer(server, public_key, _actor(client), session)


@router.post(
    "/servers/{server_id}/awg3/clients/resume",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Возобновить клиента AmneziaWG 3.x",
)
async def resume_awg3_client(server_id: int, client: ApiClient, session: SessionDep, public_key: str = _PK) -> None:
    """Возвращает пира на ноду с прежними ключом и IP."""
    async with _awg3_server(client, server_id, session) as server:
        await awg3.resume_peer(server, public_key, _actor(client), session)
