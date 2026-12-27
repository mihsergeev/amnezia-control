import asyncssh
from fastapi import APIRouter, HTTPException, Request, status

from app import audit, deploy, native_snapshots, native_vpn, nodelock, protoremove, server_ops, sshops, stepup
from app.config import get_settings
from app.api.awg import _get_or_404
from app.deps import CurrentUser, SessionDep
from app.schemas import ClientRenameRequest, ProtocolRemoveOut, StepUpRequest
from app.sshkeys import ensure_panel_key, key_paths

router = APIRouter(prefix="/servers/{server_id}/protocols", tags=["protocols"])


def _ssh_error(exc: Exception) -> HTTPException:
    return HTTPException(
        status.HTTP_502_BAD_GATEWAY, f"Ошибка SSH: {exc or type(exc).__name__}"
    )


@router.post("/{protocol}/rename", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation()
async def rename_client(
    server_id: int,
    protocol: str,
    body: ClientRenameRequest,
    user: CurrentUser,
    session: SessionDep,
) -> None:
    """Переименовывает клиента: в clientsTable на ноде (имя видно в приложении
    AmneziaVPN при полном доступе) и во всех таблицах панели."""
    if protocol not in protoremove.PROTOCOLS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Неизвестный протокол")
    name = " ".join(body.name.split())
    if not name:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Пустое имя")
    server = await _get_or_404(server_id, session, recover_settings=protocol.startswith("awg"))
    settings = get_settings()
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    try:
        async with nodelock.connect(protocol, server.id, sshops.connect(
            server.host, server.ssh_port, server.ssh_user, key_path,
            settings.ssh_connect_timeout, **sshops.route_options(server)
        )) as conn:
            on_node, kind = await protoremove.rename_on_node(
                conn, protocol, body.client_id, name
            )
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except native_vpn.NativeNotDeployed as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except native_vpn.NativeError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
    except (asyncssh.Error, OSError) as exc:
        raise _ssh_error(exc) from exc
    # вкладка AmneziaWG могла показывать одиночный Legacy: метаданные под обоими ключами
    paused = await protoremove.rename_in_db(
        session, server.id, {protocol, kind}, body.client_id, name
    )
    if not on_node and not paused:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
    await session.commit()
    await audit.record(
        session, user.username, "client_rename", server.name,
        f"{protocol} {body.client_id[:16]}: {name}",
    )


@router.post("/{protocol}/remove", response_model=ProtocolRemoveOut)
async def remove_protocol(
    server_id: int,
    protocol: str,
    body: StepUpRequest,
    user: CurrentUser,
    session: SessionDep,
    request: Request,
) -> ProtocolRemoveOut:
    """Удаляет протокол с ноды вместе со всеми его клиентами. Необратимо для
    клиентов (снимок конфига остается на ноде), поэтому требует пароль."""
    if protocol not in protoremove.PROTOCOLS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Неизвестный протокол")
    server = await _get_or_404(server_id, session)
    # до очереди к ноде: за время ожидания код 2FA успел бы устареть
    try:
        await stepup.verify(user, body.password, request)
    except HTTPException as exc:
        if reason := stepup.denied_reason(exc):
            await audit.record(
                session, user.username, "protocol_remove_denied", server.name, f"{protocol}: {reason}",
            )
        raise
    return await _remove_protocol(server_id, protocol, user, session)


@nodelock.operation()
async def _remove_protocol(
    server_id: int, protocol: str, user: CurrentUser, session: SessionDep
) -> ProtocolRemoveOut:
    server = await _get_or_404(server_id, session, recover_settings=protocol.startswith("awg"))
    settings = get_settings()
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    try:
        async with nodelock.connect(protocol, server.id, sshops.connect(
            server.host, server.ssh_port, server.ssh_user, key_path,
            settings.ssh_connect_timeout, **sshops.route_options(server)
        )) as conn:
            native_listener = await native_vpn.metadata(conn, protocol) if protocol in native_vpn.PROTOCOLS else None
            res = await protoremove.remove(conn, protocol)
            if native_listener is not None:
                await native_snapshots.save(session, server, protocol, res.snapshot, native_listener)
            # список протоколов на карточке обновляем сразу, не дожидаясь сбора
            check = await sshops.probe_containers(conn)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except protoremove.RemoveError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    except (native_vpn.NativeError, deploy.DeployBusy) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except (asyncssh.Error, OSError) as exc:
        raise _ssh_error(exc) from exc

    # вкладка AmneziaWG могла показывать одиночный Legacy-контейнер: тогда
    # клиенты в панели записаны под обоими ключами
    await protoremove.cleanup_db(session, server.id, {protocol, res.kind})
    if check is not None and check.docker:
        await server_ops.store_check_info(session, server, check.as_dict())
    await session.commit()
    await audit.record(
        session, user.username, "protocol_remove", server.name,
        f"{protocol}: контейнер {res.container}, снимок {res.snapshot}"
        + (f", закрыты порты {', '.join(res.closed_ports)}" if res.closed_ports else ""),
    )
    return ProtocolRemoveOut(
        container=res.container, snapshot=res.snapshot, moved=res.moved, image=res.image,
        closed_ports=res.closed_ports,
    )
