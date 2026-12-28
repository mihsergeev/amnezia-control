import asyncssh
from fastapi import APIRouter, Body, HTTPException, Request, Response, status
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app import (
    audit, client_metadata, client_records, awg, deploy, deploywatch, limits, nodelock, notes, openvpn,
    openvpn_settings, pausestore, sshops, torrent,
)
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import ClientLimit, OvpnConfig, Server
from app.schemas import (
    ClientNoteRequest,
    DeployStatusOut,
    OvpnClientOut,
    OvpnConfigRequest,
    OvpnConfigResponse,
    OvpnCreateRequest,
    OvpnCreateResponse,
    OvpnClientProfile,
    OvpnDeployRequest,
    OvpnDiagnosticsOut,
    OvpnProfileSaved,
    OvpnReissueRequest,
    OvpnSettingsOut,
    OvpnUpdateRequest,
    OvpnRevokeRequest,
    OvpnStateOut,
    SnapshotOut,
    SnapshotRestoreRequest,
)
from app.sshkeys import ensure_panel_key, key_paths

router = APIRouter(prefix="/servers/{server_id}/openvpn", tags=["openvpn"])


async def _get_or_404(server_id: int, session: SessionDep) -> Server:
    server = await session.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")
    await session.commit()  # свободное соединение на время блокировки и SSH, см. deps
    return server


def _connect(server: Server):
    settings = get_settings()
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    # одна операция на ноде за раз, см. nodelock
    return nodelock.connect("openvpn", server.id, sshops.connect(
        server.host, server.ssh_port, server.ssh_user, key_path,
        settings.ssh_connect_timeout, **sshops.route_options(server)
    ))


def _dns_pair() -> tuple[str, str]:
    return awg.dns_pair(get_settings().awg_client_dns)


def _ovpn_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, deploy.DeployBusy):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    if isinstance(exc, (openvpn.OpenVpnNotDeployed, openvpn.OpenVpnNeedsUpdate)):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    if isinstance(exc, openvpn.OpenVpnError):
        return HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    if isinstance(exc, (asyncssh.Error, OSError)):
        return HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Ошибка SSH: {exc or type(exc).__name__}"
        )
    if isinstance(exc, SQLAlchemyError):
        return HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, client_records.DB_ERROR)
    return HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(exc))


async def _store_config(session, server_id, client_id, name, link, *, commit: bool = True) -> None:
    await session.execute(
        delete(OvpnConfig).where(
            OvpnConfig.server_id == server_id, OvpnConfig.client_id == client_id
        )
    )
    session.add(
        OvpnConfig(
            server_id=server_id, client_id=client_id, name=name, config_amnezia=link
        )
    )
    if commit:
        await session.commit()


@router.get("", response_model=OvpnStateOut)
async def get_openvpn(
    server_id: int, _: CurrentUser, session: SessionDep
) -> OvpnStateOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            clients = await openvpn.read_clients(conn)
            # онлайн + трафик из openvpn-status.log (best-effort)
            try:
                status_map = await openvpn.read_status_map(conn, container)
            except Exception:  # noqa: BLE001 — статус-лог не критичен
                status_map = {}
    except (openvpn.OpenVpnError, asyncssh.Error, OSError) as exc:
        raise _ovpn_error(exc) from exc

    stored = set(
        (
            await session.scalars(
                select(OvpnConfig.client_id).where(OvpnConfig.server_id == server_id)
            )
        ).all()
    )
    lim = await limits.limits_map(session, server_id, "openvpn")
    note_map = await notes.notes_map(session, server_id, "openvpn")
    paused = await pausestore.list_paused(session, server_id, "openvpn")
    # на паузе клиент не подключен: трафик - из истории панели
    last = await pausestore.last_traffic(session, server_id, "openvpn", set(paused))
    out_clients = []
    for c in clients:
        st = status_map.get(c.client_id)
        was = last.get(c.client_id, {}) if c.client_id in paused else {}
        out_clients.append(
            c.__dict__
            | {
                "has_config": c.client_id in stored,
                "expires_at": lim.get(c.client_id),
                "note": note_map.get(c.client_id, ""),
                "rx_bytes": st["rx"] if st else was.get("rx", 0),
                "tx_bytes": st["tx"] if st else was.get("tx", 0),
                "connected": bool(st),
                "since": st["since"] if st else "",
                "paused": c.client_id in paused,
            }
        )
    await client_metadata.enrich(session, server_id, "openvpn", out_clients)
    return OvpnStateOut(container=container, clients=out_clients)


@router.post("/note", status_code=status.HTTP_204_NO_CONTENT)
async def set_note(
    server_id: int, body: ClientNoteRequest, _: CurrentUser, session: SessionDep
) -> None:
    await _get_or_404(server_id, session)
    await notes.set_note(
        session, server_id, "openvpn", body.client_id, body.note.strip()
    )


@router.post("/clients", response_model=OvpnCreateResponse, status_code=201)
@nodelock.operation("openvpn")
async def create_client(
    server_id: int, body: OvpnCreateRequest, user: CurrentUser, session: SessionDep
) -> OvpnCreateResponse:
    server = await _get_or_404(server_id, session)
    dns1, dns2 = _dns_pair()
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            client, link = await openvpn.issue_client(
                conn, container, body.name, server.host, server.name, dns1, dns2,
            )
            async with client_records.committed(
                session, lambda: openvpn.revoke_client(conn, container, client.client_id)
            ):
                await _store_config(session, server_id, client.client_id, client.name, link, commit=False)
                if body.expires_at:
                    await limits.set_limit(
                        session, server_id, "openvpn", client.client_id, client.name,
                        body.expires_at, commit=False,
                    )
                await client_metadata.set_labels(session, server_id, "openvpn", client.client_id, body.group_name, body.device_name)
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await audit.record(session, user.username, "openvpn_issue", server.name, body.name)
    return OvpnCreateResponse(
        client=OvpnClientOut(
            **client.__dict__, has_config=True, expires_at=body.expires_at, group_name=body.group_name, device_name=body.device_name
        ),
        config_amnezia=link,
    )


@router.post("/reissue", response_model=OvpnCreateResponse, status_code=201)
@nodelock.operation("openvpn")
async def reissue_client(
    server_id: int, body: OvpnReissueRequest, user: CurrentUser, session: SessionDep
) -> OvpnCreateResponse:
    server = await _get_or_404(server_id, session)
    dns1, dns2 = _dns_pair()
    old_exp = (await limits.limits_map(session, server_id, "openvpn")).get(
        body.client_id
    )
    old_note = (await notes.notes_map(session, server_id, "openvpn")).get(
        body.client_id, ""
    )
    if "/" in body.client_id or ".." in body.client_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "некорректный clientId")
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            clients = await openvpn.read_clients(conn)
            old = next(
                (c for c in clients if c.client_id == body.client_id), None
            )
            if old is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
            name = old.name if old.name and old.name != "—" else "client"
            # Сначала выдаем, потом отзываем (как в AWG): если выдача упадет
            # (оборвался SSH, CA не подписал), старый клиент останется рабочим
            client, link = await openvpn.issue_client(
                conn, container, name, server.host, server.name, dns1, dns2,
            )
            async with client_records.committed(
                session, lambda: openvpn.revoke_client(conn, container, client.client_id)
            ):
                await _store_config(session, server_id, client.client_id, client.name, link, commit=False)
                # срок и заметка переходят со старого clientId на новый (id меняется)
                await notes.set_note(session, server_id, "openvpn", body.client_id, "", commit=False)
                if old_note:
                    await notes.set_note(session, server_id, "openvpn", client.client_id, old_note, commit=False)
                if old_exp:
                    await limits.set_limit(session, server_id, "openvpn", client.client_id,
                                           client.name, old_exp, commit=False)
                await client_metadata.move(session, server_id, "openvpn", body.client_id, client.client_id)
                await client_records.expire_old(session, server_id, "openvpn", body.client_id, name)
            await client_records.retire_old(
                session, server_id, "openvpn", body.client_id,
                lambda: openvpn.revoke_client(conn, container, body.client_id),
            )
            # отзыв старого мог перезапустить контейнер (клиент был онлайн)
            await _torrent_after_restart(conn, container, server)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await audit.record(
        session, user.username, "openvpn_reissue", server.name, client.name
    )
    return OvpnCreateResponse(
        client=OvpnClientOut(
            **client.__dict__, has_config=True, expires_at=old_exp, note=old_note, **(await client_metadata.labels_map(session, server_id, "openvpn")).get(client.client_id, {})
        ),
        config_amnezia=link,
    )


@router.post("/config", response_model=OvpnConfigResponse)
async def get_client_config(
    server_id: int, body: OvpnConfigRequest, _: CurrentUser, session: SessionDep
) -> OvpnConfigResponse:
    await _get_or_404(server_id, session)
    row = await session.scalar(
        select(OvpnConfig).where(
            OvpnConfig.server_id == server_id,
            OvpnConfig.client_id == body.client_id,
        )
    )
    if row is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "Конфиг не сохранён в панели (клиент создан не через неё) — перевыпустите",
        )
    return OvpnConfigResponse(config_amnezia=row.config_amnezia, name=row.name)


async def _torrent_after_restart(conn, container: str, server: Server) -> None:
    """Рестарт контейнера сносит правила блокировки торрентов, а сборщик вернул бы
    их только на следующем цикле (до 5 минут). Ставим сразу; не вышло - вернет
    сборщик."""
    if not server.torrent_block:
        return
    try:
        await torrent.sync_container(conn, container, True)
    except Exception:  # noqa: BLE001 - операция над клиентом уже прошла
        pass


@router.post("/pause", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("openvpn")
async def pause_client(
    server_id: int, body: OvpnRevokeRequest, user: CurrentUser, session: SessionDep
) -> None:
    """Пауза OpenVPN: файл ccd/<clientId> с `disable` (сертификат не трогаем),
    клиент не сможет подключиться. Resume убирает файл."""
    server = await _get_or_404(server_id, session)
    name = ""
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            clients = await openvpn.read_clients(conn)
            match = next(
                (c for c in clients if c.client_id == body.client_id), None
            )
            # сертификат на паузе цел и клиент остается в таблице, поэтому
            # повторную паузу ловим по записи о паузе - ответ как у AWG/XRay
            paused = await pausestore.list_paused(session, server_id, "openvpn")
            if match is None or body.client_id in paused:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
            name = match.name
            await openvpn.pause_client(conn, container, body.client_id)
            await _torrent_after_restart(conn, container, server)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await pausestore.add(session, server_id, "openvpn", body.client_id, name, {})
    await audit.record(
        session, user.username, "openvpn_pause", server.name, name or body.client_id
    )


@router.post("/resume", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("openvpn")
async def resume_client(
    server_id: int, body: OvpnRevokeRequest, user: CurrentUser, session: SessionDep
) -> None:
    server = await _get_or_404(server_id, session)
    if body.client_id not in await pausestore.list_paused(
        session, server_id, "openvpn"
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не на паузе")
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            await openvpn.resume_client(conn, container, body.client_id)
            await _torrent_after_restart(conn, container, server)
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await pausestore.drop(session, server_id, "openvpn", body.client_id)
    await session.commit()
    await audit.record(
        session, user.username, "openvpn_resume", server.name, body.client_id
    )


@router.post("/revoke", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("openvpn")
async def revoke_client(
    server_id: int, body: OvpnRevokeRequest, user: CurrentUser, session: SessionDep
) -> None:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            if await openvpn.revoke_client(conn, container, body.client_id):
                await _torrent_after_restart(conn, container, server)
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await audit.record(
        session, user.username, "openvpn_revoke", server.name, body.client_id
    )
    await notes.clear_note(session, server_id, "openvpn", body.client_id)
    await pausestore.drop(session, server_id, "openvpn", body.client_id)
    await session.execute(
        delete(OvpnConfig).where(
            OvpnConfig.server_id == server_id,
            OvpnConfig.client_id == body.client_id,
        )
    )
    await session.execute(
        delete(ClientLimit).where(
            ClientLimit.server_id == server_id,
            ClientLimit.protocol == "openvpn",
            ClientLimit.client_id == body.client_id,
        )
    )
    await session.commit()


@router.post("/deploy", status_code=status.HTTP_202_ACCEPTED)
async def deploy_openvpn(
    server_id: int, body: OvpnDeployRequest, user: CurrentUser, session: SessionDep,
    request: Request,
) -> dict:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="openvpn")
            subnet, ovpn_port = await openvpn_settings.check_server_settings(
                conn, {"ss_port": 6789}, subnet=body.subnet, ovpn_port=body.ovpn_port)
            script = openvpn.build_deploy_script(
                body.port, body.site, server.host, subnet=subnet, ovpn_port=ovpn_port)
            # порт проверяем до сборки: иначе упираемся в него только на docker run
            owner = await deploy.port_owner(
                conn, body.port, "tcp", own=openvpn.CONTAINER_NAME
            )
            if owner:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    deploy.port_busy_detail(body.port, "tcp", owner, "OpenVPN/Cloak"),
                )
            await deploy.snapshot_config(conn, "openvpn")
            await deploy.launch(conn, script, tag="openvpn")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    deploywatch.spawn(request.app, server, "openvpn")
    details = f"port {body.port}"
    if subnet or ovpn_port:
        details += f", subnet {subnet or openvpn_settings.DEFAULT_SUBNET}, openvpn {ovpn_port or 1194}"
    await audit.record(session, user.username, "openvpn_deploy", server.name, details)
    return {"started": True}


@deploywatch.after_step
async def _refresh_after_deploy(session_factory, settings, server_id: int) -> None:
    """After an update the published Cloak port may differ: rebuild stored links."""
    async with session_factory() as session:
        server = await session.get(Server, server_id)
        if server is None:
            return
        key_path, _pub = key_paths(settings.data_dir)
        async with sshops.connect(
            server.host, server.ssh_port, server.ssh_user, key_path,
            settings.ssh_connect_timeout, **sshops.route_options(server),
        ) as conn:
            container = await openvpn.detect_container(conn)
            await openvpn_settings.refresh_links(
                session, conn, container, server, awg.dns_pair(settings.awg_client_dns))


@router.post("/update", status_code=status.HTTP_202_ACCEPTED)
async def update_openvpn(
    server_id: int, user: CurrentUser, session: SessionDep, request: Request,
    body: OvpnUpdateRequest | None = Body(default=None),
) -> dict:
    """Пересборка образа OpenVPN/Cloak (свежий alpine + cloak). Порт и весь конфиг
    (PKI/cloak/ss) сохраняются — build-скрипт перечитывает их из живого контейнера
    и берёт его реальный порт, так что клиенты не рвутся. With a body it also
    changes the subnet, the OpenVPN port in the container or the Cloak port."""
    server = await _get_or_404(server_id, session)
    body = body or OvpnUpdateRequest()
    subnet = ovpn_port = new_port = None
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="openvpn")
            if body.subnet or body.ovpn_port or body.port:
                container = await openvpn.detect_container(conn)
                current = await openvpn_settings.read_settings(conn, container)
                subnet, ovpn_port = await openvpn_settings.check_server_settings(
                    conn, current, subnet=body.subnet, ovpn_port=body.ovpn_port)
                if body.port and body.port != current["port"]:
                    owner = await deploy.port_owner(conn, body.port, "tcp", own=openvpn.CONTAINER_NAME)
                    if owner:
                        raise HTTPException(
                            status.HTTP_409_CONFLICT,
                            deploy.port_busy_detail(body.port, "tcp", owner, "OpenVPN/Cloak"),
                        )
                    new_port = body.port
            # порт/сайт тут неважны: конфиг существует → gen пропускается, порт
            # детектится из живого контейнера (или берется new_port)
            script = openvpn.build_deploy_script(
                8443, "tile.openstreetmap.org", server.host, update=True,
                subnet=subnet, ovpn_port=ovpn_port, new_port=new_port)
            await deploy.snapshot_config(conn, "openvpn")
            await deploy.launch(conn, script, tag="openvpn")
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    deploywatch.spawn(request.app, server, "openvpn", after_done=_refresh_after_deploy)
    changes = ", ".join(
        f"{name} {value}" for name, value in
        (("subnet", subnet), ("openvpn", ovpn_port), ("port", new_port)) if value
    )
    await audit.record(session, user.username, "openvpn_update", server.name, changes)
    return {"started": True}


@router.get("/cloak-settings", response_model=OvpnSettingsOut)
async def get_settings_openvpn(server_id: int, _: CurrentUser, session: SessionDep) -> OvpnSettingsOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            current = await openvpn_settings.read_settings(conn, container)
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    current.pop("bits", None)
    return OvpnSettingsOut(**current, dns_default=list(_dns_pair()))


@router.post("/client-profile", response_model=OvpnProfileSaved)
async def save_client_profile(
    server_id: int, body: OvpnClientProfile, user: CurrentUser, session: SessionDep,
) -> OvpnProfileSaved:
    """Client settings only: no certificate, Cloak key or server change. Stored
    configs are rebuilt from the saved keys."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="openvpn")
            container = await openvpn.detect_container(conn)
            current = await openvpn_settings.read_settings(conn, container)
            profile = openvpn_settings.normalize_profile(
                body.model_dump(), strict=True, ciphers=current["ciphers"])
            await openvpn_settings.write_profile(conn, container, profile)
            updated = await openvpn_settings.refresh_links(session, conn, container, server, _dns_pair())
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await audit.record(session, user.username, "openvpn_client_profile", server.name,
                       f"configs {updated}")
    return OvpnProfileSaved(profile=OvpnClientProfile(**profile), updated=updated)


@router.post("/router-files")
async def router_files(
    server_id: int, body: OvpnConfigRequest, user: CurrentUser, session: SessionDep,
) -> Response:
    """Separate client files for a router: .ovpn to 127.0.0.1 and ck-client.json."""
    server = await _get_or_404(server_id, session)
    row = await session.scalar(select(OvpnConfig).where(
        OvpnConfig.server_id == server_id, OvpnConfig.client_id == body.client_id))
    if row is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "Конфиг не сохранён в панели (клиент создан не через неё) — перевыпустите",
        )
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            bits = await openvpn.read_server_bits(conn, container)
        filename, data = openvpn_settings.router_bundle(
            row.config_amnezia, name=row.name, host=server.host, bits=bits, dns_default=_dns_pair())
    except (ValueError, KeyError, StopIteration) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "Сохранённый конфиг не разбирается — перевыпустите") from exc
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    await audit.record(session, user.username, "openvpn_router_files", server.name, row.name)
    return Response(
        data, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/diagnostics", response_model=OvpnDiagnosticsOut)
async def diagnostics(server_id: int, _: CurrentUser, session: SessionDep) -> OvpnDiagnosticsOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            container = await openvpn.detect_container(conn)
            result = await openvpn_settings.diagnose(conn, container, server.host)
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    return OvpnDiagnosticsOut(**result)


@router.get("/deploy/status", response_model=DeployStatusOut)
async def deploy_status(
    server_id: int, _: CurrentUser, session: SessionDep
) -> DeployStatusOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            result = await deploy.read_status(conn, tag="openvpn")
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    return DeployStatusOut(**result)


@router.get("/config-backups", response_model=list[SnapshotOut])
async def config_backups(
    server_id: int, _: CurrentUser, session: SessionDep
) -> list[SnapshotOut]:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            snaps = await deploy.list_snapshots(conn, "openvpn")
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    return [SnapshotOut(**s) for s in snaps]


@router.post("/config-restore", status_code=status.HTTP_202_ACCEPTED)
async def config_restore(
    server_id: int, body: SnapshotRestoreRequest, user: CurrentUser, session: SessionDep
) -> dict:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            # снимок текущего состояния ДО отката — сам откат тоже обратим
            await deploy.ensure_idle(conn, tag="openvpn")
            await deploy.snapshot_config(conn, "openvpn")
            ok = await deploy.restore_snapshot(conn, "openvpn", body.id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise _ovpn_error(exc) from exc
    if not ok:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "Снимок не найден или повреждён"
        )
    await audit.record(
        session, user.username, "openvpn_config_restore", server.name, body.id
    )
    return {"started": True}
