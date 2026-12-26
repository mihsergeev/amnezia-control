import asyncssh
import httpx
from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError

from app import client_metadata, client_records, audit, awg, client_endpoint, deploy, deploywatch, limits, nodelock, notes, pausestore, sshops
from app import bulk_issue_state, awg_settings
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import AwgConfig, AwgNote, ClientLimit, ClientName, Server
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
    VersionOut,
)
from app.sshkeys import ensure_panel_key, key_paths

router = APIRouter(prefix="/servers/{server_id}/awg", tags=["awg"])


async def _get_or_404(server_id: int, session: SessionDep, *, recover_settings: bool = True) -> Server:
    server = await session.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")
    if recover_settings:
        from app.api.awg_settings import recover
        await recover(server, session)
    await session.commit()  # свободное соединение на время блокировки и SSH, см. deps
    return server


def _connect(server: Server):
    settings = get_settings()
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    # одна операция на ноде за раз, см. nodelock
    return nodelock.connect("awg", server.id, sshops.connect(
        server.host, server.ssh_port, server.ssh_user, key_path,
        settings.ssh_connect_timeout, **sshops.route_options(server)
    ))


async def _guard_foreign_awg(conn) -> None:
    """Не даём разворачивать/пересобирать AmneziaWG, если на ноде уже есть
    контейнер, собранный не панелью (иначе создастся параллельный пустой
    контейнер, а клиенты останутся на старом — как было в инциденте 10.07)."""
    foreign = await deploy.foreign_awg_container(conn)
    if foreign:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"На сервере есть контейнер AmneziaWG «{foreign}», собранный не "
            "панелью. Пересборка создала бы параллельный пустой контейнер, а "
            "текущие клиенты остались бы на старом. Операция отменена.",
        )


async def _inplace_31_script(conn, server) -> str | None:
    """amnezia-awg2, обновленный до 3.1 на месте, пересобирать образом 2.x нельзя:
    конфиг сохранится, а движок 2.x его не поднимет, и отвалятся все клиенты ноды.
    Такой контейнер пересобираем движком 3.1 с тем же конфигом - заодно он
    получает свежий движок. None - контейнера 3.1 нет."""
    conts = await awg.detect_awg_containers(conn)
    if not conts["new"] and not conts["legacy"]:
        # контейнер пропал, а конфиг на хосте остался: движок выбираем по нему
        out = await conn.run(f"sudo -n cat {awg.AWG_DIR}/awg0.conf 2>/dev/null", check=False)
        conf = out.stdout if isinstance(out.stdout, str) else ""
        if link_version_from_conf(conf) != deploy.AWG3_PROTOCOL_VERSION:
            return None
        return deploy.build_script_upgrade31(conf, rebuild=True)
    if conts["new"] != deploy.CONTAINER:
        return None
    state = await awg.read_state(conn, server.host, container=deploy.CONTAINER)
    if not all(state.params.get(k) for k in ("RandomTrailers", "DisableCookies")):
        return None
    conf = await awg.read_awg_conf(conn, state.container, state.interface)
    return deploy.build_script_upgrade31(conf, rebuild=True)


def _ssh_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc  # например, "нода занята" от nodelock
    if isinstance(exc, deploy.DeployBusy):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    if isinstance(exc, awg.AwgError):
        return HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc))
    if isinstance(exc, (asyncssh.Error, OSError)):
        return HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Ошибка SSH: {exc or type(exc).__name__}"
        )
    if isinstance(exc, SQLAlchemyError):
        return HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, client_records.DB_ERROR)
    return HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(exc))


async def _store_config(
    session, server_id, public_key, name, config, protocol: str = "awg", *, commit: bool = True
) -> None:
    await session.execute(
        delete(AwgConfig).where(
            AwgConfig.server_id == server_id, AwgConfig.public_key == public_key,
            AwgConfig.protocol == protocol,
        )
    )
    session.add(
        AwgConfig(
            server_id=server_id, public_key=public_key, name=name, config=config,
            protocol=protocol,
        )
    )
    if commit:
        await session.commit()


async def _issue_peer(session, server, protocol, conn, state, body, dns):
    """Пир на ноде и все записи о нем - вместе: сбой записи снимает пира, иначе он
    работал бы без срока и сохраненного конфига."""
    server_id = server.id
    # адреса клиентов на паузе читаем под блокировкой ноды: пауза пишет
    # запись тоже под ней, иначе ее адрес успевал уйти новому клиенту
    reserved = await pausestore.paused_ips(session, server_id, protocol)
    async with awg.client_changes(conn, state):
        try:
            client, config = await awg.create_client(conn, state, body.name, dns, reserved=reserved)
            key = client.public_key
            await _store_config(session, server_id, key, client.name, config, protocol, commit=False)
            if body.note:
                await notes.set_note(session, server_id, protocol, key, body.note, commit=False)
            if body.expires_at:
                await limits.set_limit(session, server_id, protocol, key, client.name,
                                       body.expires_at, commit=False)
            await client_metadata.set_labels(session, server_id, protocol, key,
                                             body.group_name, body.device_name)
            await session.commit()
        except BaseException:
            await session.rollback()
            raise
    return client, config


async def _pause_peer(session, server_id, protocol, conn, state, public_key) -> str:
    """Снимает пира и запоминает паузу (с адресом): не сохранилась - пир вернется."""
    target = next((c for c in state.clients if c.public_key == public_key), None)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")
    async with awg.client_changes(conn, state):
        try:
            data = await awg.pause_client(conn, state, public_key)
            await pausestore.add(session, server_id, protocol, public_key, target.name, data)
        except BaseException:
            await session.rollback()
            raise
    return target.name


async def _reissue_peer(session, server_id, protocol, conn, state, public_key, dns):
    target = next((c for c in state.clients if c.public_key == public_key), None)
    paused = await pausestore.list_paused(session, server_id, protocol)
    if target is None and public_key not in paused:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не найден")

    name = target.name if target else paused[public_key]["name"]
    if protocol != "awg3" and (not name or name == "—"):
        name = "client"
    fixed_ip = target.address.split("/")[0] if target and target.address else None
    reserved = await pausestore.paused_ips(session, server_id, protocol)
    await bulk_issue_state.request_cancel(session, server_id, protocol, [public_key])
    # A failed commit restores the node too: the old peer was already removed
    # and the client would be left with a config the panel does not know.
    async with awg.client_changes(conn, state):
        client, config = await awg.create_client(
            conn, state, name, dns, fixed_ip=fixed_ip, reserved=reserved
        )
        if target:
            await awg.revoke_client(conn, state.container, state.interface, public_key)

        try:
            await bulk_issue_state.cancel_clients(session, server_id, protocol, [public_key])
            await session.execute(delete(AwgConfig).where(
                AwgConfig.server_id == server_id,
                AwgConfig.public_key == public_key,
                AwgConfig.protocol == protocol,
            ))
            session.add(AwgConfig(
                server_id=server_id, public_key=client.public_key, name=client.name,
                config=config, protocol=protocol,
            ))
            for model, key in ((AwgNote, AwgNote.public_key),
                               (ClientLimit, ClientLimit.client_id),
                               (ClientName, ClientName.client_id)):
                await session.execute(update(model).where(
                    model.server_id == server_id, model.protocol == protocol, key == public_key,
                ).values({key: client.public_key}))
            await client_metadata.move(session, server_id, protocol, public_key, client.public_key)
            await pausestore.drop(session, server_id, protocol, public_key)
            await session.commit()
        except Exception:
            await session.rollback()
            if target is None:
                # Старый клиент остается на паузе. Новый пир с отдельным IP можно снять.
                await awg.revoke_client(conn, state.container, state.interface, client.public_key)
            raise
    return client, config


async def _set_note(session, server_id, public_key, note) -> None:
    await notes.set_note(session, server_id, "awg", public_key, note)


async def _notes_map(session, server_id) -> dict[str, str]:
    return await notes.notes_map(session, server_id, "awg")


def link_version_from_conf(conf_text: str) -> str:
    """Версия протокола по РЕАЛЬНОМУ конфигу клиента/сервера.

    Контейнер amnezia-awg2 может нести и 2.0, и обновлённый на месте 3.1 — у
    Amnezia версия живёт не в имени контейнера, а в protocol_version. Ключи 3.1
    (RandomTrailers/DisableCookies) — признак третьей версии; только ключи 3.0
    без них дают «3», которую приложение не знает и пометит устаревшей (что и
    верно: такую ноду надо пересобрать).
    """
    interface, _ = awg.parse_conf(conf_text)
    if all(interface.get(key) for key in ("RandomTrailers", "DisableCookies")):
        return deploy.AWG3_PROTOCOL_VERSION
    if interface.get("HeaderProtectionKey"):
        return "3"
    return "2"


def _amnezia_link(
    config: str, server: Server, protocol_version: str | None = None
) -> str:
    dns1, dns2 = awg.dns_pair(get_settings().awg_client_dns)
    return awg.build_amnezia_link(
        config, server.client_endpoint or server.host, server.name, dns1, dns2,
        protocol_version=protocol_version or link_version_from_conf(config),
    )


async def build_client_list(session, server_id: int, state, protocol: str = "awg") -> list[dict]:
    """Живые пиры ноды + панельные данные (сохранён ли конфиг, заметка, срок) и
    клиенты на паузе. Общая сборка для UI-эндпойнта и интеграционного /api/v1 —
    чтобы оба показывали ровно один и тот же список."""
    stored = set(
        (
            await session.scalars(
                select(AwgConfig.public_key).where(
                    AwgConfig.server_id == server_id, AwgConfig.protocol == protocol
                )
            )
        ).all()
    )
    notes_by_pk = await notes.notes_map(session, server_id, protocol)
    lim = await limits.limits_map(session, server_id, protocol)
    paused = await pausestore.list_paused(session, server_id, protocol)
    clients = []
    for c in state.clients:
        clients.append(
            c.__dict__
            | {
                "has_config": c.public_key in stored,
                "note": notes_by_pk.get(c.public_key, ""),
                "expires_at": lim.get(c.public_key),
                "paused": False,
            }
        )
    # клиенты на паузе: их нет в живом конфиге — показываем из хранилища
    live = {c["public_key"] for c in clients}
    # с ноды клиент на паузе снят: трафик и подключение - из истории панели
    last = await pausestore.paused_view(session, server_id, protocol, paused, set(paused) - live)
    for cid, p in paused.items():
        if cid in live:
            continue
        ip = p["data"].get("ip", "")
        seen = last.get(cid, {})
        clients.append({
            "name": p["name"], "public_key": cid,
            "address": f"{ip}/32" if ip else "",
            "latest_handshake": seen.get("seen"), "rx_bytes": seen.get("rx", 0),
            "tx_bytes": seen.get("tx", 0), "endpoint": "",
            "has_config": cid in stored, "note": notes_by_pk.get(cid, ""),
            "expires_at": lim.get(cid), "paused": True,
        })
    return await client_metadata.enrich(session, server_id, protocol, clients)


@router.get("", response_model=AwgStateOut)
async def get_awg(server_id: int, _: CurrentUser, session: SessionDep) -> AwgStateOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            conts = await awg.detect_awg_containers(conn)
            main_cont = conts["new"] or conts["legacy"]
            state = await awg.read_state(conn, server.host, container=main_cont)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    # legacy показываем отдельной секцией только если он ЕСТЬ РЯДОМ с новым;
    # legacy-only сервер остаётся обычной AWG-секцией (обратная совместимость)
    legacy_container = conts["legacy"] if conts["new"] else None

    clients = await build_client_list(session, server_id, state)
    # Обновлён ли контейнер на месте до 3.1. Приложение различает версии не по
    # имени контейнера, а по protocol_version, поэтому в amnezia-awg2 может
    # лежать и 2.0, и 3.1 — интерфейс по этому флагу решает, предлагать ли
    # обновление на месте.
    params_v31 = (
        all(state.params.get(k) for k in ("RandomTrailers", "DisableCookies"))
        if state.container == deploy.CONTAINER
        else None
    )
    return AwgStateOut(
        params_v31=params_v31,
        container=state.container,
        interface=state.interface,
        listen_port=state.listen_port,
        server_public_key=state.server_public_key,
        endpoint=state.endpoint,
        address=state.address,
        clients=clients,
        legacy_container=legacy_container,
    )


@router.post("/clients", response_model=CreateClientResponse, status_code=201)
@nodelock.operation("awg")
async def create_client(
    server_id: int,
    body: CreateClientRequest,
    user: CurrentUser,
    session: SessionDep,
) -> CreateClientResponse:
    server = await _get_or_404(server_id, session)
    await client_endpoint.require_resolvable(server.client_endpoint)
    dns = body.dns or get_settings().awg_client_dns
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            client, config = await _issue_peer(session, server, "awg", conn, state, body, dns)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(session, user.username, "awg_issue", server.name, body.name)
    config = client_endpoint.peer_config(config, server.client_endpoint)
    return CreateClientResponse(
        client=client.__dict__
        | {"has_config": True, "note": body.note, "expires_at": body.expires_at, "group_name": body.group_name, "device_name": body.device_name},
        config=config,
        config_amnezia=_amnezia_link(config, server),
    )


@router.post("/note", status_code=status.HTTP_204_NO_CONTENT)
async def set_note(
    server_id: int,
    body: NoteRequest,
    _: CurrentUser,
    session: SessionDep,
) -> None:
    await _get_or_404(server_id, session)
    await _set_note(session, server_id, body.public_key, body.note.strip())


@router.post("/config", response_model=ConfigTextResponse)
@nodelock.operation("awg")
async def get_stored_config(
    server_id: int,
    body: PublicKeyRequest,
    _: CurrentUser,
    session: SessionDep,
) -> ConfigTextResponse:
    server = await _get_or_404(server_id, session)
    row = await session.scalar(
        select(AwgConfig).where(
            AwgConfig.server_id == server_id,
            AwgConfig.public_key == body.public_key,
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


@router.post("/reissue", response_model=CreateClientResponse, status_code=201)
@nodelock.operation("awg")
async def reissue_client(
    server_id: int,
    body: PublicKeyRequest,
    user: CurrentUser,
    session: SessionDep,
) -> CreateClientResponse:
    server = await _get_or_404(server_id, session)
    await client_endpoint.require_resolvable(server.client_endpoint)
    dns = get_settings().awg_client_dns
    old_note = (await _notes_map(session, server_id)).get(body.public_key, "")
    old_exp = (await limits.limits_map(session, server_id, "awg")).get(body.public_key)
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            client, config = await _reissue_peer(
                session, server_id, "awg", conn, state, body.public_key, dns
            )
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(session, user.username, "awg_reissue", server.name, client.name)
    config = client_endpoint.peer_config(config, server.client_endpoint)
    return CreateClientResponse(
        client=client.__dict__
        | {"has_config": True, "note": old_note, "expires_at": old_exp, **(await client_metadata.labels_map(session, server_id, "awg")).get(client.public_key, {})},
        config=config,
        config_amnezia=_amnezia_link(config, server),
    )


@router.post("/deploy", status_code=status.HTTP_202_ACCEPTED)
async def deploy_awg(
    server_id: int, body: DeployRequest, user: CurrentUser, session: SessionDep,
    request: Request,
) -> dict:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="awg")
            await _guard_foreign_awg(conn)
            current = await deploy.existing_port(conn)
            if current and any(v is not None for v in (body.subnet, body.server_address, body.params)):
                raise HTTPException(409, "Для изменения установленного протокола откройте настройки AmneziaWG")
            body = body.model_copy(update={"port": body.port or current})
            if current and current != body.port:
                raise HTTPException(
                    status.HTTP_409_CONFLICT, deploy.port_mismatch_detail(current, body.port)
                )
            if current:
                port, address, params = current, deploy.SUBNET, None
            else:
                port, _subnet, address, params = await awg_settings.choose(conn, body, "2.0")
            body = body.model_copy(update={"port": port})
            cfg = deploy.generate_server_config(port, address, params)
            script = (current and await _inplace_31_script(conn, server)) or deploy.build_script(
                "deploy", port, cfg)
            # Занятый порт ловим до запуска: сценарий сносит того, кто держит
            # целевой UDP-порт (так заменяется свой же контейнер), и чужой рабочий
            # протокол на этом порту погиб бы вместе с клиентами.
            owner = await deploy.port_owner(conn, body.port, "udp", own=deploy.CONTAINER)
            if owner:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    deploy.port_busy_detail(body.port, "udp", owner, "AmneziaWG"),
                )
            # пре-оп бэкап: если разворачиваем поверх существующего панельного
            # контейнера — снимем его конфиг до пересоздания
            await deploy.snapshot_all(conn, "awg")
            await deploy.launch(conn, script, tag="awg")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, "awg")
    await audit.record(
        session, user.username, "awg_deploy", server.name, f"port {body.port}"
    )
    return {"started": True}


@router.post("/update", status_code=status.HTTP_202_ACCEPTED)
async def update_awg(
    server_id: int, user: CurrentUser, session: SessionDep, request: Request
) -> dict:
    server = await _get_or_404(server_id, session)
    # config уже есть на ноде и сохраняется; cfg тут не используется
    cfg = deploy.generate_server_config(47180)
    # Обновляемся в пределах ветки 2.x: `:latest` теперь 3.0.x, а третья версия —
    # отдельный протокол. Если Docker Hub недоступен, build_script возьмёт
    # известный рабочий пин — но никогда не latest.
    base_ref = None
    try:
        hub = await deploy.hub_info()
        if hub.get("line_latest_digest"):
            base_ref = f"{deploy.BASE_REPO}@{hub['line_latest_digest']}"
    except (httpx.HTTPError, ValueError):
        base_ref = None
    script = deploy.build_script("update", 47180, cfg, base_ref=base_ref)
    detail = ""
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="awg")
            await _guard_foreign_awg(conn)
            rebuild = await _inplace_31_script(conn, server)
            if rebuild:
                script, detail = rebuild, "rebuild 3.1"
            # пре-оп бэкап: снимок КАЖДОГО awg-контейнера ДО пересборки — для отката
            await deploy.snapshot_all(conn, "awg")
            await deploy.launch(conn, script, tag="awg")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, "awg")
    await audit.record(session, user.username, "awg_update", server.name, detail)
    return {"started": True}


@router.post("/adopt", status_code=status.HTTP_202_ACCEPTED)
async def adopt_awg(
    server_id: int, user: CurrentUser, session: SessionDep, request: Request
) -> dict:
    """Берёт под управление панели AmneziaWG, собранный НЕ панелью.

    Перечитывает конфиг из клиентского контейнера (amnezia-awg), сохраняет его
    порт/ключи на хост-маунт и заменяет контейнер панельным (amnezia-awg2) — так,
    что клиенты остаются рабочими (те же ключи и порт), а версия/обновление/
    пересборка становятся доступны. Снимок конфига снимается ДО — для отката."""
    server = await _get_or_404(server_id, session)
    # cfg — запасной конфиг: используется только если из живого контейнера почему-то
    # ничего не считалось (тогда сервер поднимется как новый). Порт возьмётся из
    # реального awg0.conf внутри build_script.
    cfg = deploy.generate_server_config(47180)
    script = deploy.build_script("adopt", 47180, cfg)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="awg")
            foreign_list = await deploy.foreign_awg_containers(conn)
            if not foreign_list:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "Внешний контейнер AmneziaWG на сервере не найден — брать под "
                    "управление нечего.",
                )
            # СТРАХОВКА: снимок КАЖДОГО чужого awg-контейнера ДО любых изменений —
            # чтобы второй протокол (напр. legacy рядом с awg2) не пропал без снимка,
            # как в инциденте ru-be 12.07. Снимки идут в config-backups (откат).
            for cont in foreign_list:
                await deploy.snapshot_config(conn, "awg", container=cont)
            # Панель пока управляет ОДНИМ awg-контейнером на сервер. Если их два
            # (legacy + awg2) — не берём молча один, снеся второй: отказываем, но
            # оба уже в снимках. Пользователь убирает лишний в Amnezia и повторяет.
            if len(foreign_list) > 1:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "На сервере несколько контейнеров AmneziaWG "
                    f"({', '.join(foreign_list)}) — вероятно, Legacy и awg2 сразу. "
                    "Панель управляет одним и не станет забирать один, останавливая "
                    "другой. Конфиги обоих сохранены в «Бэкапы конфига». Оставьте "
                    "один протокол на сервере и повторите взятие под управление.",
                )
            foreign = foreign_list[0]
            # ВАЖНО: переносим только настоящий AmneziaWG (awg0.conf). Клиентский
            # plain-WireGuard (wg0.conf) несовместим — его перенос затёр бы конфиг
            # и потерял клиентов. Такой контейнер не трогаем.
            if not await deploy.awg_adoptable(conn, foreign):
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    f"Контейнер «{foreign}» не является AmneziaWG-совместимым "
                    "(нет awg0.conf — вероятно, это обычный WireGuard). "
                    "Автоперенос под управление невозможен без потери клиентов.",
                )
            # контейнер 3.1 из приложения берем с его же движком: 2.x конфиг не поднимет
            script = await _inplace_31_script(conn, server) or script
            await deploy.launch(conn, script, tag="awg")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, "awg")
    await audit.record(session, user.username, "awg_adopt", server.name, foreign)
    return {"started": True}


@router.get("/config-backups", response_model=list[SnapshotOut])
async def config_backups(
    server_id: int, _: CurrentUser, session: SessionDep
) -> list[SnapshotOut]:
    """Снимки awg-конфига на ноде (делаются перед каждой пересборкой) — для отката."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            snaps = await deploy.list_snapshots(conn, "awg")
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    return [SnapshotOut(**s) for s in snaps]


@router.post("/config-restore", status_code=status.HTTP_202_ACCEPTED)
async def config_restore(
    server_id: int, body: SnapshotRestoreRequest, user: CurrentUser, session: SessionDep
) -> dict:
    """Откат awg-конфига к снимку (возвращает клиентов и ключи из снимка)."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="awg")
            # пре-оп бэкап: снимок текущего состояния ДО отката — сам откат тоже обратим
            await deploy.snapshot_all(conn, "awg")
            ok = await deploy.restore_snapshot(conn, "awg", body.id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    if not ok:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "Снимок не найден или повреждён"
        )
    await audit.record(
        session, user.username, "awg_config_restore", server.name, body.id
    )
    return {"restored": True}


@router.post("/upgrade31", status_code=status.HTTP_202_ACCEPTED)
async def upgrade_to_31(
    server_id: int, user: CurrentUser, session: SessionDep, request: Request
) -> dict:
    """Обновляет контейнер amnezia-awg2 с протокола 2.0 до 3.1 НА МЕСТЕ.

    Зачем: приложение AmneziaVPN знает только контейнеры amnezia-awg /
    amnezia-awg2 / amnezia-openvpn-cloak, а третья версия у него — тот же
    amnezia-awg2 с protocol_version="3.1". Наш отдельный amnezia-awg3 приложение
    не видит, поэтому в полном доступе показывает старую 2.0 и просит переустановку.

    Сохраняются ключ сервера, порт, IP-адреса и имена клиентов; меняется только
    обфускация. Клиенты после этого ОБЯЗАНЫ быть перевыпущены — старые конфиги
    не подключатся (проверено на живой ноде: рукопожатия нет вовсе).
    """
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            await deploy.ensure_idle(conn, tag="awg")
            state = await awg.read_state(conn, server.host)
            if all(state.params.get(k) for k in ("RandomTrailers", "DisableCookies")):
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "Этот контейнер уже на протоколе 3.1 — обновлять нечего.",
                )
            conf = await awg.read_awg_conf(conn, state.container, state.interface)
            new_conf = deploy.upgrade_conf_to_31(conf, deploy.generate_awg3_params())
            # пре-оп бэкап: снимок ДО замены протокола — откат возможен
            await deploy.snapshot_all(conn, "awg")
            script = deploy.build_script_upgrade31(new_conf, source=conf)
            await deploy.launch(conn, script, tag="awg")
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    deploywatch.spawn(request.app, server, "awg")
    await audit.record(session, user.username, "awg_upgrade31", server.name)
    return {"started": True}


@router.get("/deploy/status", response_model=DeployStatusOut)
async def deploy_status(
    server_id: int, _: CurrentUser, session: SessionDep
) -> DeployStatusOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            result = await deploy.read_status(conn, tag="awg")
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    return DeployStatusOut(**result)


@router.get("/version", response_model=VersionOut)
async def awg_version(
    server_id: int, _: CurrentUser, session: SessionDep
) -> VersionOut:
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            current_digest = await deploy.node_base_digest(conn)
            awg_go = await deploy.node_awg_go_version(conn)
            foreign = await deploy.foreign_awg_container(conn)
            adoptable = bool(foreign) and await deploy.awg_adoptable(conn, foreign)
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    try:
        hub = await deploy.hub_info()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Не удалось запросить Docker Hub: {exc}"
        ) from exc
    current_version = (
        hub["digest_to_version"].get(current_digest) if current_digest else None
    )
    return VersionOut(
        deployed=current_digest is not None,
        current_version=current_version,
        current_awg_go=awg_go,
        # Сравниваем с последней версией ВЕТКИ 2.x, а не с `:latest`: с 31.07.2026
        # latest указывает на 3.0.x, и панель предлагала бы «обновить» рабочий
        # AmneziaWG 2.0 на образ третьей версии. Третья версия у нас — отдельный
        # протокол (вкладка «AmneziaWG 3.0») со своим контейнером и портом.
        latest_version=hub["line_latest_version"] or hub["latest_version"],
        latest_updated=hub["line_latest_updated"] or hub["latest_updated"],
        update_available=(
            bool(current_digest)
            and bool(hub["line_latest_digest"])
            and current_digest != hub["line_latest_digest"]
        ),
        foreign_container=foreign,
        adoptable=adoptable,
    )


@router.post("/pause", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("awg")
async def pause_client(
    server_id: int, body: PublicKeyRequest, user: CurrentUser, session: SessionDep
) -> None:
    """Пауза: снимает пира с сервера (не сможет подключиться), но запоминает IP,
    чтобы возобновить того же клиента без пересоздания."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            name = await _pause_peer(session, server_id, "awg", conn, state, body.public_key)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(
        session, user.username, "awg_pause", server.name, name or body.public_key
    )


@router.post("/resume", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("awg")
async def resume_client(
    server_id: int, body: PublicKeyRequest, user: CurrentUser, session: SessionDep
) -> None:
    """Возобновление: возвращает пира на сервер с прежними ключом/IP."""
    server = await _get_or_404(server_id, session)
    paused = await pausestore.list_paused(session, server_id, "awg")
    rec = paused.get(body.public_key)
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Клиент не на паузе")
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            await awg.resume_client(
                conn, state, body.public_key, rec["name"], rec["data"].get("ip", "")
            )
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await pausestore.drop(session, server_id, "awg", body.public_key)
    await session.commit()
    await audit.record(
        session, user.username, "awg_resume", server.name, rec["name"]
    )


@router.post("/revoke", status_code=status.HTTP_204_NO_CONTENT)
@nodelock.operation("awg")
async def revoke_client(
    server_id: int,
    body: RevokeClientRequest,
    user: CurrentUser,
    session: SessionDep,
) -> None:
    server = await _get_or_404(server_id, session)
    # клиент на паузе снят с сервера, но пира снимаем все равно (это
    # идемпотентно): после отката снимка он мог ожить, и отзыв по одной
    # записи о паузе оставлял его работать. Ошибка ноды не подтверждает отзыв:
    # сохраняем метаданные и возвращаем ошибку, чтобы можно было повторить.
    try:
        async with _connect(server) as conn:
            state = await awg.read_state(conn, server.host)
            await awg.revoke_client(
                conn, state.container, state.interface, body.public_key
            )
    except Exception as exc:  # noqa: BLE001
        raise _ssh_error(exc) from exc
    await audit.record(
        session, user.username, "awg_revoke", server.name, body.public_key
    )
    await pausestore.drop(session, server_id, "awg", body.public_key)
    await session.execute(
        delete(AwgConfig).where(
            AwgConfig.server_id == server_id,
            AwgConfig.public_key == body.public_key,
            AwgConfig.protocol == "awg",
        )
    )
    await notes.clear_note(session, server_id, "awg", body.public_key)
    await session.execute(
        delete(ClientLimit).where(
            ClientLimit.server_id == server_id,
            ClientLimit.protocol == "awg",
            ClientLimit.client_id == body.public_key,
        )
    )
    await session.commit()
