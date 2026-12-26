import asyncssh
from fastapi import APIRouter, HTTPException, Request, status

from app import alerts, audit, awg, fullaccess, sshops, stepup
from app.clientip import client_ip
from app.conflict import conflict
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import Server
from app.schemas import FullAccessOut, FullAccessRevokeOut, StepUpRequest
from app.sshkeys import ensure_panel_key, key_paths

router = APIRouter(prefix="/servers/{server_id}/fullaccess", tags=["fullaccess"])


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
    return sshops.connect(
        server.host, server.ssh_port, server.ssh_user, key_path,
        settings.ssh_connect_timeout, **sshops.route_options(server)
    )


@router.post("", response_model=FullAccessOut)
async def export_full_access(
    server_id: int,
    body: StepUpRequest,
    user: CurrentUser,
    session: SessionDep,
    request: Request,
) -> FullAccessOut:
    """Генерит full-access vpn:// для десктоп-клиента: ставит выделенный
    SSH-ключ на ноду и вкладывает его приватную часть в конфиг. Ссылка содержит
    root-эквивалентный ключ, поэтому требует ПОВТОРНОГО ввода пароля (степ-ап)."""
    server = await _get_or_404(server_id, session)
    try:
        await stepup.verify(user, body.password, request)
    except HTTPException as exc:
        if reason := stepup.denied_reason(exc):
            await audit.record(session, user.username, "fullaccess_denied", server.name, reason)
        raise
    dns1, dns2 = awg.dns_pair(get_settings().awg_client_dns)
    awg2_config: dict | None = None
    try:
        async with _connect(server) as conn:
            containers = await fullaccess.detect_containers(conn)
            # Приложение AmneziaVPN пока не знает контейнер AmneziaWG 3.0, поэтому в
            # полный доступ он не попадает. Если на ноде НЕТ ничего, кроме 3.0, ссылку
            # отдавать нечем: молча подставить другой контейнер значит соврать -
            # приложение полезет искать несуществующий и упадет с ErrorCode 202.
            # Проверяем до установки ключа, иначе на ноде оставался бы лишний root-ключ.
            if not any(fullaccess._canonical(name) for name in containers):
                raise conflict(
                    "fullaccess_unsupported_protocols",
                    "На сервере нет протоколов, которыми умеет управлять приложение "
                    "AmneziaVPN через полный доступ. Для подключения установите "
                    "клиентский протокол, если его еще нет, и выдайте конфиг через «Клиенты».",
                    server_id=server_id,
                )
            # Для AmneziaWG 2.0 вкладываем в ссылку полный конфиг протокола
            # (protocol_version="2", H-диапазоны, CPS) — иначе приложение
            # распознаёт сервер как «AmneziaWG Legacy» и не подключается.
            awg_map = await awg.detect_awg_containers(conn)
            if awg_map.get("new"):
                conf_text = await awg.read_awg_conf(conn, awg_map["new"])
                awg2_config = awg.build_fullaccess_awg_object(conf_text)
            private_key, pubkey = fullaccess.generate_keypair()
            await fullaccess.install_desktop_key(conn, pubkey)
    except fullaccess.FullAccessError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    except (asyncssh.Error, OSError) as exc:
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Ошибка SSH: {exc or type(exc).__name__}"
        ) from exc
    link = fullaccess.build_full_access_link(
        host=server.host, ssh_user=server.ssh_user, ssh_port=server.ssh_port,
        private_key=private_key, description=server.name, dns1=dns1, dns2=dns2,
        container_names=containers, awg2_config=awg2_config,
    )
    await audit.record(session, user.username, "fullaccess_export", server.name)
    await alerts.security_alert(
        session, get_settings(),
        alerts.Card("warn", "🗝", alerts.t("Выдан ключ полного доступа к серверу {name}", name=server.name),
                    alerts.t("{user} с {ip}", user=user.username, ip=client_ip(request))),
    )
    return FullAccessOut(config=link, ssh_user=server.ssh_user)


@router.delete("", response_model=FullAccessRevokeOut)
async def revoke_full_access(
    server_id: int, user: CurrentUser, session: SessionDep,
) -> FullAccessRevokeOut:
    """Снимает desktop-ключ полного доступа с сервера. Ключ работает с любого
    адреса и без срока, поэтому отзыв нужен отдельно от удаления сервера."""
    server = await _get_or_404(server_id, session)
    try:
        async with _connect(server) as conn:
            removed = await fullaccess.revoke_desktop_key(conn)
    except fullaccess.FullAccessError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    except (asyncssh.Error, OSError) as exc:
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Ошибка SSH: {exc or type(exc).__name__}"
        ) from exc
    await audit.record(
        session, user.username, "fullaccess_revoke", server.name,
        "ключ снят" if removed else "ключа на сервере не было",
    )
    return FullAccessRevokeOut(removed=removed > 0)
