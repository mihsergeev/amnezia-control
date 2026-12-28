"""Алерты о падении/восстановлении серверов (Telegram / вебхук)."""

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html import escape
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import settings_store
from app.config import Settings
from app.models import AppSetting, Server, ServerStatus

log = logging.getLogger("acontrol.alerts")


def _aware(dt: datetime) -> datetime:
    """SQLite отдаёт наивные datetime — считаем их UTC, чтобы вычитание не падало."""
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


LEVEL = {"crit": "🔴", "warn": "⚠️", "ok": "✅", "info": "🔔"}

# Английские тексты алертов по русскому шаблону (язык - в настройках алертов).
# Причины отказа каскада совпадают с cascade.health() и подсказками во фронте.
EN = {
    "Сервер снова онлайн": "Server is back online",
    "Сервер недоступен больше {mins} мин": "Server unreachable for over {mins} min",
    "Каскад не работает больше {mins} мин": "Cascade down for over {mins} min",
    "Каскад снова работает": "Cascade works again",
    "Каскад не собрался": "Cascade install failed",
    "{reason}, выход {exit}": "{reason}, exit {exit}",
    "выход {exit}": "exit {exit}",
    "шлюз на входе не запущен": "the gateway on the entry is not running",
    "нет GRE-туннеля": "no GRE tunnel",
    "GRE-туннель выключен": "GRE tunnel is down",
    "клиенты идут мимо шлюза (tproxy выключен)": "clients bypass the gateway (tproxy is off)",
    "через выход интернет не открывается": "no internet through the exit",
    "шлюз не получил внешний адрес от сервисов проверки": "the gateway did not get a public IP from the check services",
    "не удалось получить внешний адрес при прямом подключении": "could not get a public IP from the direct connection",
    "адрес выхода не удалось отличить от прямого подключения": "could not distinguish the exit address from a direct connection",
    "из сети клиентов не удалось получить внешний адрес": "could not obtain a public address from the client network",
    "внешние адреса клиентов и шлюза различаются": "the clients and gateway have different public addresses",
    "пропало правило маршрутизации в шлюз": "the routing rule into the gateway is gone",
    "часть протоколов выходит в интернет мимо выхода": "some protocols reach the internet bypassing the exit",
    "проверка каскада на входе не завершается вовремя": "the cascade check on the entry does not finish in time",
    "клиенты выходят в интернет мимо выхода": "clients reach the internet bypassing the exit",
    "Сменился SSH-ключ сервера": "Server SSH host key changed",
    "возможна подмена. Если сервер пересоздавали, откройте в его карточке «Заменить ключ SSH»":
        "possible spoofing. If the server was rebuilt, open Replace SSH host key in the server card",
    "Мало места: диск занят на {pct}%": "Low disk space: {pct}% used",
    "Место на диске снова есть": "Disk space is fine again",
    "занято {pct}%": "{pct}% used",
    "Пропали клиенты": "Clients are gone",
    "Клиент качает торренты": "A client is downloading torrents",
    "{name}, {proto}: {hits} попыток за {mins} мин, торренты на сервере блокируются":
        "{name}, {proto}: {hits} attempts in {mins} min, torrents are blocked on the server",
    "{detail}. Клиент поставлен на паузу": "{detail}. The client is paused",
    "{detail}. Паузу поставить не вышло: {err}": "{detail}. Could not pause: {err}",
    "активных за 2 часа {cur}, вчера {yday}, неделю назад {week}. Сервер отвечает, "
    "похоже, адрес режут провайдеры":
        "active in 2 hours: {cur}, yesterday {yday}, a week ago {week}. The server answers, "
        "ISPs are probably blocking its address",
    "Подбор пароля к панели": "Panel password guessing",
    "Подбор пароля в подтверждении у «{user}»": "Password guessing in confirmations for \"{user}\"",
    "{n} неверных паролей или кодов из открытой сессии с {ip}. Если это не вы, смените пароль":
        "{n} wrong passwords or codes from an open session at {ip}. If this was not you, change the password",
    "Восстановление панели прервано": "Panel restore was interrupted",
    "остались каталоги {names} с исходными файлами. Если ноды недоступны, верните файлы "
    "из них или повторите восстановление. Когда все проверите, каталоги можно удалить":
        "folders {names} with the original files are left. If nodes are unreachable, put the files back "
        "or repeat the restore. Once everything is checked, the folders can be deleted",
    "Срок клиентов из бэкапа истек: {n}": "Clients from the backup are past their term: {n}",
    "{clients}. Продлите нужных, остальных панель отзовет {at} UTC":
        "{clients}. Extend the ones you need, the panel revokes the rest at {at} UTC",
    "{n} неудачных входов подряд с {ip}, адрес временно заблокирован":
        "{n} failed logins in a row from {ip}, the address is blocked for a while",
    "Подбор пароля к «{user}»": "Password guessing for \"{user}\"",
    "{n} неудачных входов с разных адресов, логин временно заблокирован":
        "{n} failed logins from different addresses, the login is blocked for a while",
    "Неверный код 2FA у «{user}»": "Wrong 2FA code for \"{user}\"",
    "пароль введен верно, с {ip}. Если это не вы, смените пароль":
        "the password was right, from {ip}. If it was not you, change the password",
    "Сменен пароль «{user}»": "Password changed for \"{user}\"",
    "Включена 2FA у «{user}»": "2FA enabled for \"{user}\"",
    "Отключена 2FA у «{user}»": "2FA disabled for \"{user}\"",
    "с {ip}": "from {ip}",
    "{user} с {ip}": "{user} from {ip}",
    "Скачан бэкап панели": "Panel backup downloaded",
    "Скачан бэкап панели {name}": "Panel backup {name} downloaded",
    "Панель восстановлена из бэкапа": "Panel restored from a backup",
    "Выпущен API-ключ «{name}»": "API key \"{name}\" issued",
    "Изменен API-ключ «{name}»": "API key \"{name}\" changed",
    "Изменены каналы алертов": "Alert channels changed",
    "Выгружен сервер {name}": "Server {name} exported",
    "Выдан ключ полного доступа к серверу {name}": "Full access key for {name} issued",
    "Выгружены профили клиентов {name}: {count}": "Client profiles of {name} exported: {count}",
    "Авто-бэкап снова проходит": "Auto-backup works again",
    "самопроверка ок": "self-test passed",
    "Авто-бэкап не создан": "Auto-backup failed",
    "{err}. Проверьте место на диске и логи backend": "{err}. Check disk space and the backend logs",
    "Бэкап ждет завершения другой операции: {err}": "The backup is waiting for another operation to finish: {err}",
    "Бэкап не прошел самопроверку": "Backup failed its self-test",
    "{problems}. Восстановиться из него может не выйти": "{problems}. Restoring from it may fail",
    "Пароль «{user}» сброшен из .env": "Password for \"{user}\" reset from .env",
    "Геобазы каскадов не приняты": "Cascade geo databases rejected",
    "Выпуск {tag}: {reason}. Шлюзы остаются на {current}": "Release {tag}: {reason}. Gateways stay on {current}",
    "{what}. Еще блокировок после прошлого алерта: {n}": "{what}. More lockouts since the previous alert: {n}",
    "2FA отключена, API-ключи отозваны. Уберите флаг сброса из .env, иначе это повторится при каждом перезапуске":
        "2FA is off and API keys are revoked. Remove the reset flag from .env, or this repeats on every restart",
    "Развертывание {proto} не удалось": "{proto} deployment failed",
    "Развертывание {proto} не завершилось за {mins} мин": "{proto} deployment did not finish in {mins} min",
    "лог в карточке сервера": "the log is in the server card",
    "Клиент истек, но не отозван": "Client expired but not revoked",
    "{client}: сервер недоступен, повторю позже": "{client}: the server is unreachable, will retry",
    "Истекшие клиенты не отозваны: {n}": "Expired clients not revoked: {n}",
    "{client}: отзыв не удался, повторю позже": "{client}: revocation failed, will retry",
    "Клиент истекает через {days} дн.": "Client expires in {days} d",
    "{client}, {at} UTC. Не продлить - отключится сам":
        "{client}, {at} UTC. Extend it or it is revoked automatically",
    "Скоро истекают клиенты: {n}": "Clients expiring soon: {n}",
    "{clients} (UTC). Не продлить - отключатся сами":
        "{clients} (UTC). Extend them or they are revoked automatically",
    "Интерфейс AmneziaWG не работает": "AmneziaWG interface is down",
    "{proto}: клиенты не могут подключиться, автоподъем не помог":
        "{proto}: clients cannot connect, the automatic restart did not help",
    "Интерфейс AmneziaWG снова работает": "AmneziaWG interface works again",
    "Интерфейс AmneziaWG падал и поднят автоматически": "AmneziaWG interface went down and was restarted automatically",
    "{proto}: восстановлений с прошлой проверки {n}, всего {total}":
        "{proto}: {n} restarts since the previous check, {total} in total",
    "Интерфейс AmneziaWG не удалось поднять": "AmneziaWG interface could not be restarted",
    "{proto}: автоподъем не помог, нужна проверка ноды": "{proto}: the automatic restart did not help, check the node",
    "Сертификат сервера OpenVPN истек": "The OpenVPN server certificate has expired",
    "Истекает сертификат сервера OpenVPN": "The OpenVPN server certificate is about to expire",
    "{proto}: срок вышел {at} UTC, клиенты не подключаются": "{proto}: expired on {at} UTC, clients cannot connect",
    "{proto}: действует до {at} UTC, потом не подключится ни один клиент. Как заменить - в README":
        "{proto}: valid until {at} UTC, after that no client can connect. The README explains how to replace it",
    "Сменился внешний адрес клиентов VPN": "The external address of VPN clients has changed",
    "было {old}, стало {new}": "was {old}, now {new}",
    "Тестовый алерт": "Test alert",
    "канал работает": "the channel works",
}


@dataclass
class T:
    """Текст алерта: русский шаблон и параметры, переводится при отправке.
    Обычная строка (текст ошибки, имя) идет как есть, без подстановки."""

    text: str
    kw: dict


def t(text: str, **kw) -> T:
    return T(text, kw)


def _text(value, lang: str) -> str:
    if not isinstance(value, T):
        return str(value)
    template = EN.get(value.text, value.text) if lang == "en" else value.text
    return template.format(**{k: _text(v, lang) for k, v in value.kw.items()})


@dataclass
class Card:
    """Алерт карточкой: строка 1 - уровень, тема и о чем (сервер или панель),
    строка 2 - что случилось, строка 3 - подробность. subject пусто - сама панель."""

    level: str  # crit | warn | ok | info
    icon: str  # тема: 🖥 сервер, 💾 диск, 🔑 доступ и т.п.; у каскада без иконки
    title: "T | str"
    detail: "T | str" = ""
    subject: str = ""

    def render(self, panel_url: str = "", lang: str = "ru") -> tuple[str, str]:
        """(текст для вебхука, HTML для Telegram)."""
        panel = (panel_url or "").rstrip("/")
        subject = self.subject or urlsplit(panel).hostname or "Amnezia Control"
        head = f"{LEVEL.get(self.level, '')}{self.icon}"
        title, detail = _text(self.title, lang), _text(self.detail, lang)
        plain = [f"{head} {subject}", title]
        link = (
            f'<a href="{escape(panel)}">{escape(subject)}</a>' if panel else escape(subject)
        )
        html = [f"{head} {link}", f"<b>{escape(title)}</b>"]
        if detail:
            plain.append(detail)
            html.append(escape(detail))
        if panel:
            plain.append(panel)  # вебхуку ссылка отдельной строкой
        return "\n".join(plain), "\n".join(html)


async def send_card(cfg: dict, settings: Settings, card: Card) -> list[str]:
    text, html_text = card.render(getattr(settings, "panel_url", ""), cfg.get("lang") or "ru")
    return await send_alert(cfg, text, html_text=html_text)


async def deliver(cfg: dict, settings: Settings, card: Card) -> bool:
    """True - сообщение принял хотя бы один канал."""
    channels = bool(cfg.get("telegram_token") and cfg.get("telegram_chat")) + bool(cfg.get("webhook"))
    return bool(channels) and len(await send_card(cfg, settings, card) or []) < channels


def alerts_enabled(cfg: dict) -> bool:
    return bool(
        (cfg.get("telegram_token") and cfg.get("telegram_chat"))
        or cfg.get("webhook")
    )


async def server_alerts_enabled(session: AsyncSession, server_id: int) -> bool:
    """Включены ли алерты конкретной ноды. Отсутствующий сервер = выключено."""
    value = await session.scalar(
        select(Server.alerts_enabled).where(Server.id == server_id)
    )
    return bool(value)


# потолок на весь запрос: таймаут httpx действует на каждую фазу, и канал,
# отдающий ответ по байту, держал бы сборщик сколько угодно
SEND_TIMEOUT = 20


async def send_alert(cfg: dict, text: str, *, html_text: str | None = None) -> list[str]:
    """Шлёт текст во все настроенные каналы. Возвращает список ошибок (пустой = ок).

    html_text — необязательный HTML-вариант для Telegram (кликабельная ссылка на
    панель). Вебхуку всегда уходит чистый text: тегов он не рендерит. Динамику
    (имена серверов) в html_text обязательно экранировать — иначе имя с «<» или
    «&» сломает разбор у Telegram.
    """
    errors: list[str] = []
    token, chat = cfg.get("telegram_token"), cfg.get("telegram_chat")
    if token and chat:
        # базовый адрес Bot API настраиваемый: для регионов, где api.telegram.org
        # заблокирован, можно указать зеркало/прокси (напр. https://api-tg.example.com)
        base = (cfg.get("telegram_api") or "https://api.telegram.org").rstrip("/")
        url = f"{base}/bot{token}/sendMessage"
        try:
            async with asyncio.timeout(SEND_TIMEOUT), httpx.AsyncClient(timeout=10) as http:
                payload = {
                    "chat_id": chat,
                    "text": html_text or text,
                    "disable_web_page_preview": True,
                }
                if html_text:
                    payload["parse_mode"] = "HTML"
                if (topic := str(cfg.get("telegram_topic") or "").strip()).isdigit():
                    # a topic of a group with topics; without it the message lands in General
                    payload["message_thread_id"] = int(topic)
                r = await http.post(url, json=payload)
                r.raise_for_status()
        except Exception as exc:  # noqa: BLE001 — алерт не должен ронять цикл
            # текст ошибки httpx содержит URL запроса, а в нем токен бота -
            # в журнал и лог он попадать не должен
            msg = str(exc).replace(token, "***") if token else str(exc)
            errors.append(f"Telegram: {msg}")
            log.warning("Telegram-алерт не отправлен: %s", msg)

    if cfg.get("webhook"):
        try:
            async with asyncio.timeout(SEND_TIMEOUT), httpx.AsyncClient(timeout=10) as http:
                r = await http.post(cfg["webhook"], json={"text": text})
                r.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            # Webhook paths and query strings may contain credentials.
            msg = type(exc).__name__
            if isinstance(exc, httpx.HTTPStatusError):
                msg = f"HTTP {exc.response.status_code}"
            errors.append(f"Webhook: {msg}")
            log.warning("Вебхук-алерт не отправлен: %s", msg)
    return errors


async def maybe_alert(
    session_factory, settings: Settings, card: Card, *, server_id: int | None = None
) -> bool:
    """Разовый алерт (бэкап упал, отзыв отложен, клиент скоро истекает и т.п.):
    открывает свою сессию, шлёт если каналы настроены. Best-effort. True -
    сообщение приняли хотя бы в одном канале."""
    try:
        async with session_factory() as session:
            if (
                server_id is not None
                and not await server_alerts_enabled(session, server_id)
            ):
                return False
            cfg = await settings_store.get_alert_config(session, settings)
        return await deliver(cfg, settings, card)
    except Exception:  # noqa: BLE001 — алерт не должен ронять вызывающий цикл
        log.warning("разовый алерт не отправлен", exc_info=True)
    return False


async def security_alert(
    session: AsyncSession, settings: Settings, card: Card, *, server_id: int | None = None
) -> bool:
    """Шлёт security-событие (брутфорс, смена host-ключа, смена пароля и т.п.)
    во все настроенные каналы. Best-effort — не роняет вызывающую операцию.
    False - каналы есть, но ни один не принял: сообщение стоит повторить."""
    try:
        if (
            server_id is not None
            and not await server_alerts_enabled(session, server_id)
        ):
            return True
        cfg = await settings_store.get_alert_config(session, settings)
        return not alerts_enabled(cfg) or await deliver(cfg, settings, card)
    except Exception:  # noqa: BLE001
        log.warning("security-алерт не отправлен", exc_info=True)
        return False


def _availability_channels(cfg: dict) -> dict[str, dict]:
    """Bind delivery receipts to their destination without storing credentials."""
    channels = {}
    for kind, identity, enabled, channel_cfg in (
        # A topic joins the identity only when set: receipts of panels without
        # topics keep matching after the upgrade.
        ("telegram", [cfg.get("telegram_token"), cfg.get("telegram_chat"),
                      (cfg.get("telegram_api") or "https://api.telegram.org").rstrip("/")]
         + ([cfg["telegram_topic"]] if cfg.get("telegram_topic") else []),
         cfg.get("telegram_token") and cfg.get("telegram_chat"), {**cfg, "webhook": ""}),
        ("webhook", [cfg.get("webhook")], cfg.get("webhook"),
         {**cfg, "telegram_token": "", "telegram_chat": ""}),
    ):
        if enabled:
            digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
            channels[f"{kind}:{digest}"] = channel_cfg
    return channels


async def reconcile(
    session: AsyncSession,
    settings: Settings,
    online_map: dict[int, bool],
    names: dict[int, str],
    *,
    now: datetime | None = None,
) -> list[tuple[int, bool]]:
    """Сверяет текущий статус с сохранённым, шлёт алерты на переходах.

    Возвращает список переходов (server_id, online_now).
    Первое наблюдение сервера статус фиксирует, но алерт не шлёт.
    Падением считаем только НЕПРЕРЫВНУЮ недоступность дольше
    settings.server_down_minutes — иначе алерты спамят на сетевых блипах.
    now — для тестов (подменить «сейчас» и проверить срабатывание по времени).
    """
    now = now or datetime.now(timezone.utc)
    grace = timedelta(minutes=max(0, settings.server_down_minutes))
    known = {s.server_id: s for s in await session.scalars(select(ServerStatus))}
    alert_flags = dict((await session.execute(
        select(Server.id, Server.alerts_enabled)
    )).all())
    cfg = await settings_store.get_alert_config(session, settings)
    channels = _availability_channels(cfg)
    transitions: list[tuple[int, bool]] = []
    pending: list[ServerStatus] = []
    for sid, online in online_map.items():
        if sid not in alert_flags:
            continue
        prev = known.get(sid)
        if not alert_flags[sid]:
            # Пока алерты выключены, статус держим в нейтральной точке. После
            # включения офлайн-нода должна выдержать полный grace-период.
            if prev is None:
                session.add(ServerStatus(server_id=sid, online=True, changed_at=now))
            else:
                prev.online = True
                prev.down_since = None
                prev.availability_alerts = None
            continue
        if prev is None:
            # Впервые увиден офлайн (только добавили): считаем онлайн с
            # запущенным таймером недоступности. Иначе поднявшийся сервер слал
            # "снова онлайн" без алерта о падении, а долгое молчание - алерт
            # о падении после того же порога, что и у остальных.
            session.add(ServerStatus(
                server_id=sid, online=True, changed_at=now,
                down_since=None if online else now,
            ))
            continue
        if online:
            # онлайн подтверждает состояние сразу (быстрое восстановление) и
            # обнуляет таймер недоступности — серия прервалась
            prev.down_since = None
            if not prev.online:
                prev.online = True
                prev.changed_at = now
                transitions.append((sid, True))
                # Legacy receipts have no destination identity: do not send a
                # recovery to a recipient whose outage delivery is unknown.
                delivered = prev.availability_alerts
                prev.availability_alerts = {
                    channel: False for channel in channels if delivered and delivered.get(channel)
                }
        elif prev.online:
            # Нода молчит, но статус ещё «онлайн». Засекаем начало серии и
            # объявляем падение, только если молчит НЕПРЕРЫВНО дольше grace:
            # короткий сетевой блип не должен будить дежурного.
            if prev.down_since is None:
                prev.down_since = now
            if now - _aware(prev.down_since) >= grace:
                prev.online = False
                prev.changed_at = now
                prev.down_since = None
                transitions.append((sid, False))
                prev.availability_alerts = dict.fromkeys(channels, False)
        if prev.availability_alerts:
            prev.availability_alerts = {
                channel: delivered for channel, delivered in prev.availability_alerts.items()
                if channel in channels
            }
            if online == prev.online and False in prev.availability_alerts.values():
                pending.append(prev)
    # чистим статусы удалённых серверов
    for sid in list(known):
        if sid not in alert_flags:
            await session.delete(known[sid])
    await session.commit()

    mins = max(0, settings.server_down_minutes)
    # When the panel itself loses the network, every node is down and no channel
    # answers. Two refusals in a row and the channel waits for the next cycle,
    # otherwise dozens of timeouts hold the collector for minutes.
    refused: dict[str, int] = {}
    for row in pending:
        name = names.get(row.server_id, str(row.server_id))
        # длительность в тексте — сразу видно, что это не блип, а реальная авария
        card = (
            Card("ok", "🖥", t("Сервер снова онлайн"), subject=name)
            if row.online
            else Card("crit", "🖥", t("Сервер недоступен больше {mins} мин", mins=mins), subject=name)
        )
        delivery = dict(row.availability_alerts)
        current_status = (
            ServerStatus.server_id == row.server_id,
            ServerStatus.changed_at == row.changed_at,
            ServerStatus.online == row.online,
        )
        for channel, delivered in tuple(delivery.items()):
            if delivered:
                continue
            # Read opt-in, status and destinations together so a change during
            # config loading cannot leave the earlier opt-in check stale.
            current = (await session.execute(
                select(
                    Server.alerts_enabled,
                    select(AppSetting.value)
                    .where(AppSetting.key == settings_store.ALERTS_KEY)
                    .scalar_subquery(),
                )
                .join(ServerStatus, ServerStatus.server_id == Server.id)
                .where(*current_status)
            )).first()
            # Release the read transaction before waiting for the network.
            await session.commit()
            if current is None or not current[0]:
                break
            current_channels = _availability_channels(
                settings_store.alert_config_from_raw(current[1], settings)
            )
            if channel not in current_channels or refused.get(channel, 0) >= 2:
                continue
            if await send_card(current_channels[channel], settings, card):
                refused[channel] = refused.get(channel, 0) + 1
                continue
            refused[channel] = 0
            if row.online:
                del delivery[channel]
            else:
                delivery[channel] = True
            # Sending is outside the transaction. An operator may have reset
            # alerts or deleted the server while the channel was responding.
            result = await session.execute(
                update(ServerStatus)
                .where(*current_status)
                .values(availability_alerts=dict(delivery))
            )
            await session.commit()
            if not result.rowcount:
                break
    return transitions
