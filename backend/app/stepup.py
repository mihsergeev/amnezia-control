"""Степ-ап аутентификация: повторная проверка пароля перед опасным действием
(экспорт полного доступа с root-ключом, бэкап и восстановление, 2FA, смена
пароля, API-ключи, алерты, выгрузка сервера) с антибрутфорсом по IP - отдельным
ключом от лимитера входа, чтобы не блокировать сам вход.

При включенной 2FA нужен еще и код: пароль без кода по украденной сессии
опасное действие не открывает. Код приходит параметром otp или заголовком
X-Confirm-OTP (так его передают ручки, у которых тело занято или задано без
поля кода)."""

from urllib.parse import unquote

from fastapi import HTTPException, Request, status
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_object_session

from app import alerts, audit, ratelimit, totp
from app.clientip import client_ip
from app.config import get_settings
from app.models import User
from app.security import averify_password

# машиночитаемый признак для фронта: показать поле кода 2FA
OTP_HEADER = {"X-Need-OTP": "1"}
NEED_OTP = "Нужен код 2FA"


def header_password(request: Request) -> str:
    """Пароль из X-Confirm-Password. В заголовке допустим только Latin-1, поэтому
    пароль с кириллицей браузер отправить не мог: фронт шлет его в
    percent-encoding с признаком X-Confirm-Encoding, остальные - как раньше."""
    value = request.headers.get("x-confirm-password", "")
    if request.headers.get("x-confirm-encoding", "") == "percent":
        return unquote(value)
    return value


def _key(request: Request) -> str:
    return f"stepup:{ratelimit.ip_key(client_ip(request))}"


def _user_key(user: User) -> str:
    # отдельный счетчик на пользователя: с разных адресов (меш, мобильный
    # интернет) пароль иначе перебирался бы по MAX_FAILURES с каждого
    return f"stepup-user:{getattr(user, 'username', '')}"


def credential_conditions(user: User):
    """Match the account and the credentials that the caller just checked."""
    return (
        User.id == user.id,
        User.username == user.username,
        User.token_version == user.token_version,
        User.password_hash == user.password_hash,
        User.totp_enabled.is_(user.totp_enabled),
        User.totp_secret == user.totp_secret,
    )


async def consume_otp(session, user: User, otp: str) -> bool:
    """Проверяет код и атомарно помечает его использованным (защита от повтора).

    Счетчик двигается одним UPDATE с условием: два параллельных запроса с одним
    кодом раньше оба проходили между проверкой и записью. Транзакцию
    завершает вызывающий код."""
    counter = totp.matched_counter(user.totp_secret, otp)
    if counter is None:
        return False
    res = await session.execute(
        update(User)
        .where(*credential_conditions(user), User.totp_last_counter < counter)
        .values(totp_last_counter=counter)
        .execution_options(synchronize_session=False)
    )
    return res.rowcount == 1


def _fail(keys: tuple[str, str]) -> bool:
    """Считает неудачу. True - именно эта попытка включила блокировку."""
    return any([ratelimit.record_failure(k) for k in keys])


def denied_reason(exc: HTTPException) -> str | None:
    """Что писать в журнал об отказе. None - пароль верный, окно просто еще не
    спросило код 2FA: это не попытка подбора."""
    if exc.status_code != status.HTTP_403_FORBIDDEN or exc.detail == NEED_OTP:
        return None
    return str(exc.detail).lower()


async def _report_lockout(user: User, request: Request) -> None:
    """Подбор пароля по украденной сессии владелец должен увидеть так же, как
    подбор на входе."""
    session = async_object_session(user) if isinstance(user, User) else None
    if session is None:
        return
    name, ip = user.username, client_ip(request)
    await audit.record(session, name, "stepup_lockout", ip,
                       f"{ratelimit.MAX_FAILURES} неудачных подтверждений")
    await alerts.security_alert(session, get_settings(), alerts.Card(
        "crit", "🔑", alerts.t("Подбор пароля в подтверждении у «{user}»", user=name),
        alerts.t("{n} неверных паролей или кодов из открытой сессии с {ip}. Если это не вы, "
                 "смените пароль", n=ratelimit.MAX_FAILURES, ip=ip),
    ))


async def verify(
    user: User, password: str, request: Request, otp: str | None = None
) -> None:
    """Проверяет пароль (и код 2FA, если она включена). 429 при блокировке
    (слишком много попыток), 403 при неверном пароле или коде. При успехе -
    тихо возвращает и сбрасывает счётчики."""
    keys = (_key(request), _user_key(user))
    # проверка блокировки и запись неудачи в одной очереди: иначе пачка
    # параллельных запросов проходила проверку раньше первой записанной неудачи
    lockouts: list[bool] = []
    try:
        async with ratelimit.serialized(*keys):
            await _verify(user, password, request, otp, keys, lockouts)
    except HTTPException:
        if any(lockouts):  # вне очереди попыток: отправка алерта не должна ее держать
            await _report_lockout(user, request)
        raise


async def _verify(user: User, password: str, request: Request, otp: str | None,
                  keys: tuple[str, str], lockouts: list[bool]) -> None:
    if any(ratelimit.is_locked(k) for k in keys):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Слишком много неверных попыток — подождите немного.",
        )
    if not await averify_password(password or "", user.password_hash):
        lockouts.append(_fail(keys))
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Неверный пароль")
    if getattr(user, "totp_enabled", False):
        if otp is None:
            headers = getattr(request, "headers", None)
            otp = headers.get("x-confirm-otp", "") if headers is not None else ""
        otp = (otp or "").strip()[:16]
        if not otp:
            # без записи неудачи: пароль верный, просто окно еще не спросило код
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, NEED_OTP, headers=OTP_HEADER
            )
        session = async_object_session(user)
        if session is None or not await consume_otp(session, user, otp):
            lockouts.append(_fail(keys))
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Неверный код 2FA", headers=OTP_HEADER
            )
        await session.commit()  # фиксируем счётчик ДО audit (у audit свой rollback)
    for k in keys:
        ratelimit.clear(k)
