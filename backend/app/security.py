from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from starlette.concurrency import run_in_threadpool


# bcrypt учитывает только первые 72 байта. Новый пароль длиннее панель не
# принимает (смена пароля), а вход и старые хэши работают по обрезке ниже.
MAX_PASSWORD_BYTES = 72


def _pw(password: str) -> bytes:
    # bcrypt учитывает только первые 72 байта. До 5.0 он молча обрезал длиннее,
    # с 5.0 бросает ValueError, и длинный пароль из .env ронял старт панели.
    # Обрезаем сами - так же, как раньше, поэтому старые хэши остаются валидными.
    return password.encode()[:MAX_PASSWORD_BYTES]


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_pw(password), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_pw(password), password_hash.encode())
    except ValueError:
        return False


async def averify_password(password: str, password_hash: str) -> bool:
    """verify_password вне event loop: bcrypt считает ~0.2 с, и поток входов
    иначе тормозил бы всю панель вместе с фоновыми задачами."""
    return await run_in_threadpool(verify_password, password, password_hash)


def create_access_token(
    username: str, secret: str, ttl_minutes: int, token_version: int = 0, *,
    session_id: str | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "ver": token_version,
        "iat": now,
        "exp": now + timedelta(minutes=ttl_minutes),
    }
    if session_id is not None:
        payload["sid"] = session_id
    return jwt.encode(payload, secret, algorithm="HS256")


# Часы хоста могут шагнуть назад (синхронизация NTP, виртуалка): свежий токен
# тогда выглядит выпущенным "в будущем", и PyJWT его отвергает, выкидывая из
# панели сразу после входа. Несколько секунд допуска это закрывают, а срок
# действия токена (часы) почти не меняют.
CLOCK_LEEWAY_SECONDS = 30


def decode_access_token(token: str, secret: str) -> dict | None:
    """Возвращает payload (sub/ver/…) при валидной подписи и сроке, иначе None."""
    try:
        # токен без срока, субъекта или версии панель не выпускает
        payload = jwt.decode(token, secret, algorithms=["HS256"], leeway=CLOCK_LEEWAY_SECONDS,
                             options={"require": ["exp", "sub", "ver"]})
    except jwt.PyJWTError:
        return None
    if not isinstance(payload.get("sub"), str):
        return None
    return payload
