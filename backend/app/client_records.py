"""Изменение клиента на ноде и записи о нем в БД панели сохраняются вместе.

Раньше записи (конфиг, срок, пауза) шли отдельными коммитами уже после SSH:
сбой между ними оставлял на ноде рабочего клиента без срока, и авто-отзыв его
не находил, либо снимал клиента с ноды без записи о паузе."""

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import HTTPException

from app import limits

log = logging.getLogger("acontrol.clients")

DB_ERROR = "Ошибка базы данных при обработке клиента"
UNDO_TIMEOUT = 60


@asynccontextmanager
async def committed(session, undo):
    """Записи в БД одной транзакцией. Не сохранились - undo() отменяет изменение
    на ноде (вызывать внутри SSH-сессии и блокировки ноды)."""
    try:
        yield
        await session.commit()
    except BaseException:
        await session.rollback()
        try:
            async with asyncio.timeout(UNDO_TIMEOUT):
                await undo()
        except Exception as exc:  # noqa: BLE001
            # только тип: в тексте может быть вывод ноды с ключами
            log.error("изменение клиента на ноде не отменено: %s", type(exc).__name__)
            raise HTTPException(
                500, "Записи о клиенте не сохранились, и вернуть ноду в прежнее "
                     "состояние не вышло. Проверьте список клиентов.",
            ) from None
        raise


async def expire_old(session, server_id: int, protocol: str, client_id: str, name: str) -> None:
    """Перевыпуск: старый клиент получает истекший срок в той же транзакции, что и
    новый. Если отозвать его сразу не выйдет, это сделает авто-отзыв."""
    await limits.set_limit(session, server_id, protocol, client_id, name,
                           datetime.now(timezone.utc), commit=False)


async def retire_old(session, server_id: int, protocol: str, client_id: str, revoke) -> None:
    """Вторая половина перевыпуска: отзывает старого клиента и убирает его записи."""
    from app import expiry
    try:
        result = await revoke()
    except Exception as exc:  # noqa: BLE001
        log.warning("старый клиент %s не отозван: %s", protocol, type(exc).__name__)
        raise HTTPException(
            502, "Новый конфиг выдан и есть в списке клиентов, но старый пока не "
                 "отозван. Панель повторит отзыв сама.",
        ) from None
    await expiry.cleanup_client_db(session, server_id, protocol, client_id)
    await session.commit()
    return result
