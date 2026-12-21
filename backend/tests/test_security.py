"""Тесты фиксов безопасности (аудит 09.07.2026)."""

import io
import json
import tarfile
import time

import httpx
import pytest

from app import totp


def _make_tar(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


async def test_restore_blocks_absolute_path_write(
    client: httpx.AsyncClient, auth_headers, tmp_path
):
    """Абсолютный путь внутри архива не должен вырваться за data_dir (RCE-фикс)."""
    data_dir = tmp_path / "data"
    escaped = tmp_path / "ESCAPED.txt"  # сосед data_dir — выход наружу
    archive = _make_tar(
        {
            "db.json": b"{}",
            # rel="/…/ESCAPED.txt" — абсолютный, os.path.join отбрасывает base
            "data/" + escaped.as_posix(): b"PWNED",
            "data/marker.txt": b"ok",  # легитимный файл — должен восстановиться
        }
    )
    r = await client.post(
        "/api/backup/restore", content=archive,
        headers={**auth_headers, "X-Confirm-Password": "testpass"}
    )
    assert r.status_code == 200
    assert not escaped.exists()  # выход за data_dir заблокирован
    assert (data_dir / "marker.txt").read_bytes() == b"ok"  # обычный файл цел


async def test_restore_rejects_oversized_body(
    client: httpx.AsyncClient, auth_headers
):
    big = b"x" * (101 * 1024 * 1024)
    r = await client.post(
        "/api/backup/restore", content=big,
        headers={**auth_headers, "X-Confirm-Password": "testpass"},
    )
    assert r.status_code == 413


@pytest.mark.parametrize("bomb", ["one-huge-member", "many-members"])
async def test_restore_rejects_archive_that_unpacks_too_large(
    client: httpx.AsyncClient, auth_headers, tmp_path, monkeypatch, bomb
):
    """Сжатый архив в пределах лимита, но распаковывается огромным: отказ до
    чтения содержимого и без изменений в базе и data/."""
    from app.api import backup

    data_dir = tmp_path / "data"
    if bomb == "one-huge-member":
        # Один заголовок обещает 4 ГиБ, а данных за ним нет: проверка обязана
        # остановиться на заголовке, не пытаясь распаковать содержимое.
        import gzip

        info = tarfile.TarInfo("data/huge.bin")
        info.size = 4 * 1024 ** 3
        archive = gzip.compress(info.tobuf(format=tarfile.GNU_FORMAT))
    else:
        monkeypatch.setattr(backup, "_MAX_RESTORE_MEMBERS", 50)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for i in range(60):
                info = tarfile.TarInfo(f"data/many/{i}.txt")
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
        archive = buf.getvalue()
    before = (await client.get("/api/servers", headers=auth_headers)).json()
    r = await client.post(
        "/api/backup/restore", content=archive,
        headers={**auth_headers, "X-Confirm-Password": "testpass"},
    )
    assert r.status_code == 413, r.text
    assert (await client.get("/api/servers", headers=auth_headers)).json() == before
    assert not (data_dir / "huge.bin").exists() and not (data_dir / "many").exists()


async def test_password_change_invalidates_old_tokens(
    client: httpx.AsyncClient
):
    r = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "testpass"}
    )
    old = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert (await client.get("/api/auth/me", headers=old)).status_code == 200

    r = await client.post(
        "/api/auth/password",
        json={"current_password": "testpass", "new_password": "newstrongpass1"},
        headers=old,
    )
    assert r.status_code == 200
    new = {"Authorization": f"Bearer {r.json()['access_token']}"}

    # старый токен больше не действителен, новый — работает
    assert (await client.get("/api/auth/me", headers=old)).status_code == 401
    assert (await client.get("/api/auth/me", headers=new)).status_code == 200
    # логин по новому паролю проходит
    r2 = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "newstrongpass1"}
    )
    assert r2.status_code == 200


async def test_password_change_wrong_current(client: httpx.AsyncClient, auth_headers):
    r = await client.post(
        "/api/auth/password",
        json={"current_password": "WRONG", "new_password": "whatever12"},
        headers=auth_headers,
    )
    assert r.status_code == 400


async def test_totp_code_not_replayable(client: httpx.AsyncClient, auth_headers):
    setup = (await client.post("/api/auth/2fa/setup", headers=auth_headers, json={"password": "testpass"})).json()
    secret = setup["secret"]
    code = totp._hotp(secret, int(time.time() // 30))
    assert (
        await client.post(
            "/api/auth/2fa/enable", json={"otp": code, "password": "testpass"}, headers=auth_headers
        )
    ).status_code == 200

    # код, которым включали 2FA, на входе повторно не проходит
    r0 = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass", "otp": code},
    )
    assert r0.status_code == 401 and r0.json()["detail"] == "2fa_invalid"

    # первый вход с новым кодом — успех
    code = totp._hotp(secret, int(time.time() // 30) + 1)
    r1 = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass", "otp": code},
    )
    assert r1.status_code == 200
    # тот же код повторно — отклонён (replay)
    r2 = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass", "otp": code},
    )
    assert r2.status_code == 401
    assert r2.json()["detail"] == "2fa_invalid"


async def test_login_rate_limited_after_failures(client: httpx.AsyncClient):
    from app import ratelimit

    for _ in range(ratelimit.MAX_FAILURES):
        r = await client.post(
            "/api/auth/login", json={"username": "admin", "password": "bad"}
        )
        assert r.status_code == 401
    # следующая попытка блокируется независимо от правильности пароля
    r = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "testpass"}
    )
    assert r.status_code == 429


async def test_ssh_user_rejects_shell_metacharacters(
    client: httpx.AsyncClient, auth_headers
):
    r = await client.post(
        "/api/servers",
        json={"name": "x", "host": "203.0.113.9", "ssh_user": "ev;il`x`"},
        headers=auth_headers,
    )
    assert r.status_code == 422


def test_known_hosts_tofu(tmp_path):
    """TOFU-хелперы: запись host-ключа и последующее распознавание по host:port."""
    import asyncssh

    from app import sshops

    key_path = tmp_path / "ssh" / "id_ed25519"
    key_path.parent.mkdir(parents=True)
    kh = sshops._kh_path(key_path)
    host, port = "203.0.113.10", 2221

    assert not sshops._host_known(kh, host, port)  # изначально неизвестен

    hostkey = asyncssh.generate_private_key("ssh-ed25519")

    class FakeConn:
        def get_server_host_key(self):
            return hostkey

    sshops._record_host_key(kh, host, port, FakeConn())
    assert sshops._host_known(kh, host, port)  # записан и распознан
    assert not sshops._host_known(kh, host, 22)  # другой порт — не тот хост
    assert "[203.0.113.10]:2221" in kh.read_text()  # формат [host]:port

    # повторная запись не дублирует
    sshops._record_host_key(kh, host, port, FakeConn())
    assert kh.read_text().count("[203.0.113.10]:2221") == 1


async def test_login_events_audited(client: httpx.AsyncClient, auth_headers):
    # auth_headers уже сделал успешный вход (login_ok); добавим неудачный
    await client.post(
        "/api/auth/login", json={"username": "admin", "password": "bad"}
    )
    r = await client.get("/api/audit?limit=50", headers=auth_headers)
    actions = {e["action"] for e in r.json()}
    assert "login_ok" in actions
    assert "login_fail" in actions


async def test_break_glass_reset(tmp_path):
    from sqlalchemy import select

    from app.bootstrap import ensure_admin
    from app.config import Settings
    from app.db import Base, create_engine_and_factory
    from app.models import AuditLog, User
    from app.security import verify_password

    db = (tmp_path / "bg.db").as_posix()
    engine, factory = create_engine_and_factory(f"sqlite+aiosqlite:///{db}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    strong = {"jwt_secret": "a" * 40}
    await ensure_admin(
        factory, Settings(admin_user="admin", admin_password="oldpass123", **strong)
    )
    async with factory() as s:
        u = await s.scalar(select(User).where(User.username == "admin"))
        u.totp_enabled = True
        u.totp_secret = "SECRET"
        u.token_version = 3
        await s.commit()

    # без флага — пароль не трогается
    await ensure_admin(
        factory, Settings(admin_user="admin", admin_password="other999", **strong)
    )
    async with factory() as s:
        u = await s.scalar(select(User).where(User.username == "admin"))
        assert verify_password("oldpass123", u.password_hash)  # не сброшен

    # с флагом — сброс пароля + отключение 2FA + инвалидация токенов
    await ensure_admin(
        factory,
        Settings(
            admin_user="admin", admin_password="newpass456",
            admin_password_reset=True, **strong,
        ),
    )
    async with factory() as s:
        u = await s.scalar(select(User).where(User.username == "admin"))
        assert verify_password("newpass456", u.password_hash)
        assert u.totp_enabled is False
        assert u.token_version == 4  # инкремент
        assert await s.scalar(
            select(AuditLog).where(AuditLog.action == "admin_password_reset")
        )

    # сменили ACONTROL_ADMIN_USER: тот же админ под новым логином, второго нет
    await ensure_admin(
        factory, Settings(admin_user="root2", admin_password="zzz", **strong)
    )
    async with factory() as s:
        users = list((await s.scalars(select(User))).all())
        assert [u.username for u in users] == ["root2"]
        assert verify_password("newpass456", users[0].password_hash)
    await engine.dispose()


def test_enforce_secrets_rejects_weak():
    from app.config import Settings
    from app.main import _enforce_secrets

    with pytest.raises(RuntimeError):
        _enforce_secrets(Settings(jwt_secret="changeme", admin_password="strongpass"))
    with pytest.raises(RuntimeError):
        _enforce_secrets(Settings(jwt_secret="x" * 40, admin_password="admin"))
    # debug — разрешаем слабые (локальная разработка)
    _enforce_secrets(Settings(debug=True, jwt_secret="changeme", admin_password="admin"))
    # сильные — ок
    _enforce_secrets(
        Settings(jwt_secret="a" * 40, admin_password="strong-enough-pass")
    )


def test_token_survives_a_small_backward_clock_step_but_not_expiry():
    """Часы хоста шагнули назад: свежий токен с iat "в будущем" остается рабочим,
    а истекший давно и подделанный - нет."""
    from datetime import datetime, timedelta, timezone

    import secrets

    import jwt

    from app.security import CLOCK_LEEWAY_SECONDS, create_access_token, decode_access_token

    key, other = secrets.token_hex(32), secrets.token_hex(32)
    now = datetime.now(timezone.utc)

    def token(iat, exp, signing=key):
        return jwt.encode({"sub": "admin", "ver": 0, "iat": iat, "exp": exp}, signing, algorithm="HS256")

    assert decode_access_token(create_access_token("admin", key, 60), key)["sub"] == "admin"
    stepped = token(now + timedelta(seconds=2), now + timedelta(hours=1))
    assert decode_access_token(stepped, key)["sub"] == "admin"
    assert decode_access_token(token(now + timedelta(seconds=CLOCK_LEEWAY_SECONDS + 30), now + timedelta(hours=1)), key) is None
    assert decode_access_token(token(now - timedelta(hours=2), now - timedelta(seconds=CLOCK_LEEWAY_SECONDS + 30)), key) is None
    assert decode_access_token(token(now, now + timedelta(hours=1), signing=other), key) is None


def test_token_without_expiry_subject_or_version_is_refused():
    """Панель выпускает токены только с exp, sub и ver: без них подпись не спасает."""
    from datetime import datetime, timedelta, timezone

    import secrets

    import jwt

    from app.security import decode_access_token

    key = secrets.token_hex(32)
    now = datetime.now(timezone.utc)
    full = {"sub": "admin", "ver": 0, "iat": now, "exp": now + timedelta(hours=1)}
    assert decode_access_token(jwt.encode(full, key, algorithm="HS256"), key)["sub"] == "admin"
    for claim in ("exp", "sub", "ver"):
        payload = {k: v for k, v in full.items() if k != claim}
        assert decode_access_token(jwt.encode(payload, key, algorithm="HS256"), key) is None, claim


async def test_new_password_longer_than_72_bytes_is_refused(client: httpx.AsyncClient, auth_headers):
    # 37 букв кириллицы - 74 байта: bcrypt молча проверял бы только первые 72
    r = await client.post(
        "/api/auth/password",
        json={"current_password": "testpass", "new_password": "д" * 37},
        headers=auth_headers,
    )
    assert r.status_code == 422 and "72 байт" in r.json()["detail"]
    # пароль не сменился, сессия жива
    assert (await client.get("/api/auth/me", headers=auth_headers)).status_code == 200
    r = await client.post(
        "/api/auth/password",
        json={"current_password": "testpass", "new_password": "д" * 36},
        headers=auth_headers,
    )
    assert r.status_code == 200
    login = await client.post("/api/auth/login", json={"username": "admin", "password": "д" * 36})
    assert login.status_code == 200


async def test_existing_long_password_still_logs_in(client: httpx.AsyncClient):
    """Пароль длиннее 72 байт, заданный раньше (.env, старые версии), продолжает работать."""
    from sqlalchemy import select

    from app.models import User
    from app.security import hash_password

    long_password = "long-password-" * 6
    assert len(long_password.encode()) > 72
    async with client.session_factory() as s:
        user = await s.scalar(select(User))
        user.password_hash = hash_password(long_password)
        await s.commit()
    r = await client.post("/api/auth/login", json={"username": "admin", "password": long_password})
    assert r.status_code == 200
