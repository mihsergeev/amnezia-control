"""AmneziaWG 3.0: генерация параметров, серверный конфиг, скрипт развёртывания.

Все инварианты сверены с исходниками апстрима (amneziawg-go v3.0.2,
amneziawg-tools v3.0.20260730) и проверены на живой ноде.
"""

import base64
import re
from types import SimpleNamespace

import pytest

from app import awg, deploy


def test_awg3_junk_sizes_allow_header_protection() -> None:
    """КЛЮЧЕВОЙ инвариант 3.0: при заданном HeaderProtectionKey движок требует,
    чтобы КАЖДЫЙ из S1–S4 был >= 12 (HeaderCipherNonceSize) — иначе setconf
    падает с «Invalid argument». Ловили это на живой ноде: S4=6 роняло деплой.
    (Текст ошибки движка врёт: порог 12, а не 8, и индексы в нём с нуля.)"""
    for _ in range(200):
        p = deploy.generate_awg3_params()
        for key in ("S1", "S2", "S3", "S4"):
            assert int(p[key]) >= 12, f"{key}={p[key]} < 12 — защита заголовков не включится"


def test_awg3_junk_sizes_are_equal_for_random_trailers() -> None:
    """С RandomTrailers S1-S4 обязаны совпадать: иначе приемник читает поле
    типа пакета данных не по тому смещению и часть данных принимает за
    рукопожатия (amneziawg-go PR #183). На живой ноде с разными S терялось
    10-30% пакетов, с равными 0%."""
    for _ in range(200):
        p = deploy.generate_awg3_params()
        assert p["RandomTrailers"] == "on"
        assert p["S1"] == p["S2"] == p["S3"] == p["S4"]
        assert 12 <= int(p["S4"]) <= 20


def test_awg3_header_protection_key_is_32_bytes() -> None:
    # ключ защиты заголовков — 32 байта (HeaderCipherKeySize), как PSK
    p = deploy.generate_awg3_params()
    assert len(base64.b64decode(p["HeaderProtectionKey"])) == 32


def test_awg3_ranges_are_valid() -> None:
    """Новые параметры 3.0 — диапазоны «low-high» с low < high; тайминги должны
    сохранять инвариант протокола RejectAfterTime > RekeyAfterTime."""
    for _ in range(100):
        p = deploy.generate_awg3_params()
        bounds = {}
        for key in ("ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
                    "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"):
            m = re.fullmatch(r"(\d+)-(\d+)", str(p[key]))
            assert m, f"{key}={p[key]} не диапазон low-high"
            lo, hi = int(m.group(1)), int(m.group(2))
            assert lo < hi, f"{key}: low не меньше high"
            bounds[key] = (lo, hi)
        # отбраковка ключа протокола: истечение должно наступать позже перевыпуска
        assert bounds["RejectAfterTime"][0] > bounds["RekeyAfterTime"][1]


def test_awg3_server_config_shape() -> None:
    conf = deploy.generate_server_config_v3(47300)["conf"]
    # своя подсеть — чтобы 3.0 и 2.0 не конфликтовали на одной ноде
    assert f"Address = {deploy.SUBNET_V3}" in conf
    assert deploy.SUBNET_V3 != deploy.SUBNET
    # активные ключи третьей версии
    for key in ("HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime",
                "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
                "MaxHandshakeAttempts"):
        assert re.search(rf"^{key} = ", conf, re.M), f"{key} нет среди активных"
    # I1–I5, как и в 2.0, закомментированы (awg-quick их к серверу не применяет)
    assert "# I1 = " in conf and not re.search(r"^I1 = ", conf, re.M)
    # H1–H4 остались диапазонами (в 3.0 это по-прежнему u32-диапазоны)
    assert re.search(r"^H1 = \d+-\d+$", conf, re.M)


def _embedded_dockerfile(script: str) -> str:
    match = re.search(r'echo ([A-Za-z0-9+/=]+) \| base64 -d \| sudo tee "\$BUILD/Dockerfile"', script)
    assert match, "скрипт не записывает Dockerfile"
    return base64.b64decode(match[1]).decode()


def test_awg3_script_builds_from_source_not_stale_image() -> None:
    """Официальный образ amneziavpn/amneziawg-go даже с тегом 3.0.2 содержит
    старые бинари (tools v1.0.20210914, движок без ключей 3.0) — проверено на
    ноде. Поэтому 3.0 обязан собираться из исходников по закреплённым тегам."""
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("deploy", 47300, cfg)
    assert deploy.AWG3_GO_TAG in script and deploy.AWG3_TOOLS_TAG in script
    # Dockerfile уезжает на ноду base64-блобом — проверяем его содержимое
    dockerfile = _embedded_dockerfile(script)
    assert "amnezia-vpn/amneziawg-go" in dockerfile
    assert "amnezia-vpn/amneziawg-tools" in dockerfile
    assert deploy.AWG3_GO_TAG in dockerfile and deploy.AWG3_TOOLS_TAG in dockerfile
    # базовый образ Amnezia (со старыми бинарями) для 3.0 НЕ используется
    assert "amneziavpn/amneziawg-go" not in dockerfile
    assert "amneziavpn/amneziawg-go" not in script


def test_awg3_script_readback_uses_awg_binary() -> None:
    """В собранном из исходников образе бинарь называется `awg`; `wg` там нет.
    Регресс: readback с `wg show` ложно объявлял успешный деплой провалившимся."""
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("deploy", 47300, cfg)
    assert "awg show awg0" in script
    assert "wg show awg0" not in script.replace("awg show awg0", "")
    assert 'grep -qE "listening port"' in script  # сам readback на месте


def test_awg3_image_provides_wg_aliases() -> None:
    """Панель управляет клиентами командами `wg show/set`. В образе из исходников
    бинарь называется `awg`, поэтому нужны алиасы — иначе выдача/отзыв клиентов
    3.0 падают с 502 (ловили на живой ноде)."""
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("deploy", 47300, cfg)
    dockerfile = _embedded_dockerfile(script)
    assert "ln -sf /usr/bin/awg /usr/bin/wg" in dockerfile
    assert "ln -sf /usr/bin/awg-quick /usr/bin/wg-quick" in dockerfile


def test_awg3_script_isolates_from_other_protocols() -> None:
    """3.0 не должен задевать контейнеры 2.0/legacy на той же ноде."""
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("deploy", 47300, cfg)
    assert deploy.CONTAINER_V3 in script
    assert deploy.HOST_DIR_V3 in script
    # снос — только своего контейнера и того, кто занял наш порт
    assert 'name=^${CONT}$' in script
    assert deploy.CONTAINER not in script  # amnezia-awg2 не упоминается


def test_panel_awg3_container_not_treated_as_foreign() -> None:
    """Регресс: контейнер 3.0 собран образом acontrol-awg3 — если не считать его
    своим, он блокировал бы deploy/update AmneziaWG 2.0 на той же ноде (409)."""
    out = (
        f"amnezia-awg2\t{deploy.IMAGE}:latest\n"
        f"amnezia-awg3\t{deploy.IMAGE_V3}:latest\n"
        "amnezia-awg\tamneziavpn/amnezia-wg:latest\n"
    )
    assert deploy._parse_foreign_awg(out) == ["amnezia-awg"]


@pytest.mark.parametrize(
    ("container", "image", "inspects", "expected"),
    [
        ("amnezia-awg3", "acontrol-awg3:stable", None, ["amnezia-awg3"]),
        ("amnezia-awg3", "example-awg3:local", (0, "a", "true", "a"), ["amnezia-awg3"]),
        ("amnezia-awg3", "example-awg3:local", (0, "a", "true", "b"), []),
        ("amnezia-awg3", "example-awg3:local", (0, "a", "false", "a"), []),
        ("amnezia-awg3", "example-awg3:local", (1, "a", "true", "a"), []),
        ("amnezia-awg3-other", "example-awg3:local", None, []),
    ],
)
async def test_awg3_detection_requires_exact_approved_local_image(container, image, inspects, expected):
    class FakeConn:
        async def run(self, cmd, **kwargs):
            if "$D ps" in cmd:
                return SimpleNamespace(stdout=f"{container}\t{image}\n", exit_status=0)
            assert inspects is not None
            assert "image inspect" in cmd and deploy.MANAGED_LOCAL_IMAGE_V3 in cmd
            assert cmd.endswith(f" {deploy.CONTAINER_V3}")
            status, alias, running, actual = inspects
            return SimpleNamespace(
                stdout=f"sha256:{alias * 64}\n{running} sha256:{actual * 64}\n",
                exit_status=status,
            )

    assert await deploy.awg3_containers(FakeConn()) == expected


async def test_awg2_detection_excludes_awg3_container() -> None:
    """Регресс (поймано на ноде с обеими версиями): у контейнера 3.0 тоже
    awg0.conf, поэтому детектор 2.0 принимал его за «новый» контейнер и операции
    2.0 уходили на сервер 3.0. Команды детекта обязаны исключать awg3."""

    seen: list[str] = []

    class FakeResult:
        stdout = ""
        stderr = ""
        exit_status = 0

    class FakeConn:
        async def run(self, cmd, **kw):
            seen.append(cmd)
            return FakeResult()

    conts = await awg.detect_awg_containers(FakeConn())
    assert conts == {"new": None, "legacy": None}
    assert "grep -iv awg3" in seen[0], "детект 2.0 не исключает контейнер 3.0"


def test_client_config_mirrors_v3_params() -> None:
    """Клиент обязан повторять параметры 3.0 за сервером (ключ защиты заголовков
    — общий секрет, диапазоны — общие рамки)."""
    conf = deploy.generate_server_config_v3(47300)["conf"]
    interface, _ = awg.parse_conf(conf)
    params = {k: interface[k] for k in awg.AWG_PARAM_KEYS if k in interface}
    client = awg.build_client_config(
        client_private="k", address="10.8.3.2", server_public="NSzHmLC7cq08Y7FK1EeAzPu51yZeOZiuoLIPYeeH3yk=", preshared="7jE5uKQj63MXTY7KX6oL90Oe5sCYvUCe/uab9fY3kao=",
        endpoint="203.0.113.10:47300", params=params, dns="1.1.1.1",
    )
    for key in awg.AWG3_PARAM_KEYS:
        assert f"{key} = {interface[key]}" in client, f"{key} не перенесён клиенту"


def test_v3_link_carries_v3_fields_and_version() -> None:
    """vpn://-ссылка 3.0 должна нести поля третьей версии и protocol_version=3."""
    import json
    import zlib

    conf = deploy.generate_server_config_v3(47300)["conf"]
    interface, _ = awg.parse_conf(conf)
    params = {k: interface[k] for k in awg.AWG_PARAM_KEYS if k in interface}
    priv, _pub = awg.generate_keypair()
    client = awg.build_client_config(
        client_private=priv, address="10.8.3.2",
        server_public="NSzHmLC7cq08Y7FK1EeAzPu51yZeOZiuoLIPYeeH3yk=",
        preshared="7jE5uKQj63MXTY7KX6oL90Oe5sCYvUCe/uab9fY3kao=",
        endpoint="203.0.113.10:47300", params=params, dns="1.1.1.1, 1.0.0.1",
    )
    link = awg.build_amnezia_link(
        client, "203.0.113.10", "srv", "1.1.1.1", "1.0.0.1",
        protocol_version=deploy.AWG3_PROTOCOL_VERSION,
    )
    raw = link[len("vpn://"):]
    raw += "=" * (-len(raw) % 4)
    top = json.loads(zlib.decompress(base64.urlsafe_b64decode(raw)[4:]))
    obj = top["containers"][0]["awg"]
    assert obj["protocol_version"] == "3.1"
    for key in awg.AWG3_PARAM_KEYS:
        assert obj[key] == interface[key]


def test_v2_link_unchanged_by_v3_support() -> None:
    """Ссылка 2.0 не должна измениться от добавления 3.0: тот же набор ключей
    и protocol_version=2 (иначе поедет совместимость с приложением)."""
    import json
    import zlib

    conf = deploy.generate_server_config(47180)["conf"]
    interface, _ = awg.parse_conf(conf)
    params = {k: interface[k] for k in awg.AWG_PARAM_KEYS if k in interface}
    priv, _pub = awg.generate_keypair()
    client = awg.build_client_config(
        client_private=priv, address="10.8.1.2",
        server_public="NSzHmLC7cq08Y7FK1EeAzPu51yZeOZiuoLIPYeeH3yk=",
        preshared="7jE5uKQj63MXTY7KX6oL90Oe5sCYvUCe/uab9fY3kao=",
        endpoint="203.0.113.10:47180", params=params, dns="1.1.1.1, 1.0.0.1",
    )
    link = awg.build_amnezia_link(client, "203.0.113.10", "srv", "1.1.1.1", "1.0.0.1")
    raw = link[len("vpn://"):]
    raw += "=" * (-len(raw) % 4)
    obj = json.loads(zlib.decompress(base64.urlsafe_b64decode(raw)[4:]))
    entry = obj["containers"][0]["awg"]
    assert entry["protocol_version"] == "2"
    for key in awg.AWG3_PARAM_KEYS:
        assert key not in entry  # полей 3.0 в ссылке 2.0 быть не должно


class _FakeResult:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.stderr = ""
        self.exit_status = 0


class _FakeConn:
    """Подставляет вывод docker ps по подстроке в команде."""

    def __init__(self, by_substring: dict):
        self.by_substring = by_substring
        self.commands: list[str] = []

    async def run(self, cmd, **kw):
        self.commands.append(cmd)
        for sub, out in self.by_substring.items():
            if sub in cmd:
                return _FakeResult(out)
        return _FakeResult()


async def test_port_guard_detects_foreign_container() -> None:
    """Перед развёртыванием 3.0 надо знать, кто держит целевой порт: скрипт
    сносит контейнер на этом порту, и чужой рабочий протокол погиб бы с клиентами."""
    # проверяем ИМЕННО udp-форму: без протокола docker не находит udp-публикации
    conn = _FakeConn({"publish=49908/udp": "amnezia-awg2\n"})
    assert await deploy.container_on_port(conn, 49908) == "amnezia-awg2"
    # свой же контейнер (пересборка 3.0) поводом для отказа не считается
    assert await deploy.container_on_port(
        conn, 49908, exclude="amnezia-awg2"
    ) is None
    # свободный порт
    assert await deploy.container_on_port(_FakeConn({}), 47300) is None


async def test_snapshots_are_namespaced_per_protocol(monkeypatch) -> None:
    """Снимок распаковывается в контейнер СВОЕГО тега, поэтому конфиг 2.0 не
    должен попадать в снимки 3.0 (и наоборот) — иначе откат сломает чужой
    контейнер. При этом бэкап перед установкой 3.0 обязан покрывать и 2.0:
    его делает отдельный вызов с тегом awg (см. api/awg3.deploy_awg3)."""
    taken: list[tuple[str, str]] = []

    async def fake_snapshot(conn, tag, container=None, keep=10):
        taken.append((tag, container))
        return True

    monkeypatch.setattr(deploy, "snapshot_config", fake_snapshot)
    # порядок важен: более специфичный ключ (awg3) проверяется первым в _FakeConn
    conn = _FakeConn({
        "grep -iE 'awg3'": "amnezia-awg3\tacontrol-awg3\n",
        "grep -iE": "amnezia-awg2\tacontrol-awg\namnezia-awg3\tacontrol-awg3\n",
    })
    await deploy.snapshot_all(conn, "awg")
    assert taken == [("awg", "amnezia-awg2")], f"в снимки awg попал лишний: {taken}"

    taken.clear()
    await deploy.snapshot_all(conn, "awg3")
    assert all(t == "awg3" for t, _ in taken)
    assert all("awg3" in (c or "") for _, c in taken), f"чужой контейнер в awg3: {taken}"


def test_port_guard_queries_udp_and_tcp() -> None:
    """AmneziaWG публикует UDP-порт, а `--filter publish=NNN` без протокола его
    НЕ находит (поймано на живой ноде: awg2 на 47180/udp был не виден, и защита
    молча пропускала занятый порт). Запрос обязан спрашивать оба протокола."""
    import asyncio

    conn = _FakeConn({})
    asyncio.run(deploy.container_on_port(conn, 47180))
    cmd = conn.commands[0]
    assert "publish=47180/udp" in cmd and "publish=47180/tcp" in cmd


def test_awg2_update_never_pulls_v3_image() -> None:
    """С 31.07.2026 `:latest` базового образа указывает на 3.0.x. Обновление
    AmneziaWG 2.0 обязано оставаться в своей ветке: иначе кнопка «Обновить»
    пересобрала бы рабочий 2.0 на образе ДРУГОГО протокола (у нас 3.0 — отдельный
    контейнер). Без явного образа безопасный дефолт — известный пин, не latest."""
    cfg = deploy.generate_server_config(47180)
    script = deploy.build_script("update", 47180, cfg)
    assert "amneziavpn/amneziawg-go:latest" not in script
    assert deploy.PINNED_BASE_DIGEST in script
    # с явным образом ветки 2.x — тянется именно он
    ref = f"{deploy.BASE_REPO}@sha256:" + "b" * 64
    script2 = deploy.build_script("update", 47180, cfg, base_ref=ref)
    assert ref in script2
    assert "amneziavpn/amneziawg-go:latest" not in script2


def test_hub_info_separates_2x_line_from_latest(monkeypatch) -> None:
    """hub_info должен отдавать отдельно «последнее в ветке 2.x» — и выбирать по
    ДАТЕ, а не по номеру: тег 2.0.0 старше, чем 0.2.19."""
    import hashlib

    import httpx

    def digest(tag):  # real digests only: anything else never reaches a node script
        return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()

    payload = {"results": [
        {"name": "latest", "digest": digest("v303"), "last_updated": "2026-07-31T00:00:00Z"},
        {"name": "3.0.3", "digest": digest("v303"), "last_updated": "2026-07-31T00:00:00Z"},
        {"name": "3.0.2", "digest": digest("v302"), "last_updated": "2026-07-28T00:00:00Z"},
        {"name": "0.2.19", "digest": digest("v0219"), "last_updated": "2026-06-17T00:00:00Z"},
        {"name": "2.0.0", "digest": digest("v200"), "last_updated": "2025-12-01T00:00:00Z"},
    ]}

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return payload

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url):
            return FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: FakeClient())
    import asyncio

    info = asyncio.run(deploy.hub_info())
    assert info["latest_digest"] == digest("v303")          # latest — третья версия
    assert info["line_latest_digest"] == digest("v0219")    # ветка 2.x — по дате
    assert info["line_latest_version"] == "0.2.19"


def test_check_command_detects_real_protocol_not_name() -> None:
    """Имя контейнера версию НЕ отражает: на боевой ноде встречен amnezia-awg2,
    внутри которого конфиг 1.0 (одиночные H, нет I1). Проверка ноды обязана
    смотреть в конфиг: HeaderProtectionKey -> 3.0, I1 (в т.ч. «# I1») -> 2.0,
    иначе 1.0/legacy."""
    from app.sshops import CHECK_COMMAND

    assert "HeaderProtectionKey" in CHECK_COMMAND
    assert "^#? *I1" in CHECK_COMMAND
    assert "PROTO=" in CHECK_COMMAND
    for kind in ("awg1", "awg2", "awg3", "openvpn", "xray"):
        assert kind in CHECK_COMMAND


def test_check_output_parses_protocol_kinds() -> None:
    """Строки PROTO=<контейнер>|<вид> разбираются в карту протоколов и не
    попадают в список контейнеров."""
    from app.sshops import _parse_check_output

    out = (
        "HOST=node1\n"
        "amnezia-awg2\n"
        "amnezia-xray\n"
        "PROTO=amnezia-awg2|awg1\n"
        "PROTO=amnezia-xray|xray\n"
    )
    res = _parse_check_output(out)
    assert res.hostname == "node1"
    assert res.containers == ["amnezia-awg2", "amnezia-xray"]
    # контейнер называется awg2, а реально внутри 1.0 — именно это и показываем
    assert res.protocols == {"amnezia-awg2": "awg1", "amnezia-xray": "xray"}
    assert "protocols" in res.as_dict()


# --- AmneziaWG 3.1 -----------------------------------------------------------


def test_v31_protocol_version_matches_app_constant() -> None:
    """Приложение хранит версию третьего протокола СТРОКОЙ «3.1»
    (protocolConstants.h: awgV3[] = "3.1"), а не «3». С «3» оно не распознавало
    версию и рисовало сервер без номера; более того, всё, что не равно «3.1»,
    оно метит устаревшим и показывает баннер «обновите протокол»."""
    assert deploy.AWG3_PROTOCOL_VERSION == "3.1"


def test_v31_adds_two_boolean_keys() -> None:
    """3.1 к 3.0 добавила ровно два ключа — RandomTrailers и DisableCookies
    (диф amneziawg-tools v3.0→v3.1), оба булевы со значениями «on»/«off» и оба
    включены по умолчанию, как у приложения."""
    p = deploy.generate_awg3_params()
    assert p["RandomTrailers"] == "on"
    assert p["DisableCookies"] == "on"
    # ключи 3.0 никуда не делись — 3.1 это надстройка, а не замена
    for key in ("HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime"):
        assert key in p


def test_v31_server_config_and_build_tags() -> None:
    conf = deploy.generate_server_config_v3(47300)["conf"]
    for key in ("RandomTrailers", "DisableCookies"):
        assert re.search(rf"^{key} = (on|off)$", conf, re.M), f"{key} нет в конфиге"
    # новые ключи идут ПОСЛЕ MaxHandshakeAttempts — порядок как в template.conf
    assert conf.index("MaxHandshakeAttempts") < conf.index("RandomTrailers")
    # собираемся из тегов 3.1
    script = deploy.build_script_v3("deploy", 47300, deploy.generate_server_config_v3(47300))
    assert deploy.AWG3_GO_TAG.startswith("v3.1")
    assert deploy.AWG3_TOOLS_TAG.startswith("v3.1")
    assert deploy.AWG3_GO_TAG in script and deploy.AWG3_TOOLS_TAG in script


def test_v31_keys_reach_client_and_link() -> None:
    """Клиент обязан получить оба новых ключа — и в .conf, и в vpn://-ссылке."""
    import json
    import zlib

    conf = deploy.generate_server_config_v3(47300)["conf"]
    interface, _ = awg.parse_conf(conf)
    params = {k: interface[k] for k in awg.AWG_PARAM_KEYS if k in interface}
    priv, _pub = awg.generate_keypair()
    client = awg.build_client_config(
        client_private=priv, address="10.8.3.2",
        server_public="NSzHmLC7cq08Y7FK1EeAzPu51yZeOZiuoLIPYeeH3yk=",
        preshared="7jE5uKQj63MXTY7KX6oL90Oe5sCYvUCe/uab9fY3kao=",
        endpoint="203.0.113.10:47300", params=params, dns="1.1.1.1, 1.0.0.1",
    )
    for key in ("RandomTrailers", "DisableCookies"):
        assert f"{key} = on" in client, f"{key} не перенесён клиенту"

    link = awg.build_amnezia_link(
        client, "203.0.113.10", "srv", "1.1.1.1", "1.0.0.1",
        protocol_version=deploy.AWG3_PROTOCOL_VERSION,
    )
    raw = link[len("vpn://"):]
    raw += "=" * (-len(raw) % 4)
    obj = json.loads(zlib.decompress(base64.urlsafe_b64decode(raw)[4:]))
    awg_obj = obj["containers"][0]["awg"]
    assert awg_obj["protocol_version"] == "3.1"
    assert awg_obj["RandomTrailers"] == "on"
    assert awg_obj["DisableCookies"] == "on"


def test_check_command_distinguishes_31_from_30() -> None:
    """Панель должна показывать РЕАЛЬНУЮ версию: 3.1 отличается от 3.0 наличием
    RandomTrailers/DisableCookies, и проверка ноды обязана это различать."""
    from app.sshops import CHECK_COMMAND, _parse_check_output

    assert "RandomTrailers|DisableCookies" in CHECK_COMMAND
    assert "k=awg31" in CHECK_COMMAND
    res = _parse_check_output(
        "HOST=n\namnezia-awg3\nPROTO=amnezia-awg3|awg31\n"
    )
    assert res.protocols == {"amnezia-awg3": "awg31"}


def test_v2_link_still_untouched_by_31() -> None:
    """Ссылка 2.0 не должна получить ключи 3.1 — иначе поедет совместимость."""
    import json
    import zlib

    conf = deploy.generate_server_config(47180)["conf"]
    interface, _ = awg.parse_conf(conf)
    params = {k: interface[k] for k in awg.AWG_PARAM_KEYS if k in interface}
    priv, _pub = awg.generate_keypair()
    client = awg.build_client_config(
        client_private=priv, address="10.8.1.2",
        server_public="NSzHmLC7cq08Y7FK1EeAzPu51yZeOZiuoLIPYeeH3yk=",
        preshared="7jE5uKQj63MXTY7KX6oL90Oe5sCYvUCe/uab9fY3kao=",
        endpoint="203.0.113.10:47180", params=params, dns="1.1.1.1, 1.0.0.1",
    )
    link = awg.build_amnezia_link(client, "203.0.113.10", "srv", "1.1.1.1", "1.0.0.1")
    raw = link[len("vpn://"):]
    raw += "=" * (-len(raw) % 4)
    entry = json.loads(zlib.decompress(base64.urlsafe_b64decode(raw)[4:]))["containers"][0]["awg"]
    assert entry["protocol_version"] == "2"
    assert "RandomTrailers" not in entry and "DisableCookies" not in entry


def test_update_migrates_30_config_to_31() -> None:
    """Пересборка СОХРАНЯЕТ конфиг (иначе потерялись бы клиенты), поэтому при
    обновлении 3.0 -> 3.1 сервер остался бы на старом конфиге: бинари новые, а
    ключей 3.1 нет — при том что ссылки уже помечены protocol_version=3.1.
    Скрипт обязан дописать недостающие ключи в существующий конфиг."""
    cfg = deploy.generate_server_config_v3(47300)
    script = deploy.build_script_v3("update", 47300, cfg)
    # условие: мигрируем только если ключей ещё нет
    assert '"^(RandomTrailers|DisableCookies)"' in script
    # вставка идёт в [Interface] — перед первым [Peer], иначе ключи попали бы
    # в секцию пира и awg-quick их не применил бы
    assert r'/^\[Peer\]/ && !d' in script
    assert 'print "RandomTrailers = on"' in script
    assert 'print "DisableCookies = on"' in script
    # конфиг без пиров тоже мигрируется (ветка END)
    assert "END{if(!d)" in script


def test_link_version_follows_actual_server_config() -> None:
    """Версию в ссылке берём из РЕАЛЬНОГО конфига ноды, а не из того, что панель
    умеет ставить сегодня. На ноде может остаться развёрнутая раньше 3.0 — пометить
    её «3.1» значило бы соврать: приложение сочло бы сервер актуальным, хотя ключей
    3.1 там нет. Для такой ноды отдаём «3» — приложение покажет протокол без номера
    и предложит обновиться, что и нужно (ноду надо пересобрать)."""
    from app.api.awg3 import _link_version

    conf31 = deploy.generate_server_config_v3(47300)["conf"]
    assert _link_version(conf31) == "3.1"

    # конфиг 3.0: те же ключи, но без двух добавленных в 3.1
    conf30 = "\n".join(
        line for line in conf31.splitlines()
        if not line.startswith(("RandomTrailers", "DisableCookies"))
    )
    assert _link_version(conf30) == "3"
    # частичный случай (есть только один ключ) тоже не считаем 3.1
    conf_part = conf30 + "\nRandomTrailers = on"
    assert _link_version(conf_part) == "3"


def test_update_migration_equalizes_junk_sizes(tmp_path) -> None:
    """Прогоняем сам кусок скрипта миграции 3.0 -> 3.1 на образце конфига:
    ключи 3.1 встают в [Interface], S1-S3 становятся равны S4, пиры целы."""
    import shutil
    import subprocess

    import pytest

    bash = shutil.which("bash")
    if not bash or not shutil.which("awk"):
        pytest.skip("нужны bash и awk")
    cfg = deploy.generate_server_config_v3(47300)
    lines = deploy.build_script_v3("update", 47300, cfg).splitlines()
    start = next(
        i for i, ln in enumerate(lines)
        if ln.startswith('if sudo test -f "$D/awg0.conf" && ! sudo grep')
    )
    end = next(i for i in range(start, len(lines)) if lines[i] == "fi")
    snippet = "\n".join(lines[start:end + 1]).replace("sudo ", "")
    conf = tmp_path / "awg0.conf"
    sample = (
        "[Interface]\nPrivateKey = K\nAddress = 10.8.3.0/24\nListenPort = 47300\n"
        "S1 = 116\nS2 = 40\nS3 = 33\nS4 = 14\nH1 = 5-10\n"
        "\n[Peer]\nPublicKey = P\nAllowedIPs = 10.8.3.1/32\n"
    )
    conf.write_bytes(sample.encode())
    run = subprocess.run(
        [bash, "-c", 'log() { :; }; D="$1"; ' + snippet, "x", tmp_path.as_posix()],
        capture_output=True, text=True,
    )
    assert run.returncode == 0, run.stderr
    iface, peer = conf.read_bytes().decode().split("[Peer]", 1)
    for key in ("S1", "S2", "S3", "S4"):
        assert f"{key} = 14\n" in iface
    assert "RandomTrailers = on" in iface and "DisableCookies = on" in iface
    assert "PublicKey = P" in peer and "S1" not in peer
    # черновик с ключом - не в /tmp и не остается после миграции
    assert "/tmp/" not in snippet
    assert sorted(p.name for p in tmp_path.iterdir()) == ["awg0.conf"]

    # сбой awk не подменяет конфиг обрывком
    conf.write_bytes(sample.encode())
    run = subprocess.run(
        [bash, "-c", 'log() { :; }; fakeawk() { echo partial; return 1; }; D="$1"; '
         + snippet.replace("awk -v", "fakeawk -v"), "x", tmp_path.as_posix()],
        capture_output=True, text=True,
    )
    assert run.returncode == 0, run.stderr
    assert conf.read_bytes().decode() == sample
    assert sorted(p.name for p in tmp_path.iterdir()) == ["awg0.conf"]
