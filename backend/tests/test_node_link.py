"""A node whose connection freezes or whose commands print without end."""

import asyncio
import time
from types import SimpleNamespace

import asyncssh
import pytest

from app import alerts, collector, config, server_ops, sshops
from app.models import Cascade, Server
from app.sshkeys import ensure_panel_key, key_paths


class _Node(asyncssh.SSHServer):
    def begin_auth(self, username):
        return False


async def _process(process):
    try:
        if process.command == "endless":
            while True:
                process.stdout.write("x" * 4096)
                await process.stdout.drain()
        if process.command == "errors":
            process.stderr.write("e" * 60_000)
        if process.command == "half":
            process.stdout.write("first line\n")
            await process.stdout.drain()
            await asyncio.sleep(30)
        process.stdout.write("ok\n")
        process.exit(0)
    except (OSError, asyncssh.Error):
        pass


class _Route:
    """TCP proxy: the first `frozen` connections go silent `after` seconds after they open."""

    def __init__(self, port, frozen=0, after=0.3, cut=False):
        self.port, self.frozen, self.after, self.cut = port, frozen, after, cut
        self.opened, self.tasks, self.writers = 0, [], []

    async def handle(self, reader, writer):
        self.opened += 1
        limit = time.monotonic() + self.after if self.opened <= self.frozen else None
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.port)
        self.writers += [writer, up_writer]

        async def pump(source, target):
            while data := await source.read(65536):
                if limit is None or time.monotonic() < limit:
                    target.write(data)

        async def cut():
            await asyncio.sleep(self.after)
            writer.transport.abort()

        self.tasks += [asyncio.create_task(pump(reader, up_writer)), asyncio.create_task(pump(up_reader, writer))]
        if limit is not None and self.cut:
            self.tasks.append(asyncio.create_task(cut()))


@pytest.fixture
async def node(tmp_path):
    ensure_panel_key(str(tmp_path))
    ssh = await asyncssh.listen("127.0.0.1", 0, server_factory=_Node, process_factory=_process,
                                server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")])
    opened = []

    async def start(**kwargs):
        route = _Route(ssh.sockets[0].getsockname()[1], **kwargs)
        listener = await asyncio.start_server(route.handle, "127.0.0.1", 0)
        opened.append((route, listener))
        server = Server(id=7, name="n", host="127.0.0.1", ssh_port=listener.sockets[0].getsockname()[1],
                        ssh_user="panel", country="FI", country_override="")
        return route, server, key_paths(str(tmp_path))[0]

    yield start
    for route, listener in opened:
        listener.close()
        for task in route.tasks:
            task.cancel()
        await asyncio.gather(*route.tasks, return_exceptions=True)
        for writer in route.writers:
            writer.close()
    ssh.close()


@pytest.fixture
def sampling(monkeypatch):
    """The real sampling with one protocol whose reader runs `command` for a second."""
    state = SimpleNamespace(command="plain", outputs=[])

    async def part(conn, host):
        for _ in range(5):
            result = await conn.run(state.command, check=False)
            state.outputs.append(result.stdout)
            await asyncio.sleep(0.2)
        return dict(collector._ZERO, rx=5, total=1), []

    async def absent(conn, host):
        raise ValueError("no protocol")

    async def nothing(*args, **kwargs):
        return []

    async def unknown(conn):
        return None

    monkeypatch.setattr(collector, "_awg_part", part)
    for name in ("_openvpn_part", "_xray_part", "_native_part"):
        monkeypatch.setattr(collector, name, absent)
    monkeypatch.setattr(collector.torrent, "sample", nothing)
    monkeypatch.setattr(collector.nodestat, "read_resources", unknown)
    monkeypatch.setattr(collector, "_KEEPALIVE", (0.2, 2))
    monkeypatch.setitem(collector._checked_at, 7, time.monotonic())
    return state


@pytest.mark.parametrize("cut", [False, True])
async def test_lost_connection_is_sampled_again(node, sampling, cut):
    route, server, key = await node(frozen=1, cut=cut)
    started = time.monotonic()
    sample = await collector._sample_server(server, key, 10, set())
    assert sample is not None and sample["rx_total"] == 5
    assert route.opened == 2
    assert time.monotonic() - started < 10


async def test_connections_that_always_freeze_do_not_give_a_sample(node, sampling):
    route, server, key = await node(frozen=99)
    assert await collector._sample_server(server, key, 10, set()) is None
    assert route.opened == collector._SAMPLE_TRIES


async def test_cut_output_is_not_taken_for_an_answer(node, sampling):
    sampling.command = "half"
    route, server, key = await node(frozen=99, after=0.5)
    assert await collector._sample_server(server, key, 10, set()) is None
    assert route.opened == collector._SAMPLE_TRIES


async def test_slow_command_does_not_look_like_a_lost_connection(node, sampling, monkeypatch):
    sampling.command = "half"

    async def part(conn, host):
        with pytest.raises(asyncssh.TimeoutError):
            await conn.run("half", check=False, timeout=2)
        return dict(collector._ZERO, rx=5), []

    monkeypatch.setattr(collector, "_awg_part", part)
    route, server, key = await node()
    assert (await collector._sample_server(server, key, 10, set()))["rx_total"] == 5
    assert route.opened == 1


@pytest.mark.parametrize("command", ["endless", "errors"])
async def test_output_of_a_command_is_limited(node, monkeypatch, command):
    monkeypatch.setattr(sshops, "MAX_NODE_OUTPUT", 50_000)
    _route, server, key = await node()
    async with asyncio.timeout(10):
        async with sshops.connect(server.host, server.ssh_port, "panel", key) as conn:
            assert (await conn.run("plain", check=True)).stdout == "ok\n"
            with pytest.raises(sshops.NodeOutputError):
                await conn.run(command, check=False)
            assert conn.is_closed()


async def test_endless_output_is_not_requested_again(node, sampling, monkeypatch):
    monkeypatch.setattr(sshops, "MAX_NODE_OUTPUT", 50_000)
    sampling.command = "endless"
    route, server, key = await node()
    assert await collector._sample_server(server, key, 10, set()) is None
    assert route.opened == 1


# ---- external address of the clients ----

@pytest.fixture
def moves(monkeypatch):
    for name in ("_egress_candidate", "_egress_moved", "_egress_alerted"):
        monkeypatch.setattr(collector, name, {})
    sent = []

    async def alert(factory, settings, card, **kwargs):
        sent.append(card.detail.kw)
        return alert.accepted

    alert.accepted = True
    monkeypatch.setattr(collector.alerts, "maybe_alert", alert)
    return SimpleNamespace(sent=sent, alert=alert)


def _answer(srv, address):
    desc = {"egress_ip": address, "egress_country": "", "egress_org": ""}
    if stored := collector._egress_settled(srv, desc):
        server_ops.apply_egress(srv, desc, collector.datetime.now(collector.timezone.utc))
    return stored


def _server(**kwargs):
    return Server(id=1, host="192.0.2.1", egress_ip="", egress_at=collector.datetime.now(collector.timezone.utc), **kwargs)


async def _alerts(session_factory, enabled=frozenset({1})):
    await collector._egress_alerts(session_factory, config.get_settings(), {1: "n"}, enabled)


async def test_changed_address_is_reported_after_a_second_answer(client, session_factory, moves):
    srv = _server()
    assert not _answer(srv, "198.51.100.7")
    await _alerts(session_factory)
    assert srv.egress_ip == "" and moves.sent == []
    assert _answer(srv, "198.51.100.7")
    await _alerts(session_factory)
    await _alerts(session_factory)
    assert moves.sent == [{"old": "192.0.2.1", "new": "198.51.100.7"}]


async def test_first_unknown_and_single_answers_are_not_a_change(client, session_factory, moves):
    srv = _server()
    srv.egress_at = None
    assert _answer(srv, "198.51.100.7")
    assert collector._egress_settled(srv, None)
    assert not _answer(srv, "198.51.100.8")
    assert _answer(srv, "198.51.100.7")
    assert not _answer(srv, "198.51.100.8")  # the earlier answer does not count
    assert _answer(srv, "198.51.100.9")  # a pool: stored, not reported
    await _alerts(session_factory)
    assert srv.egress_ip == "198.51.100.9" and moves.sent == []


async def test_alert_waits_for_a_channel_and_is_dropped_when_the_address_returns(client, session_factory, moves):
    moves.alert.accepted = False
    srv = _server()
    _answer(srv, "198.51.100.7"), _answer(srv, "198.51.100.7")
    await _alerts(session_factory)
    await _alerts(session_factory)
    assert len(moves.sent) == 2
    _answer(srv, ""), _answer(srv, "")
    await _alerts(session_factory)
    assert len(moves.sent) == 2 and not collector._egress_moved


async def test_next_change_is_reported_later_not_lost(client, session_factory, moves):
    srv = _server()
    _answer(srv, "198.51.100.7"), _answer(srv, "198.51.100.7")
    await _alerts(session_factory)
    _answer(srv, ""), _answer(srv, "")
    await _alerts(session_factory)
    assert len(moves.sent) == 1
    collector._egress_alerted[1] -= collector._EGRESS_REPEAT
    await _alerts(session_factory)
    assert moves.sent[1] == {"old": "198.51.100.7", "new": "192.0.2.1"}


async def test_cascade_entry_and_servers_without_alerts_are_skipped(client, session_factory, moves):
    srv = _server()
    _answer(srv, "198.51.100.7"), _answer(srv, "198.51.100.7")
    await _alerts(session_factory, enabled=frozenset())
    assert not collector._egress_moved
    async with session_factory() as session:
        session.add(Cascade(entry_server_id=1, exit_server_id=2, transport="gre"))
        await session.commit()
    _answer(srv, ""), _answer(srv, "")
    await _alerts(session_factory)
    assert moves.sent == []


async def test_dns_failure_is_not_a_different_address(monkeypatch):
    async def nothing(host):
        return set()

    monkeypatch.setattr(server_ops, "_host_addrs", nothing)
    assert await server_ops.describe_egress("vpn.example.com", "198.51.100.7") is None


def test_alert_is_translated():
    card = alerts.Card("warn", "", alerts.t("Сменился внешний адрес клиентов VPN"),
                       alerts.t("было {old}, стало {new}", old="a", new="b"), subject="n")
    text = card.render(lang="en")[0]
    assert "external address" in text and "was a, now b" in text
