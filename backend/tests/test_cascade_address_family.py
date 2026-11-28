import asyncio
import ipaddress
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app import cascade, cascade_address_family as family, cascade_probe, cascadejob, server_ops
from app.api import cascades as api
from app.models import Cascade, Server
from app.schemas import CascadePair


@pytest.fixture
def provider_ipv6_fixture(monkeypatch):
    constructor = ipaddress.IPv6Address
    original = constructor.is_global.fget
    documentation_prefix = ipaddress.IPv6Network("2001:db8::/32")

    def is_global(address):
        return address in documentation_prefix or original(address)

    monkeypatch.setattr(constructor, "is_global", property(is_global))


def mock_unavailable_network_inventory(monkeypatch):
    async def unavailable(_conn):
        return family.Inventory(issue="inventory_unavailable")

    monkeypatch.setattr(family, "read_inventory", unavailable)


def network(*ips, routes=None, docker=True):
    uplink = {"ifname": "eth0", "flags": ["UP"], "operstate": "UP", "addr_info": []}
    links = [uplink]
    tables = {4: [], 6: [{"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel"}]}
    for ip in ips:
        version = 6 if ":" in ip else 4
        uplink["addr_info"].append({"family": f"inet{6 if version == 6 else ''}", "scope": "global", "local": ip})
        tables[version].append({"dst": "default", "dev": "eth0"})
    if docker:
        links.append({"ifname": "docker0", "flags": ["UP"], "addr_info": [
            {"family": "inet", "scope": "global", "local": "172.17.0.1"},
        ]})
        tables[4].append({"dst": "172.17.0.0/16", "dev": "docker0", "protocol": "kernel", "scope": "link"})
    if routes:
        for version, records in routes.items():
            tables[version].extend(records)
    return "\n".join(json.dumps(value) for value in (links, tables[4], tables[6]))


async def add_pair(session_factory):
    async with session_factory() as session:
        # Both management cards say IPv4. The data plane evidence must come
        # from the hosts even when the panel reaches them through a jump/NAT.
        nodes = [Server(host=f"192.0.2.{n}", name=f"node-{n}", last_check_ok=True) for n in (10, 20)]
        session.add_all(nodes)
        await session.commit()
    return tuple(node.id for node in nodes)


def mock_ssh(monkeypatch, snapshots, *, before_read=None):
    calls = []

    class Connection:
        def __init__(self, node_id):
            self.node_id = node_id

        async def run(self, command, **options):
            assert command == family.INVENTORY_COMMAND
            assert options == {"check": False, "timeout": 5}
            calls.append(self.node_id)
            if before_read:
                await before_read(self.node_id)
            output = snapshots[self.node_id]
            return SimpleNamespace(exit_status=0, stdout=output)

    @asynccontextmanager
    async def connect(server):
        if isinstance(snapshots[server.id], Exception):
            raise snapshots[server.id]
        yield Connection(server.id)

    async def no_op(*args):
        pass

    monkeypatch.setattr(cascadejob, "connect", connect)
    monkeypatch.setattr(api, "_entry_creation_available", no_op)
    return calls


@pytest.mark.parametrize("address_family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("reverse", [False, True])
async def test_incompatible_pair_stops_both_probes_and_create_in_either_direction(
    client, auth_headers, session_factory, monkeypatch, address_family, reverse,
):
    v4, v6 = await add_pair(session_factory)
    calls = mock_ssh(monkeypatch, {v4: network("198.51.100.2"), v6: network("2001:db8::2")})

    async def no_probe(*args, **kwargs):
        pytest.fail("An incompatible pair must stop before resolving endpoints or launching a probe")

    monkeypatch.setattr(cascade, "entry_source_ip", no_probe)
    monkeypatch.setattr(cascade, "probe", no_probe)
    monkeypatch.setattr(cascade_probe, "run", no_probe)
    monkeypatch.setattr(cascadejob, "spawn", lambda *args: pytest.fail("A live install must not start"))

    entry, exit_ = (v6, v4) if reverse else (v4, v6)
    pair = {"entry_id": entry, "exit_id": exit_, "address_family": address_family}
    path = "/api/cascades/check-address-family"
    unauthenticated = await client.post(path, json=pair)
    assert unauthenticated.status_code == 401 and not calls
    checked = await client.post(path, headers=auth_headers, json=pair)
    assert checked.status_code == 200, checked.text
    result = checked.json()
    assert result["status"] == "incompatible"
    assert result["reason"] == "no_common_family"
    assert result["suggested_family"] is None
    assert result["entry"] == ({"ipv4": "absent", "ipv6": "available"} if reverse else
                               {"ipv4": "available", "ipv6": "absent"})
    assert result["exit"] != result["entry"]
    first_family, second_family = ("IPv6", "IPv4") if reverse else ("IPv4", "IPv6")
    assert f"входе доступен только {first_family}, на выходе только {second_family}" in result["message"]
    assert sorted(calls) == sorted([entry, exit_])

    request_id = str(uuid4())
    for path, options in (
        ("/probe", {}),
        ("/probe-transport", {"transport": "awg", "run_id": str(uuid4())}),
        ("", {"transport": "awg", "request_id": request_id}),
        ("", {"transport": "awg", "request_id": request_id}),
    ):
        response = await client.post(f"/api/cascades{path}", headers=auth_headers, json=pair | options)
        assert response.status_code == 409, response.text
        assert response.json()["detail"] == {"code": "cascade_no_common_address_family", **result}
    async with session_factory() as session:
        assert await session.scalar(select(Cascade)) is None


async def test_selected_absence_suggests_common_family_and_rechecks_on_direct_probe(
    client, auth_headers, session_factory, monkeypatch, provider_ipv6_fixture,
):
    entry, exit_ = await add_pair(session_factory)
    snapshots = {entry: network("198.51.100.1", "2001:db8::1"), exit_: network("198.51.100.2", "2001:db8::2")}
    mock_ssh(monkeypatch, snapshots)
    pair = {"entry_id": entry, "exit_id": exit_, "address_family": "ipv6"}
    path = "/api/cascades/check-address-family"
    response = await client.post(path, headers=auth_headers, json=pair)
    assert response.json()["status"] == "available", response.text

    snapshots[exit_] = network("198.51.100.2")
    response = await client.post(path, headers=auth_headers, json=pair)
    result = response.json()
    assert result["status"] == "selected_unavailable"
    assert result["reason"] == "selected_family_absent"
    assert result["suggested_family"] == "ipv4"
    probed = await client.post("/api/cascades/probe-transport", headers=auth_headers,
                               json=pair | {"transport": "gre"})
    assert probed.status_code == 409
    assert probed.json()["detail"] == {"code": "cascade_selected_address_family_unavailable", **result}


@pytest.mark.parametrize("problem,reason", [
    (OSError("internal SSH details"), "ssh_unavailable"),
    ("[]\n[broken JSON]\n[]", "inventory_unavailable"),
])
async def test_unreadable_side_is_unknown_and_preserves_other_live_evidence(
    client, auth_headers, session_factory, monkeypatch, problem, reason,
):
    entry, exit_ = await add_pair(session_factory)
    mock_ssh(monkeypatch, {entry: network("2001:db8::1"), exit_: problem})
    response = await client.post("/api/cascades/check-address-family", headers=auth_headers,
                                 json={"entry_id": entry, "exit_id": exit_})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "unknown" and result["reason"] == reason
    assert result["entry"] == {"ipv4": "absent", "ipv6": "available"}
    assert result["exit"] == {"ipv4": "unknown", "ipv6": "unknown"}
    assert result["ssh_failed_sides"] == (["exit"] if reason == "ssh_unavailable" else [])
    assert "internal SSH details" not in response.text


async def test_parallel_address_checks_both_diagnose_same_pair(client, auth_headers, session_factory, monkeypatch):
    entry, exit_ = await add_pair(session_factory)
    started, release = asyncio.Event(), asyncio.Event()
    lookups = []

    async def delay_first_read(node_id):
        if node_id == entry and not started.is_set():
            started.set()
            await release.wait()

    async def lookup(host):
        lookups.append(host)
        return {host}

    calls = mock_ssh(monkeypatch, {entry: network("198.51.100.1"), exit_: network("2001:db8::2")},
                     before_read=delay_first_read)
    monkeypatch.setattr(server_ops, "_host_addrs", lookup)

    async def request():
        return await client.post(
            "/api/cascades/check-address-family", headers=auth_headers, json={"entry_id": entry, "exit_id": exit_},
        )

    first = asyncio.create_task(request())
    try:
        await asyncio.wait_for(started.wait(), 5)
        second = await asyncio.wait_for(request(), 5)
    finally:
        release.set()
        first_result = await asyncio.wait_for(first, 5)
    assert second.status_code == first_result.status_code == 200, second.text
    assert first_result.json() == second.json()
    assert second.json()["status"] == "incompatible"
    assert calls.count(entry) == calls.count(exit_) == 2
    assert not lookups


@pytest.mark.parametrize("mode,entry_ips,exit_ips,options,reason", [
    ("ipv4", ["192.168.1.2"], ["1.1.1.1"], {}, "nat_possible"),
    ("ipv4", ["192.168.1.2"], ["1.1.1.1"], {"entry_ipv4_source": "8.8.8.8"}, "manual_endpoint"),
    ("ipv6", ["2001:db8::1", "2001:db8::3"], ["2001:db8::2"], {}, "ambiguous"),
    ("ipv6", ["fd12::1"], ["fd12::2"], {"entry_endpoint": "fd12::1", "exit_endpoint": "fd12::2"}, "manual_endpoint"),
])
def test_nat_and_manual_endpoints_are_distinct_from_absence(mode, entry_ips, exit_ips, options, reason,
                                                           provider_ipv6_fixture):
    body = CascadePair(entry_id=1, exit_id=2, address_family=mode, **options)
    result = family.diagnose(body, family.parse_inventory(network(*entry_ips)), family.parse_inventory(network(*exit_ips)))
    assert result.status == "unknown" and result.reason == reason
    assert getattr(result.entry, mode) == getattr(result.exit, mode) == "available"


def test_policy_routes_without_a_known_source_are_uncertain_evidence():
    entry = family.parse_inventory(network("2001:db8::1", routes={4: [
        {"dst": "default", "nhid": 1, "table": 100},
    ]}))
    assert entry.side.ipv4 == "unknown" and entry.side.ipv6 == "available"
    exit_ = family.parse_inventory(network("198.51.100.2"))
    result = family.diagnose(CascadePair(entry_id=1, exit_id=2), entry, exit_)
    assert result.status == "unknown" and result.reason == "ambiguous"


def test_an_absent_address_family_on_each_side_proves_no_intersection():
    entry = family.parse_inventory(network(routes={6: [{"dst": "default", "nhid": 1}]}))
    exit_ = family.parse_inventory(network("198.51.100.2"))
    result = family.diagnose(CascadePair(entry_id=1, exit_id=2), entry, exit_)
    assert result.status == "incompatible"
    assert result.entry.ipv4 == result.exit.ipv6 == "absent"
    assert result.entry.ipv6 == "unknown"


def test_only_local_and_container_routes_do_not_supply_an_outer_address_family():
    snapshot = network(routes={
        4: [{"dst": "127.0.0.0/8", "dev": "lo"},
            {"dst": "10.99.1.0/30", "dev": "acax2", "protocol": "kernel"}],
        6: [{"dst": "::1", "dev": "lo"}, {"dst": "ff00::/8", "dev": "eth0"}],
    })
    entry = family.parse_inventory(snapshot)
    assert entry.side.ipv4 == entry.side.ipv6 == "absent"
    exit_ = family.parse_inventory(network("198.51.100.2", "2001:db8::2"))
    assert family.diagnose(CascadePair(entry_id=1, exit_id=2), entry, exit_).status == "incompatible"
