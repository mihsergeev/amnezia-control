"""Read-only evidence about the native interserver address families."""

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Literal

import asyncssh

from app import cascade_endpoints
from app.schemas import CascadeAddressFamilyOut, CascadeAddressFamilySide, CascadePair


# Read every routing table, because a non-default table can carry a valid
# underlay. These commands only read netlink inventory.
INVENTORY_COMMAND = (
    "ip -j address show && ip -j -4 route show table all && ip -j -6 route show table all"
)
_CASCADE_INTERNAL_LINK = re.compile(r"ac(?:gre|awg|gretst|[ag]x[0-9a-f]+)")
_DOCKER_BRIDGE = re.compile(r"docker0|br-[0-9a-f]{12}")
_LOCAL_ROUTES = {"local", "broadcast", "multicast", "anycast", "blackhole", "unreachable", "prohibit", "throw"}


@dataclass(frozen=True)
class Inventory:
    side: CascadeAddressFamilySide = field(
        default_factory=lambda: CascadeAddressFamilySide(ipv4="unknown", ipv6="unknown"),
    )
    ipv4_public: bool = False
    ipv6_auto: bool = False
    issue: Literal["", "inventory_unavailable", "ssh_unavailable"] = ""


def _records(value: str) -> list[dict]:
    rows = json.loads(value)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid iproute2 output")
    return rows


def _routes(rows: list[dict], version: int) -> tuple[set[str], bool]:
    devices: set[str] = set()
    any_route = False
    for row in rows:
        if row.get("type") in _LOCAL_ROUTES:
            continue
        dst = row["dst"]
        if dst != "default":
            network = ipaddress.ip_network(dst, strict=False)
            if network.version != version:
                raise ValueError("Unexpected route family")
            addr = network.network_address
            if addr.is_link_local or addr.is_loopback or addr.is_multicast:
                continue
        paths = row.get("nexthops") or [row]
        for path in paths:
            dev = path.get("dev", "")
            if _CASCADE_INTERNAL_LINK.fullmatch(dev):
                continue
            if _DOCKER_BRIDGE.fullmatch(dev):
                # Docker's connected networks alone don't give two different
                # hosts an underlay. Keep explicit routes as uncertain evidence.
                if dst == "default" or "gateway" in path or row.get("protocol") not in ("kernel", "boot"):
                    any_route = True
                continue
            any_route = True
            if dev and "linkdown" not in path.get("flags", []):
                devices.add(dev)
    return devices, any_route


def _addresses(rows: list[dict], version: int, routed_devices: set[str]) -> tuple[set[str], bool]:
    usable: set[str] = set()
    any_address = False
    for link in rows:
        dev = link["ifname"]
        if _CASCADE_INTERNAL_LINK.fullmatch(dev) or _DOCKER_BRIDGE.fullmatch(dev):
            continue
        active = "UP" in link["flags"] and link.get("operstate") not in ("DOWN", "LOWERLAYERDOWN")
        for item in link["addr_info"]:
            if item["family"] != ("inet" if version == 4 else "inet6") or item["scope"] != "global":
                continue
            local = item["local"]
            if not isinstance(local, str) or ipaddress.ip_address(local).version != version:
                raise ValueError("Unexpected address family")
            try:
                value = cascade_endpoints.address(local, version)
            except ValueError:
                continue
            any_address = True
            if (active and dev in routed_devices and not item.get("tentative") and not item.get("dadfailed")
                    and not set(item.get("flags", [])) & {"tentative", "dadfailed"}):
                usable.add(value)
    return usable, any_address


def _state(addresses: set[str], address_evidence: bool, route_evidence: bool) -> Literal["available", "unknown", "absent"]:
    if addresses:
        return "available"
    return "unknown" if address_evidence or route_evidence else "absent"


def parse_inventory(output: str) -> Inventory:
    try:
        links_json, routes4_json, routes6_json = output.strip().splitlines()
        links = _records(links_json)
        if not links:
            raise ValueError("No interfaces in the address inventory")
        dev4, route4 = _routes(_records(routes4_json), 4)
        dev6, route6 = _routes(_records(routes6_json), 6)
        addr4, any4 = _addresses(links, 4, dev4)
        addr6, any6 = _addresses(links, 6, dev6)
        ipv6_auto = tuple(cascade_endpoints.global_ipv6(links_json))
    except (AttributeError, KeyError, TypeError, ValueError):
        return Inventory(issue="inventory_unavailable")
    return Inventory(
        side=CascadeAddressFamilySide(ipv4=_state(addr4, any4, route4), ipv6=_state(addr6, any6, route6)),
        ipv4_public=any(ipaddress.IPv4Address(value).is_global for value in addr4),
        ipv6_auto=len(ipv6_auto) == 1 and ipv6_auto[0] in addr6,
    )


async def read_inventory(conn) -> Inventory:
    try:
        result = await conn.run(INVENTORY_COMMAND, check=False, timeout=5)
    except TimeoutError:
        return Inventory(issue="inventory_unavailable")
    except (asyncssh.Error, OSError):
        return Inventory(issue="ssh_unavailable")
    return parse_inventory(result.stdout) if result.exit_status == 0 else Inventory(issue="inventory_unavailable")


def diagnose(body: CascadePair, entry: Inventory, exit_: Inventory) -> CascadeAddressFamilyOut:
    selected = body.address_family
    alternative = "ipv4" if selected == "ipv6" else "ipv6"
    version = "IPv4" if selected == "ipv4" else "IPv6"
    failed_sides = [side for side, node in (("entry", entry), ("exit", exit_)) if node.issue == "ssh_unavailable"]
    base = {"address_family": selected, "entry": entry.side, "exit": exit_.side, "ssh_failed_sides": failed_sides}
    e, x = entry.side, exit_.side
    if (e.ipv4, e.ipv6, x.ipv4, x.ipv6) == ("available", "absent", "absent", "available"):
        mismatch = "На входе доступен только IPv4, на выходе только IPv6."
    elif (e.ipv4, e.ipv6, x.ipv4, x.ipv6) == ("absent", "available", "available", "absent"):
        mismatch = "На входе доступен только IPv6, на выходе только IPv4."
    elif "absent" in (e.ipv4, x.ipv4) and "absent" in (e.ipv6, x.ipv6):
        mismatch = ("Для IPv4 и IPv6 как минимум на одном из узлов "
                    "отсутствуют адреса и маршруты для связи.")
    else:
        mismatch = ""
    if mismatch:
        return CascadeAddressFamilyOut(
            **base, status="incompatible", reason="no_common_family",
            message=f"{mismatch} Для каскада нужно общее семейство IP-адресов.",
        )

    entry_state, exit_state = getattr(e, selected), getattr(x, selected)
    if failed_sides:
        reason = "ssh_unavailable"
        message = "Панель не смогла прочитать настройки сети по SSH."
    elif entry.issue or exit_.issue:
        reason = "inventory_unavailable"
        message = "Панель не смогла получить полный список сетевых адресов и маршрутов."
    elif body.entry_endpoint or body.exit_endpoint or body.entry_ipv4_source:
        reason = "manual_endpoint"
        message = "Ручные адреса будут проверены при проверке канала."
    elif "absent" in (entry_state, exit_state):
        side = ("На обоих узлах" if entry_state == exit_state else
                "На входе" if entry_state == "absent" else "На выходе")
        common = getattr(e, alternative) == getattr(x, alternative) == "available"
        return CascadeAddressFamilyOut(
            **base, status="selected_unavailable", reason="selected_family_absent",
            message=f"{side} нет адреса и маршрута {version} для связи между узлами.",
            suggested_family=alternative if common else None,
        )
    elif "unknown" in (entry_state, exit_state):
        reason = "ambiguous"
        message = f"По адресам и маршрутам нельзя определить, доступен ли {version} для связи между узлами."
    elif selected == "ipv6" and not (entry.ipv6_auto and exit_.ipv6_auto):
        reason = "ambiguous"
        message = "Автоматически выбрать адреса IPv6 не удалось. При необходимости укажите их вручную."
    elif selected == "ipv4" and entry.ipv4_public != exit_.ipv4_public:
        reason = "nat_possible"
        message = "У одного узла есть только непубличные IPv4. Проверка канала покажет, доступна ли связь через NAT."
    else:
        return CascadeAddressFamilyOut(
            **base, status="available", reason="common_family", message=f"Оба узла имеют адреса и маршруты {version}.",
        )
    return CascadeAddressFamilyOut(**base, status="unknown", reason=reason, message=message)
