"""Ordered policy routing for the OpenVPN session. Only owned `ip` resources.

The JSONC policy declares what this VPN handles; order is the ONLY precedence:
lower entries in the list win. `dst` is a destination range, `iface` is a device
whose prefixes are resolved from the kernel. `!` means bypass: use the owned
table holding the pre-tunnel default route, so no external tool is ever named.
All rules and routes are session-scoped and removed on disconnect.
"""

import ipaddress
import json
import re
import subprocess
from typing import Any

from k_vpn import config

SELECTOR_KEYS = ("dst", "iface")
SKIP_PRIORITY = config.POLICY_BASE + 2  # just past the owned terminator


def strip_jsonc(text: str) -> str:
    """Remove // comments outside strings; JSONC is the KπX config standard."""
    lines = []
    for line in text.splitlines():
        out = []
        quoted = False
        escaped = False
        index = 0
        while index < len(line):
            char = line[index]
            if escaped:
                out.append(char)
                escaped = False
            elif char == "\\" and quoted:
                out.append(char)
                escaped = True
            elif char == '"':
                quoted = not quoted
                out.append(char)
            elif not quoted and char == "/" and line[index : index + 2] == "//":
                break
            else:
                out.append(char)
            index += 1
        lines.append("".join(out))
    return "\n".join(lines)


def parse_dst(raw: str) -> tuple[list[str], bool]:
    """'*' = all families; '!100.*' = bypass; globs and CIDR, v4 and v6."""
    negate = raw.startswith("!")
    value = raw.lstrip("!")
    if not value:
        raise ValueError(f"Invalid destination pattern: {raw}")
    if value == "*":
        return ["0.0.0.0/0", "::/0"], negate
    if "/" in value or ":" in value:
        return [str(ipaddress.ip_network(value, strict=False))], negate
    octets = value.split(".")
    fixed = 0
    for index, part in enumerate(octets):
        token = part.rstrip("*")
        if token and (not token.isdigit() or int(token) > 255):
            raise ValueError(f"Invalid destination pattern: {raw}")
        if token:
            fixed += 1
        if part.endswith("*") or index == 3:
            break
    while len(octets) < 4:
        octets.append("0")
    normalized = ".".join(part.rstrip("*") or "0" for part in octets[:4])
    return [
        str(ipaddress.ip_network(f"{normalized}/{8 * fixed}", strict=False))
    ], negate


def interface_prefixes(name: str) -> list[str]:
    """Resolve a device to its kernel routes/addresses; no tool-specific names."""
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
        raise ValueError(f"Invalid interface name: {name}")
    prefixes: set[str] = set()
    for family in ("-4", "-6"):
        for route in json.loads(
            _read(["ip", "-j", family, "route", "show", "table", "all", "dev", name])
        ):
            dst = route.get("dst")
            if dst and dst != "default":
                network = ipaddress.ip_network(dst, strict=False)
                if network.prefixlen:
                    prefixes.add(str(network))
        for address in json.loads(
            _read(["ip", "-j", family, "addr", "show", "dev", name])
        ):
            cidr = address.get("address")
            if cidr:
                prefixes.add(str(ipaddress.ip_network(cidr, strict=False)))
    return sorted(prefixes)


def _read(command: list[str]) -> str:
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=15, check=False
    )
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr.strip()}")
    return result.stdout


def load_policy() -> dict[str, Any]:
    """Read { rules: [{ dst | iface }] }; order is the only precedence, last wins."""
    path = (
        config.routing_file()
        if config.routing_file().exists()
        else config.default_routing()
    )
    payload = json.loads(strip_jsonc(path.read_text()))
    if not isinstance(payload, dict) or set(payload) != {"rules"}:
        raise ValueError(f"Routing policy must contain only 'rules' in {path}")
    rules = payload["rules"]
    if not isinstance(rules, list):
        raise TypeError("'rules' must be a list")
    for rule in rules:
        if not isinstance(rule, dict) or len(rule) != 1:
            raise ValueError("Every rule must contain exactly one selector")
        key, value = next(iter(rule.items()))
        if key not in SELECTOR_KEYS or not isinstance(value, str) or not value:
            raise ValueError(f"Unsupported selector: {key}")
        if key == "dst":
            parse_dst(value)
        else:
            raw = value.lstrip("!")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", raw):
                raise ValueError(f"Invalid interface name: {value}")
    return payload


def policy_commands(policy: dict[str, Any]) -> list[tuple[list[str], list[str]]]:
    """Compile ordered rules: later JSON entries get lower pref and win.

    Handled destinations stay in main (OpenVPN's tunnel routes live there).
    Bypassed destinations use the owned table seeded with the pre-tunnel
    default route. No table name, tool name or interface is hardcoded.
    """
    commands: list[tuple[list[str], list[str]]] = []
    rules = policy["rules"]
    if rules:
        # goto needs a rule at its target priority. suppress_prefixlength 1
        # ignores the uplink default AND OpenVPN's /1 routes, letting the kernel
        # continue to other tools' rules (Tailscale table, Docker, ...) — agnostic.
        for family in ("-4", "-6"):
            anchor = [
                "ip",
                family,
                "rule",
                "add",
                "priority",
                str(SKIP_PRIORITY),
                "lookup",
                "main",
                "suppress_prefixlength",
                "1",
            ]
            undo = [
                "ip",
                family,
                "rule",
                "del",
                "priority",
                str(SKIP_PRIORITY),
                "lookup",
                "main",
                "suppress_prefixlength",
                "1",
            ]
            commands.append((anchor, undo))
    for index, rule in enumerate(rules):
        pref = config.POLICY_BASE - index
        if pref < config.POLICY_MIN:
            raise ValueError("Too many rules for the reserved priority window")
        key, raw = next(iter(rule.items()))
        if key == "dst":
            prefixes, negate = parse_dst(raw)
        else:
            prefixes, negate = interface_prefixes(raw.lstrip("!")), raw.startswith("!")
        action = ["goto", str(SKIP_PRIORITY)] if negate else ["lookup", "main"]
        for prefix in prefixes:
            family = "-4" if ":" not in prefix else "-6"
            selector = ["to", prefix]
            add = [
                "ip",
                family,
                "rule",
                "add",
                "priority",
                str(pref),
                *selector,
                *action,
            ]
            undo = [
                "ip",
                family,
                "rule",
                "del",
                "priority",
                str(pref),
                *selector,
                *action,
            ]
            commands.append((add, undo))
    if rules:
        # Unlisted traffic bypasses the tunnel the same way as exclusions.
        for family in ("-4", "-6"):
            add = [
                "ip",
                family,
                "rule",
                "add",
                "priority",
                str(config.POLICY_BASE + 1),
                "goto",
                str(SKIP_PRIORITY),
            ]
            undo = [
                "ip",
                family,
                "rule",
                "del",
                "priority",
                str(config.POLICY_BASE + 1),
                "goto",
                str(SKIP_PRIORITY),
            ]
            commands.append((add, undo))
    return commands


def default_route_command(family: str) -> list[str] | None:
    """Build the owned bypass route from the kernel's current default route."""
    routes = json.loads(_read(["ip", "-j", family, "route", "show", "default"]))
    if not routes:
        return None
    route = routes[0]
    command = ["ip", family, "route", "add", "default"]
    if route.get("gateway"):
        command += ["via", route["gateway"]]
    if route.get("dev"):
        command += ["dev", route["dev"]]
    command += ["table", config.BYPASS_TABLE]
    return command


def session_commands(policy: dict[str, Any]) -> list[tuple[list[str], list[str]]]:
    """Full session-scoped plan: owned bypass routes + ordered policy rules.

    The terminator in policy_commands sits *after* the explicit rules, so
    handled destinations still reach the tunnel in the main table.
    """
    commands: list[tuple[list[str], list[str]]] = []
    if not policy["rules"]:
        return commands
    commands.extend(policy_commands(policy))
    return commands


def apply(policy: dict[str, Any]) -> list[list[str]]:
    """Install the owned plan via sudo; return exact undo commands.

    Each exact rule is removed before being added, so a stale rule from a
    crashed session cannot make the add fail with `File exists`. If any add
    fails, everything already installed in this call is rolled back.
    """
    applied: list[list[str]] = []
    try:
        for add, undo in session_commands(policy):
            subprocess.run(["sudo", *undo], check=False)  # clear stale exact rule
            subprocess.run(["sudo", *add], check=True)
            applied.append(undo)
    except subprocess.CalledProcessError:
        remove(applied)
        raise
    return applied


def remove(applied: list[list[str]]) -> None:
    """Reverse-remove the exact commands installed by apply()."""
    for undo in reversed(applied):
        subprocess.run(["sudo", *undo], check=False)
