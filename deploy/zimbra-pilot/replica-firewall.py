#!/usr/bin/env python3
"""Apply the pilot-only filter before Docker translates published ports."""
import argparse
import ipaddress
import json
import re
import subprocess
from pathlib import Path

TABLE = "testnews_replica_ports"
PORTS = (19103, 27117)
PRIVATE = tuple(ipaddress.IPv4Network(prefix) for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
TAILSCALE = ipaddress.IPv4Network("100.64.0.0/10")


def address(value, name):
    ip = ipaddress.IPv4Address(value)
    if not ((name == "tailscale0" and ip in TAILSCALE) or any(ip in network for network in PRIVATE)):
        raise ValueError("Pilot addresses must be private IPv4 addresses")
    return str(ip)


def interface(value):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", value):
        raise ValueError("Invalid interface name")
    return value


def render(config, exists):
    policy = config["ports"]
    if not policy or any(int(port) not in PORTS for port in policy):
        raise ValueError("Only Testnews LAN ports are supported")
    rules = []
    for port, bindings in sorted(policy.items()):
        for rule in bindings:
            target = address(rule["listen"], interface(rule["interface"]))
            peers = rule["peers"]
            if not peers:
                raise ValueError("A pilot port must identify its private peers")
            base = f"ip daddr {target} tcp dport {int(port)}"
            for peer in peers:
                name = interface(peer["interface"])
                source = address(peer["address"], name)
                rules.append(f'        iifname "{name}" ip saddr {source} {base} accept')
            rules.append(f"        {base} counter drop")
    prefix = f"delete table inet {TABLE}\n" if exists else ""
    return prefix + f"table inet {TABLE} {{\n    chain ingress {{\n        type filter hook prerouting priority -310; policy accept;\n" + "\n".join(rules) + "\n    }\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    names = subprocess.check_output(["nft", "-j", "list", "tables"], text=True)
    exists = any(item.get("table", {}).get("family") == "inet" and
                 item["table"]["name"] == TABLE for item in json.loads(names)["nftables"])
    commands = render(json.loads(args.config.read_text()), exists)
    # A stale Docker published port must not escape between rule updates.
    subprocess.run(["nft", *(["--check"] if args.check else []), "-f", "-"],
                   text=True, input=commands, check=True)


if __name__ == "__main__":
    main()
