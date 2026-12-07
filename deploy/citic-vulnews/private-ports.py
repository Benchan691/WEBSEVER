#!/usr/bin/env python3
"""Maintain only the CITIC_VULNEWS pre-DNAT filter for the replica and backends."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess


TABLE = "citic_vulnews_private"
PORTS = {19203, 27217}
NETWORKS = tuple(ipaddress.IPv4Network(block) for block in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
))


def address(text):
    parsed = ipaddress.IPv4Address(text)
    if not any(parsed in network for network in NETWORKS):
        raise ValueError("Expected an IPv4 address on a private network")
    return str(parsed)


def interface(text):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", text):
        raise ValueError("Invalid ingress interface")
    return text


def render(bindings, previous):
    if not bindings:
        raise ValueError("Configure private listeners before enabling the stack")
    rules = []
    for binding in bindings:
        port = binding["port"]
        if port not in PORTS or not binding["peers"]:
            raise ValueError("Expected peers for a dedicated MongoDB or web backend listener")
        target = f'ip daddr {address(binding["address"])} tcp dport {port}'
        for peer in binding["peers"]:
            rules.append(f'iifname "{interface(peer["interface"])}" ip saddr {address(peer["address"])} {target} accept')
        rules.append(f"{target} counter drop")
    cleanup = f"delete table inet {TABLE}\n" if previous else ""
    chain = "\n        ".join(rules)
    return f"""{cleanup}table inet {TABLE} {{
    chain ingress {{
        type filter hook prerouting priority -310; policy accept;
        {chain}
    }}
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    tables = json.loads(subprocess.check_output(["nft", "-j", "list", "tables"], text=True))
    previous = any(row.get("table", {}).get("family") == "inet" and row["table"]["name"] == TABLE
                   for row in tables["nftables"])
    program = render(json.loads(args.configuration.read_text()), previous)
    check = ["--check"] if args.check else []
    subprocess.run(["nft", *check, "-f", "-"], input=program, text=True, check=True)


if __name__ == "__main__":
    main()
