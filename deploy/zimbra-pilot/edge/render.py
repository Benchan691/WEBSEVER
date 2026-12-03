#!/usr/bin/env python3
"""Render a staged Testnews edge configuration; never install or bind ports."""

import argparse
import ipaddress
from pathlib import Path
import re


TEMPLATES = Path(__file__).resolve().parent
RFC1918 = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
PLACEHOLDER = re.compile(r"@([A-Z_]+)@")
HOSTNAME = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+")


def render(template, destination, values, executable=False):
    source = (TEMPLATES / f"{template}.in").read_text(encoding="utf-8")
    result = PLACEHOLDER.sub(lambda match: values[match[1]], source)
    with destination.open("x", encoding="utf-8") as stream:
        stream.write(result)
    destination.chmod(0o755 if executable else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new staging directory")
    parser.add_argument("--identity", required=True, choices=("primary", "standby"))
    parser.add_argument("--interface", required=True)
    parser.add_argument("--lan", required=True, type=ipaddress.IPv4Network)
    parser.add_argument("--vip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--primary", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--standby", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--primary-name", required=True, help="DNS SAN of the primary backend TLS certificate")
    parser.add_argument("--standby-name", required=True, help="DNS SAN of the standby backend TLS certificate")
    parser.add_argument("--vrid", required=True, type=int, help="reserved VRRP group ID on this LAN")
    parser.add_argument("--tailscale-ip", type=ipaddress.IPv4Address, help="optional IP assigned to this node")
    parser.add_argument("--config-dir", default="/etc/testnews-edge", help="absolute installed certificate and config directory")
    parser.add_argument("--socket-proxy", default="/lib/systemd/systemd-socket-proxyd")
    args = parser.parse_args()

    if not any(args.lan.subnet_of(net) for net in RFC1918):
        parser.error("--lan must be an RFC1918 private subnet")
    addresses = (args.vip, args.primary, args.standby)
    if len(set(addresses)) != 3 or any(address not in args.lan or address in (args.lan.network_address, args.lan.broadcast_address) for address in addresses):
        parser.error("VIP and both peers must be distinct usable addresses in --lan")
    if args.tailscale_ip is not None and args.tailscale_ip not in TAILNET:
        parser.error("--tailscale-ip must be in 100.64.0.0/10")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,14}", args.interface):
        parser.error("--interface must be a Linux interface name")
    names = (args.primary_name, args.standby_name)
    if any(not HOSTNAME.fullmatch(name) or len(name) > 253 for name in names) or names[0].lower() == names[1].lower():
        parser.error("supply two distinct DNS names for the backend certificate SANs")
    if not 1 <= args.vrid <= 255:
        parser.error("--vrid must be between 1 and 255")
    for path in (args.config_dir, args.socket_proxy):
        if not re.fullmatch(r"(/[A-Za-z0-9._-]+)+", path) or any(part in (".", "..") for part in Path(path).parts):
            parser.error("installed paths must be absolute without traversal, whitespace or shell syntax")
    if args.output.exists() or args.output.is_symlink():
        parser.error("--output must be a new path; existing files are not replaced")

    primary = args.identity == "primary"
    allowed = [str(args.vip)]
    listeners = {"vip": args.vip}
    if args.tailscale_ip is not None:
        allowed.append(str(args.tailscale_ip))
        listeners["tail"] = args.tailscale_ip
    values = {
        "CONFIG_DIR": args.config_dir,
        "SOCKET_PROXY": args.socket_proxy,
        "IDENTITY": args.identity.upper(),
        "INTERFACE": args.interface,
        "PRIMARY": str(args.primary),
        "STANDBY": str(args.standby),
        "LOCAL": str(args.primary if primary else args.standby),
        "PEER": str(args.standby if primary else args.primary),
        "VIP": str(args.vip),
        "PRIMARY_NAME": args.primary_name.lower(),
        "STANDBY_NAME": args.standby_name.lower(),
        "VRID": str(args.vrid),
        "PRIORITY": "120" if primary else "100",
        "ALLOWED_HOSTS": " ".join(entry for address in allowed for entry in (address, f"{address}:443")),
    }

    args.output.mkdir(mode=0o700)
    units = args.output / "units"
    units.mkdir(mode=0o755)
    for name in ("haproxy.cfg", "keepalived.conf", "check-edge"):
        render(name, args.output / name, values, executable=name == "check-edge")
    for name in ("testnews-edge.service", "testnews-edge-keepalived.service"):
        render(name, units / name, values)
    for listener, address in listeners.items():
        listener_values = {**values, "LISTENER": listener, "LISTEN_ADDRESS": str(address)}
        for kind in ("socket", "service"):
            render(f"testnews-edge-listener.{kind}", units / f"testnews-edge-{listener}.{kind}", listener_values)


if __name__ == "__main__":
    main()
