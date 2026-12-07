#!/usr/bin/env python3
"""Render CITIC_VULNEWS ingress and leave public sockets stopped during rehearsal."""

import argparse
import ipaddress
import json
from pathlib import Path
import re


TAG = "citic-vulnews"
TLS_PORT = 19543
LEGACY_PORT = 29101


def file(path, content, mode=0o644):
    with path.open("x") as output:
        output.write(content)
    path.chmod(mode)


def unit(output, name, contents):
    file(output / "units" / f"{TAG}-{name}", contents)


def socket_proxy(output, name, endpoint, port):
    listeners = "".join(f"ListenStream={listen}\n" for listen in endpoint)
    unit(output, f"{name}.socket", f"""[Unit]
Description=CITIC_VULNEWS {name} entry
Requires={TAG}-edge.service
After={TAG}-edge.service

[Socket]
{listeners}FreeBind=true

[Install]
WantedBy=sockets.target
""")
    unit(output, f"{name}.service", f"""[Unit]
Description=Forward CITIC_VULNEWS {name} to the local HAProxy
Requires={TAG}-edge.service
After={TAG}-edge.service

[Service]
DynamicUser=yes
ExecStart=/lib/systemd/systemd-socket-proxyd 127.0.0.1:{port}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
""")


def render(args, nodes):
    output = args.output
    vip = str(args.vip)
    primary = str(ipaddress.IPv4Address(nodes["primary"]["lan_ip"]))
    standby = str(ipaddress.IPv4Address(nodes["standby"]["lan_ip"]))
    local = nodes[args.node]
    tail = str(ipaddress.IPv4Address(local["tail_ip"]))
    lan = str(ipaddress.IPv4Address(local["lan_ip"]))
    peer = standby if args.node == "primary" else primary
    interface = local["lan_interface"]
    if len({primary, standby, vip}) != 3 or not re.fullmatch(r"[a-zA-Z0-9._-]{1,15}", interface):
        raise ValueError("Use three distinct LAN addresses and a validated interface")
    if any(ipaddress.IPv4Address(addr) not in args.network for addr in (primary, standby, vip)):
        raise ValueError("Both web nodes and the floating IP must share their private LAN")
    if not re.fullmatch(r"(/[a-zA-Z0-9_-]+)+", str(args.installed)):
        raise ValueError("The production edge configuration path must be absolute")
    path = args.installed
    output.mkdir(mode=0o755)
    (output / "units").mkdir(mode=0o755)
    allowed = " ".join(f"{host}{suffix}" for host in (vip, tail) for suffix in ("", ":443"))
    servers = []
    for role, address in (("primary", primary), ("standby", standby)):
        hostname = f"web-{role}.citic-vulnews.internal"
        backup = " backup" if role == "standby" else ""
        servers.append(f"    server {role} {address}:19203{backup} check ssl verify required ca-file {path}/backend-ca.pem"
                       f" verifyhost {hostname} sni str({hostname}) check-sni {hostname}")
    common_headers = """    http-request del-header Forwarded
    http-request del-header X-Forwarded-For
    http-request del-header X-Real-IP
    http-request del-header Tailscale-User-Login
    http-request del-header Tailscale-User-Name
    http-request set-header X-Forwarded-Host %[req.hdr(Host)]
"""
    file(output / "haproxy.cfg", f"""global
    log stdout format raw local0
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-server-options ssl-min-ver TLSv1.2

defaults
    mode http
    log global
    log-format "%tr %ft %b/%s status=%ST bytes=%B response_ms=%Tr"
    timeout connect 2s
    timeout check 2s
    timeout client 125s
    timeout server 125s
    timeout http-request 10s
    retries 0

frontend citic_https
    bind 127.0.0.1:{TLS_PORT} ssl crt {path}/frontend.pem alpn h2,http/1.1
    acl allowed req.fhdr(host),lower -m str {allowed}
    http-request return status 400 content-type text/plain string "Unknown portal host." unless allowed
    http-request return status 200 content-type text/plain string "ok" if {{ path -m str /__citic_edge_health }}
{common_headers}    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Port 443
    default_backend citic_web

frontend citic_legacy
    bind 127.0.0.1:{LEGACY_PORT}
{common_headers}    http-request del-header X-Forwarded-Proto
    http-request del-header X-Forwarded-Port
    default_backend citic_web

backend citic_web
    option httpchk
    http-check send meth GET uri /readyz ver HTTP/1.1 hdr Host {vip}
    http-check expect status 200
    http-request return status 503 content-type text/plain string "CITIC_VULNEWS is temporarily unavailable." hdr Retry-After 15 hdr Cache-Control no-store if {{ nbsrv(citic_web) eq 0 }}
    default-server inter 2s fall 3 rise 3
{chr(10).join(servers)}
""")
    file(output / "check-edge", f"""#!/bin/sh
set -eu
systemctl is-active --quiet {TAG}-vip.socket
curl --noproxy '*' --fail --silent --show-error --max-time 1.5 --cacert {path}/client-ca.pem \\
  --connect-to {vip}:443:127.0.0.1:{TLS_PORT} --output /dev/null https://{vip}/__citic_edge_health
""", 0o755)
    file(output / "keepalived.conf", f"""global_defs {{
    router_id CITIC_VULNEWS_{args.node.upper()}
    enable_script_security
    script_user root
}}
vrrp_script citic_edge_ready {{
    script "{path}/check-edge"
    interval 2
    timeout 2
    fall 2
    rise 2
    init_fail
}}
vrrp_instance CITIC_VULNEWS_HTTPS {{
    state BACKUP
    version 3
    interface {interface}
    virtual_router_id {args.vrid}
    priority {120 if args.node == 'primary' else 100}
    advert_int 1
    nopreempt
    unicast_src_ip {lan}
    check_unicast_src
    unicast_peer {{
        {peer}
    }}
    virtual_ipaddress {{
        {vip}/32 dev {interface}
    }}
    track_script {{
        citic_edge_ready
    }}
}}
""")
    unit(output, "edge.service", f"""[Unit]
Description=CITIC_VULNEWS HAProxy
After=network.target

[Service]
User=haproxy
Group=haproxy
ExecStartPre=/usr/sbin/haproxy -c -f {path}/haproxy.cfg
ExecStart=/usr/sbin/haproxy -W -db -f {path}/haproxy.cfg
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
""")
    unit(output, "vip-agent.service", f"""[Unit]
Description=CITIC_VULNEWS floating HTTPS address
Requires={TAG}-vip.socket
Wants=network-online.target
After=network-online.target {TAG}-vip.socket

[Service]
RuntimeDirectory={TAG}
ExecStartPre=/usr/sbin/keepalived --config-test --use-file={path}/keepalived.conf
ExecStart=/usr/sbin/keepalived --dont-fork --log-console --vrrp --use-file={path}/keepalived.conf --pid=/run/{TAG}/keepalived.pid --vrrp_pid=/run/{TAG}/vrrp.pid
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
""")
    socket_proxy(output, "vip", [f"{vip}:443"], TLS_PORT)
    socket_proxy(output, "tail", [f"{tail}:443"], TLS_PORT)
    if args.node == "primary":
        socket_proxy(output, "legacy", ["127.0.0.1:9100", f"{lan}:9100"], LEGACY_PORT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("topology", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--node", choices=("primary", "standby"), required=True)
    parser.add_argument("--network", type=ipaddress.IPv4Network, required=True)
    parser.add_argument("--vip", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--vrid", type=int, choices=range(1, 256), required=True)
    parser.add_argument("--installed", type=Path, default=Path("/etc/citic-vulnews-edge"))
    args = parser.parse_args()
    render(args, json.loads(args.topology.read_text()))


if __name__ == "__main__":
    main()
