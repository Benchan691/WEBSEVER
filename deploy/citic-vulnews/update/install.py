#!/usr/bin/env python3
"""Install the coordinator or a restricted peer using a root-owned site configuration."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import subprocess

from release import atomic, read_json, require, write_json
from node import CONFIG, EDGE, EDGE_SOCKET, STATE, UNITS, WEB_ROLES, Node, command, system, wait_for

DEST = Path("/usr/local/libexec/citic-vulnews-update")
ENTRY = Path("/usr/local/sbin/citic-vulnews-update")
HOME = Path("/var/lib/citic-vulnews-deploy-ssh")
ACCOUNT = "citic-deploy"


def put(path, text, mode=0o644):
    atomic(path, text.encode(), mode)


def key(path):
    fields = path.read_text().split()
    require(len(fields) >= 2 and fields[0] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/=]{60,100}", fields[1]),
            "Expected an Ed25519 public key")
    return " ".join(fields[:2])


def unit(name, contents):
    put(UNITS / ("citic-vulnews-" + name), contents)


def drop_in(name, relative, contents):
    put(UNITS / ("citic-vulnews-" + name + ".service.d") / relative, contents)


def allow_peer(public_key, source):
    address = str(ipaddress.IPv4Address(source))
    found = subprocess.run(["getent", "passwd", ACCOUNT], capture_output=True, text=True)
    if found.returncode:
        command("useradd", "--system", "--home-dir", str(HOME), "--shell", "/bin/sh", "--no-create-home", ACCOUNT)
    else:
        require(found.stdout.split(":")[-2] == str(HOME), "Existing deployment account has another purpose")
    HOME.mkdir(mode=0o755, exist_ok=True)
    (HOME / ".ssh").mkdir(mode=0o755, exist_ok=True)
    HOME.chmod(0o755)
    (HOME / ".ssh").chmod(0o755)
    put(HOME / ".ssh/authorized_keys",
        f'from="{address}",restrict,command="/usr/bin/sudo -n {DEST}/node.py" {key(public_key)}\n')
    policy = Path("/etc/sudoers.d/citic-vulnews-update")
    temp = STATE / "sudoers.candidate"
    put(temp, f'{ACCOUNT} ALL=(root) NOPASSWD: {DEST}/node.py ""\n', 0o440)
    command("/usr/sbin/visudo", "-cf", str(temp))
    atomic(policy, temp.read_bytes(), 0o440)
    temp.unlink()


def update_service(*, immediate=False):
    description = "manually requested immediate update" if immediate else "approved rolling update"
    action = "run-now" if immediate else "run"
    return f"""[Unit]
Description=CITIC_VULNEWS {description}
Wants=network-online.target
After=network-online.target docker.service snap.docker.dockerd.service

[Service]
Type=oneshot
ExecStart={ENTRY} {action}
TimeoutStartSec=2h
UMask=0077
Environment=PATH=/snap/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
"""


def principal_units(controller):
    unit("update-watchdog.service", f"""[Unit]
Description=CITIC_VULNEWS expired update hold recovery

[Service]
Type=oneshot
ExecStart={DEST}/node.py recover
TimeoutStartSec=80
""")
    unit("update-watchdog.timer", """[Unit]
Description=Check for expired CITIC_VULNEWS update holds

[Timer]
OnBootSec=30s
OnUnitInactiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
""")
    if controller:
        unit("update.service", update_service())
        unit("update-now.service", update_service(immediate=True))
        unit("update.timer", """[Unit]
Description=Check for an approved CITIC_VULNEWS release after backups

[Timer]
OnCalendar=*-*-* 03:30:00 Asia/Hong_Kong
AccuracySec=30s
Persistent=false

[Install]
WantedBy=timers.target
""")


def install(args):
    config = read_json(args.site)
    node = Node(config["node"])
    STATE.mkdir(mode=0o700, exist_ok=True)
    if not DEST.parent.exists():
        DEST.parent.mkdir(mode=0o755)
        DEST.parent.chmod(0o755)
    DEST.mkdir(mode=0o755, exist_ok=True)
    DEST.chmod(0o755)
    source = Path(__file__).resolve().parent
    for name in ("coordinator.py", "install.py", "mongo.js", "node.py", "release.py"):
        atomic(DEST / name, (source / name).read_bytes(), 0o755 if name.endswith(".py") else 0o644)
    write_json(CONFIG, config["node"])
    put(STATE / "allowed-signers", f'production namespaces="citic-vulnews-release" {key(args.signing_pub)}\n', 0o600)
    controller = node.role == "primary"
    principal_units(controller)
    if node.is_web:
        node.mail_lock.parent.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(node.mail_lock, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        drop_in("crawler", "10-update-condition.conf", f"[Service]\nExecCondition={DEST}/node.py crawler-allowed\n")
        backup = "backup" if controller else "backup-fallback"
        drop_in(backup, "10-update-condition.conf", f"[Service]\nExecCondition={DEST}/node.py backup-allowed\n")
    if controller:
        write_json(CONFIG.parent / "controller.json", config["controller"])
        put(ENTRY, f"#!/bin/sh\nexec {DEST}/coordinator.py \"$@\"\n", 0o755)
        deploy_key = STATE / "deploy-ssh"
        if not deploy_key.exists():
            command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "citic-vulnews-updater", "-f", str(deploy_key))
    else:
        require(args.deploy_pub is not None, "Peer installation needs the controller's public key")
        allow_peer(args.deploy_pub, config["controller_source"])
    system("daemon-reload")
    system("enable", "update-watchdog.timer")
    system("start", "update-watchdog.timer")


def install_edge():
    node = Node(read_json(CONFIG))
    require(node.role in WEB_ROLES, "Only a web node has an edge service")
    require(not node.owns_vip(), "Move the production VIP to the other node before installing the runtime socket")
    path = EDGE / "haproxy.cfg"
    old = path.read_bytes()
    new = node.add_socket(old)
    if old == new and EDGE_SOCKET.is_socket():
        return
    provision = Path("/etc/tmpfiles.d/citic-vulnews-update.conf")
    put(provision, f"d {EDGE_SOCKET.parent} 0750 haproxy haproxy -\n")
    command("systemd-tmpfiles", "--create", str(provision))
    drop_in("edge", "10-update-socket.conf", f"[Service]\nReadWritePaths={EDGE_SOCKET.parent}\n")
    candidate = STATE / "haproxy.candidate"
    atomic(candidate, new)
    command("/usr/sbin/haproxy", "-c", "-f", str(candidate))
    original = STATE / "haproxy.before-updater.cfg"
    if not original.exists():
        atomic(original, old)
    atomic(path, new, 0o644)
    try:
        system("daemon-reload")
        system("restart", "edge.service")
        wait_for(lambda: node.runtime_info(node.role), 15, "HAProxy did not open the dedicated runtime socket")
        wait_for(node.routed, 15, "Production TLS routing did not recover after edge setup")
    except Exception:
        atomic(path, old, 0o644)
        system("restart", "edge.service")
        raise
    finally:
        candidate.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("install")
    setup.add_argument("--site", type=Path, required=True)
    setup.add_argument("--signing-pub", type=Path, required=True)
    setup.add_argument("--deploy-pub", type=Path)
    commands.add_parser("edge-socket")
    args = parser.parse_args()
    require(os.geteuid() == 0, "Installation requires root")
    os.umask(0o077)
    if args.command == "install":
        install(args)
    else:
        install_edge()
