#!/usr/bin/env python3
"""Restricted node operations for the dedicated production Compose project."""
import contextlib
import csv
import datetime as dt
import fcntl
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time

from release import (
    ARCHIVE, ASSETS, OPS, COMPONENTS, UpdateError, atomic, digest, image_fingerprint, image_ref,
    read_json, receive, require, verified_manifest, verify_asset, version, write_json,
)

CONFIG = Path("/etc/citic-vulnews-update/node.json")
STATE = Path("/var/lib/citic-vulnews-update")
LIB = Path(__file__).resolve().parent
EDGE = Path("/etc/citic-vulnews-edge")
UNITS = Path("/etc/systemd/system")
EDGE_SOCKET = Path("/run/citic-vulnews-update-haproxy/control.sock")
PREFIX = "citic-vulnews-"
WEB_ROLES = ("primary", "standby")
MONGO_ROLES = (*WEB_ROLES, "third")
HOLD_SECONDS = 300
IMAGE_ENV = {name: name.upper() + "_IMAGE" for name in COMPONENTS}
SITE_FILES = {f"/app/templates/newsletters/news_{lang}.html" for lang in ("en", "zh", "cn")}


def command(*args, cwd=None, timeout=25, input=None, stdin=None):
    if args[0] == "docker" and not shutil.which("docker") and Path("/snap/bin/docker").exists():
        args = ("/snap/bin/docker", *args[1:])
    result = subprocess.run(args, cwd=cwd, input=input, stdin=stdin,
                            capture_output=True, timeout=timeout)
    if result.returncode:
        raise UpdateError(f"{args[0]} {args[1] if len(args) > 1 else ''} failed ({result.returncode})")
    return result.stdout


def system(action, unit=None):
    return command("systemctl", action, *([PREFIX + unit] if unit else []), timeout=55)


def active(unit):
    return subprocess.run(["systemctl", "is-active", "--quiet", PREFIX + unit],
                          timeout=5).returncode == 0


def wait_for(probe, seconds, message):
    end = time.monotonic() + seconds
    while True:
        try:
            if probe():
                return
        except (UpdateError, OSError, subprocess.TimeoutExpired):
            pass
        require(time.monotonic() < end, message)
        time.sleep(1)


@contextlib.contextmanager
def lock(path, *, seconds=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        end = time.monotonic() + seconds
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < end, f"Busy: {path.name}")
                time.sleep(1)
        yield


def busy(path):
    try:
        with lock(path):
            return False
    except UpdateError:
        return True


def hold_is_active(value):
    return (value["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            and float(value["until"]) > time.clock_gettime(time.CLOCK_BOOTTIME))


class Node:
    def __init__(self, config, state=STATE):
        self.role = config["role"]
        self.root = Path(config["project"])
        self.address = config.get("lan")
        self.vip = config["vip"]
        self.topology = config.get("topology")
        self.network = config.get("network")
        self.vrid = config.get("vrid")
        self.receiver = Path(config["receiver"]) if config.get("receiver") else None
        self.state = state
        self.crawler_hold = state / "crawler-hold.json"
        self.edge_hold = state / "edge-hold.json"
        self.vip_hold = state / "vip-hold.json"
        self.backup_hold = state / "backup-hold.json"
        self.mail_lock = self.root / "state/update-worker/mail.lock"
        self.is_web = self.role in WEB_ROLES
        self.components = COMPONENTS if self.is_web else ("mongo",)
        require(self.role in MONGO_ROLES and self.root.is_absolute(), "Expected a production role")
        self.env_path = self.root / ".env"
        require(self.env().get("NODE") == self.role, "Compose role differs from updater configuration")

    def env(self):
        return dict(line.split("=", 1) for line in self.env_path.read_text().splitlines()
                    if re.match(r"^[A-Z_]+=", line))

    def set_image(self, name, ref):
        text, count = re.subn(r"^" + IMAGE_ENV[name] + r"=.*$", IMAGE_ENV[name] + "=" + ref,
                              self.env_path.read_text(), flags=re.MULTILINE)
        require(count == 1, f"Ambiguous image in Compose environment: {name}")
        atomic(self.env_path, text.encode())

    def compose(self, *args, timeout=125, input=None):
        return command("docker", "compose", "--project-directory", str(self.root),
                       "--project-name", "citic-vulnews", *args, cwd=self.root, timeout=timeout, input=input)

    def mongo(self, action):
        script = (LIB / "mongo.js").read_text()
        # Compose 2.18 supports up --pull but not run --pull. Pinned local
        # image references already present in Docker use the default local policy.
        require(self.get_image(self.env()["MONGO_IMAGE"]), "The local MongoDB tools image is missing")
        output = self.compose("run", "--rm", "--no-deps", "-T",
                              "-e", "CITIC_UPDATE_ACTION=" + action, "--entrypoint", "mongosh",
                              "tools", "--nodb", "--norc", "--quiet", "--eval", script, timeout=42)
        return json.loads(output)

    def folder(self, tag):
        version(tag)
        d = self.state / "node-releases" / tag
        d.mkdir(parents=True, exist_ok=True)
        return d

    def manifest(self, tag):
        return verified_manifest(self.folder(tag), self.state / "allowed-signers", tag)

    def get_image(self, ref):
        try:
            data = command("docker", "image", "inspect", ref)
        except UpdateError:
            return None
        return image_fingerprint(json.loads(data)[0])

    def running(self, name):
        value = command("docker", "inspect", "--format", "{{.Image}} {{.State.Running}}",
                        PREFIX + name + "-1").decode().split()
        require(len(value) == 2 and value[1] == "true", f"{name} container is not running")
        image = self.get_image(value[0])
        require(image is not None, f"Running {name} image cannot be inspected")
        return image

    def tls_node(self, role=None):
        role = role or self.role
        hostname = f"web-{role}.citic-vulnews.internal"
        address = self.topology[role]["lan_ip"]
        headers = self.curl("--cacert", str(EDGE / "backend-ca.pem"), "--resolve",
                            f"{hostname}:19203:{address}", "-H", f"Host: {self.vip}",
                            f"https://{hostname}:19203/readyz")
        require(self.backend_name(headers) == role, f"Wrong backend for {role}")
        return True

    @staticmethod
    def backend_name(headers):
        found = re.search(r"^X-CITIC-VULNEWS-Node:\s+citic-vulnews-(primary|standby)\s*$", headers,
                          flags=re.IGNORECASE | re.MULTILINE)
        return found.group(1).lower() if found else None

    @staticmethod
    def curl(*args):
        return command("curl", "--noproxy", "*", "--fail", "--silent", "--show-error",
                       "--max-time", "5", "-D", "-", "-o", "/dev/null", *args, timeout=8).decode()

    def routed(self, public=False):
        destination = [] if public else ["--connect-to", f"{self.vip}:443:127.0.0.1:19543"]
        headers = self.curl("--cacert", str(EDGE / "client-ca.pem"), *destination,
                            f"https://{self.vip}/readyz")
        role = self.backend_name(headers)
        require(role in WEB_ROLES, "No identified backend at HTTPS")
        return role

    def owns_vip(self):
        addresses = json.loads(command("ip", "-j", "-4", "addr", "show"))
        return any(addr.get("local") == self.vip for interface in addresses for addr in interface["addr_info"])

    def runtime(self, message):
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(4)
            stream.connect(str(EDGE_SOCKET))
            stream.sendall(message.encode() + b"\n")
            stream.shutdown(socket.SHUT_WR)
            return stream.makefile("r").read()

    def runtime_info(self, role):
        result = self.runtime("show stat")
        rows = csv.DictReader(io.StringIO(result.lstrip("# ")))
        for row in rows:
            if row["pxname"] == "citic_web" and row["svname"] == role:
                return row
        raise UpdateError("Dedicated HAProxy backend row not found")

    def backend_state(self, role, state):
        require(role in WEB_ROLES and state in ("drain", "ready"), "Invalid backend state")
        result = self.runtime(f"set server citic_web/{role} state {state}")
        require(not result.strip(), "HAProxy rejected backend state")
        return self.runtime_info(role)

    def checksum(self, basename, primary=False):
        require(ARCHIVE.fullmatch(basename), "Invalid backup name")
        directory = self.root / "state/nightly" if primary else Path("/opt/citic-vulnews-recovery/archives")
        path = directory / basename
        require(path.is_file() and not path.is_symlink(), "Backup archive not found")
        return digest(path)

    def latest_backup(self):
        require(self.role == "primary", "Expected the backup origin")
        paths = sorted(path for path in (self.root / "state/nightly").iterdir()
                       if ARCHIVE.fullmatch(path.name) and path.is_file() and not path.is_symlink())
        require(paths, "No nightly encrypted backup")
        return {"name": paths[-1].name, "sha256": self.checksum(paths[-1].name, primary=True)}

    def status(self):
        env = self.env()
        refs = {name: env[IMAGE_ENV[name]] for name in self.components}
        ids = {name: self.get_image(ref) for name, ref in refs.items()}
        require(all(ids.values()), "Configured release image is absent")
        running = {name: self.running(name) for name in ids if name != "crawler"}
        return {
            "role": self.role, "refs": refs, "images": ids, "running": running, "mongo": self.mongo("status"),
            "web": self.tls_node() if self.is_web else None,
            "proxy": self.routed() if self.is_web else None,
            "adminSocket": bool(self.runtime_info(self.role)) if self.is_web else None,
            "vip": self.owns_vip() if self.is_web else False,
            "vipAgent": active("vip-agent.service") if self.is_web else False,
            "crawler": active("crawler.timer") if self.is_web else False,
            "monitor": active("maintenance-alerts.service") if self.is_web else False,
        }

    def receive_file(self, tag, name, size, stream):
        folder = self.folder(tag)
        if name in ("release.json", "release.json.sig"):
            require(0 < size <= (16000 if name == "release.json" else 8192), "Oversize release metadata")
            # A prepared transaction must keep the identity of its signed payload.
            if (folder / "snapshot.json").exists():
                require((folder / name).read_bytes() == stream.read(size + 1), "Release metadata changed after staging")
                return
            receive(stream, folder / name, size)
        else:
            manifest = self.manifest(tag)
            require(name in ASSETS and manifest["assets"][name]["size"] == size, "Unexpected release asset")
            require(shutil.disk_usage(folder).free > size + (1 << 30), "Insufficient peer space to stage the release")
            receive(stream, folder / name, size, manifest["assets"][name]["sha256"])

    def operations(self, tag):
        folder = self.folder(tag)
        manifest = self.manifest(tag)
        archive = folder / "ops.tar.gz"
        verify_asset(archive, manifest["assets"]["ops.tar.gz"])
        result = {}
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                require(member.name in OPS and member.name not in result and member.isfile()
                        and not member.issym() and not member.islnk()
                        and 0 <= member.size <= 4 * 1024 * 1024, "Unexpected file in operations archive")
                result[member.name] = tar.extractfile(member).read()
        require(result.keys() == OPS.keys(), "Operations package is incomplete")
        return result

    def load_images(self, tag):
        manifest = self.manifest(tag)
        folder = self.folder(tag)
        for name in self.components:
            wanted = manifest["images"][name]
            ref = image_ref(name, tag)
            if self.get_image(ref) is None:
                installed = self.env()[IMAGE_ENV[name]]
                if self.get_image(installed) == wanted:
                    command("docker", "tag", installed, ref)
                else:
                    archive = folder / f"{name}.tar.gz"
                    verify_asset(archive, manifest["assets"][archive.name])
                    with tarfile.open(archive, "r:gz") as tar:
                        descriptions = [entry for entry in tar if entry.name == "manifest.json"]
                        require(len(descriptions) == 1 and descriptions[0].isfile()
                                and descriptions[0].size <= 65536, "Docker archive has no unique manifest")
                        description = json.load(tar.extractfile(descriptions[0]))
                        require(len(description) == 1 and description[0].get("RepoTags") == [ref],
                                "Docker archive would load an unexpected tag")
                    with archive.open("rb") as stream:
                        command("docker", "load", stdin=stream, timeout=220)
                    archive.unlink()
            require(self.get_image(ref) == wanted, f"Loaded {name} image ID does not match the manifest")
        observed = command("docker", "run", "--rm", "--network", "none", "--entrypoint", "mongod",
                           image_ref("mongo", tag), "--version", timeout=35).decode()
        require(f"db version v{manifest['mongo_version']}\n" in observed, "MongoDB binary does not match manifest")
        return manifest

    def targets(self):
        result = {}
        for name, group in OPS.items():
            if group == "common" or (group in {"crawler", "backup", "ingress", "web"} and self.is_web):
                if name.endswith(".timer"):
                    fallback = name.endswith("fallback.timer")
                    if group == "backup" and fallback != (self.role == "standby"):
                        continue
                    result[name] = UNITS / name
                else:
                    result[name] = self.root / name
            elif group == "alerts" and self.is_web:
                result[name] = (Path("/opt/citic-vulnews-alerts") / Path(name).name
                                if name.startswith("alerts/") else UNITS / name)
            elif group == "receiver" and self.receiver is not None:
                result[name] = self.receiver
        return result

    def render_edge(self, folder, generator):
        if not self.is_web:
            return {}
        stage = folder / "edge"
        if stage.exists():
            shutil.rmtree(stage)
        source = folder / "edge.py"
        atomic(source, generator)
        write_json(folder / "topology.json", self.topology)
        command("python3", str(source), str(folder / "topology.json"), str(stage),
                "--node", self.role, "--vip", self.vip, "--network", self.network,
                "--vrid", str(self.vrid), "--installed", str(EDGE))
        haproxy = stage / "haproxy.cfg"
        atomic(haproxy, self.add_socket(haproxy.read_bytes()))
        command("/usr/sbin/haproxy", "-c", "-f", str(haproxy))
        command("/usr/sbin/keepalived", "--config-test", "--use-file=" + str(stage / "keepalived.conf"))
        return {str(EDGE / name): (stage / name).read_bytes()
                for name in ("check-edge", "haproxy.cfg", "keepalived.conf")}

    @staticmethod
    def add_socket(config):
        line = f"    stats socket {EDGE_SOCKET} mode 600 level admin expose-fd listeners\n".encode()
        if line in config:
            return config
        require(config.startswith(b"global\n"), "Cannot add the dedicated HAProxy admin socket")
        return config.replace(b"global\n", b"global\n" + line, 1)

    def prepare(self, tag):
        manifest = self.load_images(tag)
        folder = self.folder(tag)
        snapshot = folder / "snapshot.json"
        if snapshot.exists():
            return read_json(snapshot)["changes"]
        operations = self.operations(tag)
        rendered = self.render_edge(folder, operations["edge.py"])
        current = self.env()
        changes = {name: self.get_image(current[IMAGE_ENV[name]]) != manifest["images"][name] for name in self.components}
        saved_files = {}
        for source, target in self.targets().items():
            check = operations[source]
            if target.read_bytes() != check:
                saved_files[str(target)] = (OPS[source], check)
        for target, check in rendered.items():
            if Path(target).read_bytes() != check:
                saved_files[target] = ("edge", check)
        for group, _ in saved_files.values():
            changes[group] = True
        # The automatic Compose upgrade is limited to the web runtime. A new
        # topology, mount for shared data, or port needs a separate migration.
        if str(self.root / "compose.yml") in saved_files:
            old = self.compose("--profile", "web", "--profile", "crawler", "config", "--format", "json")
            # Docker Snap cannot see the updater's private staging directory.
            new = self.compose("-f", "-", "--profile", "web", "--profile", "crawler",
                               "config", "--format", "json", input=operations["compose.yml"])
            before, after = json.loads(old), json.loads(new)
            before_web, after_web = before["services"].pop("web"), after["services"].pop("web")
            require(before == after and before_web.get("ports") == after_web.get("ports")
                    and before_web.get("networks") == after_web.get("networks"),
                    "Compose change requires separate infrastructure migration")
        if self.is_web and changes["ingress"]:
            # A file passed into Docker has to be within the production root on
            # the Docker Snap host, even though the download cache is elsewhere.
            nginx_conf = self.root / "state/update-worker/ingress.candidate.conf"
            atomic(nginx_conf, operations["ingress.conf"])
            try:
                command("docker", "run", "--rm", "--network", "none", "--entrypoint", "nginx",
                        "-v", f"{nginx_conf}:/etc/nginx/conf.d/default.conf:ro",
                        "-v", f"{self.root}/private/backend.crt:/run/citic-vulnews/backend.crt:ro",
                        "-v", f"{self.root}/private/backend.key:/run/citic-vulnews/backend.key:ro",
                        image_ref("ingress", tag), "-t")
            finally:
                nginx_conf.unlink(missing_ok=True)
        files = {}
        for number, (target, (group, data)) in enumerate(sorted(saved_files.items())):
            original = Path(target)
            previous, following = f"original-{number}", f"candidate-{number}"
            atomic(folder / previous, original.read_bytes())
            atomic(folder / following, data)
            files[target] = [group, previous, following, stat.S_IMODE(original.stat().st_mode)]
        write_json(snapshot, {
            "changes": changes, "files": files,
            "refs": {name: current[IMAGE_ENV[name]] for name in self.components},
            "ids": {name: self.get_image(current[IMAGE_ENV[name]]) for name in self.components},
        })
        return changes

    def record_hold(self, path, tag, **extra):
        if path.exists():
            old = read_json(path)
            if hold_is_active(old):
                require(old["tag"] == tag and extra.get("target") == old.get("target"),
                        "Another update owns the hold")
        write_json(path, {
            "tag": tag, "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "until": time.clock_gettime(time.CLOCK_BOOTTIME) + HOLD_SECONDS, **extra,
        })

    def release_hold(self, path, tag):
        if path.exists():
            require(read_json(path)["tag"] == tag, "Another update owns the hold")
            path.unlink()

    def drain(self, tag, target):
        self.record_hold(self.edge_hold, tag, target=target)
        return self.backend_state(target, "drain")

    def ready(self, tag, target):
        if not self.edge_hold.exists():
            return
        record = read_json(self.edge_hold)
        require(record["target"] == target and record["tag"] == tag, "Another update owns the drain")
        self.tls_node(target)
        self.backend_state(target, "ready")
        self.release_hold(self.edge_hold, tag)

    def handover(self, tag, pause):
        if pause:
            self.record_hold(self.vip_hold, tag)
            system("stop", "vip-agent.service")
        else:
            system("start", "vip-agent.service")
            self.release_hold(self.vip_hold, tag)

    def go_live(self, name):
        self.compose("up", "-d", "--no-deps", "--no-build", "--pull", "never", name, timeout=85)

    def capture_web_files(self):
        lines = command("docker", "diff", PREFIX + "web-1").decode().splitlines()
        directory = self.root / "state/update-worker/published"
        directory.mkdir(parents=True, exist_ok=True)
        for line in lines:
            action, _, path = line.partition(" ")
            if not path.startswith("/app/"):
                continue
            if path in ("/app/templates", "/app/templates/newsletters") and action == "C":
                continue
            require(path in SITE_FILES and action in ("A", "C"), "Unmanaged web file was modified; retain it before updating")
            temp = directory / (Path(path).name + ".tmp")
            temp.unlink(missing_ok=True)
            command("docker", "cp", PREFIX + "web-1:" + path, str(temp))
            require(temp.is_file() and not temp.is_symlink(), "Unsafe published file")
            os.replace(temp, directory / Path(path).name)
        return directory

    def restore_web_files(self, directory):
        for filename in SITE_FILES:
            local = directory / Path(filename).name
            if local.is_file():
                command("docker", "cp", str(local), PREFIX + "web-1:" + filename)

    def apply(self, tag, group, rollback=False):
        folder = self.folder(tag)
        manifest = self.manifest(tag)
        snapshot = read_json(folder / "snapshot.json")
        require(group in set(OPS.values()) | set(COMPONENTS), "Unknown component")
        require(self.is_web or group in ("mongo", "common", "receiver"), "Non-web node")
        tracked = folder / f"touched-{group}"
        if rollback and not tracked.exists():
            return
        if rollback and group == "mongo":
            require(manifest["mongo_rollback_verified"], "The MongoDB downgrade is not approved")
        if group == "mongo":
            # Check again on the node immediately before stopping this member.
            mongo = self.mongo("cluster-status" if rollback else "status")
            healthy = [m for m in mongo["members"] if m["health"] == 1 and m["state"] in ("PRIMARY", "SECONDARY")]
            require(mongo["role"] != "PRIMARY" and len(healthy) >= (2 if rollback else 3),
                    "MongoDB target must be a non-primary with a healthy quorum")
        if group in ("web", "ingress"):
            held = read_json(self.edge_hold)
            require(held["target"] == self.role and held["tag"] == tag and hold_is_active(held)
                    and self.runtime_info(self.role)["status"].startswith(("DRAIN", "DOWN")),
                    "Backend is not drained locally")
        current_ref = self.env().get(IMAGE_ENV.get(group, ""))
        target_ref = snapshot["refs"].get(group) if rollback else image_ref(group, tag) if group in self.components else None
        ideal_id = snapshot["ids"].get(group) if rollback else manifest["images"].get(group)
        if target_ref is not None:
            require(self.get_image(target_ref) == ideal_id, f"{group} release image does not match the expected ID")
        with contextlib.ExitStack() as locks:
            if group == "web":
                locks.enter_context(lock(self.mail_lock, seconds=45))
                wait_for(lambda: not self.mongo("jobs")["mailInFlight"], 45, "Scheduled mail is still in flight")
                published = self.capture_web_files()
            if group == "crawler":
                locks.enter_context(lock(self.root / "state/crawler.lock", seconds=10))
            if group in ("backup", "common") and self.is_web:
                locks.enter_context(lock(self.root / "state/nightly/.backup.lock"))
            atomic(tracked, b"attempted\n")
            for original, (category, before, after, mode) in snapshot["files"].items():
                if group == category:
                    atomic(Path(original), (folder / (before if rollback else after)).read_bytes(), mode)
            if target_ref is not None and current_ref != target_ref:
                self.set_image(group, target_ref)
            if group in ("web", "ingress", "mongo"):
                self.go_live(group)
                if group == "web":
                    self.restore_web_files(published)
                require(self.running(group) == ideal_id, f"Wrong running {group} image")
            if group == "edge":
                system("restart", "edge.service")
                wait_for(lambda: self.runtime_info(self.role), 12, "HAProxy admin socket unavailable")
                if not self.vip_hold.exists():
                    system("reload-or-restart", "vip-agent.service")
            if group in ("backup", "crawler", "alerts"):
                system("daemon-reload")
                if group == "alerts":
                    system("restart", "maintenance-alerts.service")
                    require(active("maintenance-alerts.service"), "Maintenance alerts failed to restart")
                else:
                    timer = ("backup-fallback" if self.role == "standby" else "backup") if group == "backup" else "crawler"
                    system("restart", timer + ".timer")
        if rollback:
            tracked.unlink()

    def recover_holds(self):
        for path in (self.crawler_hold, self.backup_hold, self.vip_hold, self.edge_hold):
            if not path.exists():
                continue
            record = read_json(path)
            if hold_is_active(record):
                continue
            if path == self.edge_hold:
                target = record["target"]
                self.tls_node(target)
                self.backend_state(target, "ready")
            if path == self.vip_hold:
                system("start", "vip-agent.service")
            path.unlink()

    def perform(self, request, stream):
        op = request["op"]
        tag = request.get("tag")
        if tag is not None:
            version(tag)
        if op == "status":
            return self.status()
        if op == "route":
            return self.routed(public=request.get("public") is True)
        if op == "readyz":
            return self.tls_node()
        if op == "vip-info":
            return self.owns_vip()
        if op == "idle":
            return not busy(self.root / "state/nightly/.backup.lock") and not busy(self.root / "state/crawler.lock")
        if op == "legacy":
            require(self.role == "primary", "Legacy port belongs to the primary")
            return self.backend_name(self.curl("http://127.0.0.1:9100/readyz"))
        if op == "backup-newest":
            return self.latest_backup()
        if op == "backup-sha":
            return self.checksum(request["name"])
        if op == "mongo":
            require(request["action"] in ("status", "cluster-status", "jobs", "write"), "Invalid MongoDB operation")
            return self.mongo(request["action"])
        if op == "push":
            self.receive_file(tag, request["name"], request["size"], stream)
        elif op == "prepare":
            return self.prepare(tag)
        elif op == "hold":
            for path, enabled in ((self.crawler_hold, request["crawler"]), (self.backup_hold, request["backup"])):
                if enabled:
                    self.record_hold(path, tag)
                else:
                    self.release_hold(path, tag)
        elif op == "drain":
            return self.drain(tag, request["target"])
        elif op == "ready":
            self.ready(tag, request["target"])
        elif op == "runtime":
            row = self.runtime_info(request["target"])
            return {"status": row["status"], "sessions": int(row["scur"])}
        elif op == "vip":
            if request.get("pause") is not True:
                self.handover(tag, False)
            else:
                require(self.is_web and self.owns_vip(), "Only the current VIP owner may withdraw")
                self.handover(tag, True)
        elif op == "step-down":
            self.manifest(tag)
            self.mongo("step-down")
        elif op == "apply":
            self.apply(tag, request["group"], request.get("rollback") is True)
        elif op == "recover":
            self.recover_holds()
        elif op == "prune":
            require(tag is not None, "A release retention baseline is required")
            keep = set(request["keep"])
            require(tag in keep and all(version(item) for item in keep), "Invalid retention baseline")
            for entry in (self.state / "node-releases").iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    try:
                        version(entry.name)
                    except UpdateError:
                        continue
                    if entry.name in keep:
                        continue
                    configured = set(self.env().values())
                    for component in self.components:
                        ref = image_ref(component, entry.name)
                        if ref not in configured and self.get_image(ref):
                            try:
                                command("docker", "image", "rm", ref, timeout=30)
                            except UpdateError:
                                continue
                    shutil.rmtree(entry)
        else:
            raise UpdateError("Unsupported node operation")
        return None


def main():
    os.umask(0o077)
    if len(sys.argv) == 2 and sys.argv[1] in ("crawler-allowed", "backup-allowed"):
        kind = sys.argv[1].split("-")[0]
        gate = STATE / f"{kind}-hold.json"
        if gate.exists() and hold_is_active(read_json(gate)):
            raise SystemExit(1)
        return
    node = Node(read_json(CONFIG))
    if sys.argv[1:] == ["recover"]:
        if not busy(STATE / "node.lock"):
            with lock(STATE / "node.lock", seconds=1):
                node.recover_holds()
        return
    require(len(sys.argv) == 1, "The node accepts only a structured request")
    header = sys.stdin.buffer.readline(8193)
    require(header.endswith(b"\n") and len(header) <= 8192, "Invalid request")
    with lock(STATE / "node.lock", seconds=5):
        response = node.perform(json.loads(header), sys.stdin.buffer)
    print(json.dumps({"result": response}))


if __name__ == "__main__":
    try:
        main()
    except (UpdateError, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Update node: {error}", file=sys.stderr)
        raise SystemExit(1)
