#!/usr/bin/env python3
"""Coordinate signed, rolling releases for CITIC_VULNEWS."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

from release import (
    ASSETS, TAG, UpdateError, read_json, require, receive,
    verified_manifest, verify_asset, version, write_json,
)
from node import LIB, MONGO_ROLES, STATE, WEB_ROLES, lock, wait_for

CONFIG = Path("/etc/citic-vulnews-update/controller.json")
HK = ZoneInfo("Asia/Hong_Kong")
UPDATE_SERVICE = "citic-vulnews-update.service"
IMMEDIATE_SERVICE = "citic-vulnews-update-now.service"
UPDATE_TIMER = "citic-vulnews-update.timer"


class Deferred(UpdateError):
    pass


def log(message):
    print(message, flush=True)


def upload(argv, request, path=None, timeout=300):
    data = json.dumps(request, separators=(",", ":")).encode() + b"\n"
    end = time.monotonic() + timeout
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            if path:
                fd = proc.stdin.fileno()
                os.set_blocking(fd, False)
                with path.open("rb") as f:
                    while data:
                        remaining = end - time.monotonic()
                        require(remaining > 0 and select.select([], [fd], [], max(0, remaining))[1],
                                "Transfer exceeded its deadline")
                        offset = os.write(fd, data)
                        data = data[offset:] or f.read(1 << 20)
                proc.stdin.close()
                proc.stdin = None
                stdout, stderr = proc.communicate(timeout=max(1, end - time.monotonic()))
            else:
                stdout, stderr = proc.communicate(data, timeout=timeout)
        except BrokenPipeError:
            proc.stdin.close()
            proc.stdin = None
            stdout, stderr = proc.communicate(timeout=10)
        except (UpdateError, OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait()
            raise
        if proc.returncode:
            details = stderr.decode(errors="replace").strip().splitlines()[-1:]
            raise UpdateError(details[0][:350] if details else f"Node exited with {proc.returncode}")
    return json.loads(stdout)["result"]


class Coordinator:
    def __init__(self, config, state=STATE, *, immediate=False):
        self.config = config
        self.state = state
        self.immediate = immediate
        self.status_file = state / "status.json"
        self.record = read_json(self.status_file) if self.status_file.exists() else {
            "current": "installed-baseline", "previous": None, "pending": None, "failed": [],
        }
        self.repo = config["repository"]
        require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repo), "Invalid release repository")

    def save(self, **values):
        self.record.update(values)
        write_json(self.status_file, self.record)

    def node(self, role, op, *, path=None, **data):
        cmd = [sys.executable, str(LIB / "node.py")]
        if role != "primary":
            address = self.config["peers"][role]
            require(re.fullmatch(r"[0-9.]+", address), "Invalid peer address")
            cmd = [
                "/usr/bin/ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=7", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
                "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "UserKnownHostsFile=" + str(self.state / "peer-known-hosts"),
                "-o", "GlobalKnownHostsFile=/dev/null", "-i", str(self.state / "deploy-ssh"),
                "citic-deploy@" + address,
            ]
        try:
            return upload(cmd, {"op": op, **data}, path, 360 if path or op in ("prepare", "apply") else 60)
        except (UpdateError, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(f"{role} {op}: {exc}") from exc

    def inventory(self):
        return {role: self.node(role, "status") for role in MONGO_ROLES}

    @staticmethod
    def have_quorum(status, require_all=True):
        members = status["members"]
        healthy = [m for m in members if m["health"] == 1 and m["state"] in ("PRIMARY", "SECONDARY")]
        leaders = [m for m in healthy if m["state"] == "PRIMARY"]
        concern = status["defaultConcern"]
        require(len(healthy) >= (3 if require_all else 2) and len(leaders) == 1
                and status["majority"] == 2 and status["journaling"] is True
                and concern["w"] == "majority" and concern["j"] is True
                and status["fcv"] == "7.0" and not status["changingFCV"],
                "Replica set does not meet the production quorum policy")
        if require_all:
            timestamps = [dt.datetime.fromisoformat(m["optime"].replace("Z", "+00:00"))
                          for m in healthy]
            require(max(timestamps) - min(timestamps) <= dt.timedelta(seconds=10),
                    "MongoDB replication is over ten seconds behind")
        return leaders[0]["name"].split(".")[0].removeprefix("mongo-")

    def backup(self, *, tonight=False):
        result = self.node("primary", "backup-newest")
        created = dt.datetime.strptime(result["name"], "nightly-%Y%m%dT%H%M%SZ.archive.gz.age").replace(tzinfo=dt.timezone.utc)
        age = dt.datetime.now(dt.timezone.utc) - created
        require(dt.timedelta(0) <= age <= dt.timedelta(hours=26), "The encrypted backup is older than 26 hours")
        if tonight:
            require(created.astimezone(HK).date() == dt.datetime.now(HK).date(), "Tonight's encrypted backup is missing")
        for role in ("standby", "third"):
            require(self.node(role, "backup-sha", name=result["name"]) == result["sha256"],
                    f"Offsite archive differs on {role}")
        return result["name"]

    def check(self, *, detect_drift=True, tonight=False):
        nodes = self.inventory()
        for role in MONGO_ROLES:
            self.have_quorum(nodes[role]["mongo"])
            report = nodes[role]
            require(all(report["images"][name] == identity for name, identity in report["running"].items()),
                    f"Running image differs from its configured image on {role}")
            if detect_drift and self.record.get("expected"):
                require(report["images"] == self.record["expected"][role], f"Image drift detected on {role}")
        for role in WEB_ROLES:
            require(all(nodes[role][key] for key in ("web", "adminSocket", "crawler", "monitor", "vipAgent")),
                    f"Required production services not ready on {role}")
        require(sum(nodes[role]["vip"] for role in WEB_ROLES) == 1, "Expected exactly one live HTTPS VIP")
        public = self.node("primary", "route", public=True)
        require(self.node("primary", "legacy") in WEB_ROLES, "Legacy 9100 route failed")
        return {"backup": self.backup(tonight=tonight), "publicBackend": public, "nodes": nodes}

    @staticmethod
    def expected(nodes):
        return {role: nodes[role]["images"] for role in MONGO_ROLES}

    def release_list(self):
        url = f"https://api.github.com/repos/{self.repo}/releases?per_page=100"
        request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                       "User-Agent": "citic-vulnews-updater"})
        with urllib.request.urlopen(request, timeout=15) as response:
            releases = json.load(response)
        current = self.record["current"]
        floor = (0, 0, 0) if current == "installed-baseline" else version(current)
        # A rollback must not quietly reinstall the release that was rolled back.
        floor = max(floor, tuple(self.record.get("highest", (0, 0, 0))))
        return sorted([
            entry for entry in releases if not entry["draft"] and not entry["prerelease"]
            and TAG.fullmatch(entry["tag_name"]) and version(entry["tag_name"]) > floor
            and entry["tag_name"] not in self.record["failed"]
        ], key=lambda entry: version(entry["tag_name"]), reverse=True)

    def download(self, release, name, destination, *, metadata=None, limit=16000):
        assets = [asset for asset in release["assets"] if asset["name"] == name]
        require(len(assets) == 1, f"Missing or ambiguous asset {name}")
        asset = assets[0]
        expected_path = f"/{self.repo}/releases/download/{release['tag_name']}/{name}"
        uri = urllib.parse.urlsplit(asset["browser_download_url"])
        require((uri.scheme, uri.netloc, uri.path, uri.query) == ("https", "github.com", expected_path, ""),
                "GitHub asset has an unexpected origin")
        size = metadata["size"] if metadata else asset["size"]
        require(asset["size"] == size and (metadata or 0 < size <= limit), f"Unexpected asset size for {name}")
        if metadata and destination.is_file():
            verify_asset(destination, metadata)
            return
        with urllib.request.urlopen(uri.geturl(), timeout=35) as response:
            resolved = urllib.parse.urlsplit(response.geturl())
            require(resolved.scheme == "https" and
                    (resolved.hostname == "github.com" or resolved.hostname.endswith(".githubusercontent.com")),
                    "Unexpected GitHub download redirect")
            receive(response, destination, size, metadata["sha256"] if metadata else None)

    def eligible(self):
        for release in self.release_list():
            tag = release["tag_name"]
            folder = self.state / "downloads" / tag
            folder.mkdir(parents=True, exist_ok=True)
            for name in ("release.json", "release.json.sig"):
                self.download(release, name, folder / name)
            manifest = verified_manifest(folder, self.state / "allowed-signers", tag)
            if self.record["current"] in manifest["compatible_from"]:
                return release, folder, manifest
        return None

    def stage(self, entry, folder, manifest, report):
        tag = manifest["tag"]
        retain = {"ops.tar.gz"}
        for role in MONGO_ROLES:
            for component, identity in report["nodes"][role]["images"].items():
                if manifest["images"][component] != identity:
                    retain.add(f"{component}.tar.gz")
        available = shutil.disk_usage(self.state).free
        require(available > sum(manifest["assets"][name]["size"] for name in retain) + (1 << 30),
                "Insufficient coordinator space to stage the release")
        for name in sorted(retain):
            self.download(entry, name, folder / name, metadata=manifest["assets"][name])
        changes = {}
        for role in MONGO_ROLES:
            current = report["nodes"][role]["images"]
            wanted = {"release.json", "release.json.sig", "ops.tar.gz"}
            wanted.update(name for name in retain & ASSETS if name != "ops.tar.gz"
                          and name.removesuffix(".tar.gz") in current
                          and current[name.removesuffix(".tar.gz")] != manifest["images"][name.removesuffix(".tar.gz")])
            for name in ("release.json", "release.json.sig", *sorted(wanted & ASSETS)):
                path = folder / name
                self.node(role, "push", tag=tag, name=name, size=path.stat().st_size, path=path)
            changes[role] = self.node(role, "prepare", tag=tag)
        return changes

    def current_vip(self):
        holders = [role for role in WEB_ROLES if self.node(role, "vip-info")]
        require(len(holders) == 1, "Unable to identify a unique VIP owner")
        return holders[0]

    def holds(self, tag, enabled):
        for role in WEB_ROLES:
            self.node(role, "hold", tag=tag, crawler=enabled, backup=enabled)

    def check_window(self):
        if self.immediate:
            return
        now = dt.datetime.now(HK).time()
        start = dt.time.fromisoformat(self.config["window_start"])
        stop = dt.time.fromisoformat(self.config["window_end"])
        if not start <= now < stop:
            raise Deferred("Outside the Hong Kong maintenance window")

    def change(self, tag, role, group, *, rollback=False):
        if not rollback:
            self.check_window()
            pending = self.record["pending"]
            pending["steps"].append([role, group])
            self.save(pending=pending)
        log(f"{'Restore' if rollback else 'Update'} {role} {group}")
        self.node(role, "apply", tag=tag, group=group, rollback=rollback)

    def web_change(self, tag, target, groups, *, rollback=False):
        other = next(role for role in WEB_ROLES if role != target)
        self.node(other, "readyz")
        if not rollback:
            self.check_window()
        for role in WEB_ROLES:
            self.node(role, "drain", tag=tag, target=target)
        wait_for(lambda: all(self.node(role, "route") == other
                             and self.node(role, "runtime", target=target)["sessions"] == 0
                             for role in WEB_ROLES), 120, "Could not drain the web backend")
        for group in groups:
            for role in WEB_ROLES:
                self.node(role, "drain", tag=tag, target=target)
            self.change(tag, target, group, rollback=rollback)
        wait_for(lambda: self.node(target, "readyz"), 90, "Updated backend did not become ready")
        for role in WEB_ROLES:
            self.node(role, "ready", tag=tag, target=target)
        self.node("primary", "route", public=True)
        self.node("primary", "legacy")

    def edge_change(self, tag, target, *, rollback=False):
        other = next(role for role in WEB_ROLES if role != target)
        self.node(other, "readyz")
        self.node(other, "route")
        withdraw = self.current_vip() == target
        if not rollback:
            self.check_window()
        if withdraw:
            self.node(target, "vip", tag=tag, pause=True)
            wait_for(lambda: self.current_vip() == other, 20, "VIP did not move to the other web node")
            self.node(other, "route", public=True)
        try:
            self.change(tag, target, "edge", rollback=rollback)
            self.node(target, "route")
        finally:
            if withdraw:
                self.node(target, "vip", tag=tag, pause=False)
        self.node("primary", "route", public=True)
        self.node("primary", "legacy")

    def mongo_status(self, require_all=True):
        state = self.node("primary", "mongo", action="cluster-status")
        return self.have_quorum(state, require_all=require_all)

    def roll_mongo(self, tag, roles, *, rollback=False):
        remaining = set(roles)
        while remaining:
            if not rollback:
                self.check_window()
            self.holds(tag, True)
            leader = self.mongo_status(require_all=not rollback)
            options = [role for role in ("third", "standby", "primary") if role in remaining and role != leader]
            if not options:
                require(remaining == {leader}, "No safe MongoDB step is available")
                if not rollback:
                    self.check_window()
                # A network close can be the success outcome of replSetStepDown.
                try:
                    self.node(leader, "step-down", tag=tag)
                except UpdateError:
                    pass
                wait_for(lambda: self.mongo_status(require_all=True) != leader, 50, "MongoDB election did not complete")
                continue
            target = options[0]
            self.change(tag, target, "mongo", rollback=rollback)
            wait_for(lambda: self.mongo_status() in MONGO_ROLES, 120, "MongoDB member did not catch up")
            self.node("primary", "mongo", action="write")
            remaining.remove(target)

    def release_drains(self, tag, *, strict=True):
        for role in WEB_ROLES:
            for target in WEB_ROLES:
                try:
                    self.node(role, "ready", tag=tag, target=target)
                except UpdateError:
                    if strict:
                        raise

    def finalize_recovery(self, pending):
        tag = pending["tag"]
        self.holds(tag, True)
        steps = pending["steps"]
        # Restore the potentially failed web backend before touching the other.
        web_order = list(dict.fromkeys(role for role, group in reversed(steps) if group in ("web", "ingress")))
        for role in web_order:
            groups = [group for group in ("web", "ingress") if [role, group] in steps]
            self.web_change(tag, role, groups, rollback=True)
        self.release_drains(tag, strict=False)
        for role, group in reversed(steps):
            if group == "edge":
                self.edge_change(tag, role, rollback=True)
            elif group not in ("web", "ingress", "mongo"):
                self.change(tag, role, group, rollback=True)
        mongos = {role for role, group in steps if group == "mongo"}
        if mongos:
            self.roll_mongo(tag, mongos, rollback=True)
        self.holds(tag, False)
        report = self.check(detect_drift=False)
        require(self.expected(report["nodes"]) == pending["expected"], "Restored images differ from last verified release")
        self.save(current=pending["base"], expected=pending["expected"], pending=None,
                  previous=pending.get("rollback_before"), last="Restored " + pending["base"])

    def activate(self, tag, changes, manifest, before):
        previous = self.record["current"]
        expected = self.expected(before["nodes"])
        self.save(pending={"tag": tag, "base": previous, "expected": expected, "steps": [],
                           "rollback_before": self.record.get("previous")}, last="Activating " + tag)
        try:
            self.holds(tag, True)
            wait_for(lambda: all(self.node(role, "idle") for role in WEB_ROLES)
                     and not self.node("primary", "mongo", action="jobs")["crawlerActive"],
                     150, "Crawler or backup has not finished")
            mongo_roles = [role for role in MONGO_ROLES if changes[role].get("mongo")]
            if mongo_roles:
                require(manifest["mongo_rollback_verified"], "MongoDB patch requires an approved rollback rehearsal")
                require(all(tuple(map(int, before["nodes"][role]["mongo"]["version"].split("."))) <=
                            tuple(map(int, manifest["mongo_version"].split("."))) for role in MONGO_ROLES),
                        "The release would downgrade MongoDB")
                self.roll_mongo(tag, mongo_roles)
            first = next(role for role in WEB_ROLES if role != before["publicBackend"])
            for role in (first, before["publicBackend"]):
                self.holds(tag, True)
                groups = [group for group in ("web", "ingress") if changes[role].get(group)]
                if groups:
                    self.web_change(tag, role, groups)
                if changes[role].get("edge"):
                    self.edge_change(tag, role)
                for group in ("crawler", "backup", "alerts", "common", "receiver"):
                    if changes[role].get(group):
                        self.change(tag, role, group)
            for group in ("common", "receiver"):
                if changes["third"].get(group):
                    self.change(tag, "third", group)
            final = self.check(detect_drift=False)
            for name in MONGO_ROLES:
                for component, identity in final["nodes"][name]["images"].items():
                    require(identity == manifest["images"][component], f"{name} {component} did not converge")
            self.node("primary", "mongo", action="write")
            require(not self.node("primary", "mongo", action="jobs")["crawlerActive"],
                    "Crawler started during the maintenance hold")
            self.holds(tag, False)
        except (UpdateError, OSError, ValueError, subprocess.TimeoutExpired) as error:
            pending = self.record["pending"]
            self.save(last=f"Update interrupted: {error}")
            if pending["steps"]:
                self.save(failed=[*self.record["failed"], tag])
            try:
                self.finalize_recovery(pending)
            except (UpdateError, OSError, ValueError, subprocess.TimeoutExpired) as recovery:
                self.release_drains(tag, strict=False)
                raise UpdateError(f"{error}. Recovery requires attention: {recovery}") from recovery
            raise
        last_transaction = self.record["pending"]
        last_transaction.pop("rollback_before", None)
        self.save(current=tag, previous=last_transaction, pending=None, highest=version(tag),
                  expected=self.expected(final["nodes"]), last="Verified " + tag)
        keep = {tag}
        if previous != "installed-baseline":
            keep.add(previous)
        for role in MONGO_ROLES:
            try:
                self.node(role, "prune", tag=tag, keep=sorted(keep))
            except UpdateError as error:
                log(f"Retention deferred on {role}: {error}")
        for entry in (self.state / "downloads").iterdir():
            if entry.is_dir() and not entry.is_symlink() and TAG.fullmatch(entry.name):
                shutil.rmtree(entry)
        log(f"All relevant hosts verified at {tag}")

    def rollback(self):
        pending = self.record["pending"] or self.record["previous"]
        require(pending, "No completed update or interrupted transaction to roll back")
        self.save(pending=pending, last="Recovering " + pending["tag"])
        self.finalize_recovery(pending)

    def run(self):
        if self.record["pending"]:
            self.rollback()
            return
        self.check_window()
        try:
            report = self.check(tonight=True)
        except UpdateError as error:
            self.save(last=f"Preflight deferred: {error}", last_check=dt.datetime.now(HK).isoformat())
            raise Deferred(str(error)) from error
        release = self.eligible()
        if not release:
            self.save(last="No approved compatible release", last_check=dt.datetime.now(HK).isoformat())
            log("No approved compatible release")
            return
        entry, folder, manifest = release
        try:
            changes = self.stage(entry, folder, manifest, report)
        except (UpdateError, OSError, ValueError, subprocess.TimeoutExpired) as error:
            self.save(last=f"Staging failed: {error}", last_check=dt.datetime.now(HK).isoformat())
            raise
        self.check_window()
        self.activate(manifest["tag"], changes, manifest, report)


def update_menu(controller):
    require(sys.stdin.isatty(), "Open an interactive terminal for the update menu, or pass a command such as check")
    start, stop = controller.config["window_start"], controller.config["window_end"]
    log(f"CITIC_VULNEWS 正式更新（香港時間 {start}–{stop} 為維護窗口）")
    log("1. 立即更新\n2. 維護窗口更新\n0. 取消")
    while True:
        try:
            choice = input("請選擇 [1/2/0] ").strip()
        except (EOFError, KeyboardInterrupt):
            choice = "0"
        if choice in ("0", "1", "2"):
            break
        log("請輸入 1、2 或 0。")
    if choice == "0":
        log("已取消。")
        return
    if choice == "2":
        try:
            controller.check_window()
        except Deferred:
            log("目前不在維護窗口。以下是自動更新排程（香港時間）。")
            subprocess.run(
                ["/usr/bin/systemctl", "list-timers", "--all", "--full", "--no-pager", UPDATE_TIMER],
                env={**os.environ, "TZ": HK.key}, timeout=15, check=True,
            )
            return
    service = IMMEDIATE_SERVICE if choice == "1" else UPDATE_SERVICE
    subprocess.run(["/usr/bin/systemctl", "start", "--no-block", service], timeout=15, check=True)
    log("已提交更新工作。查看執行結果可用以下指令。")
    log(f"sudo journalctl -u {service} -n 30 --no-pager")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", default="menu",
                        choices=("menu", "check", "status", "initialize", "run", "run-now", "rollback"))
    args = parser.parse_args(argv)
    os.umask(0o077)
    require(os.geteuid() == 0, "Run using sudo on the update coordinator")
    config = read_json(CONFIG)
    if args.command == "menu":
        update_menu(Coordinator(config, STATE))
        return
    if args.command == "status":
        controller = Coordinator(config, STATE)
        log(json.dumps(controller.record, indent=2, sort_keys=True))
        return
    immediate = args.command == "run-now"
    if immediate:
        log("Manual immediate update requested; release and preflight checks apply")
    with lock(STATE / "controller.lock"):
        controller = Coordinator(config, STATE, immediate=immediate)
        if args.command in ("check", "initialize"):
            report = controller.check()
            if args.command == "initialize":
                require("expected" not in controller.record, "An installed baseline already exists")
                controller.save(expected=controller.expected(report["nodes"]), last="Installed baseline",
                                last_check=dt.datetime.now(HK).isoformat())
            log(json.dumps(report, indent=2, sort_keys=True))
        elif args.command in ("run", "run-now"):
            controller.run()
        else:
            controller.rollback()


if __name__ == "__main__":
    try:
        main()
    except Deferred as error:
        log(f"Update deferred: {error}")
    except (UpdateError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        log(f"Update failed: {error}")
        raise SystemExit(1)
