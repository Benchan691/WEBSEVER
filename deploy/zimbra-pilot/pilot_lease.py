"""Short-lived permission for the Testnews primary's pilot services."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request


LEASE_SECONDS = 15
RENEW_SECONDS = 5
ISOLATION_SECONDS = 25
NANOSECONDS = 1_000_000_000
LOCAL_LEASE = Path("/run/zimbra-pilot-primary-lease.json")


def boottime():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def atomic_json(path, data, *, durable=True):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as handle:
        temp = Path(handle.name)
        try:
            json.dump(data, handle)
            handle.write("\n")
            handle.flush()
            if durable:
                os.fsync(handle.fileno())
            os.replace(temp, path)
            if durable:
                fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def lease_valid(path=LOCAL_LEASE):
    try:
        grant = json.loads(path.read_text())
        return (grant["boot_id"] == boot_id()
                and type(grant["expires_at"]) is int
                and boottime() < grant["expires_at"])
    except (OSError, TypeError, ValueError, KeyError):
        return False


def eligible(home):
    try:
        return ((home / "role").read_text().strip() == "active"
                and not (home / "state/primary-fenced").exists())
    except OSError:
        return False


def docker_available():
    for unit in ("snap.docker.dockerd.service", "docker.service"):
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "--quiet", unit], check=False,
                stdin=subprocess.DEVNULL, timeout=2,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0:
            return True
    return False


def mongo_status(home):
    try:
        result = subprocess.run(
            [str(home / "pilot-mongo"), "health"], cwd=home, text=True,
            capture_output=True, check=False, stdin=subprocess.DEVNULL, timeout=5,
        )
        health = json.loads(result.stdout)
        return {
            "db_reachable": health.get("db_reachable") is True,
            "writable": health.get("writable") is True,
            "maintenance": health.get("maintenance") is True,
        }
    except (OSError, subprocess.TimeoutExpired, TypeError, ValueError):
        return {"db_reachable": False, "writable": False, "maintenance": False}


def ingress_ready(expected_node):
    try:
        request = urllib.request.Request("http://127.0.0.1:19101/healthz")
        transport = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
        )
        with transport.open(request, timeout=2) as response:
            return response.status == 200 and response.headers.get("X-Testnews-Node") == expected_node
    except (OSError, ValueError):
        return False


def connector_ready(home, config):
    command = [
        "bash", "-c",
        '. ./transport; pilot_compose --profile https exec -T tailscale sh -c '
        "'tailscale status --json && "
        "printf \"\\n--PILOT-TAILSCALE-SERVE--\\n\" && "
        "tailscale serve status --json'",
    ]
    try:
        result = subprocess.run(
            command, cwd=home, text=True, capture_output=True, check=False,
            stdin=subprocess.DEVNULL, timeout=6,
        )
        if result.returncode != 0:
            return False
        status_text, separator, serve_text = result.stdout.partition("--PILOT-TAILSCALE-SERVE--")
        if not separator:
            return False
        status = json.loads(status_text)
        serve = json.loads(serve_text)
        hostname = urllib.parse.urlsplit(config["health_url"]).hostname
        service = serve["Services"][config["service"]]
        endpoint = service["Web"][hostname + ":443"]["Handlers"]["/"]
        return (
            status.get("BackendState") == "Running"
            and service["TCP"]["443"]["HTTPS"] is True
            and endpoint["Proxy"] == "http://127.0.0.1:19101"
        )
    except (OSError, subprocess.TimeoutExpired, TypeError, ValueError, KeyError):
        return False


def primary_status(home, config):
    docker = docker_available()
    if not docker:
        return {
            "protocol": 1, "docker": False, "db_reachable": False,
            "writable": False, "maintenance": False,
            "web": False, "connector": False, "renewable": False, "health_busy": False,
        }
    lock_path = home / "state/primary-health-probe.lock"
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock_path.open("a") as lock_file:
        os.fchmod(lock_file.fileno(), 0o600)
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return {
                        "protocol": 1, "docker": True, "db_reachable": False,
                        "writable": False, "maintenance": False,
                        "web": False, "connector": False, "renewable": False,
                        "health_busy": True,
                    }
                time.sleep(0.05)
        try:
            mongo = mongo_status(home)
            web = ingress_ready(config.get("expected_node", ""))
            connector = connector_ready(home, config)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)
    return {
        "protocol": 1, "docker": True, **mongo,
        "web": web, "connector": connector,
        "renewable": mongo["writable"] and connector,
        "health_busy": False,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def renew(home, config):
    try:
        if not eligible(home) or not primary_status(home, config)["renewable"]:
            return None
        url = urllib.parse.urlsplit(config["url"])
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.path != "/internal/primary-lease" or url.query or url.fragment):
            return None
        start = boottime()
        context = ssl.create_default_context(cafile=config["ca_file"])
        transport = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=context),
        )
        token = Path(config["token_file"]).read_text().strip()
        request = urllib.request.Request(
            config["url"], method="POST", headers={"Authorization": "Bearer " + token},
        )
        with transport.open(request, timeout=2) as response:
            if response.status != 200 or json.loads(response.read(128)) != {"valid_for": LEASE_SECONDS}:
                return None
        # A delayed response cannot extend the permit past the original request window.
        return {"boot_id": boot_id(), "expires_at": start + LEASE_SECONDS * NANOSECONDS}
    except (OSError, TypeError, ValueError, KeyError):
        return None


def stop_writers(home):
    LOCAL_LEASE.unlink(missing_ok=True)
    try:
        result = subprocess.run(
            [str(home / "pilot-mongo"), "lease-stop"], cwd=home, timeout=8,
            stdin=subprocess.DEVNULL, check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def daemon(home):
    try:
        config = json.loads((home / "primary-lease.json").read_text())
    except (OSError, ValueError):
        config = {}
    renewal = None
    next_renewal = next_stop = 0
    stopped = False
    with ThreadPoolExecutor(max_workers=1) as worker:
        while True:
            current = boottime()
            active = eligible(home)
            if renewal is not None and renewal.done():
                grant = renewal.result()
                renewal = None
                if active and grant and boottime() < grant["expires_at"]:
                    atomic_json(LOCAL_LEASE, grant, durable=False)
            if active and renewal is None and current >= next_renewal:
                renewal = worker.submit(renew, home, config)
                next_renewal = current + RENEW_SECONDS * NANOSECONDS
            if active and lease_valid():
                stopped = False
            elif current >= next_stop:
                if not stopped:
                    print("Primary lease unavailable. Stopping Testnews writers.", flush=True)
                stopped = stop_writers(home)
                delay = RENEW_SECONDS if stopped else 1
                next_stop = boottime() + delay * NANOSECONDS
            time.sleep(0.25)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("valid", "renew", "health", "daemon", "stop"))
    args = parser.parse_args()
    home = Path(__file__).resolve().parent
    if args.command == "valid":
        return 0 if lease_valid() else 1
    if args.command == "renew":
        # Preload a permit during deployment before the service starts watching writers.
        try:
            config = json.loads((home / "primary-lease.json").read_text())
            grant = renew(home, config)
            if grant and boottime() < grant["expires_at"]:
                atomic_json(LOCAL_LEASE, grant, durable=False)
                return 0
        except (OSError, TypeError, ValueError):
            pass
        return 1
    if args.command == "health":
        config = json.loads((home / "primary-lease.json").read_text())
        print(json.dumps(primary_status(home, config)))
        return 0
    if args.command == "stop":
        return 0 if stop_writers(home) else 1
    daemon(home)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
