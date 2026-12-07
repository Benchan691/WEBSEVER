from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.client import HTTPSConnection, HTTPException
import json
import socket
import ssl
import subprocess

from pymongo import MongoClient, ReadPreference
from pymongo.errors import OperationFailure, PyMongoError
from pymongo.read_concern import ReadConcern

from alert_state import validate_settings


@dataclass(frozen=True)
class Result:
    ok: bool
    contact: bool
    error: str = ""
    status: int | None = None


def network_result(error, port):
    if isinstance(error, ssl.SSLCertVerificationError):
        return Result(False, True, f"TLS verification failed on port {port}")
    if isinstance(error, ssl.SSLError):
        return Result(False, True, f"TLS connection failed on port {port}")
    if isinstance(error, TimeoutError):
        return Result(False, False, f"Connection timed out on port {port}")
    if isinstance(error, ConnectionRefusedError):
        return Result(False, False, f"Connection refused on port {port}")
    return Result(False, False, f"Connection failed on port {port}")


def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=2):
            return Result(True, True)
    except OSError as error:
        return network_result(error, port)


def https(host, port, context):
    connection = HTTPSConnection(host, port, timeout=4, context=context)
    try:
        connection.request("GET", "/readyz")
        response = connection.getresponse()
        return Result(response.status == 200, True, f"/readyz returned HTTP {response.status}", response.status)
    except HTTPException:
        return Result(False, True, "HTTPS response was invalid")
    except OSError as error:
        return network_result(error, port)
    finally:
        connection.close()


def peer_status(host, key, known_hosts, account="testnews-watch"):
    ssh = tcp(host, 22)
    if not ssh.ok:
        return ssh, None
    try:
        output = subprocess.check_output([
            "ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=2",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
            "-i", key, "-l", account, host, "status",
        ], timeout=4, stderr=subprocess.DEVNULL)
        status = json.loads(output) if len(output) < 8192 else None
        if not isinstance(status, dict) or not status or any(not isinstance(data, dict) for data in status.values()):
            raise ValueError("Invalid peer status.")
        return ssh, status
    except (subprocess.SubprocessError, ValueError, OSError):
        return Result(False, True, "Read-only SSH status check failed"), None


def mongo_error(error):
    if isinstance(error, OperationFailure) and error.code in {13, 18}:
        return Result(False, True, "MongoDB denied the monitoring query")
    # Do not place driver output or connection strings in alerts or the journal.
    category = str(error).lower()
    if "certificate" in category or "ssl" in category or "tls" in category:
        return Result(False, True, "MongoDB TLS verification failed")
    if "connection refused" in category:
        return Result(False, False, "MongoDB connection refused")
    if getattr(error, "timeout", False) or "timed out" in category:
        return Result(False, False, "MongoDB check timed out")
    if isinstance(error, OperationFailure):
        return Result(False, True, f"MongoDB returned error {error.code}")
    return Result(False, False, "MongoDB connection failed")


class MongoChecks:
    def __init__(self, nodes, ca_file, credentials, production=False):
        self.name = "citic-vulnews" if production else "testnews"
        self.web = "web" if production else "web_zimbra_test"
        port = 27217 if production else 27117
        options = dict(tls=True, tlsCAFile=ca_file, serverSelectionTimeoutMS=2500,
                       connectTimeoutMS=2000, timeoutMS=4000, appname=f"{self.name}-maintenance-alerts")
        endpoints = {role: f"{node['mongo_host']}:{port}" for role, node in nodes.items()}
        self.members = {
            role: MongoClient(endpoint, directConnection=True, **options)
            for role, endpoint in endpoints.items()
        }
        self.cluster = MongoClient(
            list(endpoints.values()), replicaSet=self.name, authSource="admin",
            username=credentials["username"], password=credentials["password"], **options,
        )

    def member(self, role):
        try:
            hello = self.members[role].admin.command("hello", read_preference=ReadPreference.NEAREST)
        except PyMongoError as error:
            return mongo_error(error)
        if hello.get("setName") != self.name:
            return Result(False, True, "MongoDB is in an unexpected replica set")
        if hello.get("isWritablePrimary") or hello.get("secondary"):
            return Result(True, True)
        return Result(False, True, "MongoDB is neither PRIMARY nor SECONDARY")

    def policy(self):
        collection = self.cluster[self.web].get_collection(
            "maintenance_alert_settings", read_concern=ReadConcern("majority"),
        )
        return validate_settings(collection.find_one({"_id": "settings"}, max_time_ms=2000))

    def majority(self):
        try:
            result = self.cluster[self.web].command({
                "find": "__pilot_ha", "filter": {"_id": "quorum"}, "hint": "_id_", "limit": 1,
                "singleBatch": True, "readConcern": {"level": "linearizable"}, "maxTimeMS": 2000,
            })
        except PyMongoError as error:
            failure = mongo_error(error)
            return Result(False, failure.contact, f"Write quorum check failed. {failure.error}")
        if any(item.get("enabled") is True for item in result["cursor"]["firstBatch"]):
            return Result(True, True)
        return Result(False, True, "The write quorum probe is missing")


def alert(title, target, error, impact, action):
    return dict(title=title, target=target, error=error, impact=impact, action=action)


def crawler(status, project="zimbra-pilot"):
    timer = status.get(f"{project}-crawler.timer", {})
    service = status.get(f"{project}-crawler.service", {})
    if timer.get("ActiveState") != "active":
        return Result(False, True, f"{project}-crawler.timer is inactive or missing")
    if service.get("LoadState") != "loaded":
        return Result(False, True, f"{project}-crawler.service is missing")
    result = service.get("Result")
    if result == "success" and service.get("ActiveState") != "failed":
        return Result(True, True)
    code = service.get("ExecMainStatus", "")
    if result in {"exit-code", "signal", "core-dump"} and code.isdecimal():
        return Result(False, True, f"Last crawler run ended with {result} {code}")
    if result == "timeout":
        return Result(False, True, "Last crawler run timed out")
    return Result(False, True, "Last crawler run failed")


def unit(status, name):
    running = status.get(name, {}).get("ActiveState") == "active"
    return Result(running, True, "Service is inactive or missing")


class Checks:
    def __init__(self, config, mongo, ssh_identity):
        self.config = config
        self.mongo = mongo
        self.ssh_identity = ssh_identity
        self.backend_tls = ssl.create_default_context(cafile=config["backend_ca"])
        self.entry_tls = ssl.create_default_context(cafile=config["entry_ca"])
        self.pool = ThreadPoolExecutor(max_workers=8)

    def run(self):
        config = self.config
        production = config.get("deployment") == "citic-vulnews"
        project = "citic-vulnews" if production else "zimbra-pilot"
        name = "CITIC_VULNEWS" if production else "Testnews"
        edge = "citic-vulnews" if production else "testnews"
        web_port = 19203 if production else 19103
        mongo_port = 27217 if production else 27117
        status_user = "citic-watch" if production else "testnews-watch"
        nodes = config["nodes"]
        peer = "primary" if config["node"] == "standby" else "standby"
        peer_address = nodes[peer]["address"]
        web = self.pool.submit(https, nodes[peer]["backend_host"], web_port, self.backend_tls)
        entry = self.pool.submit(https, config["vip"], 443, self.entry_tls)
        members = {role: self.pool.submit(self.mongo.member, role) for role in nodes}
        majority = self.pool.submit(self.mongo.majority)
        snapshot = self.pool.submit(peer_status, peer_address, self.ssh_identity, config["ssh_known_hosts"], status_user)
        third_host = self.pool.submit(tcp, nodes["third"]["address"], 22) if peer == "primary" else None
        web, entry, majority = web.result(), entry.result(), majority.result()
        members = {role: probe.result() for role, probe in members.items()}
        ssh, units = snapshot.result()
        observed = {}
        online = sum(result.ok for result in members.values())
        impact = (
            ("Shared website is responding. " if entry.ok else "Shared website is not ready. ")
            + (f"MongoDB is writable with {online} of 3 members healthy." if majority.ok
               else "MongoDB write availability could not be verified.")
        )

        def add(key, result, title, target, action, suppressed=False):
            observed[key] = (None if suppressed else result.ok,
                             alert(title, target, result.error, impact, action))

        def host(role, checks, transport):
            alive = any(check.contact for check in checks)
            label = role.capitalize()
            add(f"{role}:host", Result(alive, alive, f"Host did not answer {transport} checks"),
                f"{label} host unreachable", nodes[role]["address"], f"Check power and network access for the {role} host.")
            add(f"{role}:mongo", members[role], f"{label} MongoDB unavailable", f"{nodes[role]['address']}:{mongo_port}",
                f"Check the {project}-mongo-1 container on the {role} host.", suppressed=not alive)
            return alive

        alive = host(peer, [ssh, web, members[peer]], "SSH, web, or MongoDB")
        label = peer.capitalize()
        add(f"{peer}:web", web, f"{label} webserver unavailable", f"{peer_address}:{web_port}",
            f"Check the {project}-web-1 container and {name} LAN ingress on the {peer} host.",
            suppressed=not alive or (web.status == 503 and not majority.ok))
        if units is None:
            add(f"{peer}:status", ssh, f"{label} service status unavailable", peer_address,
                f"Check the restricted SSH status session on the {peer} host.", suppressed=not alive)
            for suffix in ("crawler", "edge", "vip-agent", "monitor"):
                observed[f"{peer}:{suffix}"] = (None, {})
        else:
            observed[f"{peer}:status"] = (True, {})
            add(f"{peer}:crawler", crawler(units, project), f"{label} Cyberclawer unavailable", peer_address,
                f"Check {project}-crawler.timer and the crawler service journal on the {peer} host.")
            for suffix, name, title in (
                ("edge", f"{edge}-edge.service", "HTTPS gateway"),
                ("vip-agent", f"{edge}-vip-agent.service" if production else "testnews-edge-keepalived.service", "floating IP service"),
                ("monitor", f"{edge}-maintenance-alerts.service", "maintenance monitor"),
            ):
                add(f"{peer}:{suffix}", unit(units, name), f"{label} {title} unavailable", peer_address,
                    f"Check {name} on the {peer} host.")
        if third_host is not None:
            host("third", [third_host.result(), members["third"]], "SSH or MongoDB over Tailscale")
            add("cluster:https", entry, f"Shared {name} HTTPS unavailable", f"{config['vip']}:443",
                f"Check the floating IP and both {name} web backends.", suppressed=entry.status == 503 and not majority.ok)
            add("cluster:quorum", majority, "MongoDB write quorum unavailable", f"{name} replica set",
                f"Check the three {name} MongoDB members and verify the elected primary.")
        return observed
