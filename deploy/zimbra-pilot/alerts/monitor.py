#!/usr/bin/env python3
import argparse
import fcntl
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import sqlite3
import threading
import time
from uuid import uuid4

from pymongo.errors import PyMongoError

from alert_mail import Delivery, Relay, send
from alert_state import (CADENCE_SECONDS, addresses, finish_delivery, initialize, next_delivery, record)
from probes import Checks, MongoChecks, alert


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate(config):
    nodes = config["nodes"]
    production = config.get("deployment") == "citic-vulnews"
    suffix = "citic-vulnews.internal" if production else "testnews.test"
    if config["node"] not in {"primary", "standby"} or set(nodes) != {"primary", "standby", "third"}:
        raise ValueError("Configure the two Testnews web hosts and the third MongoDB member.")
    targets = [node["address"] for node in nodes.values()]
    aliases = [node["mongo_host"] for node in nodes.values()]
    if len(set(targets)) != 3 or len(set(aliases)) != 3 or any(
            not re.fullmatch(r"[a-z0-9-]+\." + re.escape(suffix), alias) for alias in aliases):
        raise ValueError("Supply distinct private addresses and MongoDB TLS aliases.")
    for role in ("primary", "standby"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", nodes[role]["backend_host"]):
            raise ValueError("Supply the TLS hostname of each Testnews web backend.")
    for address in [*targets, config["vip"]]:
        parsed = ipaddress.IPv4Address(address)
        if not parsed.is_private and parsed not in ipaddress.IPv4Network("100.64.0.0/10"):
            raise ValueError("Use private Testnews addresses.")
    return config


def heartbeat():
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.sendto(b"WATCHDOG=1", "\0" + address[1:] if address.startswith("@") else address)


def send_pending(path, relay, stopped):
    while not stopped.is_set():
        try:
            pending = next_delivery(path, time.time())
            if pending:
                settings, incident, remaining = pending
                delivery = send(relay, settings, incident, remaining) if remaining else Delivery(set(), set())
                finish_delivery(path, settings, incident, delivery, time.time())
        except (sqlite3.Error, OSError, ValueError) as error:
            logging.warning("Unable to process alert delivery (%s)", type(error).__name__)
        stopped.wait(2)


def monitor(path, checks, mongo, relay):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        initialize(path)
        stopped = threading.Event()
        worker = threading.Thread(target=send_pending, args=(path, relay, stopped), daemon=True)
        worker.start()
        cache_healthy = True
        try:
            while worker.is_alive():
                started = time.monotonic()
                observations = checks.run()
                try:
                    policy = mongo.policy()
                except (PyMongoError, ValueError) as error:
                    if cache_healthy:
                        logging.warning("Using the local alert settings cache (%s)", type(error).__name__)
                    policy = None
                if not cache_healthy and policy is not None:
                    logging.info("MongoDB alert settings sync recovered")
                cache_healthy = policy is not None
                record(path, observations, policy, time.time())
                heartbeat()
                stopped.wait(max(0, CADENCE_SECONDS - (time.monotonic() - started)))
            raise RuntimeError("Alert delivery worker stopped")
        finally:
            stopped.set()


def test_email(config, relay, mongo):
    settings = mongo.policy()
    recipients = addresses(settings)
    if not settings["to"] or relay is None:
        raise ValueError("Save a To address and configure the SMTP relay first.")
    role = config["node"]
    incident = {
        "id": uuid4().hex,
        "since": time.time(),
        "alert": alert(f"Delivery test from {role}", f"{relay.app_name} {role} monitor",
                       "This message verifies the configured maintenance email route.",
                       "Test message. No outage was reported.",
                       "Confirm this message reached the intended recipients."),
    }
    delivered = send(relay, settings, incident, recipients, test=True)
    print(json.dumps({"message_id": incident["id"], "accepted": len(delivered.accepted),
                      "requested": len(recipients), "error": delivered.error}))
    return 0 if len(delivered.accepted) == len(recipients) else 1


def main():
    parser = argparse.ArgumentParser(description="Check Testnews and notify maintenance recipients.")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("--state", type=Path, default=Path("/var/lib/testnews-maintenance-alerts/alerts.sqlite"))
    parser.add_argument("--identity", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--probe", action="store_true")
    mode.add_argument("--send-test", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    config = validate(load(args.config))
    credentials = load(args.credentials)
    mongo = MongoChecks(config["nodes"], config["mongo_ca"], credentials["mongo"],
                       production=config.get("deployment") == "citic-vulnews")
    relay = Relay(**config["smtp"], **credentials.get("smtp", {})) if config.get("smtp") else None
    if args.send_test:
        return test_email(config, relay, mongo)
    checks = Checks(config, mongo, args.identity)
    if args.probe:
        print(json.dumps(checks.run()))
        return 0
    monitor(args.state, checks, mongo, relay)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, ValueError, sqlite3.Error, PyMongoError) as error:
        logging.error("Maintenance monitor could not finish (%s)", type(error).__name__)
        raise SystemExit(1) from None
