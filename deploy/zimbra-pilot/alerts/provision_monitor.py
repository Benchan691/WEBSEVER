#!/usr/bin/env python3
"""Provision the read-only Testnews monitor identity on the dedicated replica set."""

import argparse
import json
from pathlib import Path
import re

from pymongo import MongoClient
from pymongo.errors import PyMongoError


USER = "testnews_alerts_monitor"
DATABASE = "web_zimbra_test"
COLLECTIONS = {"__pilot_ha", "maintenance_alert_settings"}
CONCERN = {"w": "majority", "j": True, "wtimeout": 5000}


def provision(config, admin_env, credentials):
    names = sorted(f"{node['mongo_host']}:27117" for node in config["nodes"].values())
    if len(names) != 3 or len(set(names)) != 3 or any(
            not re.fullmatch(r"[a-z0-9-]+\.testnews\.test:27117", name) for name in names):
        raise ValueError("Expected the three Testnews MongoDB endpoints.")
    if credentials.get("username") != USER or not re.fullmatch(r"[0-9a-f]{64}", credentials.get("password", "")):
        raise ValueError("Supply the dedicated monitoring identity and a random 32-byte hex password.")
    options = dict(tls=True, tlsCAFile=config["mongo_ca"], authSource="admin", replicaSet="testnews",
                   serverSelectionTimeoutMS=5000, connectTimeoutMS=2500)
    with MongoClient(names, username=admin_env["MONGO_INITDB_ROOT_USERNAME"],
                     password=admin_env["MONGO_INITDB_ROOT_PASSWORD"], **options) as root:
        admin = root.admin
        topology = admin.command("replSetGetConfig")["config"]
        if topology["_id"] != "testnews" or sorted(member["host"] for member in topology["members"]) != names:
            raise ValueError("Provided endpoints do not match the Testnews replica set.")
        roles = admin.command("rolesInfo", USER, showPrivileges=True)["roles"]
        if roles:
            existing = roles[0]
            privileges = existing["privileges"]
            if (existing["roles"] or len(privileges) != len(COLLECTIONS)
                    or {item["resource"].get("collection") for item in privileges} != COLLECTIONS
                    or any(item["resource"].get("db") != DATABASE or item["actions"] != ["find"] for item in privileges)):
                raise ValueError("Unexpected existing monitoring role.")
        else:
            privileges = [{"resource": {"db": DATABASE, "collection": name}, "actions": ["find"]}
                          for name in sorted(COLLECTIONS)]
            admin.command("createRole", USER, privileges=privileges, roles=[], writeConcern=CONCERN)
        assignment = [{"role": USER, "db": "admin"}]
        users = admin.command("usersInfo", USER)["users"]
        if users:
            if users[0]["roles"] != assignment:
                raise ValueError("Unexpected existing monitoring user.")
        else:
            admin.command("createUser", USER, pwd=credentials["password"], roles=assignment, writeConcern=CONCERN)
    with MongoClient(names, **credentials, **options) as monitor:
        result = monitor[DATABASE].command({
            "find": "__pilot_ha", "filter": {"_id": "quorum"}, "limit": 1,
            "readConcern": {"level": "linearizable"}, "maxTimeMS": 2000,
        })
        if not any(row.get("enabled") is True for row in result["cursor"]["firstBatch"]):
            raise ValueError("Testnews write quorum probe is missing.")
    print("Testnews read-only monitoring user verified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin-env", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--credentials", required=True, type=Path)
    args = parser.parse_args()
    try:
        env = dict(line.split("=", 1) for line in args.admin_env.read_text().splitlines()
                   if "=" in line and not line.lstrip().startswith("#"))
        provision(json.loads(args.config.read_text()), env, json.loads(args.credentials.read_text())["mongo"])
    except PyMongoError as error:
        parser.exit(1, f"MongoDB provisioning failed ({type(error).__name__}, code {getattr(error, 'code', None)}).\n")
    except (KeyError, ValueError, OSError) as error:
        parser.exit(1, f"Monitor provisioning failed ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
