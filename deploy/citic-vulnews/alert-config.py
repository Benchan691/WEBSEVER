#!/usr/bin/env python3
"""Copy the verified company relay configuration into the dedicated monitor."""

import argparse
import json
from pathlib import Path
import shutil


BASE = Path("/etc/citic-vulnews-alerts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("topology", type=Path)
    parser.add_argument("node", choices=("primary", "standby"))
    parser.add_argument("vip")
    parser.add_argument("--verified-relay", type=Path, required=True)
    args = parser.parse_args()
    topology = json.loads(args.topology.read_text())
    smtp = json.loads((args.verified_relay / "config.json").read_text())["smtp"]
    hosts = ["127.0.0.1 localhost", "::1 localhost"]
    nodes = {}
    for role in ("primary", "standby", "third"):
        target = topology[role]
        row = {"address": target.get("lan_ip", target["tail_ip"]),
               "mongo_host": f"mongo-{role}.citic-vulnews.internal"}
        names = [row["mongo_host"]]
        if role != "third":
            row["backend_host"] = f"web-{role}.citic-vulnews.internal"
            names.append(row["backend_host"])
        hosts.append(" ".join([row["address"], *names]))
        nodes[role] = row
    for line in (args.verified_relay / "hosts").read_text().splitlines():
        fields = line.partition("#")[0].split()
        if fields and smtp["host"].lower() in [name.lower() for name in fields[1:]]:
            hosts.append(" ".join(fields))
    shutil.copyfile(smtp["ca_file"], BASE / "smtp-ca.pem")
    smtp["ca_file"] = str(BASE / "smtp-ca.pem")
    smtp["app_name"] = "CITIC_VULNEWS"
    config = {"deployment": "citic-vulnews", "node": args.node, "vip": args.vip, "nodes": nodes,
              "entry_ca": "/etc/citic-vulnews-edge/client-ca.pem", "backend_ca": "/etc/citic-vulnews-edge/backend-ca.pem",
              "mongo_ca": str(BASE / "mongo-ca.pem"), "ssh_known_hosts": str(BASE / "known-hosts"), "smtp": smtp}
    (BASE / "hosts").write_text("\n".join(hosts) + "\n")
    (BASE / "config.json").write_text(json.dumps(config, indent=2) + "\n")


if __name__ == "__main__":
    main()
