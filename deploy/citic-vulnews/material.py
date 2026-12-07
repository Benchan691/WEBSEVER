#!/usr/bin/env python3
"""Create initial credentials and private bindings for a new CITIC_VULNEWS replica."""

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess


ROLES = ("primary", "standby", "third")
SCOPE = "citic-vulnews.internal"
MONGO_IMAGE = "mongo@sha256:b6421fd6d1c5ded6377b397d8983e2f82e2100dc5123332dcfda2065a472be5b"
INGRESS_IMAGE = "nginx@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3"


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def ca(path, name):
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1825",
            "-subj", f"/CN=CITIC_VULNEWS {name} CA", "-keyout", path / f"{name}.key",
            "-out", path / f"{name}.crt", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")


def certificate(pki, directory, prefix, signer, dns, usages):
    options = pki / f"{dns}.ext"
    options.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       f"extendedKeyUsage={usages}\nsubjectAltName=DNS:{dns}\n"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n")
    key = directory / f"{prefix}.key"
    crt = directory / f"{prefix}.crt"
    csr = pki / f"{dns}.csr"
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={dns}",
            "-out", csr, "-keyout", key)
    openssl("x509", "-req", "-days", "730", "-in", csr, "-CA", pki / f"{signer}.crt",
            "-CAkey", pki / f"{signer}.key", "-set_serial", f"0x{secrets.token_hex(16)}",
            "-extfile", options, "-out", crt)
    return key, crt


def envfile(path, options):
    path.write_text("".join(f"{key}={value}\n" for key, value in options.items()))


def validate(nodes):
    if set(nodes) != set(ROLES):
        raise ValueError("Supply the two web nodes and the third voter")
    addresses = []
    tail = ipaddress.IPv4Network("100.64.0.0/10")
    private = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    for role, node in nodes.items():
        tail_ip = ipaddress.IPv4Address(node["tail_ip"])
        if tail_ip not in tail:
            raise ValueError("Expected the voter network on each node")
        addresses.append(tail_ip)
        if role != "third":
            lan_ip = ipaddress.IPv4Address(node["lan_ip"])
            if not any(lan_ip in network for network in private) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", node["lan_interface"]):
                raise ValueError("Expected a private LAN and interface for each web node")
            addresses.append(lan_ip)
    if len(set(addresses)) != len(addresses):
        raise ValueError("Node addresses must be distinct")


def side_files(output, nodes, role, secrets_by_role):
    node = nodes[role]
    directory = output / role
    private = directory / "private"
    private.mkdir(parents=True, mode=0o700)
    (private / "operations").mkdir(mode=0o700)
    pki = output / "pki"
    key, crt = certificate(pki, private, "mongo", "mongo", f"mongo-{role}.{SCOPE}", "serverAuth,clientAuth")
    (private / "mongo-server.pem").write_bytes(crt.read_bytes() + key.read_bytes())
    key.unlink()
    crt.unlink()
    (private / "mongo-ca.pem").write_bytes((pki / "mongo.crt").read_bytes())
    (private / "mongo-keyfile").write_text(secrets_by_role["keyfile"] + "\n")
    if role != "third":
        certificate(pki, private, "backend", "backend", f"web-{role}.{SCOPE}", "serverAuth")
        (private / "backend-ca.pem").write_bytes((pki / "backend.crt").read_bytes())
    seeds = ",".join(f"mongo-{item}.{SCOPE}:27217" for item in ROLES)
    query = ("authSource=admin&replicaSet=citic-vulnews&tls=true&tlsCAFile=/run/citic-vulnews/mongo-ca.pem"
             "&w=majority&journal=true&wtimeoutMS=5000&serverSelectionTimeoutMS=5000")

    def uri(user):
        return f"mongodb://{user}:{secrets_by_role[user]}@{seeds}/?{query}"

    envfile(private / "mongo-admin.env", {
        "MONGO_INITDB_ROOT_USERNAME": "citic_admin", "MONGO_INITDB_ROOT_PASSWORD": secrets_by_role["citic_admin"],
    })
    (private / "mongo-tools.yml").write_text(json.dumps({"uri": uri("citic_admin")}) + "\n")
    for service in ("web", "crawler"):
        if role == "third":
            (private / f"{service}-mongo.env").touch()
        else:
            envfile(private / f"{service}-mongo.env", {"MONGO_URI": uri(f"citic_{service}")})
    (private / "web.env").touch()
    envfile(private / "runtime.env", {"RUST_SCHEDULER_ENABLED": "false"})
    peers = [item for item in ROLES if item != role]
    bindings = []
    if role == "third":
        mongo_ip = node["tail_ip"]
        bindings = [{"port": 27217, "address": mongo_ip, "peers": [
            {"interface": "tailscale0", "address": nodes[item]["tail_ip"]} for item in peers
        ]}]
        peer_addresses = [nodes[item]["tail_ip"] for item in peers]
    else:
        mongo_ip = node["lan_ip"]
        peer_addresses = [nodes[item].get("lan_ip", nodes[item]["tail_ip"]) for item in peers]
        bindings = [{"port": port, "address": mongo_ip, "peers": [
            {"interface": node["lan_interface"], "address": peer_addresses[0]}
        ]} for port in (19203, 27217)]
        bindings.append({"port": 27217, "address": node["tail_ip"], "peers": [
            {"interface": "tailscale0", "address": nodes["third"]["tail_ip"]}
        ]})
    (private / "private-ports.json").write_text(json.dumps(bindings) + "\n")
    envfile(directory / ".env", {
        "NODE": role, "MONGO_BIND_IP": mongo_ip, "LAN_IP": mongo_ip,
        "MONGO_IMAGE": MONGO_IMAGE, "INGRESS_IMAGE": INGRESS_IMAGE,
        "WEB_IMAGE": "citic-vulnews/web:stage-20261207", "CRAWLER_IMAGE": "citic-vulnews/cyberclawer:003dc14",
        "MONGO_PEER_NAME": f"mongo-{peers[0]}.{SCOPE}", "MONGO_PEER_IP": peer_addresses[0],
        "MONGO_OTHER_NAME": f"mongo-{peers[1]}.{SCOPE}", "MONGO_OTHER_IP": peer_addresses[1],
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("topology", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    nodes = json.loads(args.topology.read_text())
    validate(nodes)
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    pki = args.output / "pki"
    pki.mkdir(mode=0o700)
    for name in ("mongo", "backend"):
        ca(pki, name)
    credentials = {user: secrets.token_hex(32) for user in ("citic_admin", "citic_web", "citic_crawler")}
    credentials["keyfile"] = base64.b64encode(secrets.token_bytes(512)).decode("ascii")
    for role in ROLES:
        side_files(args.output, nodes, role, credentials)


if __name__ == "__main__":
    main()
