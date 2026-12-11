#!/usr/bin/env python3
"""Build and package a production release from immutable source inputs."""
import argparse
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from release import COMMIT, IMAGE_FORMAT, MAX_ASSET, OPS, SHA, digest, image_fingerprint, image_ref, require, version, write_json


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def save_image(ref, destination):
    with subprocess.Popen(["docker", "save", "--platform", "linux/amd64", ref], stdout=subprocess.PIPE) as process:
        with gzip.open(destination, "wb", compresslevel=4) as output:
            shutil.copyfileobj(process.stdout, output, length=1024 * 1024)
        require(process.wait() == 0, f"Docker could not save {ref}")
    require(0 < destination.stat().st_size <= MAX_ASSET, f"{destination.name} exceeds the GitHub release limit")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("tag")
    cli.add_argument("crawler_checkout", type=Path)
    cli.add_argument("destination", type=Path)
    args = cli.parse_args()
    version(args.tag)
    root = Path(__file__).resolve().parents[3]
    deploy = root / "deploy/citic-vulnews"
    inputs = json.loads((deploy / "update/release-inputs.json").read_text())
    crawler = run("git", "rev-parse", "HEAD", cwd=args.crawler_checkout)
    web = run("git", "rev-parse", "HEAD", cwd=root)
    require(COMMIT.fullmatch(web) and COMMIT.fullmatch(crawler) and crawler == inputs["crawler_commit"],
            "The checked-out repositories do not match the release inputs")
    for checkout in (root, args.crawler_checkout):
        require(not run("git", "status", "--porcelain", "--untracked-files=normal", cwd=checkout),
                f"Build from a clean checkout: {checkout.name}")
    args.destination.mkdir(parents=True)
    refs = {name: image_ref(name, args.tag) for name in ("web", "crawler", "mongo", "ingress")}
    run("docker", "build", "--platform", "linux/amd64",
        "--label", "org.opencontainers.image.revision=" + web, "-t", refs["web"], str(root))
    run("docker", "build", "--platform", "linux/amd64",
        "--label", "org.opencontainers.image.revision=" + crawler, "-f", str(deploy / "Dockerfile.crawler"),
        "-t", refs["crawler"], str(args.crawler_checkout))
    for name, prefix in (("mongo", "mongo"), ("ingress", "nginx")):
        source = inputs[name + "_image"]
        wanted = prefix + "@sha256:"
        require(source.startswith(wanted) and SHA.fullmatch(source[len(wanted):]), f"Pin the upstream {prefix} digest")
        run("docker", "pull", "--platform", "linux/amd64", source)
        run("docker", "tag", source, refs[name])
    probe = run("docker", "run", "--rm", "--network", "none", "--entrypoint", "mongod", refs["mongo"], "--version")
    patch = re.search(r"^db version v(7\.0\.\d+)$", probe, re.MULTILINE)
    require(patch, "Only a MongoDB 7.0 patch image can be released")
    images = {}
    for name, ref in refs.items():
        images[name] = image_fingerprint(json.loads(run("docker", "image", "inspect", ref))[0])
        save_image(ref, args.destination / (name + ".tar.gz"))
    with tarfile.open(args.destination / "ops.tar.gz", "w:gz") as tar:
        for name in OPS:
            if name.startswith("alerts/") or name == "crawler-coordination.js":
                path = root / "deploy/zimbra-pilot" / name
            else:
                path = deploy / name
            require(path.is_file() and not path.is_symlink(), f"Invalid operations file {name}")
            tar.add(path, arcname=name, recursive=False)
    assets = {path.name: {"size": path.stat().st_size, "sha256": digest(path)}
              for path in args.destination.glob("*.tar.gz")}
    require(all(item["size"] <= MAX_ASSET for item in assets.values()), "A release asset exceeds GitHub's limit")
    write_json(args.destination / "release.json", {
        "schema": 1, "tag": args.tag, "assets": assets, "images": images, "image_format": IMAGE_FORMAT,
        "commits": {"web": web, "crawler": crawler, "operations": web},
        "compatible_from": inputs["compatible_from"], "mongo_version": patch.group(1),
        "mongo_schema": inputs["mongo_schema"],
        "mongo_rollback_verified": inputs["mongo_rollback_verified"],
    })


if __name__ == "__main__":
    main()
