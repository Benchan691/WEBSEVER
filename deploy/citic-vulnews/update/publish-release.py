#!/usr/bin/env python3
"""Approve a prepared GitHub Release with the maintainer's local signing key."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from release import ASSETS, IMAGE_FORMAT, NAMESPACE, read_json, require, version, verify_asset

REPO = "Benchan691/WEBSEVER"


def gh(*args, capture=False):
    return subprocess.run(["gh", "release", *args, "--repo", REPO], check=True,
                          text=True, capture_output=capture).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--key", required=True, type=Path)
    options = parser.parse_args()
    version(options.tag)
    require(gh("view", options.tag, "--json", "isDraft", "--jq", ".isDraft", capture=True).strip() == "true",
            "Approve a draft production release")
    with tempfile.TemporaryDirectory(prefix="citic-release-") as tmp:
        root = Path(tmp)
        gh("download", options.tag, "--dir", tmp, "--pattern", "release.json", "--pattern", "*.tar.gz")
        manifest = read_json(root / "release.json")
        require(manifest["tag"] == options.tag and manifest["schema"] == 1
                and manifest["image_format"] == IMAGE_FORMAT
                and set(manifest["assets"]) == ASSETS, "Draft manifest differs from requested release")
        for filename, artifact in manifest["assets"].items():
            verify_asset(root / filename, artifact)
        print("Approving", options.tag, manifest["commits"], "MongoDB", manifest["mongo_version"], flush=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(options.key), "-n", NAMESPACE,
                        str(root / "release.json")], check=True)
        gh("upload", options.tag, str(root / "release.json.sig"), "--clobber")
        gh("edit", options.tag, "--draft=false")


if __name__ == "__main__":
    main()
