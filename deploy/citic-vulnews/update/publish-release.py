#!/usr/bin/env python3
"""Approve a prepared GitHub Release with the maintainer's local signing key."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from release import NAMESPACE, UpdateError, read_json, require, validate_manifest, version, verify_asset
from release_policy import REPO, check_mongo_schema, check_upgrade_path


def gh(*args, capture=False):
    return subprocess.run(["gh", "release", *args, "--repo", REPO], check=True,
                          text=True, capture_output=capture).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--confirm-mongo-plans", action="store_true",
                        help="Confirm review of both the MongoDB migration and rollback plans")
    options = parser.parse_args()
    version(options.tag)
    require(gh("view", options.tag, "--json", "isDraft", "--jq", ".isDraft", capture=True).strip() == "true",
            "Approve a draft production release")
    with tempfile.TemporaryDirectory(prefix="citic-release-") as tmp:
        root = Path(tmp)
        gh("download", options.tag, "--dir", tmp, "--pattern", "release.json")
        body = root / "release.json"
        require(body.stat().st_size <= 16000, "Manifest is too large for the production updater")
        manifest = validate_manifest(read_json(body), options.tag)
        schema = manifest.get("mongo_schema")
        check_mongo_schema(schema)
        if schema["changed"]:
            print("MongoDB migration:", schema["migration"])
            print("MongoDB rollback:", schema["rollback"])
            require(options.confirm_mongo_plans,
                    "Review both MongoDB plans and re-run with --confirm-mongo-plans before signing")
        gh("download", options.tag, "--dir", tmp, "--pattern", "*.tar.gz")
        for filename, artifact in manifest["assets"].items():
            verify_asset(root / filename, artifact)
        # Re-read GitHub after downloading the archives. A newer version may now be live.
        check_upgrade_path(options.tag, manifest["compatible_from"])
        print("Approving", options.tag, manifest["commits"], "MongoDB", manifest["mongo_version"], flush=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(options.key), "-n", NAMESPACE,
                        str(root / "release.json")], check=True)
        gh("upload", options.tag, str(root / "release.json.sig"), "--clobber")
        gh("edit", options.tag, "--draft=false")


if __name__ == "__main__":
    try:
        main()
    except UpdateError as exc:
        raise SystemExit(f"Release blocked: {exc}") from exc
