"""Check the production upgrade path before building a draft and before signing it."""
import argparse
import json
from pathlib import Path
import subprocess

from release import TAG, UpdateError, read_json, require, validate_compatible_from, version

REPO = "Benchan691/WEBSEVER"
INPUTS = Path(__file__).with_name("release-inputs.json")


def latest_release():
    # The repository also publishes web-only versions. GitHub's "latest" label
    # and release dates need not match the version order used by the updater.
    try:
        pages = json.loads(subprocess.check_output([
            "gh", "api", "--hostname", "github.com", "--paginate", "--slurp",
            f"repos/{REPO}/releases?per_page=100",
        ], text=True, timeout=60))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise UpdateError("Could not read GitHub release history. Retry before publishing.") from exc
    require(isinstance(pages, list) and pages, "Missing GitHub release history")
    latest = None
    for page in pages:
        require(isinstance(page, list), "Invalid GitHub releases page")
        for item in page:
            require(isinstance(item, dict) and isinstance(item.get("tag_name"), str)
                    and isinstance(item.get("draft"), bool) and isinstance(item.get("prerelease"), bool),
                    "Invalid GitHub release metadata")
            tag = item["tag_name"]
            if item["draft"] or item["prerelease"] or not TAG.fullmatch(tag):
                continue
            if latest is None or version(tag) > version(latest):
                latest = tag
    return latest


def check_upgrade_path(tag, compatible):
    validate_compatible_from(tag, compatible)
    previous = latest_release()
    require(previous is None or version(tag) > version(previous),
            f"{tag} must be newer than the latest published release {previous}")
    source = previous or "installed-baseline"
    require(source in compatible,
            f"Cannot upgrade from {source} to {tag}. Verify the upgrade path and add "
            f'"{source}" to compatible_from in release-inputs.json before building a new draft.')

    print(f"Declared upgrade path {source} -> {tag}.")


def check_mongo_schema(schema):
    require(isinstance(schema, dict) and isinstance(schema.get("changed"), bool),
            "Declare mongo_schema.changed as true or false in release-inputs.json")
    if schema["changed"]:
        for key in ("migration", "rollback"):
            plan = schema.get(key)
            require(isinstance(plan, str) and plan.strip(), f"Provide a non-empty mongo_schema.{key} plan")
    else:
        require(set(schema) == {"changed"}, "Remove stale MongoDB plans or set mongo_schema.changed to true")
    print(f"MongoDB schema change: {schema['changed']}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    args = parser.parse_args()
    try:
        inputs = read_json(INPUTS)
        require(isinstance(inputs, dict), "Expected a release inputs object")
        check_upgrade_path(args.tag, inputs.get("compatible_from"))
        check_mongo_schema(inputs.get("mongo_schema"))
        require(isinstance(inputs.get("mongo_rollback_verified"), bool), "Missing MongoDB rollback verification flag")
    except (UpdateError, OSError, ValueError) as exc:
        raise SystemExit(f"Release blocked: {exc}") from exc
