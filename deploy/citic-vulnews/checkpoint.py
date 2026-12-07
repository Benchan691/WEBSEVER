#!/usr/bin/env python3
"""Pack the crawler checkpoints and only cache files still referenced by MongoDB."""

import argparse
from pathlib import Path
import re
import tarfile


JSON_STATE = {"checkpoint.json", "email-alert-state.json", "high_risk_vulns.json"}
CACHE = re.compile(r"sync-cache/[A-Za-z0-9_-]+/[a-f0-9]{64}\.json")
MAX_BYTES = 512 * 1024 ** 2


def allowed(name):
    return name in JSON_STATE or CACHE.fullmatch(name)


def pack(data, archive, listed):
    names = sorted(JSON_STATE | {name for name in listed.read_text().splitlines() if CACHE.fullmatch(name)})
    total = 0
    with tarfile.open(archive, "x:gz", compresslevel=3) as output:
        for name in names:
            path = data / name
            if not path.is_file() or path.is_symlink() or path.resolve() != path.absolute():
                continue
            total += path.stat().st_size
            if total > MAX_BYTES:
                raise ValueError("Required crawler state exceeds the replication limit")
            output.add(path, arcname=name, recursive=False)


def restore(data, archive):
    remaining = MAX_BYTES
    with tarfile.open(archive, "r|gz") as source:
        for item in source:
            if not item.isfile() or not allowed(item.name) or item.size < 0 or item.size > remaining:
                raise ValueError("Unexpected file or size in crawler checkpoint")
            remaining -= item.size
            path = data / item.name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as target, source.extractfile(item) as contents:
                while chunk := contents.read(1024 * 1024):
                    target.write(chunk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "restore"))
    parser.add_argument("data", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--cache-list", type=Path)
    args = parser.parse_args()
    if args.mode == "pack":
        if not args.cache_list:
            parser.error("packing requires a list of MongoDB cache references")
        pack(args.data, args.archive, args.cache_list)
    else:
        restore(args.data, args.archive)


if __name__ == "__main__":
    main()
