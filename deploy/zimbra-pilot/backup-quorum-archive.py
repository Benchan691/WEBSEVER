#!/usr/bin/env python3
"""Stream a checksummed MongoDB archive inside an age-encrypted tar stream."""

import argparse
import hashlib
import hmac
import io
import json
import re
import sys
import tarfile
from datetime import datetime, timezone


CHUNK = 4 * 1024**2


def part_name(index):
    return f"dump/{index:08d}.part"


def add(archive, name, data):
    member = tarfile.TarInfo(name)
    member.mode = 0o600
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def pack(source, output):
    started = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256()
    size = parts = 0
    with tarfile.open(fileobj=output, mode="w|") as archive:
        while data := source.read(CHUNK):
            add(archive, part_name(parts), data)
            digest.update(data)
            size += len(data)
            parts += 1
        if not parts:
            raise ValueError("empty MongoDB archive")
        manifest = dict(format="testnews-mongo-oplog-v1", created_at=started,
                        parts=parts, bytes=size, sha256=digest.hexdigest())
        add(archive, "manifest.json", json.dumps(manifest, sort_keys=True).encode())


def unpack(source, output=None):
    digest = hashlib.sha256()
    size = parts = 0
    manifest = None
    with tarfile.open(fileobj=source, mode="r|") as archive:
        for member in archive:
            if manifest is not None or not member.isfile():
                raise ValueError("unexpected backup member")
            if member.name == "manifest.json" and 0 < member.size <= 4096:
                with archive.extractfile(member) as reader:
                    manifest = json.load(reader)
                continue
            if member.name != part_name(parts) or not 0 < member.size <= CHUNK:
                raise ValueError("out of order, oversized, or unexpected backup member")
            with archive.extractfile(member) as reader:
                data = reader.read(CHUNK + 1)
            if len(data) != member.size:
                raise ValueError("truncated backup member")
            digest.update(data)
            size += len(data)
            parts += 1
            if output is not None:
                output.write(data)
    if not parts or not isinstance(manifest, dict) or manifest.get("format") != "testnews-mongo-oplog-v1":
        raise ValueError("invalid backup manifest")
    stamp = manifest.get("created_at")
    if not isinstance(stamp, str) or not re.fullmatch(r"\d{8}T\d{6}Z", stamp):
        raise ValueError("invalid backup timestamp")
    datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
    checksum = manifest.get("sha256")
    if (manifest.get("bytes") != size or manifest.get("parts") != parts
            or not isinstance(checksum, str) or not hmac.compare_digest(checksum, digest.hexdigest())):
        raise ValueError("backup payload checksum or size mismatch")
    # Finish reading the age stream so the outer decryptor authenticates the final block.
    while data := source.read(CHUNK):
        if data.strip(b"\0"):
            raise ValueError("unexpected data after backup archive")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["pack", "verify", "extract"])
    args = parser.parse_args()
    try:
        if args.action == "pack":
            pack(sys.stdin.buffer, sys.stdout.buffer)
        else:
            manifest = unpack(sys.stdin.buffer, sys.stdout.buffer if args.action == "extract" else None)
            if args.action == "verify":
                print(manifest["created_at"])
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"Invalid Testnews backup: {error}\n")


if __name__ == "__main__":
    main()
