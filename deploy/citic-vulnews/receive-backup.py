#!/usr/bin/env python3
"""Install only as the forced command of the CITIC_VULNEWS backup SSH key."""

import fcntl
import hashlib
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile


HEADER = b"age-encryption.org/v1\n"
NAME = re.compile(r"nightly-[0-9]{8}T[0-9]{6}Z\.archive\.gz\.age")


def main():
    os.umask(0o077)
    arguments = os.environ.get("SSH_ORIGINAL_COMMAND", "").split()
    if len(arguments) != 2 or not NAME.fullmatch(arguments[0]) or not re.fullmatch(r"[a-f0-9]{64}", arguments[1]):
        raise ValueError("Expected the production nightly archive name and SHA-256")
    name, expected = arguments
    store = Path.home() / "archives"
    if store.is_symlink():
        raise ValueError("Unexpected archive directory")
    store.mkdir(mode=0o700, exist_ok=True)
    if store.stat().st_mode & 0o077:
        raise ValueError("The archive directory must be private")
    with (store / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        digest = hashlib.sha256()
        size = len(HEADER)
        with NamedTemporaryFile(dir=store, prefix=".candidate-", delete=False) as stream:
            pending = Path(stream.name)
            try:
                initial = sys.stdin.buffer.read(size)
                if initial != HEADER:
                    raise ValueError("Expected an age-encrypted stream")
                stream.write(initial)
                digest.update(initial)
                for block in iter(lambda: sys.stdin.buffer.read(1024 * 1024), b""):
                    size += len(block)
                    if size > 8 * 1024 ** 3:
                        raise ValueError("Backup exceeds the supported size")
                    stream.write(block)
                    digest.update(block)
                if digest.hexdigest() != expected:
                    raise ValueError("Ciphertext SHA-256 differs")
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(pending, store / name)
                for prior in sorted(store.glob("nightly-*.archive.gz.age"), reverse=True)[7:]:
                    if NAME.fullmatch(prior.name) and prior.is_file() and not prior.is_symlink():
                        prior.unlink()
                directory = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                pending.unlink(missing_ok=True)
    print(f"Verified and stored {name} ({size} encrypted bytes)")


if __name__ == "__main__":
    main()
