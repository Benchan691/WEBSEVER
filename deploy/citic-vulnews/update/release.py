"""Release contract shared by the builder, controller and installed node."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

TAG = re.compile(r"citic-vulnews-v(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})", re.ASCII)
SHA = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
ARCHIVE = re.compile(r"nightly-\d{8}T\d{6}Z\.archive\.gz\.age", re.ASCII)
COMPONENTS = ("web", "crawler", "ingress", "mongo")
NAMESPACE = "citic-vulnews-release"
# Archives carry only the files below. Production settings are provisioned locally.
OPS = {
    "compose.yml": "web",
    "ingress.conf": "ingress",
    "edge.py": "edge",
    "cluster.js": "common",
    "crawler": "crawler",
    "crawler-coordination.js": "crawler",
    "crawler-watchdog.py": "crawler",
    "checkpoint.py": "crawler",
    "citic-vulnews-crawler.timer": "crawler",
    "backup": "backup",
    "citic-vulnews-backup.timer": "backup",
    "citic-vulnews-backup-fallback.timer": "backup",
    "receive-backup.py": "receiver",
    "alerts/monitor.py": "alerts",
    "alerts/probes.py": "alerts",
    "alerts/alert_mail.py": "alerts",
    "alerts/alert_state.py": "alerts",
    "citic-vulnews-maintenance-alerts.service": "alerts",
}
ASSETS = {f"{name}.tar.gz" for name in (*COMPONENTS, "ops")}
MAX_ASSET = (2 << 30) - 1
IMAGE_FORMAT = "docker-runtime-v1"


class UpdateError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise UpdateError(message)


def version(tag):
    value = TAG.fullmatch(tag or "")
    require(value, "Invalid production release tag")
    return tuple(map(int, value.groups()))


def image_ref(name, tag):
    version(tag)
    require(name in COMPONENTS, "Unknown image component")
    return f"citic-vulnews/{name}:{tag.removeprefix('citic-vulnews-')}"


def image_fingerprint(image):
    """Identify the same runnable image across classic and containerd stores."""
    # Engine 24 reports the config digest as .Id. Engine 29 can report an
    # index/manifest digest for the same image. Compare immutable rootfs
    # layers and the portable image config under both API versions.
    layers = image["RootFS"]["Layers"]
    require(image["Os"] == "linux" and image["Architecture"] == "amd64" and layers,
            "Expected a linux/amd64 image with immutable rootfs layers")
    fields = (
        "User", "Entrypoint", "Cmd", "WorkingDir", "Env", "ExposedPorts", "Volumes",
        "Labels", "StopSignal", "Healthcheck", "Shell", "ArgsEscaped", "OnBuild",
    )
    config = {field: image["Config"].get(field) or None for field in fields}
    payload = json.dumps([image["Os"], image["Architecture"], layers, config],
                         sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def atomic(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temp, path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def write_json(path, value):
    atomic(path, json.dumps(value, sort_keys=True, indent=2).encode() + b"\n")


def read_json(path):
    return json.loads(path.read_text())


def verified_manifest(folder, allowed_signers, tag):
    body = folder / "release.json"
    sig = folder / "release.json.sig"
    require(body.stat().st_size <= 16000 and sig.stat().st_size <= 8192, "Manifest is too large")
    with body.open("rb") as stream:
        checked = subprocess.run([
            "ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", "production",
            "-n", NAMESPACE, "-s", str(sig),
        ], stdin=stream, capture_output=True, timeout=10)
    require(checked.returncode == 0, "Release signature did not verify")
    return validate_manifest(read_json(body), tag)


def validate_compatible_from(tag, compatible):
    target = version(tag)
    require(isinstance(compatible, list) and compatible, "compatible_from must be a non-empty list")
    for item in compatible:
        if item != "installed-baseline":
            require(isinstance(item, str) and TAG.fullmatch(item) and version(item) < target,
                    "compatible_from must list installed-baseline or earlier CITIC_VULNEWS release tags")


def validate_manifest(manifest, tag):
    """Check the same manifest contract before signing and after signature verification."""
    require(isinstance(manifest, dict) and manifest.get("schema") == 1 and manifest.get("tag") == tag
            and manifest.get("image_format") == IMAGE_FORMAT, "Release tag or schema differs")
    sources = manifest.get("commits", {})
    require(set(sources) == {"web", "crawler", "operations"} and
            all(COMMIT.fullmatch(v) for v in sources.values()), "Invalid release commits")
    validate_compatible_from(tag, manifest.get("compatible_from"))
    images = manifest.get("images", {})
    require(set(images) == set(COMPONENTS) and all(
        isinstance(value, str) and value.startswith("sha256:") and SHA.fullmatch(value[7:])
        for value in images.values()), "Invalid image IDs")
    require(re.fullmatch(r"7\.0\.\d+", manifest.get("mongo_version", "")), "Only MongoDB 7.0 patch releases are supported")
    require(isinstance(manifest.get("mongo_rollback_verified"), bool), "Missing MongoDB rollback information")
    files = manifest.get("assets", {})
    require(set(files) == ASSETS, "A complete release must contain all component archives")
    for metadata in files.values():
        require(set(metadata) == {"sha256", "size"} and SHA.fullmatch(metadata["sha256"])
                and type(metadata["size"]) is int and 0 < metadata["size"] <= MAX_ASSET, "Invalid release asset metadata")
    return manifest


def verify_asset(path, metadata):
    require(path.stat().st_size == metadata["size"] and digest(path) == metadata["sha256"],
            f"Release asset {path.name} checksum or length differs")


def receive(stream, target, size, expected=None):
    """Receive a bounded asset and expose it only after verification."""
    sentinel = target.with_name("." + target.name + ".part")
    sentinel.unlink(missing_ok=True)
    h = hashlib.sha256()
    try:
        with sentinel.open("xb") as output:
            remaining = size
            while remaining:
                block = stream.read(min(1 << 20, remaining))
                require(block, f"Incomplete asset {target.name}")
                output.write(block)
                remaining -= len(block)
                h.update(block)
            require(not stream.read(1), f"Unexpected bytes after {target.name}")
            require(expected is None or h.hexdigest() == expected, f"Bad checksum for {target.name}")
            output.flush()
            os.fsync(output.fileno())
        os.replace(sentinel, target)
    finally:
        sentinel.unlink(missing_ok=True)
