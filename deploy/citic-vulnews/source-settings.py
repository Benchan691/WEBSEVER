#!/usr/bin/env python3
"""Extract only the official portal settings needed by the new stack."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib


COPY = {"ACCOUNT_COLLECTION", "FLASK_SECRET_KEY", "WEB_AUTH_BOOTSTRAP_USERNAME", "WEB_AUTH_BOOTSTRAP_PASSWORD",
        "ZIMBRA_BASE_URL", "ZIMBRA_FOLDER_NAME", "ZIMBRA_TIMEOUT_SECONDS", "ZIMBRA_VERIFY_TLS", "ZIMBRA_CREDENTIAL_KEY",
        "ENRICHED_LLM_BASE_URL", "ENRICHED_LLM_MODEL", "ENRICHED_LLM_API_KEY",
        "SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_USE_TLS", "SMTP_USE_SSL"}
REQUIRED = {"FLASK_SECRET_KEY", "ZIMBRA_BASE_URL", "ZIMBRA_CREDENTIAL_KEY", "SMTP_HOST", "SMTP_FROM"}


def write_env(path, values):
    with path.open("w", encoding="utf-8") as stream:
        for key, value in sorted(values.items()):
            if any(char in value for char in ("\n", "\r", "\x00")):
                raise ValueError(f"Multiline environment value for {key}")
            quoted = value.replace("'", "\\'")
            stream.write(f"{key}='{quoted}'\n")


def configure_crawler(path, output):
    source = path.read_text()
    tomllib.loads(source)
    match = re.search(r"(?m)^\[scrapers\.email\][ \t]*(?:#.*)?\n(?:^(?![ \t]*\[).*\n?)*", source)
    if not match:
        source += "\n[scrapers.email]\nenabled = false\n"
    else:
        section = re.sub(r"(?m)^\s*enabled\s*=.*$", "", match[0])
        section = section.replace("[scrapers.email]", "[scrapers.email]\nenabled = false", 1)
        source = source[:match.start()] + section + source[match.end():]
    if tomllib.loads(source)["scrapers"]["email"]["enabled"] is not False:
        raise ValueError("Crawler email must be disabled during staging")
    output.write_text(source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private", type=Path)
    parser.add_argument("scrapers", type=Path)
    parser.add_argument("--https-origin", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    container, = json.loads(subprocess.check_output(["docker", "inspect", "webserver-rust-candidate"]))
    old = dict(item.split("=", 1) for item in container["Config"]["Env"])
    if (old.get("WEB_DATABASE"), old.get("VULNERABILITIES_DATABASE")) != ("web", "vulnerabilities") or not all(old.get(key) for key in REQUIRED):
        raise ValueError("The known official Zimbra portal settings could not be verified")
    live = {key: value for key, value in old.items() if key in COPY}
    live["PILOT_ALERT_PORTAL_ORIGINS"] = args.https_origin
    write_env(args.private / "web-live.env", live)
    stage = {key: value for key, value in live.items() if not key.startswith("SMTP_")}
    stage.update(SMTP_HOST="127.0.0.1", SMTP_PORT="1", SMTP_FROM="rehearsal@example.invalid", SMTP_USE_TLS="false", SMTP_USE_SSL="false")
    write_env(args.private / "web.env", stage)
    configure_crawler(args.scrapers, args.private / "scrapers.toml")


if __name__ == "__main__":
    main()
