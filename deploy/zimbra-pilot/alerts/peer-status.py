#!/usr/bin/env python3
import json
import subprocess


def main():
    units = [
        "zimbra-pilot-crawler.service", "zimbra-pilot-crawler.timer",
        "testnews-edge.service", "testnews-edge-keepalived.service",
        "testnews-maintenance-alerts.service",
    ]
    properties = "Id,LoadState,ActiveState,Result,ExecMainStatus"
    response = subprocess.check_output(
        ["systemctl", "show", "--no-pager", "-p", properties, *units],
        text=True, timeout=2,
    )
    parsed = {}
    for section in response.strip().split("\n\n"):
        info = dict(line.split("=", 1) for line in section.splitlines() if "=" in line)
        name = info.pop("Id", None)
        if name in units:
            parsed[name] = info
    print(json.dumps(parsed))


if __name__ == "__main__":
    main()
