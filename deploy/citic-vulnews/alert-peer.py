#!/usr/bin/env python3
"""Read health state for the fixed CITIC_VULNEWS units over restricted SSH."""

import json
import os
import subprocess


if os.environ.get("SSH_ORIGINAL_COMMAND") != "status":
    raise SystemExit("Only the CITIC_VULNEWS status query is available")

units = [f"citic-vulnews-{unit}" for unit in (
    "crawler.service", "crawler.timer", "edge.service", "vip-agent.service", "maintenance-alerts.service",
)]
output = subprocess.check_output(["systemctl", "show", "--no-pager", "-p",
    "Id,LoadState,ActiveState,Result,ExecMainStatus", *units], text=True, timeout=3)
result = {}
for block in output.strip().split("\n\n"):
    fields = dict(item.split("=", 1) for item in block.splitlines() if "=" in item)
    name = fields.pop("Id", None)
    if name in units:
        result[name] = fields
print(json.dumps(result))
