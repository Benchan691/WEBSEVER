#!/usr/bin/env python3
"""Pause exactly the old official crawler and newsletter cron commands."""

import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preview", "pause", "restore"))
    parser.add_argument("operator")
    parser.add_argument("saved", type=Path)
    args = parser.parse_args()
    home = Path("/home") / args.operator
    jobs = {
        home / "newsletter/generate_news.py", home / "newsletter/send_email.py", home / "newsletter/report.py",
        home / "newsletter/cve/cveSender.py", home / "cyberclawer/.venv/bin/vuln-scrape",
    }
    crontab = ["crontab", "-u", args.operator]
    if args.mode == "restore":
        subprocess.run([*crontab, str(args.saved)], check=True)
        return
    original = subprocess.check_output([*crontab, "-l"], text=True)
    entries = []
    removed = []
    for line in original.splitlines(keepends=True):
        found = [str(job) for job in jobs if re.search(r"(?<![\w./-])" + re.escape(str(job)) + r"(?![\w./-])", line)]
        if line.lstrip().startswith("#") or not found:
            entries.append(line)
            continue
        removed.extend(found)
    if sorted(removed) != sorted(map(str, jobs)):
        raise ValueError("The known official cron job inventory changed")
    for job in sorted(removed):
        print(job)
    if args.mode == "pause":
        with args.saved.open("x") as backup:
            backup.write(original)
        subprocess.run([*crontab, "-"], check=True, input="".join(entries), text=True)


if __name__ == "__main__":
    main()
