"""Stop the crawler when its last acknowledged host permit expires."""

from pathlib import Path
import os
import signal
import subprocess
import sys
import time


def allowed():
    try:
        seconds, nanoseconds, expires = map(int, Path("/run/citic-permit/permit").read_text().split())
        offsets = (line.split() for line in Path('/proc/self/timens_offsets').read_text().splitlines())
        boot = next(tuple(map(int, row[1:])) for row in offsets if row[0] == 'boottime')
        return boot == (seconds, nanoseconds) and time.clock_gettime_ns(time.CLOCK_BOOTTIME) < expires
    except (OSError, ValueError, StopIteration):
        return False


def shutdown(*_args):
    raise SystemExit(75)


signal.signal(signal.SIGTERM, shutdown)
signal.signal(signal.SIGINT, shutdown)
if not allowed():
    shutdown()
runner = subprocess.Popen(['vuln-scrape', *sys.argv[1:]], start_new_session=True)
try:
    while runner.poll() is None:
        if not allowed():
            print('Cyberclawer lease expired', file=sys.stderr)
            shutdown()
        time.sleep(0.25)
    raise SystemExit(runner.returncode)
finally:
    try:
        os.killpg(runner.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    runner.wait()
