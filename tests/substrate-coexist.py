#!/usr/bin/env python3
"""Keep a proxied Substrate counter actor busy while a worker test runs."""
import re
import subprocess
import sys
import threading
import urllib.request

url = sys.argv[1]
command = sys.argv[2:]
if not command:
    raise SystemExit("usage: substrate-coexist.py ACTOR_URL WORKER_TEST [ARGS...]")
stop = threading.Event()
failures = []
counts = []


def probe():
    while not stop.is_set():
        try:
            request = urllib.request.Request(url, method="POST", data=b"")
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read().decode()
            match = re.search(r"preserved memory count: (\d+)", body)
            if not match:
                raise AssertionError(body)
            count = int(match[1])
            if counts and count <= counts[-1]:
                raise AssertionError(f"actor counter reset: {counts[-1]} -> {count}")
            counts.append(count)
        except Exception as error:
            failures.append(str(error))
        stop.wait(.25)


thread = threading.Thread(target=probe)
thread.start()
try:
    result = subprocess.run(command)
finally:
    stop.set()
    thread.join()
assert not failures, failures
assert len(counts) >= 2, counts
assert result.returncode == 0, result.returncode
print(f"Substrate coexistence passed: {len(counts)} successful actor calls during worker testing")
