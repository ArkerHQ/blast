#!/usr/bin/env python3
import base64
import concurrent.futures
import json
import os
import sys
import subprocess
import time
import urllib.error
import urllib.request

base = sys.argv[1].rstrip("/")
token = os.environ.get("BLAST_TEST_TOKEN", "")
vms = []


def call(method, path, body=None, expected=200):
    headers = {"content-type": "application/json"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        base + path, method=method, headers=headers,
        data=None if body is None else json.dumps(body).encode(),
    )
    try:
        response = urllib.request.urlopen(request, timeout=180)
    except urllib.error.HTTPError as error:
        response = error
    payload = response.read()
    if response.status != expected:
        raise AssertionError(f"{method} {path}: {response.status}: {payload.decode(errors='replace')}")
    return json.loads(payload) if payload else None


def run(vm, command):
    result = call("POST", f"/v1/vms/{vm}/runs", {"command": command, "timeout": 30})
    assert result["exit_code"] == 0, result
    return result["stdout"]


try:
    vm = call("POST", "/v1/fork", {
        "image": "ubuntu:24.04",
        "resources": {"vcpu": 1, "memory_mib": 512, "disk_mib": 2048},
    })["vm_id"]
    vms.append(vm)
    rules = {"private": {"type": "inbound", "priority": 1, "action": "deny"}}
    secret = {"test": "snapshot-policy-test"}
    written_network = call("PUT", f"/v1/vms/{vm}/network", {"rules": rules, "secrets": secret})
    rules = written_network["rules"]
    assert run(vm, "printf parent > /tmp/blast-persist; printf ready") == "ready"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda i: run(vm, f"printf task-{i}"), range(4)))
    assert results == [f"task-{i}" for i in range(4)], results
    content = b"sync-and-run"
    written = call("POST", f"/v1/vms/{vm}/sync", {"op": "write", "writes": [{
        "path": "/tmp/blast-sync", "size": len(content),
        "content": base64.b64encode(content).decode(),
    }]})
    assert written["results"][0]["written"], written
    assert run(vm, "cat /tmp/blast-sync") == content.decode()
    child = call("POST", "/v1/fork", {"source_vm_id": vm})["vm_id"]
    vms.append(child)
    inherited = call("GET", f"/v1/vms/{child}/network")
    assert inherited["rules"] == rules and inherited["secrets"] == secret, inherited
    assert run(child, "cat /tmp/blast-persist") == "parent"
    run(vm, "printf changed > /tmp/blast-persist")
    assert run(child, "cat /tmp/blast-persist") == "parent"
    if len(sys.argv) > 2:
        subprocess.run(sys.argv[2:], check=True, timeout=240)
        assert run(vm, "cat /tmp/blast-persist") == "changed"
        assert run(child, "cat /tmp/blast-persist") == "parent"
        for restored in (vm, child):
            policy = call("GET", f"/v1/vms/{restored}/network")
            assert policy["rules"] == rules and policy["secrets"] == secret, policy
    background = call("POST", f"/v1/vms/{vm}/runs", {
        "command": "sleep 120", "background": True,
    }, expected=202)
    call("DELETE", f"/v1/vms/{vm}/runs/{background['run_id']}")
    deadline = time.monotonic() + 15
    while True:
        cancelled = call("GET", f"/v1/vms/{vm}/runs/{background['run_id']}")
        if cancelled["state"] != "running":
            assert cancelled["state"] == "cancelled", cancelled
            break
        if time.monotonic() > deadline:
            raise AssertionError("background run did not cancel")
        time.sleep(.1)
    print("real worker smoke passed: concurrent runs, sync, fork isolation, cancellation")
finally:
    failed = sys.exc_info()[0] is not None
    for vm in reversed(vms):
        try:
            call("DELETE", f"/v1/vms/{vm}")
        except Exception as error:
            if not failed:
                raise
            print(f"cleanup failed for {vm}: {error}", file=sys.stderr)
