#!/usr/bin/env python3
"""Exercise DaemonSet scale-out/in on a disposable cluster with two KVM nodes."""

import argparse
import base64
import json
import os
import pathlib
import secrets
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

repo = pathlib.Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("image")
parser.add_argument("kvm_group")
parser.add_argument("first_node")
parser.add_argument("second_node")
parser.add_argument("--add-node-command", required=True, help="executable that joins the second node and makes its image available")
args = parser.parse_args()


def kubectl(*command):
    return subprocess.check_output(["kubectl", *command], text=True)


def pods():
    return json.loads(kubectl("-n", "blast-system", "get", "pods", "-l", "app.kubernetes.io/name=blast", "-o", "json"))["items"]


def wait_for(predicate, message, timeout=300):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(message)
        time.sleep(.2)


def ready(pod):
    return any(c["type"] == "Ready" and c["status"] == "True" for c in pod.get("status", {}).get("conditions", []))


with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    config = root / "blast.toml"
    config.write_text('''port = 7240
[backend]
kind = "smolvm"
[resources]
vcpu = 4
memory_mib = 6144
disk_mib = 16384
admission_queue_secs = 5
[lifecycle]
pause_ttl_secs = 3600
suspend_ttl_secs = 3600
vcpu_pressure_thresh = 0.0
memory_pressure_thresh = 0.0
''')
    key = root / "network.key"
    join = root / "join.key"
    key.write_text(secrets.token_hex(32))
    join.write_text("unused-test-join-key")
    key.chmod(0o600)
    join.chmod(0o600)
    kubectl("label", "node", args.first_node, "blastproject.org/worker=true", "--overwrite")
    subprocess.run(["python3", str(repo / "deploy/kubernetes/install.py"),
                    "--image", args.image, "--kvm-group", args.kvm_group,
                    "--config", str(config), "--join-key-file", str(join),
                    "--network-key-file", str(key), "--install-kvm-plugin"], check=True)
    initial = pods()
    assert len(initial) == 1 and initial[0]["spec"]["nodeName"] == args.first_node, initial
    first = initial[0]
    token = base64.b64decode(json.loads(kubectl("-n", "blast-system", "get", "secret", "blast-pool", "-o", "json"))["data"]["local-api-token"]).decode()
    forwards = []
    vm = None
    stop = threading.Event()
    monitor = None
    failures = []
    checks = []

    def call(method, path, body=None, port=17341):
        request = urllib.request.Request(f"http://127.0.0.1:{port}" + path, method=method,
            headers={"content-type": "application/json", "authorization": f"Bearer {token}"},
            data=None if body is None else json.dumps(body).encode())
        with urllib.request.urlopen(request, timeout=180) as response:
            payload = response.read()
            return json.loads(payload) if payload else None

    def forward(pod, port):
        process = subprocess.Popen(["kubectl", "-n", "blast-system", "port-forward", f'pod/{pod["metadata"]["name"]}', f"{port}:7240"], stdout=subprocess.DEVNULL)
        forwards.append(process)
        def connected():
            if process.poll() is not None:
                raise AssertionError("port-forward exited")
            try:
                call("GET", "/v1/live", port=port)
                return True
            except OSError:
                return False
        wait_for(connected, "port-forward did not become ready", timeout=15)

    try:
        forward(first, 17341)
        vm = call("POST", "/v1/fork", {"image": "ubuntu:24.04", "resources": {"vcpu": 1, "memory_mib": 512, "disk_mib": 2048}})["vm_id"]
        run = call("POST", f"/v1/vms/{vm}/runs", {"command": "printf durable > /tmp/scale-state; sleep 600", "background": True})
        run_id = run["run_id"]

        def probe():
            while not stop.is_set():
                try:
                    state = call("GET", f"/v1/vms/{vm}/runs/{run_id}")["state"]
                    if state != "running":
                        raise AssertionError(f"active run changed to {state}")
                    checks.append(state)
                except Exception as error:
                    failures.append(str(error))
                stop.wait(.25)

        monitor = threading.Thread(target=probe)
        monitor.start()
        subprocess.run([args.add_node_command], check=True, timeout=300)
        kubectl("wait", "--for=condition=Ready", f"node/{args.second_node}", "--timeout=180s")
        kubectl("label", "node", args.second_node, "blastproject.org/worker=true", "--overwrite")
        wait_for(lambda: len(pods()) == 2 and all(ready(pod) for pod in pods()), "new node did not get a ready worker")
        expanded = pods()
        second = next(pod for pod in expanded if pod["spec"]["nodeName"] == args.second_node)
        assert next(pod for pod in expanded if pod["spec"]["nodeName"] == args.first_node)["metadata"]["uid"] == first["metadata"]["uid"]
        machines = [kubectl("-n", "blast-system", "exec", pod["metadata"]["name"], "--", "cat", "/etc/machine-id").strip() for pod in expanded]
        assert len(set(machines)) == 2, "nodes share a host identity"
        forward(second, 17342)
        subprocess.run(["python3", str(repo / "tests/worker-smoke.py"), "http://127.0.0.1:17342"], env=dict(os.environ, BLAST_TEST_TOKEN=token), check=True, timeout=240)
        try:
            call("POST", "/v1/fork", {"image": "ubuntu:24.04", "queueing_timeout": 0,
                 "resources": {"vcpu": 5, "memory_mib": 512, "disk_mib": 2048}}, port=17342)
            raise AssertionError("worker admitted a VM above its allocated capacity")
        except urllib.error.HTTPError as error:
            assert error.code == 503 and json.loads(error.read())["error"]["code"] == "capacity_unavailable"
        # The added node is empty before removal. Its SIGTERM must not affect its peer.
        kubectl("label", "node", args.second_node, "blastproject.org/worker-")
        wait_for(lambda: len(pods()) == 1 and ready(pods()[0]), "scale-in did not finish")
        assert pods()[0]["metadata"]["uid"] == first["metadata"]["uid"]
        def budget_reconciled():
            budget = json.loads(kubectl("-n", "blast-system", "get", "poddisruptionbudget", "blast", "-o", "json"))
            status = budget.get("status", {})
            return (status.get("observedGeneration") == budget["metadata"]["generation"]
                    and status.get("currentHealthy") == 1 and status.get("disruptionsAllowed") == 0)
        wait_for(budget_reconciled, "last-worker disruption budget did not reconcile")
        eviction = root / "eviction.json"
        eviction.write_text(json.dumps({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": first["metadata"]["name"], "namespace": "blast-system"}}))
        refused = subprocess.run(["kubectl", "create", "--raw", f'/api/v1/namespaces/blast-system/pods/{first["metadata"]["name"]}/eviction', "-f", str(eviction)], capture_output=True, text=True)
        assert refused.returncode != 0 and "TooManyRequests" in refused.stderr, refused.stderr
        stop.set()
        monitor.join(timeout=190)
        assert not monitor.is_alive() and not failures and len(checks) >= 2, (failures, checks)
        call("DELETE", f"/v1/vms/{vm}/runs/{run_id}")
        wait_for(lambda: call("GET", f"/v1/vms/{vm}/runs/{run_id}")["state"] == "cancelled", "run did not cancel", timeout=15)
        result = call("POST", f"/v1/vms/{vm}/runs", {"command": "cat /tmp/scale-state", "timeout": 30})
        assert result["stdout"] == "durable", result
        print(f"Kubernetes scaling passed: 1 -> 2 -> 1 across distinct nodes, {len(checks)} uninterrupted active-run checks, real VM workload and last-worker eviction refusal")
    finally:
        stop.set()
        if monitor:
            monitor.join(timeout=190)
        if vm:
            call("DELETE", f"/v1/vms/{vm}")
        for process in forwards:
            process.terminate()
            process.wait(timeout=10)
