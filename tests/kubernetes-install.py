#!/usr/bin/env python3
"""Run on a disposable KVM cluster with a pullable or imported worker image."""

import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request

repo = pathlib.Path(__file__).resolve().parent.parent
image, group = sys.argv[1:]


def kubectl(*args):
    return subprocess.check_output(["kubectl", "-n", "blast-system", *args], text=True)


def pool_token():
    import base64
    return base64.b64decode(json.loads(kubectl("get", "secret", "blast-pool", "-o", "json"))["data"]["local-api-token"]).decode()


with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    config = root / "blast.toml"
    config.write_text('''port = 7240
data_dir = "/a/host/path"
[backend]
kind = "smolvm"
binary = "/a/host/binary"
[worker]
network_key_file = "/a/host/key"
[resources]
vcpu = 2
memory_mib = 3072
disk_mib = 16384
[lifecycle]
pause_ttl_secs = 3600
suspend_ttl_secs = 3600
''')
    join = root / "join.key"
    key = root / "network.key"
    join.write_text("unused-test-join-key")
    key.write_text(secrets.token_hex(32))
    join.chmod(0o600)
    key.chmod(0o600)
    install = [sys.executable, str(repo / "deploy/kubernetes/install.py"),
               "--image", image, "--kvm-group", group, "--config", str(config),
               "--join-key-file", str(join), "--network-key-file", str(key)]
    subprocess.run([*install, "--install-kvm-plugin"], check=True)
    token = pool_token()
    initial = json.loads(kubectl("get", "pods", "-l", "app.kubernetes.io/name=blast", "-o", "json"))["items"][0]
    container = initial["spec"]["containers"][0]
    assert initial["spec"]["terminationGracePeriodSeconds"] == 1500
    assert container["resources"]["limits"]["memory"] == "3584Mi", container["resources"]
    # An unrelated empty Secret must not affect installation.
    subprocess.run(["kubectl", "-n", "blast-system", "create", "secret", "generic", "unrelated-empty"], check=True)
    subprocess.run(install, check=True)
    assert pool_token() == token, "repeat install changed API credentials"
    repeated = json.loads(kubectl("get", "pods", "-l", "app.kubernetes.io/name=blast", "-o", "json"))["items"][0]
    assert repeated["metadata"]["uid"] == initial["metadata"]["uid"], "unchanged install restarted the worker"
    # Refusal must leave both the Secret and deployment unchanged.
    before = kubectl("get", "secret/blast-network-key", "daemonset/blast", "-o", "json")
    saved_key = key.read_text()
    key.write_text(secrets.token_hex(32))
    refusal = subprocess.run(install, capture_output=True, text=True)
    assert refusal.returncode != 0, "installer accepted a replacement network key"
    assert kubectl("get", "secret/blast-network-key", "daemonset/blast", "-o", "json") == before
    key.write_text(saved_key)
    forward = None
    try:
        pod = initial["metadata"]["name"]
        forward = subprocess.Popen(["kubectl", "-n", "blast-system", "port-forward", f"pod/{pod}", "17341:7240"], stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                urllib.request.urlopen("http://127.0.0.1:17341/v1/live", timeout=1).close()
                break
            except OSError:
                time.sleep(.1)
        env = dict(os.environ, BLAST_TEST_TOKEN=token)
        subprocess.run([sys.executable, str(repo / "tests/worker-smoke.py"), "http://127.0.0.1:17341"], env=env, check=True)
    finally:
        if forward:
            forward.terminate()
            forward.wait(timeout=10)
    config.write_text(config.read_text().replace("pause_ttl_secs = 3600", "pause_ttl_secs = 1800"))
    subprocess.run(install, check=True)
    configured = json.loads(kubectl("get", "pods", "-l", "app.kubernetes.io/name=blast", "-o", "json"))["items"][0]
    assert configured["metadata"]["uid"] != initial["metadata"]["uid"], "config change did not restart the worker"
    # A join-key change must replace pods so env-based credentials are refreshed.
    join.write_text("replacement-test-join-key")
    subprocess.run(install, check=True)
    replaced = json.loads(kubectl("get", "pods", "-l", "app.kubernetes.io/name=blast", "-o", "json"))["items"][0]
    assert replaced["metadata"]["uid"] != configured["metadata"]["uid"], "join key change did not restart the worker"
    assert pool_token() == token
print("Kubernetes installer passed: real VM workload, repeat install, key protection, resource sizing, credential rollout")
