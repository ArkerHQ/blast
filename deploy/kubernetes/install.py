#!/usr/bin/env python3
"""Install the worker using its normal configuration and private key files."""

import argparse
import base64
import hashlib
import json
import pathlib
import secrets
import subprocess
import sys


def kubectl(*args, data=None):
    return subprocess.check_output(["kubectl", *args], input=data, text=True)


def apply(item):
    print(kubectl("apply", "-f", "-", data=json.dumps(item)), end="", flush=True)


def secret(name, values):
    return {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": name, "namespace": "blast-system"},
        "type": "Opaque",
        "data": {key: base64.b64encode(value).decode() for key, value in values.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--kvm-group", required=True, type=int)
    parser.add_argument("--config", required=True, type=pathlib.Path)
    parser.add_argument("--join-key-file", required=True, type=pathlib.Path)
    parser.add_argument("--network-key-file", required=True, type=pathlib.Path)
    parser.add_argument("--install-kvm-plugin", action="store_true")
    args = parser.parse_args()
    if args.kvm_group < 0:
        parser.error("KVM group must be nonnegative")
    repo = pathlib.Path(__file__).resolve().parent
    # Render and validate before changing the cluster.
    manifest = json.loads(subprocess.check_output([
        str(repo / "render.sh"), args.image, str(args.kvm_group), str(args.config),
    ], text=True))
    join_key = args.join_key_file.read_bytes().strip()
    network_key = args.network_key_file.read_bytes().strip()
    if not join_key:
        parser.error("join key is empty")
    try:
        valid_key = len(network_key) == 64 and len(bytes.fromhex(network_key.decode())) == 32
    except (ValueError, UnicodeError):
        valid_key = False
    if not valid_key:
        parser.error("network key must contain 64 hexadecimal characters")
    nodes = json.loads(kubectl("get", "nodes", "-l", "blastproject.org/worker=true", "-o", "json"))["items"]
    if not nodes:
        parser.error("label Linux KVM nodes first: kubectl label node NODE blastproject.org/worker=true")
    if any(node["metadata"].get("labels", {}).get("kubernetes.io/os") != "linux" for node in nodes):
        parser.error("all selected worker nodes must run Linux")
    if not args.install_kvm_plugin and any(
        not int(node.get("status", {}).get("allocatable", {}).get("devices.kubevirt.io/kvm", "0"))
        for node in nodes
    ):
        parser.error("selected nodes need a KVM device plugin. Use --install-kvm-plugin if none is installed")
    # Refuse accidental key replacement, which makes existing VM records unreadable.
    existing = {}
    for name in ("blast-network-key", "blast-pool"):
        raw = kubectl("-n", "blast-system", "get", "secret", name, "--ignore-not-found", "-o", "json")
        existing[name] = json.loads(raw).get("data", {}) if raw.strip() else {}
        if name == "blast-network-key" and raw.strip() and "network-key" not in existing[name]:
            parser.error("installed blast-network-key Secret has no network-key")
    old_key = existing["blast-network-key"].get("network-key")
    if old_key and bytes.fromhex(base64.b64decode(old_key).decode().strip()) != bytes.fromhex(network_key.decode()):
        parser.error("network key differs from the installed key. Use the existing pool key")
    old_token = existing.get("blast-pool", {}).get("local-api-token")
    token = base64.b64decode(old_token) if old_token else secrets.token_hex(32).encode()
    rollout_timeout = 300
    for item in manifest["items"]:
        if item["kind"] == "DaemonSet":
            item["spec"]["template"]["metadata"]["annotations"]["blastproject.org/join-key-sha256"] = hashlib.sha256(join_key).hexdigest()
            rollout_timeout = len(nodes) * (item["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] + 300)
    apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "blast-system"}})
    apply(secret("blast-pool", {"join-key": join_key, "local-api-token": token}))
    if not old_key:
        # Creation must fail if another installer has already chosen a key.
        print(kubectl("create", "-f", "-", data=json.dumps(secret("blast-network-key", {"network-key": network_key}))), end="")
    if args.install_kvm_plugin:
        print(kubectl("apply", "-f", str(repo / "kvm-device-plugin.yaml")), end="")
    apply(manifest)
    try:
        subprocess.run(["kubectl", "-n", "blast-system", "rollout", "status", "daemonset/blast", f"--timeout={rollout_timeout}s"], check=True)
    except subprocess.CalledProcessError:
        subprocess.run(["kubectl", "-n", "blast-system", "get", "pods", "-o", "wide"])
        subprocess.run(["kubectl", "-n", "blast-system", "get", "events", "--sort-by=.metadata.creationTimestamp"])
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        sys.exit(str(error))
