#!/usr/bin/env python3
"""Exercise several real worker processes sharing one control-plane endpoint."""

import base64
import hashlib
import http.server
import importlib.util
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

repo = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("membership", repo / "tests/membership-fence.py")
membership = importlib.util.module_from_spec(spec)
spec.loader.exec_module(membership)


class ControlPlane(membership.ControlPlane):
    lock = threading.Lock()
    workers = {}
    desired = {}
    rejected = set()

    def do_PUT(self):
        size = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(size))
        url = urllib.parse.urlparse(self.path)
        worker_id = url.path.rsplit("/", 1)[-1]
        incarnation = urllib.parse.parse_qs(url.query)["incarnation"][0]
        with self.lock:
            reject = worker_id in self.rejected
            retired = self.workers.get(worker_id, {}).get("state") == "left"
            desired = self.desired.get(worker_id, "active")
            if not reject and not retired:
                self.workers[worker_id] = dict(body, incarnation=incarnation)
        if reject or retired:
            self.send_response(410 if retired else 503)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        encoded = json.dumps({
            "worker_id": worker_id, "heartbeat_interval_ms": 1000,
            "membership_lease_ms": 4000, "desired_state": desired,
            "tunnel_url": f"ws://127.0.0.1:{self.server.server_port}/tunnel",
            "storage": {"bucket": "unused", "region": "us-east-1", "prefix": worker_id,
                        "credentials": {"access_key_id": "unused", "secret_access_key": "unused",
                                        "session_token": "", "expires_at": "2099-01-01T00:00:00Z"}},
        }).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        key = self.headers["Sec-WebSocket-Key"]
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest()).decode()
        self.send_response(101)
        for name, value in (("Upgrade", "websocket"), ("Connection", "Upgrade"),
                            ("Sec-WebSocket-Accept", accept), ("Sec-WebSocket-Protocol", "worker-tunnel.v1")):
            self.send_header(name, value)
        self.end_headers()
        self.connection.settimeout(1)
        try:
            while True:
                try:
                    if not self.connection.recv(4096):
                        return
                except socket.timeout:
                    self.connection.sendall(b"\x89\x00")
        except OSError:
            pass


def wait_for(predicate, message, timeout=20):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(message)
        time.sleep(.05)


def ready(worker):
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{worker["port"]}/health/ready', timeout=.5) as response:
            return response.status == 200
    except (OSError, urllib.error.HTTPError):
        return False


def identity(worker):
    return (worker["data"] / "worker_id").read_text().strip()


binary = str(pathlib.Path(sys.argv[1]).resolve())
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlPlane)
threading.Thread(target=server.serve_forever, daemon=True).start()
workers = []
temp = tempfile.TemporaryDirectory()
try:
    root = pathlib.Path(temp.name)

    def start(index):
        path = root / str(index)
        path.mkdir(exist_ok=True)
        worker = {"config": path / "blast.toml", "data": path / "data", "port": membership.free_port()}
        membership.write_config(worker["config"], port=worker["port"], data_dir=worker["data"], control_plane=server.server_port)
        worker["log"] = open(path / "worker.log", "a", encoding="utf-8")
        worker["process"] = subprocess.Popen([binary, "--config", str(worker["config"])],
                                             env=membership.worker_env(), stdout=worker["log"], stderr=subprocess.STDOUT)
        workers.append(worker)
        return worker

    first = start(0)
    wait_for(lambda: ready(first), "first worker did not become ready")
    others = [start(index) for index in range(1, 4)]
    wait_for(lambda: all(ready(worker) for worker in workers), "scale-out workers did not become ready")
    ids = [identity(worker) for worker in workers]
    assert len(set(ids)) == 4, "scale-out reused a worker identity"
    with ControlPlane.lock:
        incarnations = {worker_id: ControlPlane.workers[worker_id]["incarnation"] for worker_id in ids}
        assert sum(ControlPlane.workers[worker_id]["resources"]["vcpu"] for worker_id in ids) == 4
        ControlPlane.desired[ids[0]] = "draining"
    wait_for(lambda: not ready(first), "draining worker remained ready")
    assert all(ready(worker) for worker in others), "one drain affected other workers"
    with ControlPlane.lock:
        ControlPlane.desired[ids[0]] = "active"
    wait_for(lambda: ready(first), "draining worker did not return to service")
    # A lease failure must fence only that worker, with no duplicate admission.
    with ControlPlane.lock:
        ControlPlane.rejected.add(ids[0])
    wait_for(lambda: not ready(first), "expired worker remained ready")
    with ControlPlane.lock:
        ControlPlane.rejected.remove(ids[0])
    wait_for(lambda: ready(first), "expired worker failed to rejoin")
    assert identity(first) == ids[0]
    with ControlPlane.lock:
        assert ControlPlane.workers[ids[0]]["incarnation"] != incarnations[ids[0]]
        assert all(ControlPlane.workers[worker_id]["incarnation"] == incarnations[worker_id] for worker_id in ids[1:])
    for worker in others[1:]:
        subprocess.run([binary, "--config", str(worker["config"]), "leave"], check=True, timeout=20)
        assert worker["process"].wait(timeout=20) == 0
        with ControlPlane.lock:
            assert ControlPlane.workers[ids[workers.index(worker)]]["state"] == "left"
    assert ready(first) and ready(others[0]), "scale-in interrupted surviving workers"
    replacements = [start(index) for index in (2, 3)]
    wait_for(lambda: all(ready(worker) for worker in replacements), "replacement workers did not join")
    assert not set(identity(worker) for worker in replacements) & set(ids), "retired workers reused membership"
    for worker in [first, others[0], *replacements]:
        subprocess.run([binary, "--config", str(worker["config"]), "leave"], check=True, timeout=20)
        assert worker["process"].wait(timeout=20) == 0
    print("Worker scaling passed: 1 -> 4 -> 2 -> 4 -> 0, isolated drain, lease fencing and rejoin")
finally:
    for worker in workers:
        if worker["process"].poll() is None:
            worker["process"].kill()
            worker["process"].wait(timeout=10)
        worker["log"].close()
        if sys.exc_info()[0] is not None:
            print(pathlib.Path(worker["log"].name).read_text(), file=sys.stderr)
    server.shutdown()
    server.server_close()
    temp.cleanup()
