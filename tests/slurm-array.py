#!/usr/bin/env python3
"""Verify that a Slurm job array replaces a host worker without port collisions."""

import http.server
import importlib.util
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

repo = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("membership", repo / "tests/membership-fence.py")
membership = importlib.util.module_from_spec(spec)
spec.loader.exec_module(membership)


class ControlPlane(membership.ControlPlane):
    allow_tunnel = True


def wait_for(predicate, message, timeout=60):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(message)
        time.sleep(.1)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlPlane)
threading.Thread(target=server.serve_forever, daemon=True).start()
job = None
with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    try:
        config = root / "blast.toml"
        membership.write_config(config, port=membership.free_port(), data_dir=root / "unused", control_plane=server.server_port)
        job = subprocess.check_output([
            "sbatch", "--parsable", "--array=0-1", "--nodelist", socket.gethostname().split(".")[0],
            "--cpus-per-task=2", "--mem=4G", "--time=00:05:00", "--signal=B:USR1@120",
            "--output", str(root / "job-%a.log"), str(repo / "deploy/slurm/worker.sbatch"), str(config),
        ], text=True).strip().split(";")[0]
        wait_for(lambda: bool(ControlPlane.worker_ids), "first array worker did not join")
        first_id = ControlPlane.worker_ids[0]

        def jobs():
            return [line.split() for line in subprocess.check_output([
                "squeue", "-h", "-r", "-j", job, "-o", "%i %T",
            ], text=True).splitlines()]

        states = jobs()
        running = [row[0] for row in states if row[1] == "RUNNING"]
        pending = [row[0] for row in states if row[1] == "PENDING"]
        assert len(running) == 1 and len(pending) == 1, states
        first_job, second_job = running[0], pending[0]
        subprocess.run(["scancel", "--batch", "--signal=USR1", first_job], check=True)
        wait_for(lambda: any(worker_id != first_id for worker_id in ControlPlane.worker_ids), "queued replacement did not join")
        second_id = next(worker_id for worker_id in ControlPlane.worker_ids if worker_id != first_id)
        assert second_id != first_id
        assert "left" in ControlPlane.states, ControlPlane.states
        subprocess.run(["scancel", "--batch", "--signal=USR1", second_job], check=True)
        wait_for(lambda: not jobs(), "array jobs did not finish")
        for allocation in (first_job, second_job):
            state = subprocess.check_output(["scontrol", "show", "job", "-o", allocation], text=True)
            assert "JobState=COMPLETED" in state and "ExitCode=0:0" in state, state
        print("Slurm array passed: exclusive allocation, queued replacement, distinct worker identities and graceful leave")
    finally:
        if sys.exc_info()[0] is not None:
            for log in root.glob("job-*.log"):
                print(log.read_text(), file=sys.stderr)
        if job:
            subprocess.run(["scancel", job], capture_output=True)
        server.shutdown()
        server.server_close()
