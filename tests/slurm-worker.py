#!/usr/bin/env python3
import http.server
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import threading
import time

repo = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("membership", repo / "tests/membership-fence.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ControlPlane(module.ControlPlane):
    allow_tunnel = True
    advertised = None

    def do_PUT(self):
        if self.path.startswith("/api/v1/pools/"):
            import json
            import io
            size = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(size)
            type(self).advertised = json.loads(body)["resources"]
            original = self.rfile
            self.rfile = io.BytesIO(body)
            try:
                super().do_PUT()
            finally:
                self.rfile = original
        else:
            super().do_PUT()


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlPlane)
threading.Thread(target=server.serve_forever, daemon=True).start()
job = None
try:
    with tempfile.TemporaryDirectory() as temp:
        root = pathlib.Path(temp)
        config = root / "blast.toml"
        port = module.free_port()
        module.write_config(config, port=port, data_dir=root / "unused", control_plane=server.server_port)
        text = config.read_text().replace('kind = "hypeman"', 'kind = "smolvm"')
        text = text.replace('endpoint = "http://127.0.0.1:1"\ntoken = "unused"\n', '')
        text = text.replace(f'cli_binary = {module.toml_string(sys.executable)}', 'binary = "/usr/local/bin/smolvm"')
        config.write_text(text.replace("disk_mib = 1024", "disk_mib = 16384"))
        job = subprocess.check_output([
            "sbatch", "--parsable", "--cpus-per-task=2", "--mem=4G", "--gres=kvm:1",
            "--time=00:05:00", "--signal=B:USR1@120", "--output", str(root / "job.log"),
            str(repo / "deploy/slurm/worker.sbatch"), str(config),
        ], text=True).strip().split(";")[0]
        if not ControlPlane.tunnel_opened.wait(60):
            raise AssertionError((root / "job.log").read_text())
        assert ControlPlane.advertised["vcpu"] == 2, ControlPlane.advertised
        assert ControlPlane.advertised["memory_mib"] == 3584, ControlPlane.advertised
        subprocess.run(["scancel", "--batch", "--signal=USR1", job], check=True)
        deadline = time.monotonic() + 60
        while subprocess.check_output(["squeue", "-h", "-j", job], text=True).strip():
            if time.monotonic() > deadline:
                raise AssertionError((root / "job.log").read_text())
            time.sleep(.2)
        assert ControlPlane.states[-1] == "left", ControlPlane.states
        status = subprocess.check_output(["scontrol", "show", "job", "-o", job], text=True)
        assert "JobState=COMPLETED" in status and "ExitCode=0:0" in status, status + (root / "job.log").read_text()
        # Remote workers expose diagnostics only on loopback. Exercise the same
        # scheduler allocation with the embedded control plane for real VM calls.
        config.write_text(config.read_text().split("[worker]")[0])
        job = subprocess.check_output([
            "sbatch", "--parsable", "--cpus-per-task=2", "--mem=4G", "--gres=kvm:1",
            "--time=00:05:00", "--signal=B:USR1@120", "--output", str(root / "standalone.log"),
            str(repo / "deploy/slurm/worker.sbatch"), str(config),
        ], text=True).strip().split(";")[0]
        import urllib.request
        deadline = time.monotonic() + 60
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/live", timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise AssertionError((root / "standalone.log").read_text())
                time.sleep(.2)
        try:
            subprocess.run([sys.executable, str(repo / "tests/worker-smoke.py"),
                            f"http://127.0.0.1:{port}"], check=True)
        except subprocess.CalledProcessError:
            print((root / "standalone.log").read_text(), file=sys.stderr)
            raise
        print("Slurm real VM test passed: allocation bounds, tunnel, commands, sync, fork, cancellation, graceful leave")
finally:
    if job:
        subprocess.run(["scancel", job], capture_output=True)
    server.shutdown()
