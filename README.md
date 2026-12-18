<div align="center">
  <img src="website/public/blast_icon_only.ico" width="200" height="200" alt="BLAST Logo">
</div>

<p align="center" style="font-size: 24px">Open-source VMs-as-a-service</p>

<div align="center">

[![Website](https://img.shields.io/badge/blastproject.org-FFE067)](https://blastproject.org)
[![Documentation](https://img.shields.io/badge/Docs-FFE067)](https://blastproject.org/docs)
[![Discord](https://img.shields.io/badge/Discord-FFE067)](https://discord.gg/NqrkJwYYh4)

</div>

## Quick Start

BLAST runs on Linux with KVM and its own build of SmolVM 1.37.7, which it does
not install itself:

```bash
sudo mkdir -p /opt/smolvm
curl -fsSL "https://github.com/ArkerHQ/blast/releases/download/v0.2.0/smolvm-1.37.7-blast-linux-$(uname -m | sed s/aarch64/arm64/).tar.gz" \
  | sudo tar -xz -C /opt/smolvm --strip-components=1
sudo ln -sf /opt/smolvm/smolvm /usr/local/bin/smolvm
sudo usermod -aG kvm "$USER"   # takes effect at your next login
```

SmolVM runs unprivileged, so BLAST's user must be able to open `/dev/kvm`; on a
host without a `kvm` group, run `sudo groupadd -r kvm && sudo chgrp kvm /dev/kvm && sudo chmod 660 /dev/kvm` before `usermod`.

```bash
cargo install --locked --git https://github.com/ArkerHQ/blast --tag v0.2.0
blast
```

```bash
VM1=$(curl -s -X POST localhost:7240/v1/fork \
  -H "Content-Type: application/json" \
  -d '{"image":"ubuntu:24.04"}' | jq -r .vm_id)

VM2=$(curl -s -X POST localhost:7240/v1/fork \
  -H "Content-Type: application/json" \
  -d "{\"source_vm_id\":\"$VM1\",\"name\":\"feature-xyz\"}" | jq -r .vm_id)

curl -X POST localhost:7240/v1/vms/$VM2/runs \
  -H "Content-Type: application/json" \
  -d '{"command":"echo hello from fork"}'
```

The API listens on `127.0.0.1`. Set `[api] token` to restrict access from other local processes. The listener does not provide TLS. To expose it to a network, use an authenticated TLS reverse proxy and restrict access with your firewall.

To set outbound network rules on VMs, put this in `blast.toml` and run `blast --config blast.toml`:

```toml
[backend]
kind = "smolvm"
mediated_egress = true
```

## Purpose

BLAST is a single binary for local sandbox orchestration given a pool of CPU, memory, disk. More precisely, BLAST abstracts over local sandboxes such as SmolVM, Hypeman, Docker to provides a simple API to fork and run sandboxed commands, sync data, and monitor VMs, sessions, runs while automatically scheduling and placing forks and runs, snapshots, syncing snapshots to durable storage, migration, and managing resource pressure.

## Features

Compared to existing solutions for local sandboxing or BYOC sandbox compute, BLAST features:

* **Single 10 MB binary.** No Terraform. No Packer. No extra dependencies beyond SmolVM.
* **Most permissible license.** Code is MIT-licensed and about 15,000 lines, built to keep enterprise security reviews as simple as possible.
* **Full orchestration.** Unlike other solutions that simply provide utilities for creating sandboxes, BLAST takes a given pool of CPU, memory, disk and optimally serves forking and running sandboxed commands.
* **Compatible with VM providers.** For a unified control plane across bursty cloud compute and user-provided compute, BLAST is built to integrate with a control plane.
* Built and actively maintained by a growing team of open-source sandboxing and orchestration enthusiasts

## Documentation

Visit [documentation](https://blastproject.org/docs) to learn more.

## Connected workers and network security

A connected worker opens outbound HTTPS connections and a WebSocket over TLS to the control plane. The tunnel carries API requests, commands, and their output. It does not require an inbound firewall port on the worker. Allow outbound HTTPS to the control plane and snapshot storage, including long-lived WebSocket connections. `HTTPS_PROXY` and `NO_PROXY` can be used with an HTTP CONNECT proxy. A proxy that terminates TLS can read this traffic. The join key grants access to the pool and must be protected.

Remote control plane and tunnel URLs require TLS. Plaintext HTTP and WebSocket URLs are accepted only for loopback development services. Snapshot storage uses its configured endpoint: use HTTPS for remote object storage and protect shared filesystems separately.

Snapshots can contain VM disks, memory, commands, and credentials. With `network_key_file`, which a pool worker requires, BLAST encrypts each VM's network record (its policy secrets and TLS interception CA) on disk and in snapshots with AES-256-GCM; see [NETWORK-ENCRYPTION.md](NETWORK-ENCRYPTION.md). BLAST does not encrypt the rest of its local data or snapshots. Use host disk encryption and encrypted object storage or an encrypted shared filesystem, and restrict access to the data directory, configuration, and storage credentials. Encryption keys and their lifecycle are managed by the storage provider or operator.

A connected worker receives inbound VM requests through its outbound tunnel. Standalone mode exposes the management API on loopback and does not serve the tunnel's ingress route. Network policies apply only where supported; see the API documentation for the supported subset. Linux and macOS builds embed a Linux guest relay for mediated egress.
