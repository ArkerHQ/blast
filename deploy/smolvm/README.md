# BLAST's build of SmolVM

BLAST runs on SmolVM 1.37.7 with the patches here:

- `port-forward-on-virtio-net.patch`: `mediated_egress = true` runs every
  machine on SmolVM's virtio-net backend, which SmolVM 1.37.7 starts without the
  port forwarder BLAST relays requests to a VM's ports through, so servers on
  the guest's loopback become unreachable. The patch gives every machine its
  forwarder socket; it is not yet in a SmolVM release.
- `read-deletions-in-one-snapshot.patch`: in SmolVM 1.37.7, deleting one machine
  could fail another machine's start or exec with "vm not found", naming the
  deleted one. SmolVM fixed it in 1.40.8 (smol-machines/smolvm#2644).

Until a SmolVM release BLAST runs on carries both, build `smolvm-bin` with them
and put it in place of the release's:

```bash
git clone https://github.com/smol-machines/smolvm && cd smolvm
git checkout v1.37.7 && git apply ../*.patch
cargo build --release --bin smolvm
sudo install target/release/smolvm /opt/smolvm/smolvm-bin
```
