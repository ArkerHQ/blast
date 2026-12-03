# SmolVM for `mediated_egress`

`mediated_egress = true` runs every machine on SmolVM's virtio-net backend,
which SmolVM 1.37.7 starts without the port forwarder BLAST relays requests to a
VM's ports through, so servers on the guest's loopback become unreachable.
`port-forward-on-virtio-net.patch` (against SmolVM v1.37.7) gives every machine
its forwarder socket; it is not yet in a SmolVM release. Until one carries
it, build `smolvm-bin` with the patch and put it in place of the release's:

```bash
git clone https://github.com/smol-machines/smolvm && cd smolvm
git checkout v1.37.7 && git apply ../port-forward-on-virtio-net.patch
cargo build --release --bin smolvm
sudo install target/release/smolvm /opt/smolvm/smolvm-bin
```
