# BLAST's build of SmolVM

BLAST runs on SmolVM 1.42.0 with the patch here:

- `restore-rootfs-from-its-tar.patch`: SmolVM refuses to start a VM that was
  saved on a host whose SmolVM release differs, with "the rootfs at ... has
  digest ..., not ...". So a worker whose SmolVM is upgraded could start none of
  the VMs it had saved. No SmolVM release has the fix yet.

Until a SmolVM release BLAST runs on carries it, build `smolvm-bin` with it and
put it in place of the release's:

```bash
git clone https://github.com/smol-machines/smolvm && cd smolvm
git checkout v1.42.0 && git apply ../*.patch
cargo build --release --bin smolvm
sudo install target/release/smolvm /opt/smolvm/smolvm-bin
```
