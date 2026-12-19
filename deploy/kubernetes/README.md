# Kubernetes worker

The example runs one host-bound BLAST worker on every labeled node. It is a
DaemonSet, not a scalable Deployment: the worker identity and warm VM state in
`/var/lib/blast` belong to exactly one machine.

Build the worker image with `docker build -f deploy/kubernetes/Dockerfile -t YOUR_IMAGE .`
and publish it to a registry your nodes can pull. Use an immutable digest.
Label Linux nodes with working `/dev/kvm` and node-local storage:

```sh
kubectl label node NODE blastproject.org/worker=true
```

Use the normal worker TOML configuration with its endpoint, pool ID and resources.
Keep `worker.api_key` and `api.token` out of this file. The installer reads the pool
join key and the existing pool network key from separate files. With Python 3.11+
and kubectl configured for the cluster, run:

```sh
python3 deploy/kubernetes/install.py --image YOUR_IMAGE \
  --kvm-group KVM_GROUP_ID --config /path/to/blast.toml \
  --join-key-file /path/to/join.key --network-key-file /path/to/pool-network.key \
  --install-kvm-plugin
```

Omit `--install-kvm-plugin` if the cluster already advertises
`devices.kubevirt.io/kvm`. Get `KVM_GROUP_ID` with `stat -c %g /dev/kvm` on a node.
Nodes in the DaemonSet must share that device group ID. The installer reserves
512 MiB above the configured VM memory for the daemon. Leave capacity for
Kubernetes and other workloads. Tainting nodes is optional.

Repeat the command to apply changes. It preserves the API token and refuses a
different network key. Configuration or join-key changes roll the pods. The
container uses its mounted data directory, binary and private network key even
when the TOML file names host paths. For review before applying, use
`deploy/kubernetes/render.sh YOUR_IMAGE KVM_GROUP_ID /path/to/blast.toml`.

The renderer grants the worker the node device group without making it root.
The init container prepares the private data directory. Do not share that
node-local directory between machines.

The host machine ID is mounted read-only so a restarted pod rejoins as the same
worker. A fresh incarnation fences the stopped process. The control plane
issues object-storage credentials over heartbeats. No cloud credentials or
database credentials belong in the pod. Both control-plane and object-storage
traffic are outbound. The local API has no ingress policy and is not exposed by
a Service.

SIGTERM drains work and persists VMs. The installer extends Kubernetes' termination
grace beyond the configured drain timeout. The disruption budget keeps at least one
compatible worker available, and the autoscaler annotation prevents an
uncoordinated eviction. A single-node pool therefore requires an explicit PDB
override before maintenance. Before draining a node, confirm its VMs have
durable snapshots or explicitly run `blast leave`. Deleting a node also
deletes its local warm state.

`tests/k3s-daemonset.sh` checks TLS membership, tunnel readiness, pod restart,
and snapshot restoration with a deterministic hypervisor. It uses the KVM
plugin without privileged worker containers. `tests/kubernetes-real.sh IMAGE`
uses the production image and a real SmolVM to check commands, sync, fork
isolation, cancellation, and restoration after pod replacement. Set
`KVM_GROUP_ID` to the node device group before running it.

`tests/kubernetes-install.py IMAGE KVM_GROUP_ID` checks installation on a fresh,
disposable cluster, repeat installation, key preservation, configuration changes
and a real SmolVM workload.
