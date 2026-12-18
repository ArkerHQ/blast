# Kubernetes worker

The example runs one host-bound BLAST worker on every labeled node. It is a
DaemonSet, not a scalable Deployment: the worker identity and warm VM state in
`/var/lib/blast` belong to exactly one machine.

Prepare each node before applying the manifest:

1. Build the worker image with `docker build -f deploy/kubernetes/Dockerfile -t YOUR_IMAGE .`
   and publish it to a registry your nodes can pull. Use an immutable digest.
2. Label each Linux node with `kubectl label node NODE blastproject.org/worker=true`.
   Each node needs working `/dev/kvm` and node-local storage. Nodes sharing a
   DaemonSet must use the same KVM device group ID (`stat -c %g /dev/kvm`).
3. Apply `deploy/kubernetes/kvm-device-plugin.yaml` if your cluster does not
   already advertise `devices.kubevirt.io/kvm`.
4. Set the endpoint, pool ID, and resource limits in `daemonset.yaml`. Leave
   capacity for Kubernetes and other workloads. Tainting nodes is optional.
5. Render the worker configuration with its image and KVM group:

   ```sh
   deploy/kubernetes/render.sh YOUR_IMAGE KVM_GROUP_ID > /tmp/blast-worker.json
   kubectl create namespace blast-system
   kubectl -n blast-system create secret generic blast-pool \
     --from-literal=join-key='...' \
     --from-literal=local-api-token='...'
   kubectl -n blast-system create secret generic blast-network-key \
     --from-file=network-key=/path/to/pool-network.key
   kubectl apply -f /tmp/blast-worker.json
   ```

The renderer grants the worker the node device group without making it root.
The init container prepares the private data directory. Do not share that
node-local directory between machines.

The host machine ID is mounted read-only so a restarted pod rejoins as the same
worker. A fresh incarnation fences the stopped process. The control plane
issues object-storage credentials over heartbeats; no cloud credentials or
database credentials belong in the pod. Both control-plane and object-storage
traffic are outbound. The local API has no ingress policy and is not exposed by
a Service.

SIGTERM drains work and persists VMs. The 900-second Kubernetes grace exceeds
BLAST's 600-second drain timeout. The disruption budget keeps at least one
compatible worker available, and the autoscaler annotation prevents an
uncoordinated eviction. A single-node pool therefore requires an explicit PDB
override before maintenance. Before draining a node, confirm its VMs have
durable snapshots or explicitly run `blast leave`; deleting a node also
deletes its local warm state.

`tests/k3s-daemonset.sh` checks TLS membership, tunnel readiness, pod restart,
and snapshot restoration with a deterministic hypervisor. It uses the KVM
plugin without privileged worker containers. `tests/kubernetes-real.sh IMAGE`
uses the production image and a real SmolVM to check commands, sync, fork
isolation, cancellation, and restoration after pod replacement. Set
`KVM_GROUP_ID` to the node device group before running it.
