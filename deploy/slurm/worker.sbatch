#!/bin/bash
#SBATCH --job-name=blast
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --exclusive
#SBATCH --cpus-per-task=8
#SBATCH --mem=16G
#SBATCH --time=01:00:00
#SBATCH --signal=B:USR1@900

set -euo pipefail

config=${1:?usage: sbatch worker.sbatch /absolute/path/to/blast.toml}
[[ $config = /* && -f $config ]] || { echo "config must be an existing absolute path" >&2; exit 1; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "the allocation needs access to /dev/kvm" >&2; exit 1; }
[[ ${SLURM_JOB_NUM_NODES:-1} = 1 ]] || { echo "request exactly one node per worker" >&2; exit 1; }
: "${SLURM_CPUS_PER_TASK:?request --cpus-per-task}"
: "${SLURM_MEM_PER_NODE:?request a fixed --mem allocation}"
[[ $SLURM_CPUS_PER_TASK =~ ^[1-9][0-9]*$ && $SLURM_MEM_PER_NODE =~ ^[1-9][0-9]*$ ]] \
  || { echo "CPU and memory allocations must be positive integers" >&2; exit 1; }
((SLURM_MEM_PER_NODE > 512)) || { echo "the allocation must leave 512 MiB for BLAST" >&2; exit 1; }

export BLAST__RESOURCES__VCPU=$SLURM_CPUS_PER_TASK
export BLAST__RESOURCES__MEMORY_MIB=$((SLURM_MEM_PER_NODE - 512))
export BLAST__WORKER__DRAIN_TIMEOUT_SECS=300
export BLAST__DATA_DIR
BLAST__DATA_DIR=$(mktemp -d "${SLURM_TMPDIR:-/var/tmp}/blast-${SLURM_JOB_ID:?}.XXXXXX")

step=
stopping=0
leave() {
  stopping=1
  trap '' USR1 TERM INT
  if ! blast --config "$config" leave; then
    [[ -z $step ]] || kill -TERM "$step" 2>/dev/null || true
    return 1
  fi
}
trap leave USR1 TERM INT
srun --mpi=none --ntasks=1 --cpus-per-task="$SLURM_CPUS_PER_TASK" --cpu-bind=none \
  blast --config "$config" &
step=$!
status=0
wait "$step" || status=$?
# A caught signal interrupts wait before the step has finished draining.
if ((stopping)); then
  status=0
  wait "$step" || status=$?
fi
exit "$status"
