# Slurm worker

Install BLAST and its compatible SmolVM on the Linux compute nodes. The job user
needs read/write access to `/dev/kvm`, node-local scratch space, and outbound
access to the control plane and object storage. Use the same worker configuration
as a standalone host, including its pool join key and HTTPS endpoint.

```sh
sbatch --cpus-per-task=8 --mem=16G deploy/slurm/worker.sbatch /absolute/path/to/blast.toml
```

The script advertises the allocated CPUs and memory minus 512 MiB for the daemon.
Use the site's KVM GRES request if device cgroups require one. Each job gets a
private scratch directory and worker identity. The time-limit warning initiates
`blast leave` before Slurm kills the allocation. Configure preemption with enough
warning to finish the drain; a hard kill cannot guarantee snapshot persistence.
