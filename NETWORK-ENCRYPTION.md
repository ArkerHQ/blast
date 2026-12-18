# Network record encryption

A worker that joins a pool requires a network key and refuses to start without one. A standalone worker keeps its previous storage format unless it is configured with a key. Configure the worker before its first start.

```toml
[worker]
network_key_file = "/run/secrets/blast-network.key"
migrate_plaintext_network = false
```

Generate a fresh random 256-bit key for each pool in your secret manager. Store it as 64 hexadecimal characters with an optional final LF. Mount the same key and use exactly the same pool ID on every worker that can restore a VM. Use an absolute path to a regular file outside both the data directory and the snapshot store. Unix requires mode 0400 or 0600 and a single hard link. Ensure only the worker's user can read the key. Keep a separately protected recovery copy. Never place the key in a snapshot, the config, a log, a command line, or a guest mount.

The key stays on your workers. The control plane never sees it: there is no key service, central escrow or online revocation. Losing this key makes records unrecoverable. Changing the file does not rotate existing records. Worker processes keep their loaded key until restart. Workers and administrators with access to this key are trusted with network state for the entire pool.

## What the files contain

The local network file and the portable snapshot file named `.blast-network.json` contain binary AES-256-GCM records. Each record holds a versioned header, a random 96-bit nonce, the encrypted network document and an authentication tag. The authenticated context binds the version, local or snapshot purpose, pool ID and VM ID. A child inherits the source's rules and CA and stores a newly sealed record bound to the child. A new VM without policies has an authenticated empty network document.

The document holds policy secrets, TLS interception CA material and scheduling state. This does not encrypt VM memory, disk, environment variables, other worker files or other snapshot components. It does not prevent replay of an older valid record for the same VM. Forks do not follow later rotations of their parent.

## Migrating a pool

1. Drain workloads and pause writes, uploads and claims. Inventory local records, current snapshots, stored generations, backup copies and pending operations. Take a protected rollback copy of the complete pre-migration state. Do not mix workers that encrypt and workers that write plaintext in one pool.
2. Verify that existing plaintext comes from trusted storage. A missing network file on an older VM is ambiguous: recover an authoritative policy record before proceeding. For an independently verified policy-free VM, provision a private empty record containing `{"network":{}}` at its missing local or portable path before migration. Never use an empty record to recover a VM whose policy is unknown.
3. Distribute the pool key and the new worker binary together. Enable `migrate_plaintext_network` only during the trusted migration window. Startup atomically replaces plaintext local network documents and checks existing portable network documents of restored VMs. A claim migrates the downloaded local copy when it reads it. Missing, malformed or unauthentic encrypted records fail closed. Do not grant public access during this window.
4. Generate new encrypted snapshots for every retained VM. Downloading and opening an older generation does not rewrite the original remote object. Handle historical shared and object storage versions separately under your retention policy. Remove or quarantine old copies, and rotate any secrets that require it.
5. Set `migrate_plaintext_network = false` everywhere, restart, and verify policy, CA, fork and replacement-worker restores in strict mode before enabling traffic. Keep recovery evidence. Rolling back to an older binary requires restoring the protected pre-migration state and reconciling changes since then.

An interrupted conversion can leave a mix of sealed and plaintext files. Resume under the same key after resolving the error. Never enable plaintext migration as a general fallback for failed authentication.
