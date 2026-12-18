import Head from "next/head";
import { DocsLayout } from "@/components/docs/DocsLayout";

export default function OrchestrationPage() {
  return (
    <>
      <Head>
        <title>Orchestration | BLAST Documentation</title>
      </Head>
      <DocsLayout>
        <h1>Orchestration</h1>
        <p>
          A BLAST server accepts requests to fork and run VMs. If configured
          with a <code>[worker]</code> section (
          <code>control_plane_endpoint</code>, <code>api_key</code> and{" "}
          <code>pool_id</code>, plus a top-level <code>[resources]</code>{" "}
          section), the BLAST server joins an external control plane&apos;s
          pool: it heartbeats its resources and platform, and receives
          requests over an outbound WebSocket it holds open, relaying
          information necessary for the external control plane to schedule
          and place VMs across one or many BLAST servers. If available, the
          external control plane may coordinate with the BLAST server to move
          VM state between the local machine and durable storage for
          persistence.
        </p>
        <p>
          A server&apos;s platform names its backend, OS and CPU (for example{" "}
          <code>blast-v1-smolvm-1-37-7-linux-x86</code>) and must be the
          pool&apos;s. With <code>mediated_egress</code>, or a <code>[worker]</code>{" "}
          <code>platform</code> suffix, it is a hash of those that still
          starts <code>blast-v1-</code>. Stopping BLAST keeps its place in the pool; run{" "}
          <code>blast leave</code> to take the machine out for good.
        </p>
        <p>
          The same WebSocket carries requests to a VM&apos;s ports. The
          control plane decides who may reach a VM, removes the caller&apos;s
          credentials, sets <code>X-Forwarded-For</code> to the caller&apos;s
          address alone (inbound rules on addresses read it), and sends the
          request to{" "}
          <code>/inbound/{"{vm_id}"}/{"{port}"}</code> followed by the
          request&apos;s own path and query. BLAST starts the VM if needed,
          keeps it from being paused while the request (or its WebSocket)
          lasts, and relays it to the port on the guest&apos;s own loopback
          through SmolVM&apos;s per-machine port forwarder, with nothing
          installed in the guest. A port nothing answers on is{" "}
          <code>502 port_not_listening</code>; a VM that cannot be reached, or
          a draining worker, <code>503 unavailable</code>.
        </p>
        <h2>Several machines on one network</h2>
        <p>
          Run BLAST on each machine with the same <code>[worker]</code>{" "}
          section: one pool, one key, every machine its own worker. Each
          worker opens its own outbound connections, so nothing reaches a
          machine from outside and the machines never talk to each other:
          the control plane places each VM on one worker and moves its state
          through durable storage.
        </p>
        <ul>
          <li>
            Each machine needs outbound HTTPS to{" "}
            <code>control_plane_endpoint</code> and to the snapshot storage
            the heartbeat names. Open no inbound port and forward none.
          </li>
          <li>
            A machine without direct egress reaches both through an HTTP
            proxy on the network: set <code>HTTPS_PROXY</code> (and{" "}
            <code>NO_PROXY</code>) in BLAST&apos;s environment. The heartbeat
            and the WebSocket both use it.
          </li>
          <li>
            A VPN or overlay such as WireGuard or Tailscale is not needed. On
            a network that already routes through one, the outbound
            connections run over it like any other.
          </li>
          <li>
            Give every machine the same SmolVM build, so all report the same
            platform, and its own data directory.
          </li>
          <li>
            Give every machine the pool&apos;s network key at{" "}
            <code>network_key_file</code>: a worker that joins a pool refuses
            to start without one. See{" "}
            <a href="https://github.com/ArkerHQ/blast/blob/main/NETWORK-ENCRYPTION.md">
              NETWORK-ENCRYPTION.md
            </a>{" "}
            for the key format and how to migrate a pool.
          </li>
        </ul>
        <p>
          If you&apos;re building a background coding agent platform that
          requires support for local VMs or VMs on BYOC machines, feel free
          to reach out to us on{" "}
          <a href="https://discord.gg/NqrkJwYYh4" className="link">
            Discord
          </a>{" "}
          or directly contact the developers of BLAST.
        </p>
      </DocsLayout>
    </>
  );
}
