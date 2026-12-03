import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { Fields, Field } from "@/components/docs/Fields";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "egress", text: "Outbound" },
  { id: "inbound", text: "Inbound" },
  { id: "schedule", text: "Schedule" },
  { id: "writes", text: "Writes and forks" },
  { id: "example", text: "Example" },
];

const BLOCKS = [
  {
    lang: "json",
    code: `{
  "egress": {
    "default": "deny",
    "rules": [
      {
        "action": "allow",
        "hosts": [{ "name": "api.example.com" }],
        "http": {
          "paths": [{ "path": "/v1", "below": true }],
          "set_headers": { "authorization": "Bearer sk-..." }
        }
      },
      { "action": "allow", "hosts": [{ "name": "example.org", "subdomains": true }] },
      { "action": "allow", "cidrs": ["10.1.0.0/16"], "ports": [[5432, 5432]] }
    ]
  },
  "inbound": { "rules": [{ "action": "deny", "vm_state": "idle" }] },
  "schedule": [{ "id": "nightly", "action": "suspend", "after_last_running_start": 3600 }]
}`,
  },
  {
    lang: "bash",
    code: `curl -X PUT localhost:7240/v1/vms/$VM/network \\
  -H "Content-Type: application/json" -H "If-Match: 3" \\
  -d @network.json`,
  },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// Cross-referenced against src/network/spec.rs (the rules and what they
// decide) and src/api/network.rs (writes, forks and inbound refusals).
export default function ApiNetworkPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>Network | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <Endpoint method="GET" path="/v1/vms/{id}/network" />
        <Endpoint method="PUT" path="/v1/vms/{id}/network" />
        <p>
          A VM&apos;s network rules, applied outside the guest with nothing
          installed in it. A write replaces them whole and decides every new
          connection and request of the running VM at once; a connection it
          already allowed stays open. Each list matches any of its items, the fields a
          rule names must all match, and a field left out matches anything.
          The first rule that matches decides.
        </p>

        <h2 id="egress">Outbound</h2>
        <p>
          With <code>mediated_egress = true</code> under{" "}
          <code>[backend]</code>, every outbound TCP connection of a SmolVM
          machine is put to BLAST before it is dialed (SmolVM&apos;s mediated
          egress); without it, outbound rules are refused. A VM without
          rules has its connections dialed directly. Link-local (cloud
          metadata), loopback, unspecified and multicast destinations are
          always refused, and outbound UDP other than DNS is not carried. DNS
          lookups themselves are not restricted by the rules.
        </p>
        <Fields>
          <Field name="default" type="allow | deny">
            What a connection or request no rule matches gets.
          </Field>
          <Field name="rules[].action" type="allow | deny" required />
          <Field name="rules[].hosts" type="[{ name, subdomains, depth }]">
            Matched by the TLS server name or the HTTP <code>Host</code>,
            and by the addresses a name resolves to otherwise.{" "}
            <code>subdomains</code> takes in every name below{" "}
            <code>name</code> and not <code>name</code> itself, or with{" "}
            <code>depth</code> only those at most that many labels below. A deny also
            refuses every connection to its hosts&apos; addresses.
          </Field>
          <Field name="rules[].cidrs" type="[String]">
            Destination addresses or CIDRs.
          </Field>
          <Field name="rules[].ports" type="[[start, end]]">
            Inclusive destination port ranges.
          </Field>
          <Field name="rules[].http" type="Object">
            Makes the rule one about each HTTP request: <code>methods</code>,{" "}
            <code>paths</code> (<code>{"{ path, below }"}</code>, where{" "}
            <code>below</code> takes in the path and everything under it) and{" "}
            <code>headers</code> (name to the values any one of which it must
            have) match a request; an allow forwards it with{" "}
            <code>set_headers</code> set and <code>remove_headers</code>{" "}
            removed. Connections on ports 80 and 443 such a rule can match
            are terminated with a certificate the VM&apos;s own CA signs,
            which BLAST adds to the guest&apos;s system trust bundle; the
            requests they allow go on to the address the guest dialed, over
            TLS verified for the name it asked for. On other ports such a rule
            refuses the connection. A refused request is answered 403.
          </Field>
        </Fields>

        <h2 id="inbound">Inbound</h2>
        <p>
          Requests to the VM&apos;s ports (see{" "}
          <a href="/docs/orchestration" className="link">
            Orchestration
          </a>
          ), decided before the VM is started for them. A rule matches on{" "}
          <code>ports</code>, the caller&apos;s address (<code>cidrs</code>)
          and <code>vm_state</code> (<code>idle</code> or{" "}
          <code>running</code> when the request arrives, as the VM&apos;s{" "}
          <code>state</code> reads). With{" "}
          <code>restricted</code>, a request no rule allows is refused. A
          request a deny on <code>vm_state</code> refuses is answered 409{" "}
          <code>{'{"code":"invalid_state","requirement":"running"}'}</code>,
          any other refusal 403 <code>{'{"code":"forbidden"}'}</code>, both
          with the header <code>blast-refusal: 1</code>, which no answer from
          the guest carries.
        </p>

        <h2 id="schedule">Schedule</h2>
        <p>
          Each rule names one clock, <code>at</code> (RFC 3339),{" "}
          <code>after_created</code> or <code>after_last_running_start</code>{" "}
          (seconds, again each time the VM starts running), and an action:{" "}
          <code>suspend</code> suspends a running VM once it has no run in
          flight, and <code>delete</code> deletes the VM.
        </p>

        <h2 id="writes">Writes and forks</h2>
        <p>
          A read returns the rules with their <code>revision</code>; a write
          with <code>If-Match: &lt;revision&gt;</code> is refused with 412{" "}
          <code>precondition_failed</code> if another write came in between.{" "}
          <code>document</code> is kept and returned as written. A fork takes
          its rules from <code>network</code> in the fork request, or else
          from its source, whose CA its guest already trusts.
        </p>

        <h2 id="example">Example</h2>
        <CodeBlock lang="json" code={BLOCKS[0].code} html={highlighted[0]} />
        <CodeBlock lang="bash" code={BLOCKS[1].code} html={highlighted[1]} />
      </DocsLayout>
    </>
  );
}
