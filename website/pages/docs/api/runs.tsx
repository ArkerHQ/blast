import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { Fields, Field } from "@/components/docs/Fields";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "the-run-object", text: "The Run object" },
  { id: "post-v1-vms-id-runs", text: "Run a command" },
  { id: "get-v1-vms-id-runs", text: "List runs" },
  { id: "get-v1-vms-id-runs-run-id", text: "Poll a run" },
  { id: "delete-v1-vms-id-runs-run-id", text: "Cancel a run" },
];

const BLOCKS = [
  {
    lang: "bash",
    code: `curl -X POST localhost:7240/v1/vms/$VM/runs \\
  -H "Content-Type: application/json" \\
  -d '{"command":"echo hello from fork"}'`,
  },
  { lang: "bash", code: `curl localhost:7240/v1/vms/$VM/runs/$RUN_ID` },
  { lang: "bash", code: `curl localhost:7240/v1/vms/$VM/runs` },
  { lang: "bash", code: `curl -X DELETE localhost:7240/v1/vms/$VM/runs/$RUN_ID` },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// Cross-referenced against src/api/types.rs (RunRequest/RunResponse) and
// src/api/runs.rs (post_run, list_runs, get_run, cancel_run).
export default function ApiRunPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>Run | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <h1>Run</h1>
        <p>Run a command in a VM, poll its result, and cancel it.</p>

        <Endpoint
          as="div"
          method="POST"
          path="/v1/vms/{id}/runs"
          note="run a command"
          href="#post-v1-vms-id-runs"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/runs"
          note="list runs"
          href="#get-v1-vms-id-runs"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/runs/{run_id}"
          note="poll a run"
          href="#get-v1-vms-id-runs-run-id"
        />
        <Endpoint
          as="div"
          method="DELETE"
          path="/v1/vms/{id}/runs/{run_id}"
          note="cancel a run"
          href="#delete-v1-vms-id-runs-run-id"
        />

        <h2 id="the-run-object">The Run object</h2>
        <Fields>
          <Field name="run_id" type="String">
            The run&apos;s id.
          </Field>
          <Field name="state" type='"running" | "completed" | "cancelled" | "failed"'>
            Lifecycle state.
          </Field>
          <Field name="stdout, stderr" type="String">
            The program&apos;s own output, once available: the first 64 KiB
            of each.
          </Field>
          <Field name="stdout_truncated, stderr_truncated" type="Bool">
            Present, and <code>true</code>, when the program printed more
            than that.
          </Field>
          <Field
            name="stdout_encoding, stderr_encoding"
            type='"utf-8" | "base64"'
          >
            How <code>stdout</code>/<code>stderr</code> are encoded. Output
            that isn&apos;t valid UTF-8 is sent base64-encoded and tagged
            here.
          </Field>
          <Field name="exit_code" type="Int">
            The command&apos;s exit code, once completed.
          </Field>
          <Field name="fail_reason" type="String">
            Set when <code>state</code> is <code>failed</code>: a
            platform-side explanation, distinct from <code>stderr</code> (the
            program&apos;s own error output).
          </Field>
        </Fields>

        <Endpoint
          as="h2"
          method="POST"
          path="/v1/vms/{id}/runs"
          title="Run a command"
        />
        <h3>Request</h3>
        <Fields>
          <Field name="command" type="String" required>
            The command to run.
          </Field>
          <Field name="session_id" type="String">
            Run inside an existing session (its directory and environment).
            Defaults to session <code>0</code>.
          </Field>
          <Field name="session_idx" type="Int">
            Run inside the session with this index, made on first use.
          </Field>
          <Field name="timeout" type="Int">
            Execution/kill bound in seconds: the longest the command may run
            before it&apos;s killed, which completes the run with exit code{" "}
            <code>124</code>. Omitted or <code>0</code> means no limit.
          </Field>
          <Field name="time_to_background" type="Int">
            Sync window in seconds: how long the HTTP call blocks before
            returning a pollable <code>run_id</code> instead of waiting for
            completion. <code>0</code> returns immediately after the command
            starts. Defaults to <code>300</code>, the most it may be. Does not bound how long the
            command itself runs; that&apos;s <code>timeout</code>.
          </Field>
          <Field name="env" type="Object">
            Environment-variable overrides for this run.
          </Field>
          <Field name="cwd" type="String">
            Working directory for this run. Defaults to the session&apos;s
            directory, else the image&apos;s working directory, else its
            user&apos;s home.
          </Field>
        </Fields>

        <h3>Response</h3>
        <p>
          A synchronous run (one that completes inside the sync window)
          returns the completed shape directly, with HTTP 200:
        </p>
        <Fields>
          <Field name="run_id" type="String">
            The recorded run&apos;s id.
          </Field>
          <Field name="state" type="String">
            <code>completed</code> (or <code>cancelled</code>) for this
            response shape.
          </Field>
          <Field name="stdout, stderr" type="String">
            The program&apos;s own output.
          </Field>
          <Field
            name="stdout_encoding, stderr_encoding"
            type='"utf-8" | "base64"'
          >
            See{" "}
            <a href="#the-run-object" className="link">
              the Run object
            </a>
            .
          </Field>
          <Field name="exit_code" type="Int">
            The command&apos;s exit code.
          </Field>
        </Fields>
        <p>
          A run that outlives the sync window returns the in-progress shape
          instead, with HTTP 202. A run the worker could not execute at all
          returns an <code>internal</code> error; its{" "}
          <code>fail_reason</code> stays readable on the Run object.
        </p>
        <Fields>
          <Field name="run_id" type="String">
            The id to poll with{" "}
            <a href="#get-v1-vms-id-runs-run-id" className="link">
              GET /v1/vms/{"{id}"}/runs/{"{run_id}"}
            </a>
            .
          </Field>
          <Field name="state" type="String">
            <code>running</code> for this response shape.
          </Field>
        </Fields>
        <p>
          A run stopped at its <code>timeout</code> completes with exit code{" "}
          <code>124</code>, the output it had printed, and a last line on
          stderr saying so. An <code>Idempotency-Key</code> header makes the
          request safe to repeat: the same key and body answer with the same
          run, and the same key with another body is a 409{" "}
          <code>idempotency_conflict</code>. A request with no command only
          wakes the VM.
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[0].code} html={highlighted[0]} />

        <Endpoint
          as="h2"
          method="GET"
          path="/v1/vms/{id}/runs"
          title="List runs"
        />
        <p>
          The VM&apos;s runs, newest first:{" "}
          <code>{String.raw`{ "runs": [...], "next_cursor": null }`}</code>, an
          array of{" "}
          <a href="#the-run-object" className="link">
            Run objects
          </a>
          .
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[2].code} html={highlighted[2]} />

        <Endpoint
          as="h2"
          method="GET"
          path="/v1/vms/{id}/runs/{run_id}"
          title="Poll a run"
        />
        <p>Fetch one run, including its output once it&apos;s available.</p>
        <h3>Response</h3>
        <p>
          Returns a{" "}
          <a href="#the-run-object" className="link">
            Run object
          </a>
          .
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[1].code} html={highlighted[1]} />

        <Endpoint
          as="h2"
          method="DELETE"
          path="/v1/vms/{id}/runs/{run_id}"
          title="Cancel a run"
        />
        <p>
          Kills a running command and what it started in its process group,
          and records the run <code>cancelled</code> with its output so far.
          Answers <code>{String.raw`{ "cancelled": true }`}</code>, or{" "}
          <code>false</code> for a run that had already ended.
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[3].code} html={highlighted[3]} />
      </DocsLayout>
    </>
  );
}
