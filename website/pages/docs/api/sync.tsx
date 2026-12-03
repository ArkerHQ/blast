import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { Fields, Field } from "@/components/docs/Fields";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "request", text: "Request" },
  { id: "response", text: "Response" },
  { id: "example", text: "Example" },
];

const BLOCKS = [
  { lang: "json", code: `{ "op": "read", "path": "/absolute/path" }` },
  {
    lang: "bash",
    code: `curl -X POST localhost:7240/v1/vms/$VM/sync \\
  -H "Content-Type: application/json" \\
  -d '{"op":"read","path":"/tmp/hello.txt"}'`,
  },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// Cross-referenced against src/api/types.rs (SyncRequest/SyncResponse) and
// src/api/sync.rs: inline and chunked writes are supported, presigned
// uploads and manifests are refused with `unsupported_operation`.
export default function ApiSyncPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>Sync | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <Endpoint method="POST" path="/v1/vms/{id}/sync" />
        <p>
          Read or write a file inside a VM. Paths are absolute, without{" "}
          <code>.</code> or <code>..</code>.
        </p>

        <h2 id="request">Request</h2>
        <p>
          The body is discriminated by <code>op</code>.
        </p>
        <h3>Read</h3>
        <CodeBlock lang="json" code={BLOCKS[0].code} html={highlighted[0]} />
        <h3>Write</h3>
        <p>
          <code>{String.raw`{ "op": "write", "writes": [...] }`}</code>, where
          each entry is:
        </p>
        <Fields>
          <Field name="path" type="String" required>
            Destination path inside the VM.
          </Field>
          <Field name="content" type="String" required>
            The bytes, base64-encoded.
          </Field>
          <Field name="size, upload_id, start, end" type="Int, String, Int, Int">
            For a file sent in chunks: its total <code>size</code>, an{" "}
            <code>upload_id</code> shared by its chunks, and this
            chunk&apos;s byte range <code>[start, end)</code>. Chunks may
            arrive in any order or in separate requests; the file is written
            once one upload has covered <code>[0, size)</code>. Omit them to
            send a whole file in one entry.
          </Field>
          <Field name="sha256" type="String">
            Optional hex digest the finished file must match.
          </Field>
          <Field name="is_secret" type="Bool">
            Write the file with mode <code>0600</code> instead of{" "}
            <code>0644</code>.
          </Field>
        </Fields>
        <p>
          The destination is replaced only once every byte has arrived. A
          chunk carries at most 5 MiB and a request 20 MiB. A chunk sent again
          with the same bytes is accepted; other bytes for a range already
          received are a <code>conflict</code>. Presigned uploads (
          <code>presigned: true</code>) and <code>op: "manifest"</code> are
          refused with <code>unsupported_operation</code>, as is a read of a
          file over 16 MiB.
        </p>

        <h2 id="response">Response</h2>
        <p>A read returns:</p>
        <Fields>
          <Field name="ok" type="Bool">
            <code>true</code> on success.
          </Field>
          <Field name="path" type="String">
            Echoes the request path.
          </Field>
          <Field name="size" type="Int">
            Byte length of the file.
          </Field>
          <Field name="content, encoding" type='String, "utf8" | "base64"'>
            The file&apos;s bytes and how they&apos;re encoded. Content that
            isn&apos;t valid UTF-8 comes back base64-encoded.
          </Field>
        </Fields>
        <p>A missing file is a <code>not_found</code> error.</p>
        <p>
          A write returns{" "}
          <code>{String.raw`{ "ok": ..., "op": "write", "results": [...] }`}</code>
          , one result per request entry:
        </p>
        <Fields>
          <Field name="path, size" type="String, Int">
            The file and its total size.
          </Field>
          <Field name="received_bytes, ranges" type="Int, Array">
            Bytes in this entry and the range they cover.
          </Field>
          <Field name="complete, written" type="Bool">
            <code>true</code> once the whole file is written.
          </Field>
          <Field name="error" type="Object">
            <code>{String.raw`{ "code", "message", "details", "recovery" }`}</code>
            , set when this entry failed (e.g. a <code>sha256</code>{" "}
            mismatch, a <code>conflict</code>, or a full disk).{" "}
            <code>ok</code> is <code>false</code> if any entry failed.
          </Field>
        </Fields>

        <h2 id="example">Example</h2>
        <CodeBlock lang="bash" code={BLOCKS[1].code} html={highlighted[1]} />
      </DocsLayout>
    </>
  );
}
