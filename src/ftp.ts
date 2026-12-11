import { Readable, Writable } from "node:stream";
import { Client } from "basic-ftp";
import { appendAudit } from "./audit.js";
import { readSavedPassword } from "./credentials.js";
import type { ExecutionSource, ResolvedConfig } from "./types.js";

export type FtpOperation =
  | { type: "check" }
  | { type: "list"; path?: string }
  | { type: "download"; path: string }
  | { type: "upload"; path: string; contentBase64: string };

export async function runFtp(
  config: ResolvedConfig,
  name: string,
  operation: FtpOperation,
  source: ExecutionSource,
  actor?: string,
): Promise<unknown> {
  const targets = config.ftpTargets ?? {};
  if (!Object.hasOwn(targets, name)) throw new Error(`Unknown FTP target ${JSON.stringify(name)}`);
  const target = targets[name]!;
  const password = target.credentialId
    ? await readSavedPassword(target.credentialId)
    : target.passwordEnv && process.env[target.passwordEnv];
  if (!password) throw new Error(`Set ${target.passwordEnv} in the service environment for FTP target ${name}`);
  if (/[\r\n\0]/.test(password)) throw new Error("FTP password contains an unsupported character");
  if ("path" in operation && /[\r\n\0]/.test(operation.path ?? "")) throw new Error("Invalid FTP path");
  const limit = config.dynamicDefaults.maxOutputBytes;
  let upload: Buffer | undefined;
  if (operation.type === "upload") {
    upload = Buffer.from(operation.contentBase64, "base64");
    if (upload.toString("base64") !== operation.contentBase64) throw new Error("Upload requires standard Base64 data");
    if (upload.length > limit) throw new Error(`File exceeds the ${limit}-byte transfer limit`);
  }
  const event = { target: name, protocol: target.protocol, source, actor, event: `ftp_${operation.type}` };
  await appendAudit(config, { ...event, status: "started" });
  const client = new Client(config.dynamicDefaults.timeoutMs, { maxListingBytes: limit, allowSeparateTransferHost: false });
  let ok = false;
  try {
    await client.access({
      host: target.host,
      port: target.port,
      user: target.username,
      password,
      secure: target.protocol === "ftps",
    });
    let result: object;
    switch (operation.type) {
      case "check":
        result = { directory: await client.pwd() };
        break;
      case "list":
        result = { entries: await client.list(operation.path) };
        break;
      case "download": {
        const chunks: Buffer[] = [];
        let bytes = 0;
        const output = new Writable({
          write(chunk: Buffer, _encoding, callback) {
            bytes += chunk.length;
            if (bytes > limit) return callback(new Error(`File exceeds the ${limit}-byte transfer limit`));
            chunks.push(chunk);
            callback();
          },
        });
        await client.downloadTo(output, operation.path);
        result = { bytes, contentBase64: Buffer.concat(chunks).toString("base64") };
        break;
      }
      case "upload":
        await client.uploadFrom(Readable.from([upload!]), operation.path);
        result = { bytes: upload!.length };
    }
    ok = true;
    return { target: name, ...result };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(message.replaceAll(password, "[redacted]"));
  } finally {
    client.close();
    await appendAudit(config, { ...event, status: ok ? "completed" : "failed" });
  }
}
