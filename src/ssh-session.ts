import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { promisify } from "node:util";
import ssh2 from "ssh2";
import type { Client, ConnectConfig } from "ssh2";
import { appendAudit, commandFingerprint } from "./audit.js";
import { expandUserPath } from "./config.js";
import { readSavedPassword } from "./credentials.js";
import { getTarget } from "./policy.js";
import type { ExecResult, RemoteCommandOptions, ResolvedConfig } from "./types.js";

const run = promisify(execFile);

export async function openSshConnection(config: ResolvedConfig, name: string): Promise<Client> {
  const target = getTarget(config, name);
  if (target.disabled) throw new Error(`Target ${name} is disabled`);
  const args = ["-G"];
  if (target.port) args.push("-p", String(target.port));
  if (target.proxyJump) args.push("-J", target.proxyJump);
  const { stdout } = await run(config.sshBinary, [...args, "--", target.destination], { windowsHide: true });
  const rows = stdout.split(/\r?\n/);
  const values = (field: string) => rows.filter((row) => row.startsWith(`${field} `)).map((row) => row.slice(field.length + 1));
  const [host] = values("hostname");
  const [username] = values("user");
  const port = Number(values("port")[0]);
  if (!host || !username || !port) throw new Error("OpenSSH did not resolve the destination");
  if (["proxyjump", "proxycommand"].some((field) => values(field).some((value) => value !== "none"))) {
    throw new Error("SSH connection reuse requires a direct target. Use a one-off command for ProxyJump or ProxyCommand.");
  }

  const lookup = values("hostkeyalias")[0] ?? (port === 22 ? host : `[${host}]:${port}`);
  const knownHosts = target.knownHostsFile ? [target.knownHostsFile] : [
    join(homedir(), ".ssh", "known_hosts"), join(homedir(), ".ssh", "known_hosts2"),
  ];
  const keygen = isAbsolute(config.sshBinary)
    ? join(dirname(config.sshBinary), process.platform === "win32" ? "ssh-keygen.exe" : "ssh-keygen")
    : "ssh-keygen";
  const trusted = new Set<string>();
  const revoked = new Set<string>();
  const hostAlgorithms = new Set<string>();
  for (const path of knownHosts) {
    const result = await run(keygen, ["-F", lookup, "-f", path], { windowsHide: true }).catch((error) => {
      if (error.code === 1 || error.code === 255) return undefined;
      throw error;
    });
    for (const line of result?.stdout.split(/\r?\n/) ?? []) {
      if (!line || line.startsWith("#")) continue;
      const fields = line.split(/\s+/);
      if (fields[0] === "@revoked" && fields[3]) revoked.add(fields[3]);
      else if (!fields[0]?.startsWith("@") && fields[1] && fields[2]) {
        trusted.add(fields[2]);
        if (fields[1] === "ssh-rsa") {
          hostAlgorithms.add("rsa-sha2-512");
          hostAlgorithms.add("rsa-sha2-256");
        } else {
          hostAlgorithms.add(fields[1]);
        }
      }
    }
  }
  if (trusted.size === 0) throw new Error("No trusted SSH host key found. Verify the server fingerprint with OpenSSH first.");

  const options: ConnectConfig = {
    host, port, username,
    readyTimeout: target.connectTimeoutSeconds * 1000,
    keepaliveInterval: 30_000,
    keepaliveCountMax: 2,
    algorithms: { serverHostKey: [...hostAlgorithms] as NonNullable<ConnectConfig["algorithms"]>["serverHostKey"] },
    hostVerifier(key: Buffer) {
      const encoded = key.toString("base64");
      return trusted.has(encoded) && !revoked.has(encoded);
    },
  };
  if (target.credentialId) {
    options.password = await readSavedPassword(target.credentialId);
  } else {
    const agent = process.env.SSH_AUTH_SOCK;
    const identities = target.identityFile ? [target.identityFile] : values("identityfile").map(expandUserPath);
    for (const path of identities) {
      const key = await readFile(path).catch((error) => {
        if (error.code === "ENOENT") return undefined;
        throw error;
      });
      if (key && !(ssh2.utils.parseKey(key) instanceof Error)) {
        options.privateKey = key;
        break;
      }
    }
    if (agent) options.agent = agent;
    if (!options.privateKey && !options.agent) {
      throw new Error("Save a password, select an unencrypted SSH key, or load your key into the SSH agent.");
    }
  }

  const client = new ssh2.Client();
  try {
    await new Promise<void>((resolve, reject) => {
      client.once("ready", resolve);
      client.once("close", () => reject(new Error("SSH connection closed before login completed")));
      client.on("error", reject);
      client.connect(options);
    });
    return client;
  } catch (error) {
    client.destroy();
    throw error;
  }
}

export async function runSshSessionCommand(
  config: ResolvedConfig,
  name: string,
  client: Client,
  command: string,
  options: RemoteCommandOptions,
): Promise<ExecResult> {
  const target = getTarget(config, name);
  if (target.disabled) throw new Error(`Target ${name} is disabled`);
  const requestId = randomUUID();
  const event = options.eventType ?? "exec";
  const startedAt = Date.now();
  const context = { requestId, source: options.source, actor: options.actor, target: name };
  await appendAudit(config, {
    ...context, event: `${event}.start`, destination: target.destination, reason: options.reason,
    ...(config.logCommands ? { command } : { commandHash: commandFingerprint(command) }),
  });
  let result: ExecResult;
  try {
    result = await new Promise<ExecResult>((resolve, reject) => {
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      let remaining = target.maxOutputBytes;
      let truncated = false;
      let channel: ssh2.ClientChannel | undefined;
      let exitCode: number | null = null;
      let signal: NodeJS.Signals | null = null;
      let timedOut = false;
      function finish() {
        clearTimeout(timer);
        resolve({
          requestId, target: name, destination: target.destination, ok: !timedOut && exitCode === 0,
          exitCode, signal, timedOut, truncated, durationMs: Date.now() - startedAt,
          stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"),
        });
      }
      function capture(output: Buffer[], chunk: Buffer) {
        if (chunk.length > remaining) truncated = true;
        if (remaining > 0) output.push(chunk.subarray(0, remaining));
        remaining = Math.max(0, remaining - chunk.length);
      }
      const timer = setTimeout(() => {
        timedOut = true;
        channel?.close();
        finish();
      }, Math.min(options.timeoutMs ?? target.timeoutMs, target.timeoutMs));
      timer.unref();
      client.exec(command, (error, stream) => {
        if (error) {
          clearTimeout(timer);
          reject(error);
          return;
        }
        channel = stream;
        if (timedOut) { stream.close(); return; }
        stream.on("data", (chunk: Buffer) => capture(stdout, chunk));
        stream.stderr.on("data", (chunk: Buffer) => capture(stderr, chunk));
        stream.on("exit", (code: number | undefined, exitSignal: NodeJS.Signals | undefined) => {
          exitCode = code ?? null;
          signal = exitSignal ?? null;
        });
        stream.once("error", (channelError: Error) => { clearTimeout(timer); reject(channelError); });
        stream.once("close", finish);
        stream.end();
      });
    });
  } catch (error) {
    await appendAudit(config, { ...context, event: `${event}.finish`, ok: false });
    throw error;
  }
  const { ok, exitCode, signal, timedOut, truncated } = result;
  await appendAudit(config, { ...context, event: `${event}.finish`, ok, exitCode, signal, timedOut, truncated });
  return result;
}
