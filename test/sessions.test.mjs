import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import ssh2 from "ssh2";
import { loadConfig } from "../dist/config.js";
import { Sessions } from "../dist/sessions.js";

test("one SSH session runs concurrent commands without sharing access with another caller", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mcp-ssh-session-test-"));
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "pkcs1", format: "pem" },
  });
  const key = ssh2.utils.parseKey(privateKey);
  assert.ok(!(key instanceof Error));
  const server = new ssh2.Server({ hostKeys: [privateKey] });
  const clients = new Set();
  let logins = 0;
  server.on("connection", (client) => {
    clients.add(client);
    logins += 1;
    client.on("error", () => {});
    client.once("close", () => clients.delete(client));
    client.on("authentication", (context) => {
      if (context.username === "tester" && context.method === "publickey" &&
          context.key.data.equals(key.getPublicSSH()) &&
          (!context.signature || key.verify(context.blob, context.signature, context.hashAlgo) === true)) {
        context.accept();
      } else {
        context.reject(["publickey"]);
      }
    });
    client.on("session", (accept) => {
      accept().on("exec", (start, _reject, { command }) => {
        const stream = start();
        stream.write(command);
        stream.exit(0);
        stream.end();
      });
    });
  });
  const sessions = new Sessions();
  let id;
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const { port } = server.address();
    const identityFile = join(directory, "key");
    const knownHostsFile = join(directory, "known_hosts");
    const configPath = join(directory, "config.json");
    await writeFile(identityFile, privateKey, { mode: 0o600 });
    await writeFile(knownHostsFile, `[127.0.0.1]:${port} ssh-rsa ${key.getPublicSSH().toString("base64")}\n`);
    await writeFile(configPath, JSON.stringify({
      audit: { path: join(directory, "audit.jsonl") },
      targets: { local: { destination: "tester@127.0.0.1", port, identityFile, knownHostsFile } },
    }));
    const config = await loadConfig(configPath);
    id = (await sessions.open(config, "owner", "ssh", "local")).session;
    const options = { source: "mcp" };
    const results = await Promise.all([
      sessions.ssh(config, "owner", id, "local", "hostname", options),
      sessions.ssh(config, "owner", id, "local", "pwd", options),
    ]);
    assert.deepEqual(results.map(({ ok, stdout }) => [ok, stdout]), [[true, "hostname"], [true, "pwd"]]);
    assert.equal(logins, 1);
    await assert.rejects(sessions.ssh(config, "another-caller", id, "local", "pwd", options), /Session is closed/);
    sessions.close(id, "owner");
    await assert.rejects(sessions.ssh(config, "owner", id, "local", "pwd", options), /Session is closed/);
  } finally {
    if (id) sessions.close(id, "owner");
    for (const client of clients) client.end();
    await new Promise((resolve) => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  }
});
