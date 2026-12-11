import { randomBytes } from "node:crypto";
import { rename, rm, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import express from "express";
import * as z from "zod/v4";
import { loadConfig, readConfigDocument, resolveConfig } from "./config.js";
import { runFtp } from "./ftp.js";
import { evaluateCommand, getSavedCommand } from "./policy.js";
import { checkConnection, runRemoteCommand } from "./ssh.js";

const identity = z.object({
  name: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/),
  group: z.enum(["targets", "ftpTargets"]),
});
const commonFields = {
  description: z.string().optional(),
  port: z.number().int().min(1).max(65_535).optional(),
};
const sshFields = z.object({
  ...commonFields,
  destination: z.string().min(1),
  identityFile: z.string().optional(),
  allowedCommands: z.array(z.string().min(1)),
  commands: z.record(z.string().min(1), z.string().min(1)),
  requireReason: z.boolean(),
  disabled: z.boolean(),
});
const ftpFields = z.object({
  ...commonFields,
  protocol: z.enum(["ftp", "ftps"]),
  host: z.string().min(1),
  username: z.string().min(1),
  passwordEnv: z.string().min(1),
});
const ftpOperation = z.discriminatedUnion("type", [
  z.object({ type: z.literal("check") }),
  z.object({ type: z.literal("list"), path: z.string().optional() }),
  z.object({ type: z.literal("download"), path: z.string().min(1) }),
  z.object({ type: z.literal("upload"), path: z.string().min(1), contentBase64: z.base64() }),
]);
const sshOperation = z.discriminatedUnion("type", [
  z.object({ type: z.literal("check") }),
  z.object({ type: z.literal("command"), command: z.string(), reason: z.string().optional() }),
  z.object({ type: z.literal("preset"), preset: z.string(), reason: z.string().optional() }),
]);

export async function serveUi(configPath?: string): Promise<void> {
  const initial = await loadConfig(configPath);
  const token = randomBytes(32).toString("base64url");
  const app = express();
  app.disable("x-powered-by");
  app.use((_request, response, next) => {
    response.set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    response.set("Cache-Control", "no-store");
    next();
  });
  app.use("/api", (request, response, next) => {
    if (request.get("Authorization") !== `Bearer ${token}`) {
      response.status(401).json({ error: "Open the management URL printed by mcp-ssh ui." });
      return;
    }
    next();
  });
  app.use("/api", express.json({ limit: "15mb" }));
  app.use(express.static(fileURLToPath(new URL("../ui/", import.meta.url))));

  app.get("/api/machines", async (_request, response) => {
    const config = await loadConfig(initial.path);
    response.json({
      maxTransferBytes: config.dynamicDefaults.maxOutputBytes,
      machines: [
        ...Object.entries(config.targets).map(([name, target]) => ({
          ...target, name, group: "targets", protocol: "ssh",
        })),
        ...Object.entries(config.ftpTargets ?? {}).map(([name, target]) => ({
          ...target, name, group: "ftpTargets",
        })),
      ],
    });
  });

  // Serialize edits so concurrent requests do not overwrite each other's changes.
  let pendingEdit = Promise.resolve();
  function editConfig(update: (root: Record<string, unknown>) => void): Promise<void> {
    const edit = pendingEdit.then(async () => {
      const { path, root } = await readConfigDocument(initial.path);
      update(root);
      resolveConfig(path, root);
      const temporary = `${path}.${randomBytes(8).toString("hex")}.tmp`;
      await writeFile(temporary, `${JSON.stringify(root, null, 2)}\n`, { flag: "wx", mode: 0o600 });
      try {
        await rename(temporary, path);
      } finally {
        await rm(temporary, { force: true });
      }
    });
    pendingEdit = edit.catch(() => {});
    return edit;
  }
  app.post("/api/save", async (request, response) => {
    const { name, group, create, fields } = identity.extend({ create: z.boolean(), fields: z.unknown() }).parse(request.body);
    const schema = group === "targets" ? sshFields : ftpFields;
    const values = schema.parse(fields);
    await editConfig((root) => {
      resolveConfig(initial.path, root);
      const entries = (root[group] ?? {}) as Record<string, Record<string, unknown>>;
      const exists = Object.hasOwn(entries, name);
      if (exists === create) {
        throw new Error(create ? "A connection with this name already exists" : "This connection no longer exists");
      }
      const replacement = { ...(exists ? entries[name] : undefined) };
      for (const key of Object.keys(schema.shape)) delete replacement[key];
      root[group] = { ...entries, [name]: { ...replacement, ...values } };
    });
    response.json({ ok: true });
  });
  app.post("/api/remove", async (request, response) => {
    const { name, group } = identity.parse(request.body);
    await editConfig((root) => {
      resolveConfig(initial.path, root);
      const entries = root[group] as Record<string, unknown> | undefined;
      if (!entries || !Object.hasOwn(entries, name)) throw new Error("This connection no longer exists");
      delete entries[name];
    });
    response.json({ ok: true });
  });

  app.post("/api/operate", async (request, response) => {
    const { name, group, operation } = identity.extend({ operation: z.unknown() }).parse(request.body);
    const config = await loadConfig(initial.path);
    if (group === "ftpTargets") {
      response.json(await runFtp(config, name, ftpOperation.parse(operation), "ui", "local-ui"));
      return;
    }
    const task = sshOperation.parse(operation);
    if (task.type === "check") {
      response.json(await checkConnection(config, name, "ui", "local-ui"));
      return;
    }
    const command = task.type === "preset" ? getSavedCommand(config, name, task.preset) : task.command;
    const decision = evaluateCommand(config, name, command, task.reason);
    if (!decision.allowed) throw new Error(decision.reason);
    response.json(await runRemoteCommand(config, name, command, {
      source: "ui", actor: "local-ui", reason: task.reason,
    }));
  });

  app.use(((error, _request, response, _next) => {
    const message = error instanceof z.ZodError
      ? error.issues.map((issue) => `${issue.path.join(".")} ${issue.message}`).join(", ")
      : error instanceof Error ? error.message : String(error);
    response.status(400).json({ error: message });
  }) satisfies express.ErrorRequestHandler);

  const listener = app.listen(0, "127.0.0.1", () => {
    const { port } = listener.address() as AddressInfo;
    console.log(`http://127.0.0.1:${port}/#${token}`);
  });
}
