import { randomBytes, randomUUID } from "node:crypto";
import { rename, rm, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import express from "express";
import * as z from "zod/v4";
import { loadConfig, readConfigDocument, resolveConfig } from "./config.js";
import { savedCredential } from "./credentials.js";
import { runFtp } from "./ftp.js";
import { evaluateCommand, getSavedCommand } from "./policy.js";
import { Sessions } from "./sessions.js";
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
  passwordEnv: z.string().min(1).optional(),
});
const passwordInput = z.string().min(1).max(1024).regex(/^[^\u0000-\u001f\u007f]+$/).nullable().optional();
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
  const sessions = new Sessions();
  const owner = "local-ui";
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
        ...Object.entries(config.targets).map(([name, { credentialId, ...target }]) => ({
          ...target, name, group: "targets", protocol: "ssh", hasPassword: Boolean(credentialId),
        })),
        ...Object.entries(config.ftpTargets ?? {}).map(([name, { credentialId, ...target }]) => ({
          ...target, name, group: "ftpTargets", hasPassword: Boolean(credentialId),
        })),
      ],
    });
  });

  // Serialize edits so concurrent requests do not overwrite each other's changes.
  let pendingEdit = Promise.resolve();
  type CredentialChange = { previousId?: string; next?: { id: string; password: string } };
  async function deleteSavedPassword(id: string): Promise<void> {
    await savedCredential(id).deletePassword().catch(() => {
      console.error("Unable to remove an unused workbench password from the system credential store.");
    });
  }
  function editConfig(update: (root: Record<string, unknown>) => CredentialChange): Promise<void> {
    const edit = pendingEdit.then(async () => {
      const { path, root } = await readConfigDocument(initial.path);
      const { previousId, next } = update(root);
      resolveConfig(path, root);
      const temporary = `${path}.${randomBytes(8).toString("hex")}.tmp`;
      if (next) {
        await savedCredential(next.id).setPassword(next.password).catch(() => {
          throw new Error("无法保存密码，请检查系统凭据库是否可用。");
        });
      }
      try {
        await writeFile(temporary, `${JSON.stringify(root, null, 2)}\n`, { flag: "wx", mode: 0o600 });
        await rename(temporary, path);
      } catch (error) {
        if (next) await deleteSavedPassword(next.id);
        throw error;
      } finally {
        await rm(temporary, { force: true });
      }
      if (previousId) await deleteSavedPassword(previousId);
    });
    pendingEdit = edit.catch(() => {});
    return edit;
  }
  app.post("/api/save", async (request, response) => {
    const { name, group, create, fields, password } = identity.extend({
      create: z.boolean(), fields: z.unknown(), password: passwordInput,
    }).parse(request.body);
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
      const previousId = typeof replacement.credentialId === "string" ? replacement.credentialId : undefined;
      const next = typeof password === "string" ? { id: randomUUID(), password } : undefined;
      if (password !== undefined) replacement.credentialId = next?.id;
      root[group] = { ...entries, [name]: { ...replacement, ...values } };
      return { previousId: password === undefined ? undefined : previousId, next };
    });
    if (!create) sessions.closeTarget(owner, name, group === "targets" ? "ssh" : "ftp");
    response.json({ ok: true });
  });
  app.post("/api/remove", async (request, response) => {
    const { name, group } = identity.parse(request.body);
    await editConfig((root) => {
      resolveConfig(initial.path, root);
      const entries = root[group] as Record<string, { credentialId?: string }> | undefined;
      if (!entries || !Object.hasOwn(entries, name)) throw new Error("This connection no longer exists");
      const previousId = entries[name]?.credentialId;
      delete entries[name];
      return { previousId };
    });
    sessions.closeTarget(owner, name, group === "targets" ? "ssh" : "ftp");
    response.json({ ok: true });
  });

  app.post("/api/session/open", async (request, response) => {
    const { name, group } = identity.parse(request.body);
    response.json(await sessions.open(await loadConfig(initial.path), owner, group === "targets" ? "ssh" : "ftp", name));
  });
  app.post("/api/session/close", (request, response) => {
    const { session } = z.object({ session: z.uuid() }).parse(request.body);
    sessions.close(session, owner);
    response.json({ ok: true });
  });

  app.post("/api/operate", async (request, response) => {
    const { name, group, operation, session } = identity.extend({
      operation: z.unknown(), session: z.uuid().optional(),
    }).parse(request.body);
    const config = await loadConfig(initial.path);
    const options = { source: "ui", actor: owner } as const;
    if (group === "ftpTargets") {
      const task = ftpOperation.parse(operation);
      response.json(session
        ? await sessions.ftp(config, owner, session, name, task, options)
        : await runFtp(config, name, task, options.source, options.actor));
      return;
    }
    const task = sshOperation.parse(operation);
    if (task.type === "check") {
      response.json(session
        ? await sessions.ssh(config, owner, session, name, "true", { ...options, eventType: "check" })
        : await checkConnection(config, name, options.source, options.actor));
      return;
    }
    const command = task.type === "preset" ? getSavedCommand(config, name, task.preset) : task.command;
    const decision = evaluateCommand(config, name, command, task.reason);
    if (!decision.allowed) throw new Error(decision.reason);
    const execOptions = { ...options, reason: task.reason };
    response.json(session
      ? await sessions.ssh(config, owner, session, name, command, execOptions)
      : await runRemoteCommand(config, name, command, execOptions));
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
