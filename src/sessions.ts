import { randomUUID } from "node:crypto";
import { openFtpConnection, runFtp } from "./ftp.js";
import type { FtpOperation } from "./ftp.js";
import { getTarget } from "./policy.js";
import { openSshConnection, runSshSessionCommand } from "./ssh-session.js";
import type { RemoteCommandOptions, ResolvedConfig } from "./types.js";

const IDLE_TIMEOUT_MS = 5 * 60_000;

interface SessionState {
  owner: string;
  target: string;
  profile: string;
  active: number;
  timer?: NodeJS.Timeout;
}
type Session = SessionState & (
  | { protocol: "ssh"; connection: Awaited<ReturnType<typeof openSshConnection>> }
  | { protocol: "ftp"; connection: Awaited<ReturnType<typeof openFtpConnection>>; queue: Promise<void> }
);

function profile(config: ResolvedConfig, protocol: Session["protocol"], target: string): string {
  if (protocol === "ssh") return JSON.stringify([config.sshBinary, getTarget(config, target)]);
  return JSON.stringify([config.ftpTargets?.[target], config.dynamicDefaults]);
}

export class Sessions {
  readonly #sessions = new Map<string, Session>();
  #stopped = false;

  async open(config: ResolvedConfig, owner: string, protocol: Session["protocol"], target: string) {
    if (this.#stopped) throw new Error("Session service is shutting down");
    const id = randomUUID();
    const state: SessionState = { owner, target, profile: profile(config, protocol, target), active: 0 };
    if (protocol === "ssh") {
      const connection = await openSshConnection(config, target);
      this.#sessions.set(id, { ...state, protocol, connection });
      connection.once("close", () => this.#drop(id));
    } else {
      const connection = await openFtpConnection(config, target);
      this.#sessions.set(id, { ...state, protocol, connection, queue: Promise.resolve() });
    }
    if (this.#stopped) {
      this.#drop(id);
      throw new Error("Session service is shutting down");
    }
    this.#scheduleExpiry(id);
    return { session: id, target, protocol, idleTimeoutSeconds: IDLE_TIMEOUT_MS / 1000 };
  }

  close(id: string, owner: string): void {
    if (this.#sessions.get(id)?.owner === owner) this.#drop(id);
  }

  shutdown(): void {
    this.#stopped = true;
    for (const id of this.#sessions.keys()) this.#drop(id);
  }

  closeTarget(owner: string, target: string, protocol: Session["protocol"]): void {
    for (const [id, session] of this.#sessions) {
      if (session.owner === owner && session.target === target && session.protocol === protocol) this.#drop(id);
    }
  }

  async ssh(config: ResolvedConfig, owner: string, id: string, target: string, command: string, options: RemoteCommandOptions) {
    const session = this.#use(config, owner, id, target, "ssh");
    if (session.protocol !== "ssh") throw new Error("Not an SSH session");
    try {
      return await runSshSessionCommand(config, target, session.connection, command, options);
    } finally {
      this.#release(id, session);
    }
  }

  async ftp(config: ResolvedConfig, owner: string, id: string, target: string, operation: FtpOperation, options: RemoteCommandOptions) {
    const session = this.#use(config, owner, id, target, "ftp");
    if (session.protocol !== "ftp") throw new Error("Not an FTP session");
    const work = session.queue.then(() => {
      if (session.connection.client.closed) throw new Error("FTP session disconnected. Open a new session.");
      return runFtp(config, target, operation, options.source, options.actor, session.connection);
    });
    session.queue = work.then(() => {}, () => {});
    try {
      return await work;
    } finally {
      if (session.connection.client.closed) this.#drop(id);
      this.#release(id, session);
    }
  }

  #use(config: ResolvedConfig, owner: string, id: string, target: string, protocol: Session["protocol"]) {
    const session = this.#sessions.get(id);
    if (!session || session.owner !== owner || session.protocol !== protocol || session.target !== target) {
      throw new Error("Session is closed, expired, or does not match this connection. Open a new session.");
    }
    if (session.profile !== profile(config, protocol, target)) {
      this.#drop(id);
      throw new Error("Connection settings changed. Open a new session.");
    }
    clearTimeout(session.timer);
    session.active += 1;
    return session;
  }

  #release(id: string, session: Session): void {
    session.active -= 1;
    if (session.active === 0) this.#scheduleExpiry(id);
  }

  #scheduleExpiry(id: string): void {
    const session = this.#sessions.get(id);
    if (!session) return;
    session.timer = setTimeout(() => this.#drop(id), IDLE_TIMEOUT_MS);
    session.timer.unref();
  }

  #drop(id: string): void {
    const session = this.#sessions.get(id);
    if (!session) return;
    this.#sessions.delete(id);
    clearTimeout(session.timer);
    if (session.protocol === "ssh") session.connection.destroy();
    else session.connection.client.close();
  }
}
