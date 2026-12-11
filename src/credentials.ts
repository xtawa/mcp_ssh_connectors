import { AsyncEntry } from "@napi-rs/keyring";

export function savedCredential(id: string): AsyncEntry {
  return new AsyncEntry("mcp-ssh-connectors", id, { linux: { store: "secret-service" } });
}

export async function readSavedPassword(id: string): Promise<string> {
  const password = await savedCredential(id).getPassword().catch(() => {
    throw new Error("无法读取系统凭据库中的密码，请检查凭据库是否已解锁。");
  });
  if (!password) throw new Error("找不到已保存的密码，请在工作台的编辑连接中重新填写。");
  return password;
}
