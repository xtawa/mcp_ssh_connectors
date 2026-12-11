const byId = (id) => document.getElementById(id);
const panel = byId("panel");
const editor = byId("editor");
const form = byId("machine-form");
const field = (name) => form.elements.namedItem(name);
const auth = location.hash.slice(1) || sessionStorage.getItem("workbench-token");
if (location.hash) {
  sessionStorage.setItem("workbench-token", auth);
  history.replaceState(null, "", location.pathname);
}

let machines = [];
let selection;
let editing;
let maxTransferBytes;
const sessions = new Map();
const key = ({ group, name }) => `${group}/${name}`;
const endpoint = (machine) => machine.protocol === "ssh"
  ? machine.destination + (machine.port ? ` · 端口 ${machine.port}` : "")
  : `${machine.username}@${machine.host}:${machine.port}`;

function node(tag, className, ...children) {
  const element = document.createElement(tag);
  element.className = className;
  element.append(...children);
  return element;
}

function button(text, action, className = "") {
  const control = node("button", className, text);
  control.type = "button";
  control.addEventListener("click", action);
  return control;
}

function input(placeholder) {
  const control = node("input", "");
  control.placeholder = placeholder;
  control.setAttribute("aria-label", placeholder);
  return control;
}

async function api(path, data) {
  const response = await fetch(`/api/${path}`, {
    method: data === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${auth ?? ""}`, "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function renderSidebar() {
  const query = byId("search").value.trim().toLowerCase();
  const visible = machines.filter((machine) =>
    [machine.name, endpoint(machine), machine.description, machine.protocol].some((value) => value?.toLowerCase().includes(query)));
  byId("count").textContent = query ? `${visible.length}/${machines.length}` : machines.length;
  byId("machines").replaceChildren(...visible.map((machine) => {
    const control = button("", () => {
      selection = key(machine);
      renderSidebar();
      renderPanel();
    }, "machine");
    control.replaceChildren(node("span", "badge", machine.protocol.toUpperCase()),
      node("span", "machine-text", node("strong", "", machine.name), node("small", "", endpoint(machine))));
    control.setAttribute("aria-current", String(selection === key(machine)));
    return control;
  }));
  if (query && visible.length === 0) byId("machines").append(node("small", "", "没有匹配的连接"));
}

function renderPanel(error) {
  const machine = machines.find((item) => key(item) === selection);
  byId("breadcrumb").textContent = machine ? ` / ${machine.name}` : "";
  if (error || !machine) {
    panel.replaceChildren(node("div", "empty",
      node("span", "empty-mark", "›_"),
      node("h1", "", error ? "无法读取连接" : "添加第一台机器"),
      node("p", error ? "error" : "muted", error?.message ?? "保存 SSH、FTP 或 FTPS 连接后，即可从这里运行命令或管理远程文件。"),
      error ? button("重试", refresh) : button("添加连接", () => openEditor(), "primary")));
    return;
  }

  const output = node("pre", "output", "操作结果会显示在这里。");
  const files = node("div", "");
  const connectionKey = key(machine);
  const machineIdentity = { name: machine.name, group: machine.group };
  let running = false;
  const sessionStatus = node("small", "muted", "");
  const sessionButton = button("", async () => {
    const existing = sessions.get(connectionKey);
    sessionButton.disabled = true;
    output.classList.remove("error");
    try {
      if (existing) {
        await api("session/close", { session: existing.session });
        sessions.delete(connectionKey);
        output.textContent = "会话已断开。";
      } else {
        output.textContent = "正在登录并建立会话…";
        const connected = await api("session/open", machineIdentity);
        sessions.set(connectionKey, connected);
        refreshSession(connected);
        output.textContent = "会话已连接。接下来的操作会使用这条连接。";
      }
    } catch (error) {
      output.classList.add("error");
      output.textContent = error.message;
    } finally {
      sessionButton.disabled = false;
      displaySession();
    }
  }, "primary");
  function displaySession() {
    const connected = sessions.has(connectionKey);
    sessionButton.textContent = connected ? "断开会话" : "建立会话";
    sessionStatus.textContent = connected ? "会话已连接 · 闲置 5 分钟后关闭" : "未建立会话";
  }
  function refreshSession(connected) {
    clearTimeout(connected.timer);
    connected.timer = setTimeout(() => {
      if (sessions.get(connectionKey) !== connected) return;
      sessions.delete(connectionKey);
      if (selection === connectionKey) renderPanel();
    }, connected.idleTimeoutSeconds * 1000);
  }
  displaySession();
  async function operate(operation, onSuccess) {
    if (running || sessionButton.disabled) return;
    running = true;
    sessionButton.disabled = true;
    output.classList.remove("error");
    const activeSession = sessions.get(connectionKey);
    if (activeSession) clearTimeout(activeSession.timer);
    output.textContent = activeSession ? "正在执行…" : "正在连接…";
    try {
      const result = await api("operate", { ...machineIdentity, operation, session: activeSession?.session });
      if (machine.protocol === "ssh") {
        const exit = result.timedOut ? "命令超时" : `退出码 ${result.exitCode ?? "未知"}`;
        output.classList.toggle("error", !result.ok);
        const hostKeyHelp = result.stderr.includes("Host key verification failed")
          ? "请先在终端用 SSH 确认服务器指纹，再回到工作台重试。"
          : "";
        output.textContent = [exit, result.stdout, result.stderr, hostKeyHelp, result.truncated ? "输出已截断" : ""].filter(Boolean).join("\n");
      } else if (result.directory !== undefined) {
        output.textContent = `连接成功 · 当前目录 ${result.directory}`;
      } else if (result.entries) {
        output.textContent = `已读取 ${result.entries.length} 项`;
      } else {
        output.textContent = `传输完成 · ${result.bytes} 字节`;
      }
      onSuccess?.(result);
    } catch (error) {
      if (/Session is closed|Connection settings changed|FTP session disconnected/.test(error.message)) {
        sessions.delete(connectionKey);
        displaySession();
      }
      output.classList.add("error");
      output.textContent = error.message;
    } finally {
      running = false;
      sessionButton.disabled = false;
      if (activeSession && sessions.get(connectionKey) === activeSession) refreshSession(activeSession);
    }
  }

  const title = node("div", "", node("div", "row", node("h1", "", machine.name),
    node("span", "badge", machine.protocol.toUpperCase())), node("p", "endpoint", endpoint(machine)));
  if (machine.description) title.append(node("p", "muted", machine.description));
  title.append(sessionStatus);
  const header = node("div", "headline", title,
    node("div", "row wrap", button("编辑", () => openEditor(machine)), button("检查连接", () => operate({ type: "check" })), sessionButton));
  const controls = node("section", "card", node("h2", "", machine.protocol === "ssh" ? "远程命令" : "远程文件"));
  if (machine.protocol === "ssh") {
    const command = input("输入单行 SSH 命令");
    const reason = input(machine.requireReason ? "执行原因（必填）" : "执行原因（可选）");
    const execute = () => operate({ type: "command", command: command.value, reason: reason.value });
    command.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.isComposing) void execute();
    });
    controls.append(node("div", "row", command, button("执行", execute)), node("div", "operation-fields", reason));
    const commands = Object.keys(machine.commands ?? {});
    if (commands.length) controls.append(node("div", "row wrap presets", node("small", "", "命令预设"),
      ...commands.map((preset) => button(preset, () => operate({ type: "preset", preset, reason: reason.value })))));
    if (machine.disabled) controls.append(node("p", "error operation-fields", "该连接已停用。"));
  } else {
    const path = input("远程目录或文件路径");
    const upload = node("input", "");
    upload.type = "file";
    upload.hidden = true;
    function download(remotePath) {
      if (!remotePath) { path.focus(); return; }
      void operate({ type: "download", path: remotePath }, (result) => {
        const bytes = Uint8Array.from(atob(result.contentBase64), (character) => character.charCodeAt(0));
        const url = URL.createObjectURL(new Blob([bytes]));
        const link = node("a", "");
        link.href = url;
        link.download = remotePath.split("/").at(-1) || "download";
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }
    function list(directory) {
      files.replaceChildren();
      void operate({ type: "list", path: directory || undefined }, ({ entries }) => {
        const table = node("table", "");
        table.append(node("thead", "", node("tr", "", ...["名称", "类型", "大小"].map((text) => node("th", "", text)))));
        const rows = entries.map((entry) => {
          const fullPath = directory ? `${directory.replace(/\/$/, "")}/${entry.name}` : entry.name;
          const directoryEntry = entry.type === 2;
          const action = button(entry.name, () => {
            path.value = fullPath;
            if (directoryEntry) list(fullPath);
            else download(fullPath);
          }, "quiet");
          return node("tr", "", node("td", "", action), node("td", "", directoryEntry ? "目录" : "文件"),
            node("td", "", directoryEntry ? "—" : `${entry.size} B`));
        });
        table.append(node("tbody", "", ...rows));
        files.replaceChildren(table);
      });
    }
    upload.addEventListener("change", async () => {
      const file = upload.files[0];
      upload.value = "";
      if (!file) return;
      if (file.size > maxTransferBytes) {
        output.classList.add("error");
        output.textContent = `文件超过 ${maxTransferBytes} 字节。`;
        return;
      }
      const remotePath = (path.value || file.name).replace(/\/$/, `/${file.name}`);
      if (!window.confirm(`上传到 ${remotePath}？同名文件可能被覆盖。`)) return;
      try {
        const data = new Uint8Array(await file.arrayBuffer());
        const blocks = [];
        for (let offset = 0; offset < data.length; offset += 8_192) {
          blocks.push(String.fromCharCode(...data.subarray(offset, offset + 8_192)));
        }
        const base64 = btoa(blocks.join(""));
        void operate({ type: "upload", path: remotePath, contentBase64: base64 });
      } catch (error) {
        output.classList.add("error");
        output.textContent = error.message;
      }
    });
    controls.append(node("div", "row wrap", path, button("列出目录", () => list(path.value)), button("下载", () => download(path.value)),
      button("上传", () => upload.click()), upload), files);
  }
  panel.replaceChildren(header, controls, node("section", "card", node("h2", "", "操作结果"), output));
}

async function refresh(select = selection) {
  try {
    ({ machines, maxTransferBytes } = await api("machines"));
    selection = machines.some((machine) => key(machine) === select) ? select : machines[0] && key(machines[0]);
    renderSidebar();
    renderPanel();
  } catch (error) {
    renderPanel(error);
  }
}

function protocolFields() {
  const ssh = field("protocol").value === "ssh";
  byId("ssh-fields").hidden = !ssh;
  byId("ftp-fields").hidden = ssh;
  byId("ssh-options").hidden = !ssh;
  byId("ftp-options").hidden = ssh;
  field("destination").required = ssh;
  for (const name of ["host", "username"]) field(name).required = !ssh;
  const useSaved = editing?.hasPassword && !field("clearPassword").checked;
  field("password").disabled = field("clearPassword").checked;
  field("password").required = !ssh && !useSaved && !field("passwordEnv").value.trim();
  byId("password-hint").textContent = useSaved
    ? "已保存密码。留空保留，填写即可替换。"
    : ssh ? "使用密钥或本机 SSH 登录时可留空。" : "填写服务器登录密码。";
}

function openEditor(machine) {
  editing = machine;
  form.reset();
  byId("form-error").hidden = true;
  byId("remove").hidden = !machine;
  byId("clear-password").hidden = !machine?.hasPassword;
  byId("ssh-options").open = Boolean(machine?.allowedCommands?.length || Object.keys(machine?.commands ?? {}).length);
  byId("ftp-options").open = Boolean(machine?.passwordEnv);
  byId("editor-title").textContent = machine ? "编辑连接" : "添加连接";
  field("name").readOnly = Boolean(machine);
  field("protocol").disabled = machine?.protocol === "ssh";
  field("protocol").options[0].disabled = machine?.group === "ftpTargets";
  field("protocol").value = machine?.protocol ?? "ssh";
  if (machine) {
    for (const name of ["name", "description", "port", "destination", "identityFile", "host", "username", "passwordEnv"]) {
      field(name).value = machine[name] ?? "";
    }
    field("allowedCommands").value = machine.allowedCommands?.join("\n") ?? "";
    field("commands").value = Object.entries(machine.commands ?? {}).map(([name, command]) => `${name}=${command}`).join("\n");
    field("disabled").checked = machine.disabled ?? false;
    field("requireReason").checked = machine.requireReason ?? false;
  }
  protocolFields();
  editor.showModal();
}

function lines(value) {
  return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = form.querySelector("[type=submit]");
  const errorOutput = byId("form-error");
  errorOutput.hidden = true;
  submit.disabled = true;
  try {
    const value = (name) => field(name).value.trim() || undefined;
    const protocol = field("protocol").value;
    const group = protocol === "ssh" ? "targets" : "ftpTargets";
    const name = value("name");
    const fields = { description: value("description"), port: value("port") ? Number(value("port")) : undefined };
    if (protocol === "ssh") {
      const commands = lines(field("commands").value).map((line) => {
        const separator = line.indexOf("=");
        if (separator < 1 || !line.slice(separator + 1).trim()) throw new Error("命令预设请按「名称=命令」填写。");
        return [line.slice(0, separator).trim(), line.slice(separator + 1).trim()];
      });
      Object.assign(fields, {
        destination: value("destination"),
        identityFile: value("identityFile"),
        allowedCommands: lines(field("allowedCommands").value),
        commands: Object.fromEntries(commands),
        disabled: field("disabled").checked,
        requireReason: field("requireReason").checked,
      });
    } else {
      Object.assign(fields, { protocol, host: value("host"), username: value("username"), passwordEnv: value("passwordEnv") });
    }
    const password = field("clearPassword").checked ? null : field("password").value || undefined;
    if (protocol !== "ssh" && password === null && !fields.passwordEnv) {
      throw new Error("清除密码前，请在「使用环境变量」中指定密码来源。");
    }
    await api("save", { name, group, create: !editing, fields, password });
    sessions.delete(key({ name, group }));
    editor.close();
    await refresh(key({ name, group }));
  } catch (error) {
    errorOutput.textContent = error.message;
    errorOutput.hidden = false;
  } finally {
    submit.disabled = false;
  }
});

byId("add").addEventListener("click", () => openEditor());
byId("close").addEventListener("click", () => editor.close());
editor.addEventListener("close", () => { field("password").value = ""; });
byId("remove").addEventListener("click", async (event) => {
  if (!editing || !window.confirm(`删除连接 ${editing.name}？`)) return;
  const control = event.currentTarget;
  control.disabled = true;
  try {
    await api("remove", { name: editing.name, group: editing.group });
    sessions.delete(key(editing));
    editor.close();
    await refresh();
  } catch (error) {
    byId("form-error").textContent = error.message;
    byId("form-error").hidden = false;
  } finally {
    control.disabled = false;
  }
});
byId("search").addEventListener("input", renderSidebar);
byId("refresh").addEventListener("click", () => refresh());
field("protocol").addEventListener("change", protocolFields);
field("passwordEnv").addEventListener("input", protocolFields);
field("clearPassword").addEventListener("change", () => {
  if (field("clearPassword").checked) field("password").value = "";
  protocolFields();
});
void refresh();
