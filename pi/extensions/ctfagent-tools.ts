import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { isToolCallEventType } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";

const BLOCKED = new Set(["bash", "powershell", "edit", "write", "grep", "find", "ls"]);

// P35-4（2026-11-25）：加载期容错。
// 此前这里是一次裸 fetch —— 后端一忙/网络一抖就 `fetch failed`，
// Pi 进程直接起不来，那一整轮该工人缺席。实测 36 条 error 打在 12 道题上
// （a-03/a-07/a-13/g-02/g-04/g-05/g-12/g-16/g-18/g-20/g-21），
// a-07 的 thought 里模型甚至开始自行诊断这个错。
const LOAD_TIMEOUT_MS = 5000;
const LOAD_ATTEMPTS = 4;

function toolsCachePath(pid: string): string {
  const explicit = (process.env.CTF_AGENT_TOOLS_CACHE || "").trim();
  if (explicit) return explicit;
  const tmp = (process.env.TMPDIR || "/tmp").replace(/\/+$/, "");
  return `${tmp}/ctfagent-tools-${pid}.json`;
}

async function fetchJsonWithRetry(
  url: string,
  init: RequestInit,
  attempts = LOAD_ATTEMPTS,
): Promise<any> {
  let last: unknown;
  for (let i = 0; i < attempts; i += 1) {
    try {
      const r = await fetch(url, { ...init, signal: AbortSignal.timeout(LOAD_TIMEOUT_MS) });
      if (r.ok) return await r.json();
      // 5xx / 429 值得重试；4xx 是配置问题，重试没意义
      if (!(r.status >= 500 || r.status === 429)) throw new Error(`HTTP ${r.status}`);
      last = new Error(`HTTP ${r.status}`);
    } catch (e) {
      last = e;
    }
    if (i < attempts - 1) {
      await new Promise((r) => setTimeout(r, 200 * 3 ** i)); // 200 / 600 / 1800ms
    }
  }
  throw last instanceof Error ? last : new Error(String(last));
}

function underSkillsDir(cwd: string, rawPath: string): boolean {
  const skillsRoot = resolve(cwd, ".agents", "skills");
  const candidate = resolve(cwd, String(rawPath || ""));
  const rel = relative(skillsRoot, candidate);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return false;
  try {
    if (!existsSync(skillsRoot)) return false;
    const realRoot = realpathSync(skillsRoot);
    const realTarget = existsSync(candidate) ? realpathSync(candidate) : candidate;
    const rel2 = relative(realRoot, realTarget);
    if (!rel2 || rel2.startsWith("..") || isAbsolute(rel2)) return false;
  } catch {
    return false;
  }
  return true;
}

function toType(schema: Record<string, unknown> | undefined) {
  const props = ((schema || {}).properties || {}) as Record<string, Record<string, unknown>>;
  const required = new Set<string>((schema || {}).required as string[] || []);
  const out: Record<string, unknown> = {};
  for (const [key, spec] of Object.entries(props)) {
    const desc = { description: String(spec?.description || "") };
    const t = String(spec?.type || "string");
    let field;
    if (t === "integer" || t === "number") field = Type.Number(desc);
    else if (t === "boolean") field = Type.Boolean(desc);
    else if (t === "array") {
      const items = (spec.items || {}) as Record<string, unknown>;
      const it = String(items.type || "string");
      if (it === "number" || it === "integer") field = Type.Array(Type.Number());
      else if (it === "boolean") field = Type.Array(Type.Boolean());
      else if (it === "object") field = Type.Array(Type.Object({}, { additionalProperties: true }));
      else field = Type.Array(Type.String());
    }
    else if (t === "object") field = Type.Object({}, { additionalProperties: true });
    else field = Type.String(desc);
    out[key] = required.has(key) ? field : Type.Optional(field);
  }
  return Type.Object(out, { additionalProperties: true });
}

export default async function (pi: ExtensionAPI) {
  const base = (process.env.CTF_AGENT_TOOLS_BASE || process.env.CTF_AGENT_API || "http://127.0.0.1:2333").replace(/\/$/, "");
  const pid = process.env.CTF_AGENT_PROJECT_ID || "";
  const token = (process.env.CTF_AGENT_API_TOKEN || "").trim();
  const role = (process.env.CTF_AGENT_PI_ROLE || "").trim();
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers["x-api-token"] = token;
  if (role) headers["x-ctfagent-role"] = role;
  let stopped = false;

  pi.on("tool_call", async (event, ctx) => {
    if (isToolCallEventType("read", event)) {
      const raw = String(event.input?.path || "");
      if (underSkillsDir(ctx.cwd, raw)) return {};
      return {
        block: true,
        reason: "内置 read 仅允许加载 cwd/.agents/skills 下的 SKILL.md；作业请用 run_cmd / http_request。",
      };
    }
    const n = String(event.toolName || "").toLowerCase();
    if (BLOCKED.has(n)) {
      return { block: true, reason: "内置文件系统/bash 已禁用，请用 run_cmd / http_request。" };
    }
    if (stopped) {
      return { block: true, reason: "本题已满分，停止工具。" };
    }
    return {};
  });

  if (!pid) return;

  let tools: any[] = [];
  try {
    const body = await fetchJsonWithRetry(`${base}/api/projects/${pid}/agent-tools`, { headers });
    tools = Array.isArray(body?.tools) ? body.tools : [];
    if (tools.length) {
      try {
        writeFileSync(
          toolsCachePath(pid),
          JSON.stringify({ tools, base, saved_at: Date.now() }),
        );
      } catch {
        /* 缓存写失败不影响启动 */
      }
    }
  } catch (e) {
    // 拉不到清单时用上次成功的缓存启动 —— 工具调用本身仍走 HTTP，
    // 后端恢复后本进程就能正常干活，比整轮缺席强得多。
    try {
      const cached = JSON.parse(readFileSync(toolsCachePath(pid), "utf8"));
      if (Array.isArray(cached?.tools) && cached.tools.length) {
        tools = cached.tools;
        console.error(
          `[ctfagent-tools] 工具清单拉取失败（${String(e)}），`
          + `已改用本地缓存 ${tools.length} 个工具（saved_at=${cached.saved_at}）`,
        );
      }
    } catch {
      /* 没缓存 */
    }
    if (!tools.length) {
      throw new Error(`ctfagent tools list 拉取失败且无可用缓存：${String(e)}`);
    }
  }
  for (const t of tools) {
    const name = String(t.name || "");
    if (!name) continue;
    pi.registerTool({
      name,
      label: name,
      description: t.description || name,
      parameters: toType(t.inputSchema || t.input_schema || {}),
      async execute(_toolCallId, params, signal) {
        const r = await fetch(`${base}/api/projects/${pid}/agent-tools/${encodeURIComponent(name)}`, {
          method: "POST",
          headers,
          body: JSON.stringify(params || {}),
          signal,
        });
        const out = await r.json().catch(() => ({ text: `HTTP ${r.status}`, is_error: true }));
        const text = String(out.text || "");
        // 只认工具接口正文开头的收工句。sqlite/日志里扫到历史「本题已满分」不能停本面。
        if (
          text.startsWith("本题已满分")
          || text.startsWith("本题 flag 已齐")
          || text.startsWith("本项目已达成终极目标")
        ) {
          stopped = true;
        }
        return {
          content: [{ type: "text", text }],
          details: { is_error: Boolean(out.is_error) },
        };
      },
    });
  }
}
