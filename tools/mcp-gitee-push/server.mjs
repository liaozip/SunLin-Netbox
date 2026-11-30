#!/usr/bin/env node
/**
 * gitee-push · 自建 MCP 服务端（stdio / JSON-RPC 2.0）
 *
 * # 为什么要自己写
 *
 * Gitee 官方 MCP（`https://api.gitee.com/mcp`）的工具集**不含**写入文件、创建提交、
 * 推送分支的能力 —— 已核对其服务端返回的完整工具清单：只有仓库/Issue/PR/Release/
 * 通知/搜索一类管理动作，读文件也仅 `get_file_content`。因此在它之上再包一层，
 * 也变不出推送能力；要推代码，只能直接打 Gitee 的 **OpenAPI**。
 *
 * # 实现方式
 *
 * 用 Gitee 的 Git Data 接口做「一次提交多文件」，等价于 `git push` 的语义：
 *   tree(基线) → 逐文件 blob → 新 tree → commit → 更新分支 ref
 * 这样 N 个文件只产生 **1 个提交**，而不是 N 次单文件提交。
 *
 * # 认证
 *
 * 令牌从环境变量 `GITEE_ACCESS_TOKEN` 读取（在 MCP 配置的 `env` 里填），
 * **不接受**把令牌写进命令行参数 —— 那会留在进程列表与 shell 历史里。
 *
 * # 未经实测的说明（重要）
 *
 * 编写时手上没有可用的 Gitee 令牌，因此**本服务端未做过真实调用验证**。
 * 代码按 Gitee v5 API（与 GitHub REST 高度同构）实现，首次使用请先在
 * 一个小文件上试，确认无误再批量用。
 *
 * # 用法
 *
 * 由 WorkBuddy 以 stdio 方式拉起（见 ~/.workbuddy/mcp.json 的 gitee-push 条目）。
 * 手动自测：`GITEE_ACCESS_TOKEN=xxx node server.mjs` 后按行喂 JSON-RPC 消息。
 */

import process from 'node:process';

const API = 'https://gitee.com/api/v5';
const TOKEN = process.env.GITEE_ACCESS_TOKEN || '';

/** 统一的请求封装。Gitee 的 token 既支持 Bearer 也支持 query 参数，这里用 header。 */
async function api(method, path, body) {
  const url = `${API}${path}`;
  const init = {
    method,
    headers: {
      Authorization: `Bearer ${TOKEN}`,
      'Content-Type': 'application/json;charset=UTF-8',
      Accept: 'application/json',
    },
  };
  if (body !== undefined) init.body = JSON.stringify(body);
  const r = await fetch(url, init);
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) {
    const msg = typeof data === 'object' && data ? (data.message || JSON.stringify(data)) : text;
    throw new Error(`Gitee API ${method} ${path} → HTTP ${r.status}：${msg}`);
  }
  return data;
}

/** 取分支头提交与基线 tree。 */
async function headOf(owner, repo, branch) {
  const b = await api('GET', `/repos/${owner}/${repo}/branches/${encodeURIComponent(branch)}`);
  const commitSha = b?.commit?.sha || b?.commit?.id;
  if (!commitSha) throw new Error('无法从分支信息中解析 commit sha');
  const c = await api('GET', `/repos/${owner}/${repo}/git/commits/${commitSha}`);
  const treeSha = c?.tree?.sha;
  if (!treeSha) throw new Error('无法从提交信息中解析 tree sha');
  return { commitSha, treeSha };
}

/**
 * 一次提交写入多个文件（新增或覆盖）。
 * 返回 { commit, exitCode:0 } 形态，便于上层统一处理。
 */
async function pushFiles({ owner, repo, branch, files, message, author }) {
  if (!TOKEN) throw new Error('缺少 GITEE_ACCESS_TOKEN：请在 MCP 配置的 env 中填写 Gitee 私人令牌');
  if (!Array.isArray(files) || files.length === 0) throw new Error('files 不能为空');

  const { commitSha, treeSha } = await headOf(owner, repo, branch);

  // ① 每个文件先做成 blob
  const entries = [];
  for (const f of files) {
    if (!f || typeof f.path !== 'string' || typeof f.content !== 'string') {
      throw new Error('files 元素必须是 { path, content } 且均为字符串');
    }
    // 文本按 UTF-8 编码；二进制（如 README 里的 PNG 截图）由调用方直接给 base64。
    // 必须支持二进制 —— 否则「把仓库完整推上去」这件事根本做不到：
    // 截图是 PNG，纯文本通道传不了，而 README 又依赖它们。
    const b64 =
      f.encoding === 'base64'
        ? f.content
        : Buffer.from(f.content, 'utf8').toString('base64');
    const blob = await api('POST', `/repos/${owner}/${repo}/git/blobs`, {
      content: b64,
      encoding: 'base64',
    });
    entries.push({ path: f.path, mode: '100644', type: 'blob', sha: blob.sha });
  }

  // ② 以基线 tree 为底，挂上这批条目
  const tree = await api('POST', `/repos/${owner}/${repo}/git/trees`, {
    base_tree: treeSha,
    tree: entries,
  });

  // ③ 生成提交
  const commitBody = { message, tree: tree.sha, parents: [commitSha] };
  if (author && author.name && author.email) {
    commitBody.author = { name: author.name, email: author.email };
  }
  const commit = await api('POST', `/repos/${owner}/${repo}/git/commits`, commitBody);

  // ④ 移动分支引用（非强制更新：服务端会拒绝非快进）
  await api('PATCH', `/repos/${owner}/${repo}/git/refs/heads/${encodeURIComponent(branch)}`, {
    sha: commit.sha,
    force: false,
  });

  return {
    ok: true,
    commit: commit.sha,
    files: entries.length,
    branch,
  };
}

// ────────────────────────── MCP 协议层 ──────────────────────────

const TOOLS = [
  {
    name: 'gitee_push_files',
    description:
      '把多个文件作为**一次提交**写入 Gitee 仓库（新增或覆盖）。' +
      '等价于 git push 的语义，但通过 Git Data 接口实现：N 个文件只产生 1 个提交。' +
      '需要环境变量 GITEE_ACCESS_TOKEN。',
    inputSchema: {
      type: 'object',
      required: ['owner', 'repo', 'branch', 'files', 'message'],
      properties: {
        owner: { type: 'string', description: '仓库所属空间地址（个人/组织/企业的路径）' },
        repo: { type: 'string', description: '仓库路径' },
        branch: { type: 'string', description: '目标分支，例如 main' },
        message: { type: 'string', description: '提交信息' },
        files: {
          type: 'array',
          description: '要写入的文件列表',
          items: {
            type: 'object',
            required: ['path', 'content'],
            properties: {
              path: { type: 'string', description: '仓库内相对路径' },
              content: {
                type: 'string',
                description: '文件内容：文本（默认，UTF-8）或 base64（配合 encoding）',
              },
              encoding: {
                type: 'string',
                enum: ['utf8', 'base64'],
                description: '内容编码，默认 utf8；二进制（如 PNG 截图）请用 base64',
              },
            },
          },
        },
        author: {
          type: 'object',
          description: '可选。提交作者',
          properties: {
            name: { type: 'string' },
            email: { type: 'string' },
          },
        },
      },
    },
  },
];

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

async function handle(msg) {
  const { id, method, params } = msg;

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion || '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'gitee-push', version: '0.1.0' },
      },
    });
    return;
  }
  if (method === 'notifications/initialized' || method === 'initialized') return;

  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      if (name !== 'gitee_push_files') throw new Error(`未知工具：${name}`);
      const r = await pushFiles(args);
      send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(r, null, 2) }] },
      });
    } catch (e) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: String(e && e.message ? e.message : e) }],
        },
      });
    }
    return;
  }

  if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `未实现的方法：${method}` } });
  }
}

// 逐行读取 stdio 上的 JSON-RPC 消息
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (!line) continue;
    try {
      handle(JSON.parse(line)).catch((e) => {
        process.stderr.write(`处理失败：${e && e.message ? e.message : e}\n`);
      });
    } catch (e) {
      process.stderr.write(`非法 JSON：${line.slice(0, 200)}\n`);
    }
  }
});
process.stdin.on('end', () => process.exit(0));
