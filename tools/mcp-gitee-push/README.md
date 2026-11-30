# gitee-push · 自建 MCP 服务端

用 **Gitee OpenAPI** 把多个文件作为**一次提交**写入仓库，补上 Gitee 官方 MCP 所缺的
「推送代码」能力。

## 为什么需要它

Gitee 官方 MCP（`https://api.gitee.com/mcp`）的服务端工具清单**不含**任何写入文件、
创建提交、推送分支的能力 —— 它只有仓库 / Issue / PR / Release / 通知 / 搜索一类管理动作，
读文件也仅 `get_file_content`。因此在它之上再包一层也变不出推送能力，只能直接打 OpenAPI。

## 与 `git push` 的关系

| 方式 | 优点 | 缺点 |
|---|---|---|
| `git push`（HTTPS/SSH） | 一次推完整个历史，最快 | 需要凭据（令牌或 SSH 公钥） |
| 本 MCP（Git Data API） | 走 HTTP API，无需 git 凭据环境 | **只有 1 个提交**，不携带本地历史 |

二者都需要**同一个 Gitee 令牌**——认证是绕不过的，区别只在用哪种协议承载。

## 前置：一个 Gitee 私人令牌

Gitee → 设置 → 私人令牌 → 生成新令牌，**至少勾选 `projects`** 权限。
令牌只在生成时显示一次，请自行保管。

## 配置

编辑 `~/.workbuddy/mcp.json`，在 `mcpServers` 中加入（内容与已写入的一致）：

```json
"gitee-push": {
  "command": "C:\\Program Files\\nodejs\\node.exe",
  "args": ["F:\\WorkBuddy\\Netbox\\tools\\mcp-gitee-push\\server.mjs"],
  "env": { "GITEE_ACCESS_TOKEN": "<在此填入令牌>" },
  "timeout": 60000
}
```

填好后**重启 WorkBuddy**（MCP 服务在启动时加载）。
若本机 `node` 不在该路径，把 `command` 换成实际的 `node.exe` 绝对路径。

## 工具：`gitee_push_files`

```json
{
  "owner": "liaozip",
  "repo": "sunlin-netbox",
  "branch": "main",
  "message": "docs: 初始化仓库",
  "files": [
    { "path": "README.md", "content": "# 标题\n正文" },
    { "path": "docs/pic.png", "content": "iVBORw0KGgo...", "encoding": "base64" }
  ]
}
```

- `content` 默认按 **UTF-8 文本**处理；二进制内容请给 **base64** 并置 `"encoding": "base64"`。
- 返回 `{ ok, commit, files, branch }`。
- 非快进（远端有你本地没有的提交）时，服务端会拒绝 —— 这是**有意**的，不做强制覆盖。

## 实现要点

`tree(基线) → 逐文件 blob → 新 tree → commit → 更新 ref`，五步：
N 个文件只产生 **1 个提交**，而不是 N 次单文件提交。

## 已知限制（如实标注）

1. **未经真实调用验证**：编写时手上没有可用的 Gitee 令牌。代码按 Gitee v5 API
   （与 GitHub REST 高度同构）实现，首次使用请先用一个小文件试通再批量用。
2. 只做「新增 / 覆盖」，**不删除**文件。
3. 不携带本地 git 历史；若你更在意历史完整性，仍应使用 `git push`。
4. 令牌从环境变量读取，**不接受**命令行参数传入（避免留在进程列表与 shell 历史中）。

## 手动自测

```bash
cd tools/mcp-gitee-push
printf '%s\n%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | node server.mjs
```

预期输出两行 JSON：`initialize` 结果与含 `gitee_push_files` 的工具清单。
