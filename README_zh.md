# GemBridge

[![PyPI](https://img.shields.io/pypi/v/gembridge)](https://pypi.org/project/gembridge/)
[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](pyproject.toml)

[English](README.md) | **简体中文**

GemBridge 是一个本地远程 MCP 服务器（`/mcp`，支持 OAuth 2.1 与 Bearer）和异步任务网关（`/v1/*`、`/jobs`），让 Gemini 网页端、Claude 网页端等云端 AI 通过 HTTPS 直接读写和运行你本机的代码仓库。

无需购买域名，运行时只依赖 2 个 Python 包（`starlette`、`uvicorn`），自带纯本机回环控制面板，用于管理工作区范围、权限档位、文件快照和本机 `stdio` MCP 聚合。

![GemBridge 20 秒实机演示：uvx 启动、热切权限、本地 MCP 聚合、自动快照 Diff 与一键回滚](assets/demo.gif)

## 主要能力

- **原生远程 MCP（`/mcp`）**：内置 MCP Streamable HTTP（`2025-11-25`）、OAuth 2.1（PKCE S256、动态客户端注册、自动元数据发现）以及静态 Bearer 鉴权。
- **本机控制面板（`/ui`）**：仅限本机回环访问（`http://127.0.0.1:8787/ui`，任何公网代理请求一律返回 `404`），支持可视化切换工作区、热切权限档位、管理扩展目录、查看后台进程和回滚文件改动。
- **本地 MCP 聚合**：可扫描并导入 Claude Desktop、Claude Code、Cursor、Antigravity、Gemini CLI、VS Code 中已有的 `stdio` MCP 服务，支持 `直出` 与 2 工具 `目录` 按需分流，避免工具过多拖慢云端模型。
- **自动快照与边界隔离**：每次文件修改前自动留存快照并支持查看 Diff 与回滚；默认隔离 `.env`、`.ssh`、私钥证书、系统核心目录与 `~/.local-agent-gateway`，并对工具输出自动脱敏。

## 快速开始

需要 Python 3.11+。连接云端 AI 时任选一种 HTTPS 隧道：[Tailscale Funnel](https://tailscale.com/)（永久 `*.ts.net` 地址）或 [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)（免账号临时 `*.trycloudflare.com` 地址）。`git` 与 `ripgrep`（`rg`）均为可选，未装 `rg` 时代码搜索会自动回退到内置 Python 搜索。

### 命令行直接启动

```bash
# 免安装直接运行（推荐）
uvx gembridge up --workspace /path/to/your/code

# 或通过 pip / uv tool 全局安装
pip install gembridge
gembridge up                                            # 首次无配置时打开本机 /ui 初始化引导
gembridge up --workspace /path/to/your/code             # 全能开发模式（默认，20 工具）
gembridge up --workspace /path/to/your/code --standard  # 标准平衡模式（18 工具，无自由终端）
gembridge up --workspace /path/to/your/code --read-only # 只读审计模式（12 个只读工具）
```

首次运行 `gembridge up` 会自动初始化 `~/.local-agent-gateway`、生成权限收紧的 64-hex `TASK_GATEWAY_TOKEN`，在同一终端拉起网关和 HTTPS 隧道（`--tunnel auto` 优先 Tailscale Funnel，其次 `cloudflared`），并输出 `/mcp` 地址与 `http://127.0.0.1:8787/ui`。

如需直接体验尚未发布到 PyPI 的最新主分支提交，可执行 `uvx --from git+https://github.com/mingzi206-gh/GemBridge.git gembridge up --workspace /path/to/your/code`。如果需要注册后台常驻服务（Windows 计划任务、Linux `systemd`、macOS `launchd`）和生成 Gemini Skill 模板，克隆仓库后运行 `python init.py --workspace /path/to/your/code`（重复运行会保留现有 Token）。

### 或交给 AI 编程助手安装

把本仓库地址发给 Antigravity、Claude Code、Codex 或 Cursor，让它安装并验证 `GemBridge`。仓库自带的 [`AGENTS.md`](AGENTS.md) 与 `init.py` 护栏会要求 Agent 先询问你要开放哪个代码目录，再执行配置。

## 连接客户端

1. 从终端输出或 `http://127.0.0.1:8787/ui` 复制 HTTPS `/mcp` 地址。
2. 在 Gemini 网页端、Claude 网页端、Cursor、Claude Code、Antigravity 或 VS Code 中添加自定义 MCP。
3. OAuth 2.1 网页端客户端首次弹窗时，在本地授权页粘贴一次 `TASK_GATEWAY_TOKEN`；Bearer 客户端配置请求头 `Authorization: Bearer <TASK_GATEWAY_TOKEN>`。

如果要在 Gemini 定时任务（Gemini Task）中通过纯 HTTP REST 调用，将生成的 `~/.local-agent-gateway/generated/local-architect-skill.md` 创建为名为 `local-architect` 的 Skill，并在对话中私下提供 Token（不要写进 Skill 正文）。

## 权限模式与目录范围

在 `/ui` 中点击即可热切换，也可修改 `gateway.env` 里的 `TASK_GATEWAY_SECURITY_PROFILE`，无需重启网关：

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/console-overview-dark-zh.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/console-overview-light-zh.png">
  <img alt="GemBridge 本地控制面板" src="assets/console-overview-light-zh.png">
</picture>

| 模式 | 原生 MCP 工具数 | 开放能力 |
| :--- | :--- | :--- |
| `power` *（默认）* | 20 | 完整文件读写、终端命令（`shell_exec`）、常驻进程管理（`proc_manage`）、`git` 与自动文件快照 |
| `standard` | 18 | 工作区读写与白名单开发工具（`git`、`rg`、`pytest`、`ruff`、`mypy`、`npm`、`bun`、`go`、`cargo`），禁用自由终端 |
| `readonly` | 12 | 仅放行目录列表、搜索、大纲、文件/图片读取和只读 `git` 命令 |

- **扩展目录（`@mount`）**：可在 `/ui` 可视化添加，或配置 `TASK_GATEWAY_EXTRA_ROOTS=docs:ro=/path/to/docs;libs:rw=/path/to/libs`，通过 `@docs/...`、`@libs/...` 访问并独立控制只读/读写。
- **整盘与根目录权限（按需开启）**：默认关闭以防误扫系统盘。在 `/ui` 开启 `TASK_GATEWAY_ALLOW_BROAD_ROOTS` 后可挂载全部本地磁盘或选择盘符根目录；控制目录、密钥文件及系统核心目录（`C:\Windows`、`Program Files`、`/proc`、`/sys`、`/dev`、`/System`）始终保持隔离。
- **紧急暂停写入**：在 `/ui` 打开「暂停写入」后，所有远端修改请求立即返回 `423 Locked`。

## 本地 MCP 聚合

GemBridge 可以把你本机已装的 `stdio` MCP 服务统一聚合并通过同一个 `/mcp` 入口提供给云端 AI。在 `/ui` 点击「扫描本机 MCP」导入后，可将高频小工具设为 `直出`，把工具数庞大的服务（如 Playwright、Sentry、逆向工具等）切为 `目录` 模式（仅向模型暴露 `mcp_hub_search` 和 `mcp_hub_call` 两个元工具）。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/console-hub-dark-zh.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/console-hub-light-zh.png">
  <img alt="GemBridge 本地 MCP 聚合" src="assets/console-hub-light-zh.png">
</picture>

## 系统架构

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture.svg">
  <img alt="GemBridge 系统架构" src="assets/architecture.svg">
</picture>

| 路径 | 职责 |
| :--- | :--- |
| `gateway/task_gateway.py` | 本地回环 ASGI 服务（`127.0.0.1:8787`）、REST `/v1/*`、`/jobs` 与线程安全 `RuntimeConfig` |
| `gateway/mcp_server.py` | 原生 MCP Streamable HTTP（`/mcp`）、SSE 工具变更推送与 OAuth 2.1 PKCE/DCR |
| `gateway/mcp_hub.py` | 纯标准库 `stdio` MCP 聚合器、多客户端发现、`direct`/`catalog` 分流与空闲回收 |
| `gateway/local_ui.py` | 零构建依赖的纯本机控制面板（`/ui`），强制代理头 `404` 拦截与 CSRF 校验 |
| `gateway/code_tools.py` 与 `runtime_extras.py` | 保留原换行符/BOM 的单/多文件补丁、代码大纲、变更快照回滚与持久后台进程池 |
| `gateway/cli.py` 与 `task_gateway_ctl.py` | `gembridge up` 单命令启动器与跨平台进程树守护 |
| `gateway/session_sync.py` 与 `wt.py` | SQLite WAL 跨端会话同步（`ACTIVE_SESSIONS.md`）与防冲突 Git Worktree 管理 |
| `native/rg_shim.c` | 可选 Windows C 防护层，截断超长 `rg --json` 行避免压缩文件导致 64 KiB 管道卡死 |

## 安全说明

- **信任边界**：请将 `TASK_GATEWAY_TOKEN` 视为本机当前开发用户的终端权限。不要提交 `gateway.env`，也不要把 Token 写进可复用的提示词或 Skill 文件；一旦疑似泄露，立即执行 `python gateway/task_gateway_ctl.py rotate-token` 轮换。
- **护栏而非多租户沙箱**：路径边界、敏感文件屏蔽、输出脱敏与变更快照用于防止本人可信会话中的误操作。若面对不可信仓库或不可信调用方，请部署在容器、虚拟机或低权限专用系统账户中。
- **不涉桌面 GUI 控制**：网关仅操作已配置的工作区、挂载目录及明确接入的本地 MCP 服务。

## 本地自检

```bash
python verify.py --spawn-temp
```

脚本会启动临时隔离实例并执行 37 项端到端验证（鉴权、限流、路径边界、OAuth 2.1 PKCE/DCR、三档权限模式、快照回滚、持久进程、回环 `/ui` 与 MCP 聚合）。如需测试公网 HTTPS 入口：

```bash
python verify.py --public-url https://YOUR-PUBLIC-URL
```

## 开源协议

[MIT](LICENSE)
