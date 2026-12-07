# GemBridge

![GemBridge Hero Banner](assets/gembridge-hero.png)

[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](requirements.txt)

[English](README.md) | **简体中文**

> **把吃灰的 Gemini 网页端订阅额度，直接接进你的本地代码仓库。** GemBridge 是一套精简、安全加固的**原生远程 MCP 服务器（`/mcp`，支持 OAuth 2.1 PKCE 与静态 Bearer）** + **异步 REST 网关（`/v1/*`、`/jobs`）**，通过 **HTTPS**（永久 **Tailscale Funnel** 或免账号 **Cloudflare Quick Tunnel** 极速试用）打通云端 AI（Gemini 网页端、Claude 网页端、Gemini Task / 定时任务）与本地编程 Agent（Antigravity、Claude Code、Codex、Cursor），让网页端直接干活、替本地 IDE 省额度。

无需购买域名，无需另装第三方 `local-shell-mcp`，仅依赖 2 个 Python 运行时包（`starlette`、`uvicorn`），已真机实测连通 Gemini 网页端。

---

## 系统架构

![GemBridge Architecture](assets/architecture.svg)

---

## 核心组件

- **`gateway/task_gateway.py`、`gateway/code_tools.py` 与 `gateway/runtime_extras.py`**：仅监听 `127.0.0.1:8787` 的本地 ASGI 网关。支持线程安全 `RuntimeConfig` 配置热更新、强熵 64-hex 大小写兼容 Bearer 鉴权与防爆破限流、主工作区 + 多目录命名挂载与单挂载 `:rw`/`:ro` 权限隔离（`TASK_GATEWAY_EXTRA_ROOTS`）、三档可实时切换安全档位（**Power 强力模式默认** / **Standard 标准模式** / **Read-Only 纯只读模式**）、精细化敏感文件拦截（正常源码如 `secret_manager.py` 放行，`.env*`/`*.key`/`*.pem`/`secrets.json` 严格拦截）、保留原文件换行符/BOM/编码的单文件与原子多文件 `files_patch`、安全 `recursive` 目录删除、**静默变更前快照与一键回滚（Checkpoints）**、**持久后台进程池（`proc_manage`，支持 dev server/REPL 读写 stdin 与 Ctrl+C）**、7 种 HTTP 方法防 SSRF 本机探活（`local_http_check`）、扩展日常 `git`/`ruff`/`mypy`/`cargo build`/动态 `package.json` 脚本、优先 `pwsh` 与 CLIXML/ANSI 清洗及超时局部尾输出，以及实时流式 SQLite WAL `/jobs`。
- **`gateway/mcp_server.py` 与 `gateway/mcp_hub.py`**：零额外依赖内置 **MCP Streamable HTTP（`/mcp`，协议 `2025-11-25`）**、**SSE `notifications/tools/list_changed` 推送**、**OAuth 2.1（PKCE S256 + RFC 7591 DCR + RFC 9728/8414 自动发现 + 10 秒多标签页刷新宽限期 + 未鉴权探测零 429）** 与 **本地 Stdio MCP 聚合中心（MCP Hub）**（自动发现并导入 Claude Desktop/Code、Cursor、Antigravity、Gemini CLI、VS Code 的本地 MCP；支持 `direct` 直连与 2 工具 `catalog` 按需检索模式、懒启动、空闲回收、熔断保护、Windows `.cmd` 直调与敏感信息脱敏）。Power 强力模式默认暴露 **20 个原生 MCP 工具**（含 `shell_exec` 与 `proc_manage`），Standard 模式收敛为 **18 个**，Read-Only 模式收敛为 **12 个**。
- **`gateway/local_ui.py`**：零前端构建依赖的**纯本机回环控制中心（`http://127.0.0.1:8787/ui`）**，任何经过公网代理头的请求一律返回 `404`，内置浅色 / 暖纸 / 深色三套桌面风格主题与中英切换。支持首次运行两步引导向导、实时热切换安全档位、可视化目录选择器与 `@mount` `:rw`/`:ro` 管理、按需开启**整盘与根目录权限（`TASK_GATEWAY_ALLOW_BROAD_ROOTS`）与全部磁盘挂载**（同时无条件隔离控制目录、密钥与系统核心目录）、本地 MCP Hub 发现与智能目录分流、持久进程终端交互（输入/Ctrl+C/停止）、文件变更快照 Diff 预览与回滚、实时异步任务日志、OAuth 吊销以及**紧急暂停写入（423 熔断）**。
- **`gateway/cli.py` 与 `pyproject.toml`**：单命令 **`gembridge up`** 启动器（支持 `uvx` / `pipx` 免克隆运行或 `pip install -e .`）。首次无配置启动自动进入纯本机 `/ui` 引导向导（绝不提前暴露公网隧道），`--tunnel auto` 优先选择稳定的 **Tailscale Funnel**（回退至 `cloudflared`），支持 `--standard` / `--read-only` / `--setup`，`Ctrl+C` 一键干净回收进程树。
- **`gateway/task_gateway_ctl.py`**：跨平台守护进程。内置启动崩溃日志留痕（`logs/task_gateway_stderr.log`，`status` 异常时自动回显）、回环健康检查直连绕过系统代理（`ProxyHandler({})`）；Windows 侧采用 `CREATE_SUSPENDED` + Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）+ 命名互斥锁，Linux/macOS 侧采用 `fcntl` 锁与 `SIGTERM`/`SIGINT` 进程组干净回收。
- **`gateway/session_sync.py` 与 `gateway/wt.py`**：基于 SQLite WAL 的跨端会话唯一真相源，自动原子渲染只读 `ACTIVE_SESSIONS.md`；配合防冲突 Git Worktree（`wt/<task>`：多仓工作区置于 `<repo>-worktrees/<task>`，单仓根工作区自动置于 `.worktrees/<task>` 并写入 `info/exclude`）。
- **`native/rg_shim.c`**：原生 Windows Unicode C 编写的 `rg.exe` 防护层（O(1) 内存首尾滚动缓冲 + 文件 ID 防自递归），解决上游 `ripgrep --json` 忽略 `--max-columns` 导致 Python `asyncio.StreamReader.readline()` 报 64 KiB 管道崩溃的问题，完整兼容 `match`/`context`/`bytes` JSON 记录。
- **`templates/lsm-config.example.yaml` 与 `cloudflared.example.yml`**：可选的轨道二防踩坑模板（若搭配 `local-shell-mcp` + Cloudflare Tunnel，内置默认 `404` `/mcp(/|$)` 路由白名单、**`protocol: http2`** 避免代理/防火墙下 QUIC 断流，以及 **`mcp_session_idle_timeout_s: 28800`** 消除 3 分钟空闲断连）。

---

## 5 分钟快速上手

### 方式 A：直接交给你的 AI Agent 自动安装（推荐）
把本仓库链接贴给 **Antigravity / Claude Code / Codex / Cursor**，直接说：
> 「帮我安装并验证 `GemBridge`。」

仓库内置了 [`AGENTS.md`](AGENTS.md) 安装约定与 `init.py` 代码级护栏，Agent 在配置前会**自动停下来询问你希望开放哪一个代码文件夹（`--workspace`）**，绝不会私自猜目录或误绑到 `GemBridge` 自身、用户主目录或桌面。

### 方式 B：手动命令行安装

#### 环境前提
- **Python 3.11+**（仅依赖 2 个 pip 包：`starlette`、`uvicorn`）
- **公网 HTTPS 通道（让云端 AI 连进来时二选一）**：
  - **免账号极速试用**：[`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)，一条 `cloudflared tunnel --url http://127.0.0.1:8787 --protocol http2` **无需注册/登录任何账号**，立刻拿到临时 `https://*.trycloudflare.com` 地址先体验
  - **永久固定 HTTPS（日常与定时任务推荐）**：[Tailscale](https://tailscale.com/)（免费账号免买域名；首次执行 `tailscale funnel --bg 8787` 时 CLI 会给出网页链接，点一下即可一键开启 Funnel）
- *（均为可选）* `git`（仅使用 `git` / `wt` 时需要）、`ripgrep` (`rg`，用于高速搜索与 `tool="rg"`；未安装时 `/v1/files/search` 会自动降级为内置纯 Python 文本搜索，零额外依赖开箱即用）、Windows 下 MinGW-w64 `gcc`（自动编译可选 `native/rg_shim.c`）

#### 1. 最快上手：单命令 `gembridge up`（支持 `uvx` 免克隆直接跑，或本地克隆）
```bash
# 免克隆一键启动（首次自动初始化并拉起网关 + HTTPS 隧道）：
uvx --from git+https://github.com/mingzi206-gh/GemBridge.git gembridge up --workspace /path/to/your/code

# 或本地克隆后安装：
git clone https://github.com/mingzi206-gh/GemBridge.git
cd GemBridge
pip install -e .
gembridge up                                           # 首次无配置直接打开纯本机 /ui 引导向导
gembridge up --workspace /path/to/your/code            # 默认 Power 模式（20 工具）；auto 优先 Tailscale Funnel > cloudflared
gembridge up --workspace /path/to/your/code --standard # Standard 标准模式（18 个白名单工具，无任意 Shell）
gembridge up --workspace /path/to/your/code --read-only # Read-Only 纯只读审计模式（12 个只读工具）
```

`gembridge up` 首次运行会自动初始化 `~/.local-agent-gateway`、生成收紧权限的 64-hex `TASK_GATEWAY_TOKEN`，并在同一终端内打印可直接粘贴的 **`/mcp` 地址**与纯本机控制中心 **`http://127.0.0.1:8787/ui`**。

*（如需生成 Windows 计划任务、Linux systemd、macOS launchd 常驻服务和 Gemini Skill 模板，依然可运行 `python init.py --workspace /path/to/your/code`，已有 Token 自动保留。）*

#### 2. 运行安全与端到端自检
```bash
python verify.py --spawn-temp
```

#### 3. 启动守护服务并暴露公网 HTTPS（免账号试用 / 永久 Funnel 二选一）
```bash
# 终端 1：前台运行网关（Windows 可在 init.py 传入 --install-service 注册后台常驻；Linux/macOS 可用 generated/ 下自动生成的 systemd/launchd 文件）
python gateway/task_gateway_ctl.py run

# 终端 2（方式一：无 Tailscale 零账号先体验，立刻生成临时 https://*.trycloudflare.com 地址）
cloudflared tunnel --url http://127.0.0.1:8787 --protocol http2

# 终端 2（方式二：试用满意后切为永久固定 HTTPS，适合长期使用与定时任务）
tailscale funnel --bg 8787

# 验证公网 HTTPS 连通性与鉴权（两种地址通用）
python verify.py --public-url https://YOUR-PUBLIC-URL
```
*（提示：临时试用地址重启后会变化；若试用满意切换到 Tailscale 永久地址，重跑 `python init.py --workspace /path/to/your/code --public-url https://YOUR-HOST.YOUR-TAILNET.ts.net` 即可更新 Skill 模板并保留原有 Token。）*

#### 4. 接入云端 AI（推荐直接挂原生自定义 MCP）
- **方式一：直接挂自定义 MCP（推荐，普通云端对话框直接像桌面端 Antigravity 一样操控本机代码）**
  1. 在云端或 IDE 客户端的「自定义 MCP」设置里填入：`https://YOUR-PUBLIC-URL/mcp`（支持 Gemini 网页端、Claude 网页端、Cursor、Claude Code、Antigravity、VS Code）。
  2. **OAuth 2.1 客户端（Gemini / Claude 网页端）**：弹出本地授权页时，粘贴 `~/.local-agent-gateway/gateway.env` 里的 `TASK_GATEWAY_TOKEN` 点一次 **Approve Access** 即可完成授权。
  3. **静态 Bearer 客户端（Cursor / Claude Code / Antigravity）**：直接配置请求头 `Authorization: Bearer <TASK_GATEWAY_TOKEN>`。
  4. 连接成功后，Power 模式默认直接提供 **20 个原生工作区工具**（`files_list`、`files_glob`、`files_search`、`files_outline`、`files_read`、`files_read_batch`、`files_read_image`、`files_patch`（单/多文件原子补丁）、`files_write`、`files_move`、`files_delete`、`local_http_check`、`exec_tool`、`job_submit`、`job_status`、`job_list`、`job_cancel`、`workspace_spec`、`shell_exec`、`proc_manage`）以及在 **MCP Hub** 中接入的本地 stdio MCP 工具。
  5. *（实时安全档位与挂载管理）*：随时在本机浏览器打开 `http://127.0.0.1:8787/ui` 无需重启即可在 **Power（20 工具）** / **Standard（18 工具，无任意 Shell，保护根 `AGENTS.md`）** / **Read-Only（12 只读工具）** 间热切换；支持可视化选目录与配置 `@alias:ro` / `@alias:rw` 多目录挂载、查看每次文件改动的静默快照并一键回滚、控制持久后台进程，或一键按下**紧急暂停写入（423）**。
- **方式二：Gemini Task / 定时任务（HTTP REST Skill）**
  1. 打开 Gemini `/customize/skills`，用生成的 `~/.local-agent-gateway/generated/local-architect-skill.md` 新建纯英文名称 Skill **`local-architect`**。
  2. 从 `~/.local-agent-gateway/gateway.env` 复制 `TASK_GATEWAY_TOKEN`（或用 `python init.py --workspace ... --copy-token`），首次在云端会话中发送一次（切勿写进 Skill 正文），随后即可直接调用 `GET /health` 与 `POST /jobs`。

*（作用范围说明：本网关仅操作你选定的工作区/挂载目录与你主动接入的本地 MCP 服务，不含任何桌面 GUI、截屏或键鼠控制能力。）*

---

## 安全边界

1. **信任边界 = `TASK_GATEWAY_TOKEN`**：请将 64-hex Bearer Token 视同本机开发用户的 Shell 权限。由于已鉴权调用方可写工作区文件并运行项目测试工具（`pytest`、`npm_test`、`bun_test`、`go_test`、`cargo_check`、`python_check unittest`），持有有效 Token 本质上即拥有当前 OS 用户的代码执行能力。严禁提交 `gateway.env` 或将 Token 写入 Gemini Skill 正文；一旦疑似泄露，请立即执行 `task_gateway_ctl.py rotate-token`。
2. **工作区护栏 ≠ 多租户强隔离沙箱**：路径沙箱、`.git`/敏感文件拦截、参数过滤与响应脱敏，面向的是**本人可信 Agent** 的防误操作与防越界纵深护栏。若需对抗不可信调用方或运行陌生仓库，请将网关部署在容器、虚拟机或独立低权限 OS 账户中。
3. **无代码执行隔离场景**：若需要严格禁止代码执行，请关闭写入/测试执行端点，或将测试运行器置于 OS 级容器/沙箱内执行。

---

## 内置解决的 5 个实战高频坑
1. **控制面与工作区双向隔离**：严禁把控制面放在 `workspace_root` 内或把工作区放在控制面内，`init.py` 默认双向拒绝，并采用跨语言 SID / POSIX 原子权限收紧。
2. **Windows 后台孤儿进程与启动黑盒**：采用纯 Python + `pythonw.exe` + Win32 Job Object（`CREATE_SUSPENDED`），避免隐藏 `.ps1` 误报与端口残留；同时将子进程错误输出持久化至 `logs/task_gateway_stderr.log`，`status` 故障时直接展示原因。
3. **`rg --json` 64 KiB 管道崩溃**：`native/rg_shim.c` 以 O(1) 内存安全截断 >32 KiB 的 `match`/`context`/`bytes` 行并保持合法 ripgrep JSON。
4. **MCP 空闲断连与 QUIC 断流**：`templates/lsm-config.example.yaml` 将 `mcp_session_idle_timeout_s` 从 `180` 提升至 `28800` 秒（8 小时），`templates/cloudflared.example.yml` 强制启用 **`protocol: http2`**，彻底规避代理与防火墙下的 QUIC/UDP 丢包。
5. **云端 DLP 弹窗与 Skill 加载异常**：交互式挂载 `@Local Shell Mcp` 时坚持只读直走 MCP（推荐 21 只读 Always Allow / 26 写操作 Always Ask），将 `Task-Gateway` 专用于纯云端对话与无人值守定时任务，并保持 Skill 名称纯英文（`local-architect`）。

## 开源协议
[MIT](LICENSE)
