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

- **`gateway/task_gateway.py`**：仅监听 `127.0.0.1:8787` 的本地 ASGI 网关。内置强熵 64-hex 常量时间 Bearer 鉴权、基于可信代理最右侧 IP 的防爆破限流（`10 次失败 / 5 分钟 -> 429`，支持限速合法 Token 自愈与 `/health` 鉴权审计）；工作区路径护栏拦截 `..`、越界符号链接/联接点、硬链接、Windows 尾点/ADS、`.git` 内部文件、`.env*`/`*.key`/`*secret*` 与根目录治理文件（`AGENTS.md`/`ACTIVE_SESSIONS.md`/`CLAUDE.md`）；内置无 `ripgrep` (`rg`) 自动降级纯 Python 搜索、魔数校验的本地图片读取（`/v1/files/read_image`）、安全工作区移动/删除（`/v1/files/move`、`/v1/files/delete`）；默认放行 10 个结构化白名单工具（支持安全 `git -C`/`--no-pager`、`rg`、`pytest`、`python_check`、`npm_test`、`bun_test`、`go_test`、`cargo_check`、`session_sync`、`wt`），并支持可选开启的 Power Mode（`TASK_GATEWAY_ALLOW_SHELL=1`，**默认关闭**）；内置跨行状态密钥脱敏、流式 1 MiB 请求体上限、同步/异步双并发信号量及 SQLite WAL `/jobs` 队列。
- **`gateway/mcp_server.py`**：零额外依赖内置 **MCP Streamable HTTP（`/mcp`）** 与 **OAuth 2.1（PKCE S256 + RFC 7591 动态注册 + RFC 9728/8414 自动发现）**。默认暴露 **14 个工作区原生 MCP 工具**（`workspace_spec`、`files_list`、`files_search`、`files_read`、返回原生多模态图片块的 **`files_read_image`**、`files_patch`、`files_write`、**`files_move`**、**`files_delete`**、`exec_tool`、`job_submit`、`job_status`、`job_list`、`job_cancel`）；仅当显式开启 `TASK_GATEWAY_ALLOW_SHELL=1` 时额外解锁第 15 个 **`shell_exec`** 工具与 `job_submit(tool="shell")`；采用无状态容错会话（重启后不报 `session not found` 断线）与 SQLite 持久化哈希 Token（轮换 `TASK_GATEWAY_TOKEN` 时所有已签发 OAuth Token 立即自动失效）。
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

#### 1. 克隆、安装并指定作用的代码目录
```bash
git clone https://github.com/mingzi206-gh/GemBridge.git
cd GemBridge
pip install -r requirements.txt

# 指向单个项目目录（如 D:\Projects\my-app，隔离最严）或多项目总目录（如 D:\Projects）
python init.py --workspace /path/to/your/code
```

`init.py` 会在工作区外自动创建隔离控制面（默认 `~/.local-agent-gateway`），生成 64 位十六进制随机 `TASK_GATEWAY_TOKEN` 并收紧文件权限（Windows `icacls` / Linux `chmod 600`），检测到 `gcc` 时自动编译 `bin/rg.exe`，并输出一份可直接粘贴且不含裸 Token 的纯英文 Gemini Skill 模板（`~/.local-agent-gateway/generated/local-architect-skill.md`）。

*（提示：以后想切换作用的文件夹，直接重跑 `python init.py --workspace <新目录>` 即可，原有 Token 会自动保留；加 `--copy-token` 可直接把 Token 复制到剪贴板，或自行打开 `~/.local-agent-gateway/gateway.env` 查看。）*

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
  4. 连接成功后，对话里会直接出现 **14 个原生工作区工具**（`files_list`、`files_search`、`files_read`、`files_read_image`、`files_patch`、`files_write`、`files_move`、`files_delete`、`exec_tool`、`job_submit`、`job_status`、`job_list`、`job_cancel`、`workspace_spec`），支持多模态识图（Gemini 网页端可直接查看工作区内的 UI 截图与渲染图）。
  5. *（可选 Power Mode，仅建议个人私有机开启）*：任意 Shell 执行**默认关闭**（`TASK_GATEWAY_ALLOW_SHELL=0`）。如果你需要在本机工作区内获得完整终端自由度（例如 `pip`/`npm install`、`ffmpeg`、Docker、自定义构建脚本），只需在 `~/.local-agent-gateway/gateway.env` 追加一行 `TASK_GATEWAY_ALLOW_SHELL=1` 并重启网关，即可额外解锁同步 `shell_exec`（`<=30s`）与异步 `job_submit(tool="shell")`（`<=600s`），同时继续保留工作区 `cwd` 沙箱、子进程环境变量净化（零网关 Token 暴露）、进程树超时强杀与输出密钥脱敏。
- **方式二：Gemini Task / 定时任务（HTTP REST Skill）**
  1. 打开 Gemini `/customize/skills`，用生成的 `~/.local-agent-gateway/generated/local-architect-skill.md` 新建纯英文名称 Skill **`local-architect`**。
  2. 从 `~/.local-agent-gateway/gateway.env` 复制 `TASK_GATEWAY_TOKEN`（或用 `python init.py --workspace ... --copy-token`），首次在云端会话中发送一次（切勿写进 Skill 正文），随后即可直接调用 `GET /health` 与 `POST /jobs`。

*（作用范围说明：默认模式下本网关只操作你选定的 `--workspace` 目录内的代码文件/图片与 10 个白名单开发工具，无任意 Shell 且不含任何桌面 GUI、截屏或键鼠控制能力。）*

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
