# local-agent-gateway-kit

[![CI](https://github.com/mingzi206-gh/local-agent-gateway-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/local-agent-gateway-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/local-agent-gateway-kit)](https://github.com/mingzi206-gh/local-agent-gateway-kit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](requirements.txt)

[English](README.md) | **简体中文**

> 一套精简、安全加固的本地工作区网关套件，通过 **Tailscale Funnel HTTPS** 打通云端 AI Agent（Gemini Web / Gemini Task / 定时任务）与本地编程 Agent（Antigravity、Claude Code、Codex、Cursor），实现 **零任意 shell 暴露**、**异步 `/jobs` 长任务轮询** 与 **SQLite WAL 原子跨端接力**。

无需购买域名，仅依赖 2 个 Python 运行时包（`starlette`、`uvicorn`），5 分钟即可跑通。

---

## 系统架构

![local-agent-gateway-kit Architecture](assets/architecture.svg)

---

## 核心组件

- **`gateway/task_gateway.py`**：仅监听 `127.0.0.1:8787` 的本地 ASGI 网关。内置 64-hex 常量时间 Bearer 鉴权与防爆破限流（5 分钟失败 10 次触发 `429`）；严格锁定工作区路径沙箱（拦截 `..` 逃逸、越界符号链接、硬链接、`.env*`/`*.key`/`*secret*` 与写保护的 `AGENTS.md`/`ACTIVE_SESSIONS.md`）；仅放行 10 个结构化白名单工具（`git`、`rg`、`pytest`、`python_check`、`npm_test`、`bun_test`、`go_test`、`cargo_check`、`session_sync`、`wt`），支持响应体密钥自动脱敏与 SQLite WAL 异步 `/jobs` 队列。
- **`gateway/task_gateway_ctl.py`**：跨平台守护进程。Windows 侧使用 Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + 命名互斥锁（停止计划任务时整棵进程树干净回收，彻底杜绝残留进程占住 `8787` 端口）；Linux/macOS 侧使用 `fcntl` 文件锁与进程组回收。
- **`gateway/session_sync.py` 与 `gateway/wt.py`**：基于 SQLite WAL 的跨端会话唯一真相源，自动原子渲染只读 `ACTIVE_SESSIONS.md` 接力板；配合防冲突 Git Worktree（`wt/<task>`），多账号与多 IDE 并行改同仓互不踩踏。
- **`native/rg_shim.c`**：原生 Windows Unicode C 编写的 `rg.exe` 防护层，解决上游 `ripgrep --json` 忽略 `--max-columns` 导致 Python `asyncio.StreamReader.readline()` 在超长单行（`.json`/`.min.js`/`.jsonl`）报 64 KiB 管道崩溃的问题，截断后仍保证输出合法 JSON 与准确行列偏移。
- **`templates/lsm-config.example.yaml` 与 `cloudflared.example.yml`**：可选的轨道二防踩坑模板（若你同时搭配 `local-shell-mcp` + Cloudflare Tunnel，内置默认 `404` 路由白名单与 **`mcp_session_idle_timeout_s: 28800`** 彻底消除 3 分钟空闲断连）。

---

## 5 分钟快速上手

### 环境前提
- Python 3.11+、`git`、`ripgrep` (`rg`)
- 已登录 [Tailscale](https://tailscale.com/) 并在控制台开启 **MagicDNS**、**HTTPS Certificates** 与 **Funnel**
- *（Windows 可选）* MinGW-w64 `gcc`，供 `init.py` 自动编译 `native/rg_shim.c`

### 1. 克隆、安装与一键初始化
```bash
git clone https://github.com/mingzi206-gh/local-agent-gateway-kit.git
cd local-agent-gateway-kit
pip install -r requirements.txt

# 交互式向导（或使用 --non-interactive --workspace /path/to/code --funnel-url https://...）
python init.py
```

`init.py` 会在工作区外自动创建隔离控制面（默认 `~/.local-agent-gateway`），生成 64 位十六进制随机 `TASK_GATEWAY_TOKEN` 并收紧文件权限（Windows `icacls` / Linux `chmod 600`），检测到 `gcc` 时自动编译 `bin/rg.exe`，并输出一份可直接粘贴且不含裸 Token 的纯英文 Gemini Skill 模板（`~/.local-agent-gateway/generated/local-architect-skill.md`）。

### 2. 运行安全与端到端自检
```bash
python verify.py --spawn-temp
```

### 3. 启动守护服务并开启 Tailscale Funnel
```bash
# 启动本地网关（Windows 可在 init.py 传入 --install-service 一键注册开机计划任务）
python gateway/task_gateway_ctl.py run

# 将本地 8787 暴露为永久 HTTPS 端点
tailscale funnel --bg 8787

# 验证公网 Funnel HTTPS 连通性与鉴权
python verify.py --public-url https://YOUR-HOST.YOUR-TAILNET.ts.net
```

### 4. 接入 Gemini Task / 定时任务
1. 打开 Gemini `/customize/skills`，用生成的 `~/.local-agent-gateway/generated/local-architect-skill.md` 新建纯英文名称 Skill **`local-architect`**。
2. 首次在云端会话中发送一次 `TASK_GATEWAY_TOKEN`（切勿写进 Skill 正文），随后即可直接调用 `GET /health` 与 `POST /jobs`。

*（Linux `systemd --user` 精简配置：`ExecStart=/usr/bin/python3 /path/to/local-agent-gateway-kit/gateway/task_gateway_ctl.py run`，`Restart=on-failure`，`RestartSec=5`。）*

---

## 内置解决的 5 个实战高频坑
1. **控制面与工作区强隔离**：严禁把 `.env` 或 MCP 状态目录放在 `workspace_root` 内，`init.py` 默认直接拒绝越界放置。
2. **Windows 后台孤儿进程残留**：采用纯 Python + `pythonw.exe` + Win32 Job Object，既规避隐藏 `.ps1` 触发 Defender 误报，也杜绝重启服务时子进程占死端口。
3. **`rg --json` 64 KiB 管道崩溃**：`native/rg_shim.c` 在毫秒级将 >32 KiB 超长单行安全截断为合法 ripgrep JSON。
4. **3 分钟 MCP 空闲断连**：`templates/lsm-config.example.yaml` 将 `mcp_session_idle_timeout_s` 从默认 `180` 秒提升至 `28800` 秒（8 小时）。
5. **云端 DLP 弹窗与 Skill 加载异常**：交互式挂载 `@Local Shell Mcp` 时坚持只读直走 MCP（推荐 21 只读 Always Allow / 26 写操作 Always Ask），将 `Task-Gateway` 专用于纯云端对话与无人值守定时任务，并保持 Skill 名称纯英文（`local-architect`）。

## 开源协议
[MIT](LICENSE)
