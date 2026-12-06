# Agent Setup Contract (`local-agent-gateway-kit`)

If a user asked you (Antigravity, Claude Code, Codex, Cursor, or another coding agent) to install or configure `local-agent-gateway-kit` on their machine, follow these rules strictly.

## 1. STOP and Ask Which Folder to Expose FIRST (Mandatory)

Before running `python init.py`, **always ask the user which local code folder (`--workspace`) this gateway should act on**. Never guess the folder, and never point `--workspace` at `local-agent-gateway-kit` itself, the filesystem root (`/` or `C:\`), the user's home directory (`~`), or `Desktop`.

Present the two choices concisely:
- **Single project folder (strictest isolation)**: e.g. `D:\Projects\my-app` or `~/code/my-app` — the gateway only accesses this one repository (`wt.py` places worktrees under `.worktrees/`).
- **Multi-project parent folder (manage several repos at once)**: e.g. `D:\Projects` or `~/code` — one gateway covers every project subfolder inside it.

Reassure the user on scope: this gateway **only** operates on files and 10 allowlisted dev tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`) inside their chosen folder. It has **zero** desktop GUI, screen, mouse, or keyboard control.

## 2. Install & Verify Sequence

Once the user gives you `<USER_WORKSPACE>`:

1. Install the 2 Python dependencies (`ripgrep`/`rg` and `gcc` are **optional** — `/v1/files/search` automatically falls back to built-in pure-Python search if `rg` is not installed, so do not block setup asking the user to install `rg`):
   ```bash
   pip install -r requirements.txt
   ```
2. Run initialization (add `--install-service` on Windows if the user wants automatic login startup):
   ```bash
   python init.py --non-interactive --workspace "<USER_WORKSPACE>"
   ```
3. Run the isolated security & E2E self-test (creates its own throwaway temp dir & token):
   ```bash
   python verify.py --spawn-temp
   ```
4. Start the gateway and expose HTTPS (offer both options clearly):
   - Background service: Windows `--install-service` (Task Scheduler), or Linux/macOS service files generated under `~/.local-agent-gateway/generated/` (`task-gateway.service` / `com.lagk.task-gateway.plist`), or foreground `python gateway/task_gateway_ctl.py run` in a separate terminal.
   - **Quick Trial (no Tailscale / no account required)**: run `cloudflared tunnel --url http://127.0.0.1:8787 --protocol http2`. It immediately prints a temporary `https://<random>.trycloudflare.com` URL (ideal to try out in 30 seconds; changes on restart). Optionally re-run `python init.py --non-interactive --workspace "<USER_WORKSPACE>" --public-url "<TRYCLOUDFLARE_URL>"` to bake it into the Skill template.
   - **Permanent HTTPS (recommended for daily use & scheduled tasks)**: run `tailscale funnel --bg 8787`. If Tailscale prints a one-click Funnel activation URL on first run, hand that URL to the user to click once.
   - Live probe: `python verify.py --public-url <HTTPS_URL>`.

## 3. Secret Hygiene (Hard Line)

- **NEVER** read, print, or echo `TASK_GATEWAY_TOKEN` from `~/.local-agent-gateway/gateway.env` into chat logs.
- Tell the user their **Custom MCP URL** (`<PUBLIC_HTTPS_URL>/mcp`) — works directly with Gemini Web / Claude Web (OAuth 2.1 consent page: paste `TASK_GATEWAY_TOKEN` once) AND Cursor / Claude Code / Antigravity (Bearer header) without installing any third-party MCP server.
- Remind the user to copy `TASK_GATEWAY_TOKEN` privately from `~/.local-agent-gateway/gateway.env` (or run `python init.py --workspace "<USER_WORKSPACE>" --copy-token` to place it directly in their clipboard). For Gemini Scheduled Tasks, they can also paste `~/.local-agent-gateway/generated/local-architect-skill.md` into Gemini `/customize/skills` as `local-architect`.

## 4. Switching Target Folder Later

Re-run `python init.py --non-interactive --workspace "<NEW_WORKSPACE>"` (preserves the existing token and updates `local-architect-skill.md`), then restart the gateway.
