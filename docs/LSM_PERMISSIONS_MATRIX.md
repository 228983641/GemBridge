# Recommended Tool Permission Split (Optional Track-2 `local-shell-mcp`)

If you also run `local-shell-mcp` alongside `Task-Gateway` for interactive Gemini Web sessions, avoid setting all 47 tools to **Always allow**. Instead, split them into **21 Always allow (read-only + session tracking)** and **26 Always ask (all writes, shell execution, nested MCP, browser/GUI, and downloads)**:

## Always Allow (21 tools - Zero-Prompt Codebase Exploration)
- Read-only file & directory tools (`file_read`, `file_read_many`, `file_list`, `file_glob`, `file_grep`, `file_tree`, `file_stat`, etc.)
- Read-only diagnostics (`skill_list`, `skill_read`, `job_status`, `job_list`, `job_logs`, `workspace_info`, `health`)
- Session state management (`session_manage`)

## Always Ask (26 tools - Explicit Human Confirmation)
- All file mutations (`file_write`, `file_edit`, `file_patch`, `file_delete`, `file_move`, `file_mkdir`)
- All shell / command / process execution (`run_shell`, `run_command`, `job_start`, `job_cancel`, `tmux_*`)
- All nested MCP / external directory calls (`mcp_tool_call`, `mcp_server_*`)
- All file download links, remote worker controls, and browser/desktop GUI tools

This split gives you completely prompt-free codebase search and reading in interactive sessions while keeping every destructive or state-changing action behind an explicit confirmation click.
