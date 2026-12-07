#!/usr/bin/env python3
"""
Loopback-only Local Control Center (`GET /ui` + `/_local/api/*`) for GemBridge.

Security invariants:
- Strictly refuses ANY request that arrived through a proxy/tunnel (X-Forwarded-*,
  Forwarded, CF-Connecting-IP, Tailscale-*, Via) or non-loopback peer/Host -> 404.
- Never embeds raw TASK_GATEWAY_TOKEN in HTML or GET /_local/api/overview.
- ALL mutating endpoints, on-demand token copy, folder browsing, checkpoint diffing,
  and MCP hub discovery require BOTH a per-process CSRF header (`X-GemBridge-UI-CSRF`)
  AND a strict loopback `Origin`/`Referer` header.
- Zero external fonts, scripts, or CDNs (strict CSP).
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import secrets
from typing import Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

_PROXY_HEADERS = (
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
    "cf-connecting-ip",
    "cf-ray",
    "tailscale-user-login",
    "via",
    "x-real-ip",
)

_NO_STORE = {"Cache-Control": "no-store"}


def is_strict_local_request(request: Request, bind_port: int) -> bool:
    """Return True ONLY for direct local browser connections (never via Funnel/Cloudflare/proxy)."""
    peer = request.client.host if request.client else ""
    if peer not in ("127.0.0.1", "::1"):
        return False
    for hdr in _PROXY_HEADERS:
        if request.headers.get(hdr):
            return False
    host = (request.headers.get("host") or "").strip().lower()
    allowed_hosts = {
        "127.0.0.1",
        f"127.0.0.1:{bind_port}",
        "localhost",
        f"localhost:{bind_port}",
        "[::1]",
        f"[::1]:{bind_port}",
    }
    return host in allowed_hosts


def _is_valid_local_origin(request: Request, bind_port: int) -> bool:
    allowed_origins = {
        f"http://127.0.0.1:{bind_port}",
        f"http://localhost:{bind_port}",
        f"http://[::1]:{bind_port}",
    }
    origin = (request.headers.get("origin") or "").strip().rstrip("/").lower()
    if origin:
        return origin in allowed_origins
    referer = (request.headers.get("referer") or "").strip().lower()
    return any(referer.startswith(o + "/") or referer == o for o in allowed_origins)


_DASHBOARD_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="light" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<script>
(function() {
  try {
    var t = localStorage.getItem("gembridge-theme") || "light";
    if (t !== "light" && t !== "sage" && t !== "dark") t = "light";
    document.documentElement.dataset.theme = t;
    var m = document.querySelector('meta[name="color-scheme"]');
    if (m) m.content = (t === "dark") ? "dark" : "light";
    var l = localStorage.getItem("gembridge-lang") || "zh";
    if (l === "en") document.documentElement.lang = "en";
  } catch (e) {}
})();
</script>
<title>GemBridge Local Console</title>
<style>
  :root {
    color-scheme: light dark;
    --rail-bg: #f3f3f4;
    --canvas-bg: #fafafa;
    --card-bg: #ffffff;
    --subtle-bg: #f4f4f5;
    --hover-bg: #ebebee;
    --active-nav-bg: rgba(9, 9, 11, 0.07);
    --border: rgba(9, 9, 11, 0.09);
    --border-strong: rgba(9, 9, 11, 0.17);
    --text: #09090b;
    --text-2: #3f3f46;
    --muted: #71717a;
    --accent: #18181b;
    --accent-hover: #27272a;
    --accent-soft: #f4f4f5;
    --accent-border: rgba(9, 9, 11, 0.24);
    --accent-fg: #fafafa;
    --focus: #2563eb;
    --ok-dot: #16a34a;
    --ok-text: #15803d;
    --ok-bg: #f0fdf4;
    --ok-border: #bbf7d0;
    --warn-text: #a16207;
    --warn-bg: #fefce8;
    --warn-border: #fde68a;
    --danger-text: #be123c;
    --danger-bg: #fff1f2;
    --danger-border: #fecdd3;
    --info-text: #1d4ed8;
    --info-bg: #eff6ff;
    --info-border: #bfdbfe;
    --code-bg: #f4f4f5;
    --code-text: #18181b;
    --switch-off: #d4d4d8;
    --switch-thumb: #ffffff;
    --switch-thumb-on: #ffffff;
    --shadow-xs: 0 1px 2px rgba(9, 9, 11, 0.04);
    --shadow-md: 0 16px 40px rgba(9, 9, 11, 0.14);
    --inset-hi: none;
    --font-sans: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei UI", "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    --font-mono: "Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --radius-sm: 5px;
    --radius-md: 6px;
    --radius-lg: 8px;
    --rail-w: 224px;
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
  }
  :root:has(> head > meta[name="color-scheme"][content="light"]) { color-scheme: light; }
  :root:has(> head > meta[name="color-scheme"][content="dark"]) { color-scheme: dark; }

  /* Warm Paper ("sage" key preserved for localStorage compatibility) */
  :root[data-theme="sage"] {
    --rail-bg: #eae6dd;
    --canvas-bg: #f5f2ea;
    --card-bg: #fcfbf7;
    --subtle-bg: #efece3;
    --hover-bg: #e5e1d6;
    --active-nav-bg: rgba(28, 25, 23, 0.075);
    --border: rgba(28, 25, 23, 0.10);
    --border-strong: rgba(28, 25, 23, 0.19);
    --text: #1c1917;
    --text-2: #44403c;
    --muted: #78716c;
    --accent: #1c1917;
    --accent-hover: #292524;
    --accent-soft: #efece3;
    --accent-border: rgba(28, 25, 23, 0.26);
    --accent-fg: #fafaf9;
    --code-bg: #efece3;
    --code-text: #1c1917;
    --switch-off: #cdc6b8;
    --switch-thumb: #fcfbf7;
    --switch-thumb-on: #fcfbf7;
  }

  /* Obsidian Graphite Dark */
  :root[data-theme="dark"] {
    --rail-bg: #0c0d0f;
    --canvas-bg: #111215;
    --card-bg: #17191e;
    --subtle-bg: #13151a;
    --hover-bg: #1f2229;
    --active-nav-bg: rgba(255, 255, 255, 0.085);
    --border: rgba(255, 255, 255, 0.085);
    --border-strong: rgba(255, 255, 255, 0.16);
    --text: #f4f4f5;
    --text-2: #a1a1aa;
    --muted: #71717a;
    --accent: #f4f4f5;
    --accent-hover: #ffffff;
    --accent-soft: rgba(255, 255, 255, 0.06);
    --accent-border: rgba(255, 255, 255, 0.24);
    --accent-fg: #09090b;
    --focus: #60a5fa;
    --ok-dot: #22c55e;
    --ok-text: #4ade80;
    --ok-bg: rgba(34, 197, 94, 0.10);
    --ok-border: rgba(74, 222, 128, 0.26);
    --warn-text: #fbbf24;
    --warn-bg: rgba(245, 158, 11, 0.11);
    --warn-border: rgba(251, 191, 36, 0.28);
    --danger-text: #fb7185;
    --danger-bg: rgba(244, 63, 94, 0.12);
    --danger-border: rgba(251, 113, 133, 0.30);
    --info-text: #60a5fa;
    --info-bg: rgba(59, 130, 246, 0.12);
    --info-border: rgba(96, 165, 250, 0.28);
    --code-bg: #0d0f13;
    --code-text: #d4d4d8;
    --switch-off: #2e323c;
    --switch-thumb: #e4e4e7;
    --switch-thumb-on: #09090b;
    --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.35);
    --shadow-md: 0 18px 44px rgba(0, 0, 0, 0.62);
    --inset-hi: inset 0 1px 0 rgba(255, 255, 255, 0.035);
  }

  @media (forced-colors: active) {
    :root {
      --rail-bg: Canvas;
      --canvas-bg: Canvas;
      --card-bg: Canvas;
      --subtle-bg: Canvas;
      --hover-bg: Canvas;
      --active-nav-bg: Highlight;
      --border: CanvasText;
      --border-strong: CanvasText;
      --text: CanvasText;
      --text-2: CanvasText;
      --muted: GrayText;
      --accent: Highlight;
      --accent-fg: HighlightText;
      --focus: Highlight;
    }
    .nav-btn[aria-current="page"], .mode-card[aria-checked="true"], .switch[aria-checked="true"] {
      forced-color-adjust: auto;
      outline: 2px solid Highlight;
    }
  }

  *, *::before, *::after { box-sizing: border-box; }
  html { font-size: 14px; }
  body {
    margin: 0;
    background: var(--canvas-bg);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 0.928rem;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }
  .sr-only {
    position: absolute;
    width: 1px; height: 1px;
    padding: 0; margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  .mono {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }

  /* App Shell */
  .shell {
    display: grid;
    grid-template-columns: var(--rail-w) minmax(0, 1fr);
    min-height: 100vh;
    min-height: 100dvh;
  }

  /* Left Sidebar */
  .rail {
    position: sticky;
    top: 0;
    height: 100vh;
    height: 100dvh;
    background: var(--rail-bg);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding: 14px 10px 12px;
    gap: 12px;
    overflow-y: auto;
    user-select: none;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 4px 6px 10px;
    border-bottom: 1px solid var(--border);
  }
  .brand-mark {
    width: 24px;
    height: 24px;
    border-radius: 6px;
    background: var(--accent);
    color: var(--accent-fg);
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .brand-meta {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .brand-head-line {
    display: flex;
    align-items: baseline;
    gap: 6px;
    min-width: 0;
  }
  .brand-name {
    font-size: 0.94rem;
    font-weight: 650;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.2;
    white-space: nowrap;
  }
  .brand-ver {
    font-size: 0.72rem;
    font-weight: 500;
    color: var(--muted);
    font-family: var(--font-mono);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .brand-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 0.74rem;
    color: var(--muted);
    font-family: var(--font-mono);
  }

  .nav-list {
    display: flex;
    flex-direction: column;
    gap: 2px;
    flex: 1;
  }
  .nav-btn {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 9px;
    border: none;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-2);
    font-family: inherit;
    font-size: 0.9rem;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: background-color 130ms var(--ease), color 130ms var(--ease);
  }
  .nav-btn svg {
    width: 15px;
    height: 15px;
    flex-shrink: 0;
    opacity: 0.65;
    transition: opacity 130ms var(--ease);
  }
  .nav-btn:hover {
    background: var(--hover-bg);
    color: var(--text);
  }
  .nav-btn[aria-current="page"] {
    background: var(--active-nav-bg);
    color: var(--text);
    font-weight: 600;
  }
  .nav-btn[aria-current="page"] svg { opacity: 0.95; }
  .nav-label { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .nav-badge {
    font-size: 0.74rem;
    font-weight: 500;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    color: var(--muted);
    padding: 0 3px;
  }
  .nav-badge.warn {
    padding: 0 5px;
    border-radius: 4px;
    background: var(--danger-bg);
    color: var(--danger-text);
    font-weight: 600;
  }

  .rail-foot {
    border-top: 1px solid var(--border);
    padding-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .rail-controls {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }
  .rail-controls .seg button {
    padding: 3px 5px;
    font-size: 0.74rem;
  }
  .seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--subtle-bg);
    border: 1px solid var(--border);
    gap: 1px;
  }
  .seg.full { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; flex: 1; }
  .seg button {
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    padding: 3px 7px;
    border-radius: 4px;
    font-family: inherit;
    font-size: 0.76rem;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 120ms var(--ease), color 120ms var(--ease);
  }
  .seg button:hover { color: var(--text); }
  .seg button[aria-pressed="true"] {
    background: var(--card-bg);
    color: var(--text);
    border-color: var(--border);
    box-shadow: var(--shadow-xs);
    font-weight: 600;
  }
  .rail-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 0.72rem;
    color: var(--muted);
    padding: 0 3px;
  }

  /* Main Canvas */
  .canvas {
    background: var(--canvas-bg);
    min-width: 0;
    overflow-x: hidden;
  }
  .canvas-inner {
    max-width: 900px;
    margin: 0 auto;
    padding: 24px 32px 52px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  .view-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  .view-title {
    margin: 0;
    font-size: 1.24rem;
    font-weight: 650;
    letter-spacing: -0.025em;
    color: var(--text);
    line-height: 1.25;
  }
  .view-sub {
    margin: 3px 0 0;
    font-size: 0.84rem;
    color: var(--muted);
  }
  .view-actions {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .view-section[hidden] { display: none !important; }
  .stack { display: flex; flex-direction: column; gap: 18px; }

  /* Section Headings & Flat Hairline Panels */
  .sec-group {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sec-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 0 2px;
  }
  .sec-title {
    margin: 0;
    font-size: 0.86rem;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text);
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .sec-sub {
    margin: 0;
    font-size: 0.8rem;
    color: var(--muted);
  }

  .panel, .card {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--inset-hi), var(--shadow-xs);
    min-width: 0;
  }
  .card {
    padding: 16px 18px;
  }
  .panel {
    overflow: hidden;
  }
  .panel-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px 16px;
    padding: 13px 16px;
  }
  .panel-row + .panel-row {
    border-top: 1px solid var(--border);
  }
  .row-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }
  .row-title {
    margin: 0;
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--text);
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .row-desc {
    margin: 0;
    font-size: 0.81rem;
    color: var(--muted);
    line-height: 1.45;
  }
  .row-ctrl {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .card-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .card-title {
    margin: 0;
    font-size: 0.93rem;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .card-desc {
    margin: 2px 0 0;
    font-size: 0.81rem;
    color: var(--muted);
  }

  /* Status Dots & Restrained Micro-Tags */
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--ok-dot);
    flex-shrink: 0;
    display: inline-block;
  }
  .dot.paused, .dot.danger { background: var(--danger-text); }
  .dot.ro, .dot.warn { background: var(--warn-text); }
  .dot.idle { background: var(--muted); opacity: 0.55; }
  .dot.info { background: var(--info-text); }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 0.76rem;
    font-weight: 500;
    padding: 2px 7px;
    border-radius: 4px;
    border: 1px solid var(--border);
    background: var(--subtle-bg);
    color: var(--text-2);
    white-space: nowrap;
  }
  .pill.ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok-text); }
  .pill.warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn-text); }
  .pill.danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); }
  .pill.info { background: var(--info-bg); border-color: var(--info-border); color: var(--info-text); }
  .pill.accent { background: var(--subtle-bg); border-color: var(--border-strong); color: var(--text); font-weight: 600; }

  .meta-tag {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.76rem;
    color: var(--muted);
    white-space: nowrap;
  }
  .meta-tag.err { color: var(--danger-text); font-weight: 500; }
  .meta-tag.ok { color: var(--ok-text); }

  /* Buttons: Tactile Monochrome Hierarchy */
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    border: 1px solid var(--border-strong);
    background: var(--card-bg);
    color: var(--text);
    padding: 6px 11px;
    border-radius: var(--radius-sm);
    font-family: inherit;
    font-size: 0.84rem;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    box-shadow: var(--shadow-xs);
    transition: background-color 120ms var(--ease), border-color 120ms var(--ease), color 120ms var(--ease), transform 90ms var(--ease);
  }
  .btn svg { width: 14px; height: 14px; flex-shrink: 0; }
  .btn:hover:not(:disabled) {
    background: var(--hover-bg);
    border-color: var(--border-strong);
  }
  .btn:active:not(:disabled) { transform: translateY(1px); }
  .btn:disabled { opacity: 0.42; cursor: not-allowed; }
  .btn-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
    font-weight: 600;
  }
  .btn-primary:hover:not(:disabled) {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--accent-fg);
  }
  .btn-danger {
    background: var(--card-bg);
    border-color: var(--danger-border);
    color: var(--danger-text);
  }
  .btn-danger:hover:not(:disabled) {
    background: var(--danger-bg);
    border-color: var(--danger-text);
  }
  .btn-ghost {
    border-color: transparent;
    background: transparent;
    color: var(--muted);
    box-shadow: none;
  }
  .btn-ghost:hover:not(:disabled) {
    background: var(--hover-bg);
    border-color: transparent;
    color: var(--text);
  }
  .btn-sm { padding: 4px 9px; font-size: 0.8rem; }
  .btn-xs { padding: 3px 7px; font-size: 0.76rem; }

  :focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  /* Compact Native Switch */
  .switch {
    position: relative;
    width: 36px;
    height: 20px;
    border-radius: 999px;
    border: none;
    background: var(--switch-off);
    padding: 0;
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 140ms var(--ease);
  }
  .switch::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--switch-thumb);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.24);
    transition: transform 140ms var(--ease), background-color 140ms var(--ease);
  }
  .switch[aria-checked="true"] { background: var(--accent); }
  .switch[aria-checked="true"]::after {
    transform: translateX(16px);
    background: var(--switch-thumb-on);
  }
  .switch.danger-sw[aria-checked="true"] { background: var(--danger-text); }
  .switch.danger-sw[aria-checked="true"]::after { background: #ffffff; }
  .switch:disabled { opacity: 0.4; cursor: not-allowed; }
  .switch.sm { width: 32px; height: 18px; }
  .switch.sm::after { width: 14px; height: 14px; }
  .switch.sm[aria-checked="true"]::after { transform: translateX(14px); }

  /* Overview Connection Panel */
  .hero.is-paused { border-color: var(--danger-border); }
  .hero-status-row {
    background: transparent;
  }
  .hero.is-paused .hero-status-row {
    background: var(--danger-bg);
  }
  .hero-state-inline {
    display: flex;
    align-items: center;
    gap: 9px;
    flex-wrap: wrap;
    min-width: 0;
  }
  .hero-heading {
    margin: 0;
    font-size: 0.96rem;
    font-weight: 600;
    letter-spacing: -0.015em;
    color: var(--text);
  }
  .pause-box {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }
  .pause-box-text {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 1px;
  }
  .pause-box-title { font-size: 0.83rem; font-weight: 500; color: var(--text-2); }
  .pause-box-sub { font-size: 0.74rem; color: var(--muted); }
  .pause-box.active .pause-box-title { color: var(--danger-text); font-weight: 600; }

  .endpoint-row {
    background: var(--subtle-bg);
  }
  .endpoint-k {
    font-family: var(--font-mono);
    font-size: 0.73rem;
    font-weight: 600;
    color: var(--muted);
    padding: 2px 6px;
    border: 1px solid var(--border);
    border-radius: 4px;
    background: var(--card-bg);
    flex-shrink: 0;
  }
  .endpoint-url {
    flex: 1;
    min-width: 180px;
    font-family: var(--font-mono);
    font-size: 0.86rem;
    font-weight: 500;
    color: var(--text);
    word-break: break-all;
  }
  .endpoint-btns { display: flex; flex-wrap: wrap; gap: 6px; }

  /* Collapsible Guide */
  .guide-row { padding: 10px 16px; }
  details.guide { width: 100%; }
  details.guide summary {
    cursor: pointer;
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--muted);
    list-style: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: color 120ms var(--ease);
  }
  details.guide summary:hover { color: var(--text); }
  details.guide summary::-webkit-details-marker { display: none; }
  details.guide summary::before {
    content: "▸";
    display: inline-block;
    transition: transform 130ms var(--ease);
    font-size: 0.78rem;
  }
  details.guide[open] summary::before { transform: rotate(90deg); }
  .guide-steps {
    margin: 9px 0 2px;
    padding: 0 0 0 18px;
    color: var(--text-2);
    font-size: 0.82rem;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .connect-box {
    margin-top: 10px;
    border-top: 1px solid var(--border);
    padding-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .connect-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .connect-pre {
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--code-bg);
    color: var(--code-text);
    font-family: var(--font-mono);
    font-size: 0.76rem;
    line-height: 1.5;
    overflow-x: auto;
    white-space: pre;
    user-select: text;
  }
  .job-log-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-bottom: 10px;
  }
  .job-log-cmd {
    font-family: var(--font-mono);
    font-size: 0.78rem;
    color: var(--text-2);
    background: var(--subtle-bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 7px 10px;
    margin-bottom: 10px;
    word-break: break-all;
  }

  /* 3-Column Hairline-Joined Permission Selector */
  .mode-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    background: var(--card-bg);
    overflow: hidden;
    box-shadow: var(--inset-hi), var(--shadow-xs);
  }
  .mode-card {
    position: relative;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
    padding: 14px 16px;
    border: none;
    border-right: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    text-align: left;
    font-family: inherit;
    cursor: pointer;
    transition: background-color 130ms var(--ease);
  }
  .mode-card:last-child { border-right: none; }
  .mode-card:hover:not(:disabled) { background: var(--subtle-bg); }
  .mode-card[aria-checked="true"] {
    background: var(--subtle-bg);
    box-shadow: inset 0 2px 0 var(--accent);
  }
  .mode-card-top {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .mode-name { font-size: 0.92rem; font-weight: 600; color: var(--text); }
  .mode-tag {
    font-size: 0.74rem;
    color: var(--muted);
    font-weight: 500;
  }
  .mode-card[aria-checked="true"] .mode-tag { color: var(--text-2); }
  .mode-desc { font-size: 0.8rem; color: var(--muted); line-height: 1.48; }
  .mode-check {
    font-size: 0.82rem;
    font-weight: 700;
    color: var(--accent);
    min-width: 14px;
    text-align: right;
  }

  /* Unified 3-Metric Strip */
  .glance-row {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    background: var(--card-bg);
    overflow: hidden;
    box-shadow: var(--inset-hi), var(--shadow-xs);
  }
  .glance-tile {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 15px;
    border: none;
    border-right: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    font-family: inherit;
    text-align: left;
    cursor: pointer;
    transition: background-color 120ms var(--ease);
  }
  .glance-tile:last-child { border-right: none; }
  .glance-tile:hover { background: var(--subtle-bg); }
  .glance-k { font-size: 0.76rem; color: var(--muted); }
  .glance-v {
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--text);
    margin-top: 2px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 210px;
    font-variant-numeric: tabular-nums;
  }

  /* Workspace & Broad-Root Setting Rows */
  .path-inline {
    font-family: var(--font-mono);
    font-size: 0.85rem;
    font-weight: 500;
    color: var(--text);
    padding: 4px 9px;
    border-radius: var(--radius-sm);
    background: var(--subtle-bg);
    border: 1px solid var(--border);
    max-width: 400px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .path-box {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .broad-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 16px;
    border-top: 1px solid var(--border);
    border-left: 2px solid var(--warn-text);
    background: var(--warn-bg);
    color: var(--warn-text);
    font-size: 0.81rem;
    line-height: 1.45;
  }
  .broad-bar[hidden] { display: none; }
  .broad-bar span { flex: 1; min-width: 220px; }

  .mount-list { display: flex; flex-direction: column; }
  .mount-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 16px;
    transition: background-color 110ms var(--ease);
  }
  .mount-row + .mount-row { border-top: 1px solid var(--border); }
  .mount-row:hover { background: var(--subtle-bg); }
  .mount-info { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-width: 0; flex: 1; }
  .mount-alias {
    font-family: var(--font-mono);
    font-size: 0.82rem;
    font-weight: 600;
    color: var(--text);
  }
  .mount-path { font-family: var(--font-mono); font-size: 0.82rem; color: var(--muted); word-break: break-all; }
  .mount-acts { display: flex; align-items: center; gap: 6px; }

  .quiet-note {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 2px 2px 0;
    color: var(--muted);
    font-size: 0.8rem;
    line-height: 1.45;
  }
  .quiet-note svg { width: 14px; height: 14px; flex-shrink: 0; opacity: 0.72; }

  /* Local MCP Hub: Precision Hairline List */
  .hub-toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
  }
  .hub-stats {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    font-size: 0.82rem;
    color: var(--text-2);
    font-variant-numeric: tabular-nums;
  }
  .hub-batch-acts {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .hub-list {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--inset-hi), var(--shadow-xs);
  }
  .hub-row {
    padding: 11px 16px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    transition: background-color 110ms var(--ease);
  }
  .hub-row + .hub-row { border-top: 1px solid var(--border); }
  .hub-row:hover { background: var(--subtle-bg); }
  .hub-row.is-disabled { opacity: 0.62; }
  .hub-row-main {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
  }
  .hub-row-id {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }
  .hub-srv-name {
    font-size: 0.93rem;
    font-weight: 600;
    color: var(--text);
    letter-spacing: -0.01em;
  }
  .hub-row-acts {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .hub-row-sub {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 12px;
    padding-left: 15px;
    min-width: 0;
  }
  .hub-cmd {
    font-family: var(--font-mono);
    font-size: 0.76rem;
    color: var(--muted);
    max-width: min(560px, 100%);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hub-env-inline {
    font-family: var(--font-mono);
    font-size: 0.72rem;
    color: var(--muted);
    opacity: 0.85;
  }
  .hub-err-line {
    margin-left: 15px;
    padding: 5px 9px;
    border-left: 2px solid var(--danger-text);
    background: var(--danger-bg);
    border-radius: 0 4px 4px 0;
    font-family: var(--font-mono);
    font-size: 0.76rem;
    color: var(--danger-text);
    word-break: break-word;
  }
  .ro-btn {
    border: 1px solid var(--border);
    background: transparent;
    color: var(--muted);
    padding: 3px 7px;
    border-radius: 4px;
    font-family: inherit;
    font-size: 0.75rem;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 110ms var(--ease), color 110ms var(--ease), border-color 110ms var(--ease);
  }
  .ro-btn:hover { color: var(--text); border-color: var(--border-strong); }
  .ro-btn[aria-pressed="true"] {
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-text);
    font-weight: 600;
  }
  .chip-row { display: flex; flex-wrap: wrap; gap: 5px; }
  .chip {
    font-size: 0.73rem;
    font-family: var(--font-mono);
    padding: 1px 6px;
    border-radius: 4px;
    background: var(--subtle-bg);
    border: 1px solid var(--border);
    color: var(--text-2);
  }

  /* Processes & Jobs */
  .proc-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .proc-card + .proc-card { border-top: 1px solid var(--border); }
  .proc-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .proc-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
  .proc-cmd { font-family: var(--font-mono); font-size: 0.84rem; font-weight: 600; color: var(--text); word-break: break-all; }
  .terminal-pre {
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--code-bg);
    border: 1px solid var(--border);
    color: var(--code-text);
    font-family: var(--font-mono);
    font-size: 0.78rem;
    line-height: 1.5;
    max-height: 210px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .stdin-form {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .input, .textarea, .select {
    border: 1px solid var(--border-strong);
    background: var(--card-bg);
    color: var(--text);
    border-radius: var(--radius-sm);
    padding: 6px 10px;
    font-family: inherit;
    font-size: 0.85rem;
    transition: border-color 120ms var(--ease);
  }
  .input:focus, .textarea:focus, .select:focus { border-color: var(--focus); outline: none; }
  .input.full, .textarea.full { width: 100%; }
  .textarea { font-family: var(--font-mono); font-size: 0.8rem; min-height: 112px; resize: vertical; }

  details.job-item {
    background: var(--card-bg);
    overflow: hidden;
  }
  details.job-item + details.job-item { border-top: 1px solid var(--border); }
  details.job-item summary {
    padding: 10px 16px;
    cursor: pointer;
    list-style: none;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    transition: background-color 110ms var(--ease);
  }
  details.job-item summary:hover { background: var(--subtle-bg); }
  details.job-item summary::-webkit-details-marker { display: none; }
  details.job-item[open] summary { background: var(--subtle-bg); border-bottom: 1px solid var(--border); }
  .job-sum-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
  .job-sum-right { display: flex; align-items: center; gap: 8px; }
  .job-body { padding: 12px 16px; display: flex; flex-direction: column; gap: 8px; }

  /* Checkpoints & Activity */
  .cp-item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 16px;
    transition: background-color 110ms var(--ease);
  }
  .cp-item + .cp-item { border-top: 1px solid var(--border); }
  .cp-item:hover { background: var(--subtle-bg); }
  .cp-main { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
  .cp-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .cp-title { font-size: 0.88rem; font-weight: 600; color: var(--text); }
  .cp-acts { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--subtle-bg);
  }
  .search-input { min-width: 200px; max-width: 280px; width: 100%; }

  /* Responsive Container Tables */
  .table-wrapper {
    overflow: auto;
    max-inline-size: 100%;
    max-block-size: min(460px, 64vh);
    container-type: inline-size;
    background: var(--card-bg);
  }
  table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    font-size: 0.84rem;
  }
  thead { position: sticky; inset-block-start: 0; z-index: 2; }
  th {
    text-align: left;
    padding: 8px 14px;
    background: var(--subtle-bg);
    color: var(--muted);
    font-weight: 600;
    font-size: 0.77rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  td, tbody th {
    text-align: left;
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    color: var(--text);
    font-weight: 400;
    background: var(--card-bg);
  }
  tbody tr:last-child td, tbody tr:last-child th { border-bottom: none; }
  tbody tr:hover td, tbody tr:hover th { background: var(--subtle-bg); }
  .client-sub { display: block; font-family: var(--font-mono); font-size: 0.73rem; color: var(--muted); margin-top: 1px; }

  details.raw-details { margin-top: 2px; }
  details.raw-details summary {
    cursor: pointer;
    font-size: 0.75rem;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    list-style: none;
    user-select: none;
  }
  details.raw-details summary::-webkit-details-marker { display: none; }
  details.raw-details summary::before {
    content: "▸";
    display: inline-block;
    font-size: 0.72rem;
    transition: transform 120ms var(--ease);
  }
  details.raw-details[open] summary::before { transform: rotate(90deg); }
  details.raw-details summary:hover { color: var(--text); }
  details.raw-details pre {
    margin: 6px 0 0;
    padding: 8px 10px;
    border-radius: 5px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    font-family: var(--font-mono);
    font-size: 0.74rem;
    color: var(--code-text);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 150px;
    overflow: auto;
  }

  @container (width < 560px) {
    .resp-table, .resp-table thead, .resp-table tbody, .resp-table tr, .resp-table th, .resp-table td { display: block; }
    .resp-table thead { display: none; }
    .resp-table tr {
      border-bottom: 1px solid var(--border);
      padding: 6px 0;
    }
    .resp-table tbody th { background: transparent; font-weight: 600; border-bottom: none; padding-bottom: 2px; }
    .resp-table td { display: flex; justify-content: space-between; gap: 10px; padding: 4px 14px; border-bottom: none; }
    .resp-table td::before {
      content: attr(data-label);
      color: var(--muted);
      font-family: var(--font-sans);
      font-weight: 500;
      font-size: 0.76rem;
      flex-shrink: 0;
    }
    .resp-table td.stack-val { flex-direction: column; }
  }

  .empty {
    padding: 18px 16px;
    color: var(--muted);
    font-size: 0.84rem;
    text-align: left;
  }

  /* Onboarding View */
  .onboard-wrap {
    max-width: 680px;
    margin: 12px auto 0;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .step-num {
    display: inline-grid;
    place-items: center;
    width: 20px;
    height: 20px;
    border-radius: 4px;
    background: var(--accent);
    color: var(--accent-fg);
    font-family: var(--font-mono);
    font-size: 0.75rem;
    font-weight: 600;
    flex-shrink: 0;
  }

  /* Native Dialogs */
  dialog {
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    background: var(--card-bg);
    color: var(--text);
    box-shadow: var(--shadow-md);
    padding: 18px 20px;
    max-width: min(500px, calc(100vw - 28px));
    width: 100%;
  }
  dialog.dlg-wide { max-width: min(660px, calc(100vw - 28px)); }
  dialog:modal { overscroll-behavior: contain; }
  dialog::backdrop {
    background: rgba(9, 9, 11, 0.38);
    backdrop-filter: blur(2px);
    overflow: hidden;
    overscroll-behavior: contain;
  }
  dialog h2 {
    margin: 0 0 4px;
    font-size: 1rem;
    font-weight: 650;
    letter-spacing: -0.015em;
    color: var(--text);
  }
  .dlg-sub { margin: 0 0 14px; font-size: 0.83rem; color: var(--muted); }
  .dlg-err {
    display: none;
    margin-bottom: 12px;
    padding: 8px 11px;
    border-radius: var(--radius-sm);
    background: var(--danger-bg);
    border-left: 2px solid var(--danger-text);
    color: var(--danger-text);
    font-size: 0.82rem;
    font-weight: 500;
  }
  .dlg-err.show { display: block; }
  .dlg-actions {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 8px;
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    flex-wrap: wrap;
  }

  /* Folder Picker inside Dialog */
  .fp-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 8px;
    flex-wrap: wrap;
  }
  .fp-path {
    flex: 1;
    min-width: 180px;
    font-family: var(--font-mono);
    font-size: 0.82rem;
  }
  .fp-list {
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--subtle-bg);
    max-height: 290px;
    min-height: 180px;
    overflow-y: auto;
    padding: 4px;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .fp-item {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 9px;
    border: none;
    border-radius: 5px;
    background: transparent;
    color: var(--text);
    font-family: inherit;
    font-size: 0.85rem;
    text-align: left;
    cursor: pointer;
    transition: background-color 100ms var(--ease);
  }
  .fp-item:hover { background: var(--card-bg); }
  .fp-item svg { width: 15px; height: 15px; color: var(--muted); flex-shrink: 0; }
  .fp-item:hover svg { color: var(--text); }
  .fp-item-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .fp-chev { color: var(--muted); font-size: 0.85rem; }

  /* Form Fields */
  .field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }
  .field label { font-size: 0.81rem; font-weight: 500; color: var(--text-2); }
  .field-hint { font-size: 0.75rem; color: var(--muted); }
  .field-row { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .check-line { display: inline-flex; align-items: center; gap: 7px; font-size: 0.83rem; color: var(--text-2); cursor: pointer; }

  /* Discover List */
  .disc-list { max-height: 320px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; }
  .disc-group { border: 1px solid var(--border); border-radius: var(--radius-md); overflow: hidden; background: var(--card-bg); }
  .disc-source {
    font-size: 0.8rem;
    font-weight: 600;
    color: var(--text);
    padding: 7px 10px;
    background: var(--subtle-bg);
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .disc-row {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 8px 10px;
    cursor: pointer;
  }
  .disc-row + .disc-row { border-top: 1px solid var(--border); }
  .disc-row:hover { background: var(--subtle-bg); }
  .disc-info { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }

  /* Diff Viewer */
  .diff-box {
    max-height: 420px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--code-bg);
    padding: 10px 12px;
    font-family: var(--font-mono);
    font-size: 0.77rem;
    line-height: 1.5;
  }
  .diff-file-hdr { font-weight: 600; color: var(--text); margin: 8px 0 4px; padding-bottom: 3px; border-bottom: 1px solid var(--border); }
  .diff-file-hdr:first-child { margin-top: 0; }
  .diff-line { white-space: pre-wrap; word-break: break-word; padding: 0 4px; border-radius: 2px; }
  .diff-add { background: var(--ok-bg); color: var(--ok-text); }
  .diff-del { background: var(--danger-bg); color: var(--danger-text); }
  .diff-hunk { color: var(--info-text); font-weight: 600; }

  /* Popover Manual Toast */
  .toast-region {
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 60;
    pointer-events: none;
  }
  .toast-item[popover] {
    position: fixed;
    inset: auto 18px 18px auto;
    margin: 0;
    border: 1px solid var(--border-strong);
    background: var(--card-bg);
    color: var(--text);
    box-shadow: var(--shadow-md);
    border-radius: var(--radius-md);
    padding: 9px 11px 9px 13px;
    font-size: 0.84rem;
    font-weight: 500;
    max-width: min(380px, calc(100vw - 32px));
    opacity: 0;
    transform: translateY(6px);
    transition: opacity 160ms var(--ease), transform 160ms var(--ease), display 160ms, overlay 160ms;
    transition-behavior: allow-discrete;
    pointer-events: auto;
  }
  .toast-item[popover]:is(:popover-open, .\:popover-open) {
    display: flex;
    align-items: center;
    gap: 10px;
    opacity: 1;
    transform: translateY(0);
  }
  @supports not selector(:popover-open) {
    .toast-item[popover]:not(.\:popover-open) { display: none; }
  }
  .toast-close {
    border: none;
    background: transparent;
    color: var(--muted);
    font-size: 1rem;
    line-height: 1;
    padding: 2px 5px;
    border-radius: 4px;
    cursor: pointer;
  }
  .toast-close:hover { background: var(--hover-bg); color: var(--text); }

  /* Responsive Collapse */
  @media (max-width: 820px) {
    .shell { grid-template-columns: 1fr; }
    .rail {
      position: sticky;
      top: 0;
      z-index: 20;
      height: auto;
      border-right: none;
      border-bottom: 1px solid var(--border);
      padding: 10px 14px;
      gap: 8px;
    }
    .brand { border-bottom: none; padding: 0 2px; }
    .nav-list {
      flex-direction: row;
      overflow-x: auto;
      gap: 4px;
      padding-bottom: 2px;
    }
    .nav-btn { width: auto; flex-shrink: 0; padding: 6px 10px; }
    .rail-foot {
      flex-direction: row;
      align-items: center;
      flex-wrap: wrap;
      padding-top: 8px;
    }
    .canvas-inner { padding: 18px 16px 40px; }
    .mode-grid, .glance-row, .field-row { grid-template-columns: 1fr; }
    .mode-card, .glance-tile { border-right: none; border-bottom: 1px solid var(--border); }
    .mode-card:last-child, .glance-tile:last-child { border-bottom: none; }
    .pause-box-text { align-items: flex-start; }
    .path-inline { max-width: 100%; }
  }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      transition-duration: 0.01ms !important;
      animation-duration: 0.01ms !important;
    }
  }
</style>
</head>
<body>
<div class="shell">
  <aside class="rail" aria-label="主导航">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 17V9a8 8 0 0 1 16 0v8"/>
          <path d="M2 17h20"/>
          <path d="M9 17v-4.5a3 3 0 0 1 6 0V17"/>
        </svg>
      </div>
      <div class="brand-meta">
        <div class="brand-head-line">
          <span class="brand-name">GemBridge</span>
          <span class="brand-ver" id="rail-ver">v0.6</span>
        </div>
        <div class="brand-status"><span class="dot" id="rail-dot" aria-hidden="true"></span><span id="rail-port">127.0.0.1</span></div>
      </div>
    </div>

    <nav class="nav-list" id="nav-list" aria-label="控制中心视图">
      <button type="button" class="nav-btn" data-view="overview" aria-current="page">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        <span class="nav-label" id="nav-lbl-overview">总览</span>
        <span class="nav-badge warn" id="nav-badge-overview" hidden>!</span>
      </button>
      <button type="button" class="nav-btn" data-view="workspace">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>
        <span class="nav-label" id="nav-lbl-workspace">工作区</span>
        <span class="nav-badge" id="nav-badge-workspace" hidden>0</span>
      </button>
      <button type="button" class="nav-btn" data-view="hub">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M12 7.5V12m0 0-5 4.2M12 12l5 4.2"/></svg>
        <span class="nav-label" id="nav-lbl-hub">MCP 聚合</span>
        <span class="nav-badge" id="nav-badge-hub" hidden>0</span>
      </button>
      <button type="button" class="nav-btn" data-view="runtime">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 10 3 2-3 2"/><path d="M13 14h4"/></svg>
        <span class="nav-label" id="nav-lbl-runtime">进程与任务</span>
        <span class="nav-badge" id="nav-badge-runtime" hidden>0</span>
      </button>
      <button type="button" class="nav-btn" data-view="activity">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></svg>
        <span class="nav-label" id="nav-lbl-activity">快照与记录</span>
        <span class="nav-badge" id="nav-badge-activity" hidden>0</span>
      </button>
    </nav>

    <div class="rail-foot">
      <div class="rail-controls">
        <div class="seg full" role="group" id="theme-group" aria-label="外观">
          <button type="button" data-theme-btn="light" aria-pressed="true">浅色</button>
          <button type="button" data-theme-btn="sage" aria-pressed="false">暖纸</button>
          <button type="button" data-theme-btn="dark" aria-pressed="false">深色</button>
        </div>
        <div class="seg" role="group" id="lang-group" aria-label="语言">
          <button type="button" data-lang-btn="zh" aria-pressed="true">中</button>
          <button type="button" data-lang-btn="en" aria-pressed="false">EN</button>
        </div>
      </div>
      <div class="rail-meta">
        <span id="rail-lock-note">本机回环</span>
        <span class="mono" id="rail-sync">--:--:--</span>
      </div>
    </div>
  </aside>

  <main class="canvas">
    <div class="canvas-inner">

      <!-- First-Run Onboarding View -->
      <section class="view-section" id="view-onboarding" hidden aria-labelledby="ob-title">
        <div class="onboard-wrap">
          <div class="view-head">
            <div>
              <h1 class="view-title" id="ob-title">初始化 GemBridge</h1>
              <p class="view-sub" id="ob-sub">指定工作区与权限模式后启动网关。</p>
            </div>
          </div>

          <div class="card stack">
            <div class="card-head" style="margin-bottom:0">
              <h2 class="card-title"><span class="step-num">1</span><span id="ob-s1-title">主工作区目录</span></h2>
            </div>
            <p class="card-desc" id="ob-s1-desc">默认读写、搜索与 Git 操作均限定在该目录内。</p>
            <div class="path-box">
              <input type="text" class="input mono full" id="ob-ws-input" style="flex:1;min-width:220px" placeholder="选择或输入绝对路径...">
              <button type="button" class="btn" id="ob-browse-btn" data-action="open-folder" data-target="onboarding">浏览...</button>
            </div>
          </div>

          <div class="sec-group">
            <div class="sec-head">
              <h2 class="sec-title"><span class="step-num">2</span><span id="ob-s2-title">权限模式</span></h2>
              <span class="sec-sub" id="ob-s2-desc">之后可随时热切换。</span>
            </div>
            <div class="mode-grid" role="radiogroup" id="ob-mode-group" aria-label="选择默认权限模式"></div>
          </div>

          <div class="dlg-err" id="ob-err"></div>
          <div style="display:flex;justify-content:flex-end;gap:8px">
            <button type="button" class="btn btn-primary" id="ob-submit-btn" data-action="complete-onboarding">完成并启动</button>
          </div>
        </div>
      </section>

      <!-- View 1: Overview & Connection -->
      <section class="view-section stack" id="view-overview" aria-labelledby="ov-title">
        <div class="view-head">
          <div>
            <h1 class="view-title" id="ov-title">总览</h1>
          </div>
          <div class="view-actions">
            <button type="button" class="btn btn-sm" id="btn-refresh-ov" data-action="manual-refresh">刷新</button>
          </div>
        </div>

        <article class="panel hero" id="hero-card">
          <div class="panel-row hero-status-row">
            <div class="hero-state-inline">
              <span class="dot" id="hero-dot" aria-hidden="true"></span>
              <h2 class="hero-heading" id="hero-heading">运行中</h2>
              <span class="pill" id="hero-pill"><span id="hero-pill-text">正常运行</span></span>
              <span class="meta-tag" id="hero-tools-pill">20 工具</span>
            </div>

            <div class="pause-box" id="pause-box">
              <div class="pause-box-text">
                <span class="pause-box-title" id="pause-title">暂停写入</span>
                <span class="pause-box-sub" id="pause-sub">拦截远端修改</span>
              </div>
              <button type="button" class="switch danger-sw" role="switch" id="pause-switch" aria-checked="false" aria-labelledby="pause-title" data-action="toggle-pause"></button>
            </div>
          </div>

          <div class="panel-row endpoint-row">
            <span class="endpoint-k">MCP</span>
            <span class="endpoint-url" id="ov-mcp-url">http://127.0.0.1:8787/mcp</span>
            <div class="endpoint-btns">
              <button type="button" class="btn btn-primary btn-sm" id="btn-copy-url" data-action="copy-mcp">复制地址</button>
              <button type="button" class="btn btn-sm" id="btn-copy-tok-hero" data-action="copy-token">复制令牌</button>
            </div>
          </div>

          <div class="panel-row guide-row">
            <details class="guide" id="connect-guide">
              <summary id="guide-summary">连接方式</summary>
              <ol class="guide-steps" id="guide-steps"></ol>
              <div class="connect-box">
                <div class="connect-head">
                  <div class="seg" role="group" aria-label="Client snippet">
                    <button type="button" data-conn-tab="web" aria-pressed="true" id="conn-tab-web">Gemini / Claude Web</button>
                    <button type="button" data-conn-tab="ide" aria-pressed="false" id="conn-tab-ide">Cursor / VS Code</button>
                    <button type="button" data-conn-tab="cli" aria-pressed="false" id="conn-tab-cli">Claude Code CLI</button>
                  </div>
                  <button type="button" class="btn btn-xs" id="btn-copy-snippet" data-action="copy-snippet">复制配置</button>
                </div>
                <pre class="connect-pre" id="connect-snippet"></pre>
              </div>
            </details>
          </div>
        </article>

        <div class="sec-group">
          <div class="sec-head">
            <h2 class="sec-title" id="mode-heading">权限模式</h2>
            <span class="sec-sub" id="mode-sub">切换后无需重启</span>
          </div>
          <div class="mode-grid" role="radiogroup" id="ov-mode-group" aria-labelledby="mode-heading"></div>
        </div>

        <div class="glance-row" id="ov-glance"></div>

        <div class="sec-group">
          <div class="sec-head">
            <div style="display:flex;align-items:baseline;gap:8px;flex-wrap:wrap">
              <h2 class="sec-title" id="oauth-heading">已授权客户端</h2>
              <span class="meta-tag" id="oauth-count-pill">0 活跃令牌</span>
            </div>
            <div class="view-actions">
              <button type="button" class="btn btn-xs" id="btn-copy-tok-oauth" data-action="copy-token">复制令牌</button>
              <button type="button" class="btn btn-danger btn-xs" id="btn-revoke-all" data-action="open-revoke">吊销全部</button>
            </div>
          </div>
          <div class="panel" id="oauth-wrap"></div>
        </div>
      </section>

      <!-- View 2: Workspace & Scope -->
      <section class="view-section stack" id="view-workspace" hidden aria-labelledby="ws-title">
        <div class="view-head">
          <div>
            <h1 class="view-title" id="ws-title">工作区</h1>
          </div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <h2 class="sec-title" id="ws-primary-sec">根目录设置</h2>
          </div>
          <div class="panel">
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">
                  <span id="ws-primary-title">主工作区</span>
                  <span class="pill mono" id="ws-engine-pill">rg</span>
                </div>
                <p class="row-desc" id="ws-primary-desc">相对路径读写、代码检索与 Git 操作的默认根目录。</p>
              </div>
              <div class="row-ctrl">
                <span class="path-inline" id="ws-root-val">-</span>
                <button type="button" class="btn btn-primary btn-sm" id="ws-browse-btn" data-action="open-folder" data-target="workspace">更改目录...</button>
              </div>
            </div>

            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title" id="ws-broad-title">整盘与根目录权限</div>
                <p class="row-desc" id="ws-broad-desc">允许选择 D:\、C:\、/ 或用户主目录；控制面、密钥文件与系统目录仍受隔离。</p>
              </div>
              <div class="row-ctrl">
                <button type="button" class="switch" id="ws-broad-switch" role="switch" aria-checked="false" aria-labelledby="ws-broad-title" data-action="toggle-broad-roots"></button>
              </div>
            </div>

            <div id="ws-broad-bar" class="broad-bar" hidden>
              <span id="ws-broad-active-msg">建议保持主工作区指向项目目录，再挂载本机磁盘按 @drive_c / @drive_d 访问；也支持直接选盘符根。</span>
              <button type="button" class="btn btn-sm" id="ws-mount-all-btn" data-action="mount-all-drives">挂载全部磁盘</button>
            </div>
          </div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <div>
              <h2 class="sec-title" id="ws-mounts-title">扩展目录 (@mount)</h2>
            </div>
            <button type="button" class="btn btn-sm" id="ws-add-mount-btn" data-action="open-add-mount">+ 添加目录</button>
          </div>
          <div class="panel" id="mounts-wrap"></div>
        </div>

        <div class="quiet-note" role="note">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <span id="ws-shield-desc">网关默认隔离控制目录、.env、.ssh、私钥证书及系统核心目录，并对工具输出自动脱敏。</span>
        </div>
      </section>

      <!-- View 3: Local MCP Hub -->
      <section class="view-section stack" id="view-hub" hidden aria-labelledby="hub-title">
        <div class="view-head">
          <div>
            <h1 class="view-title" id="hub-title">MCP 聚合</h1>
          </div>
          <div class="view-actions">
            <button type="button" class="btn btn-sm" id="hub-add-btn" data-action="open-hub-add">+ 手动添加</button>
            <button type="button" class="btn btn-primary btn-sm" id="hub-discover-btn" data-action="open-hub-discover">扫描本机 MCP</button>
          </div>
        </div>

        <div id="hub-summary-bar" class="hub-toolbar"></div>
        <div id="hub-wrap"></div>
      </section>

      <!-- View 4: Processes & Jobs -->
      <section class="view-section stack" id="view-runtime" hidden aria-labelledby="rt-title">
        <div class="view-head">
          <div>
            <h1 class="view-title" id="rt-title">进程与任务</h1>
          </div>
          <div class="view-actions">
            <button type="button" class="btn btn-sm" id="btn-refresh-rt" data-action="manual-refresh">刷新</button>
          </div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <div style="display:flex;align-items:baseline;gap:8px;flex-wrap:wrap">
              <h2 class="sec-title" id="procs-title">后台进程</h2>
              <span class="meta-tag" id="procs-count-pill">0 进程</span>
            </div>
            <span class="sec-sub" id="procs-desc">实时输出与标准输入</span>
          </div>
          <div class="panel" id="procs-wrap"></div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <div style="display:flex;align-items:baseline;gap:8px;flex-wrap:wrap">
              <h2 class="sec-title" id="jobs-title">异步任务 (/jobs)</h2>
              <span class="meta-tag" id="jobs-count-pill">0 条</span>
            </div>
            <span class="sec-sub" id="jobs-desc">点击展开日志</span>
          </div>
          <div class="panel" id="jobs-wrap"></div>
        </div>
      </section>

      <!-- View 5: Checkpoints & Activity -->
      <section class="view-section stack" id="view-activity" hidden aria-labelledby="act-title">
        <div class="view-head">
          <div>
            <h1 class="view-title" id="act-title">快照与记录</h1>
          </div>
          <div class="view-actions">
            <button type="button" class="btn btn-sm" id="btn-refresh-act" data-action="manual-refresh">刷新</button>
          </div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <div style="display:flex;align-items:baseline;gap:8px;flex-wrap:wrap">
              <h2 class="sec-title" id="cp-title">文件快照</h2>
              <span class="meta-tag" id="cp-count-pill">0 快照</span>
            </div>
            <span class="sec-sub" id="cp-desc">写入、补丁、移动或删除前自动保存</span>
          </div>
          <div class="panel" id="cp-wrap"></div>
        </div>

        <div class="sec-group">
          <div class="sec-head">
            <h2 class="sec-title" id="audit-title">调用记录</h2>
            <span class="sec-sub" id="audit-desc">最近 40 条脱敏事件</span>
          </div>
          <div class="panel">
            <div class="toolbar">
              <div class="seg" role="group" id="audit-filter-group" aria-label="记录筛选">
                <button type="button" data-filter="all" aria-pressed="true">全部</button>
                <button type="button" data-filter="mut" aria-pressed="false">写入与执行</button>
                <button type="button" data-filter="err" aria-pressed="false">拦截与异常</button>
              </div>
              <input type="search" class="input search-input" id="audit-search" placeholder="筛选路径、操作或状态码...">
            </div>
            <div id="audit-wrap"></div>
          </div>
        </div>
      </section>

    </div>
  </main>
</div>

<!-- Dialog 1: Revoke OAuth Confirm -->
<dialog id="revoke-dialog" closedby="any" aria-labelledby="revoke-title">
  <h2 id="revoke-title">确认吊销全部 OAuth 令牌？</h2>
  <p class="dlg-sub" id="revoke-desc">吊销后，已连接的 Gemini 网页端或其它 MCP 客户端需要重新完成一次授权。本地工作区文件不会受到任何影响。</p>
  <form method="dialog" class="dlg-actions">
    <button type="submit" value="cancel" class="btn" id="revoke-cancel" autofocus>取消</button>
    <button type="submit" value="confirm" class="btn btn-danger" id="revoke-confirm">确认吊销</button>
  </form>
</dialog>

<!-- Dialog 2: Generic Destructive Confirm (Checkpoint Restore / Hub Delete) -->
<dialog id="confirm-dialog" closedby="any" aria-labelledby="confirm-title">
  <h2 id="confirm-title">确认操作</h2>
  <p class="dlg-sub" id="confirm-desc"></p>
  <form method="dialog" class="dlg-actions">
    <button type="submit" value="cancel" class="btn" id="confirm-cancel" autofocus>取消</button>
    <button type="submit" value="confirm" class="btn btn-danger" id="confirm-ok">确认</button>
  </form>
</dialog>

<!-- Dialog 3: Visual Folder Picker -->
<dialog id="folder-dialog" class="dlg-wide" closedby="any" aria-labelledby="fp-title">
  <h2 id="fp-title">选择文件夹</h2>
  <p class="dlg-sub" id="fp-sub">点击文件夹进入下一级，点击右下角按钮确认选择当前目录。</p>
  <div class="dlg-err" id="fp-err"></div>
  <div class="fp-bar">
    <button type="button" class="btn btn-sm" id="fp-up-btn" data-action="fp-up">返回上级</button>
    <input type="text" class="input fp-path" id="fp-path-input" aria-label="当前路径">
    <button type="button" class="btn btn-sm" id="fp-go-btn" data-action="fp-go">跳转</button>
  </div>
  <div style="margin-bottom:8px">
    <input type="search" class="input full" id="fp-filter-input" placeholder="筛选当前目录中的子文件夹...">
  </div>
  <div class="fp-list" id="fp-list" role="listbox" aria-label="子文件夹列表"></div>
  <div class="dlg-actions">
    <span class="mono" id="fp-selected-preview" style="font-size:0.76rem;color:var(--muted);margin-right:auto;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></span>
    <button type="button" class="btn" id="fp-cancel-btn" data-action="close-dialog" data-dialog="folder-dialog" autofocus>取消</button>
    <button type="button" class="btn btn-primary" id="fp-select-btn" data-action="fp-select">选择当前目录</button>
  </div>
</dialog>

<!-- Dialog 4: Add Extra Mount -->
<dialog id="mount-dialog" closedby="any" aria-labelledby="mdlg-title">
  <h2 id="mdlg-title">添加扩展授权文件夹</h2>
  <p class="dlg-sub" id="mdlg-sub">添加后可通过 @别名 访问该目录，支持随时切换只读或读写权限。</p>
  <div class="dlg-err" id="mdlg-err"></div>
  <div class="field">
    <label for="mdlg-path" id="mdlg-path-lbl">目录路径</label>
    <div style="display:flex;gap:8px">
      <input type="text" class="input mono full" id="mdlg-path" placeholder="选择或输入绝对路径...">
      <button type="button" class="btn" id="mdlg-browse-btn" data-action="open-folder" data-target="mount">浏览...</button>
    </div>
  </div>
  <div class="field-row">
    <div class="field">
      <label for="mdlg-alias" id="mdlg-alias-lbl">别名 (不含 @)</label>
      <input type="text" class="input mono full" id="mdlg-alias" placeholder="例如 docs">
    </div>
    <div class="field">
      <label for="mdlg-mode" id="mdlg-mode-lbl">默认权限</label>
      <select class="select" id="mdlg-mode">
        <option value="rw" id="mdlg-opt-rw">可读写 (RW)</option>
        <option value="ro" id="mdlg-opt-ro">仅只读 (RO)</option>
      </select>
    </div>
  </div>
  <div class="dlg-actions">
    <button type="button" class="btn" id="mdlg-cancel" data-action="close-dialog" data-dialog="mount-dialog" autofocus>取消</button>
    <button type="button" class="btn btn-primary" id="mdlg-save" data-action="save-mount">保存并生效</button>
  </div>
</dialog>

<!-- Dialog 5: Hub Discover & Import -->
<dialog id="hub-discover-dialog" class="dlg-wide" closedby="any" aria-labelledby="hd-title">
  <h2 id="hd-title">扫描本机已安装的 stdio MCP</h2>
  <p class="dlg-sub" id="hd-sub">仅展示服务端名称、命令与环境变量键名，敏感密钥值不会返回到浏览器。</p>
  <div class="dlg-err" id="hd-err"></div>
  <div class="disc-list" id="hd-list"></div>
  <div class="dlg-actions" style="justify-content:space-between">
    <div class="seg" role="group" id="hd-mode-seg" aria-label="导入模式">
      <button type="button" data-hd-mode="auto" aria-pressed="true">智能分流 (推荐)</button>
      <button type="button" data-hd-mode="direct" aria-pressed="false">直出 (direct)</button>
      <button type="button" data-hd-mode="catalog" aria-pressed="false">目录 (catalog)</button>
    </div>
    <div style="display:flex;gap:8px">
      <button type="button" class="btn" id="hd-cancel" data-action="close-dialog" data-dialog="hub-discover-dialog" autofocus>取消</button>
      <button type="button" class="btn btn-primary" id="hd-import-btn" data-action="hub-do-import">导入所选服务</button>
    </div>
  </div>
</dialog>

<!-- Dialog 6: Hub Manual Add / JSON Paste -->
<dialog id="hub-add-dialog" class="dlg-wide" closedby="any" aria-labelledby="ha-title">
  <h2 id="ha-title">手动添加本地 MCP 服务</h2>
  <p class="dlg-sub" id="ha-sub">填写单个 stdio 服务配置，或直接粘贴标准 mcpServers JSON。</p>
  <div class="dlg-err" id="ha-err"></div>
  <div style="margin-bottom:12px">
    <div class="seg" role="group" id="ha-tab-seg" aria-label="添加方式">
      <button type="button" data-ha-tab="form" aria-pressed="true" id="ha-tab-form">表单填写</button>
      <button type="button" data-ha-tab="json" aria-pressed="false" id="ha-tab-json">粘贴 mcpServers JSON</button>
    </div>
  </div>

  <div id="ha-panel-form">
    <div class="field-row">
      <div class="field">
        <label for="ha-name" id="ha-name-lbl">服务名称 (字母/数字/下划线)</label>
        <input type="text" class="input mono full" id="ha-name" placeholder="例如 filesystem">
      </div>
      <div class="field">
        <label for="ha-cmd" id="ha-cmd-lbl">启动命令</label>
        <input type="text" class="input mono full" id="ha-cmd" placeholder="例如 npx 或 python">
      </div>
    </div>
    <div class="field">
      <label for="ha-args" id="ha-args-lbl">启动参数 (每行一个或空格分隔)</label>
      <input type="text" class="input mono full" id="ha-args" placeholder="-y @modelcontextprotocol/server-memory">
    </div>
    <div class="field">
      <label for="ha-cwd" id="ha-cwd-lbl">工作目录 (可选)</label>
      <div style="display:flex;gap:8px">
        <input type="text" class="input mono full" id="ha-cwd" placeholder="留空则使用主工作区">
        <button type="button" class="btn btn-sm" id="ha-cwd-browse" data-action="open-folder" data-target="hub-cwd">浏览...</button>
      </div>
    </div>
    <div class="field">
      <label for="ha-env" id="ha-env-lbl">环境变量 (可选，每行 KEY=VALUE)</label>
      <textarea class="textarea full" id="ha-env" style="min-height:74px" placeholder="API_KEY=your_value"></textarea>
    </div>
  </div>

  <div id="ha-panel-json" hidden>
    <div class="field">
      <label for="ha-json" id="ha-json-lbl">粘贴 mcpServers 或 servers JSON</label>
      <textarea class="textarea full" id="ha-json" placeholder='{"mcpServers":{"memory":{"command":"npx","args":["-y","@modelcontextprotocol/server-memory"]}}}'></textarea>
    </div>
  </div>

  <div class="field-row" style="align-items:center;margin-top:4px">
    <div class="field" style="margin-bottom:0">
      <label for="ha-mode" id="ha-mode-lbl">暴露模式</label>
      <select class="select" id="ha-mode">
        <option value="direct" id="ha-opt-direct">直出 (direct)</option>
        <option value="catalog" id="ha-opt-catalog">目录 (catalog)</option>
      </select>
    </div>
    <label class="check-line" style="margin-top:18px">
      <input type="checkbox" id="ha-ro">
      <span id="ha-ro-lbl">标记为仅只读服务 (暂停写入时仍放行)</span>
    </label>
  </div>

  <div class="dlg-actions">
    <button type="button" class="btn" id="ha-cancel" data-action="close-dialog" data-dialog="hub-add-dialog" autofocus>取消</button>
    <button type="button" class="btn btn-primary" id="ha-save" data-action="hub-do-upsert">保存并探测工具</button>
  </div>
</dialog>

<!-- Dialog 7: Checkpoint Diff Viewer -->
<dialog id="diff-dialog" class="dlg-wide" closedby="any" aria-labelledby="diff-title">
  <h2 id="diff-title">快照差异对比</h2>
  <p class="dlg-sub" id="diff-sub"></p>
  <div class="dlg-err" id="diff-err"></div>
  <div class="diff-box" id="diff-content"></div>
  <div class="dlg-actions">
    <button type="button" class="btn" id="diff-close" data-action="close-dialog" data-dialog="diff-dialog" autofocus>关闭</button>
    <button type="button" class="btn btn-danger" id="diff-restore-btn" data-action="diff-trigger-restore">撤销此改动</button>
  </div>
</dialog>

<!-- Dialog 8: Live Async Job Output Viewer -->
<dialog id="job-log-dialog" class="dlg-wide" closedby="any" aria-labelledby="job-log-title">
  <h2 id="job-log-title">异步任务实时日志</h2>
  <p class="dlg-sub" id="job-log-sub"></p>
  <div class="job-log-meta" id="job-log-meta"></div>
  <div class="job-log-cmd" id="job-log-cmd" hidden></div>
  <div class="dlg-err" id="job-log-err"></div>
  <pre class="terminal-pre" id="job-log-pre" style="max-height:50vh;min-height:180px"></pre>
  <div class="dlg-actions">
    <button type="button" class="btn" id="job-log-copy" data-action="job-log-copy">复制日志</button>
    <button type="button" class="btn btn-danger" id="job-log-cancel" data-action="job-log-cancel" hidden>终止任务</button>
    <button type="button" class="btn btn-primary" id="job-log-close" data-action="close-dialog" data-dialog="job-log-dialog" autofocus>关闭</button>
  </div>
</dialog>

<!-- Manual Popover Toast & Screen Reader Live Region -->
<div role="region" aria-label="系统通知" class="toast-region" id="toast-region">
  <div id="toast-pop" class="toast-item" popover="manual">
    <span id="toast-msg"></span>
    <button type="button" class="toast-close" id="toast-close-btn" aria-label="关闭通知" data-action="hide-toast">&times;</button>
  </div>
</div>
<div id="aria-live-fallback" class="sr-only" aria-live="polite"></div>

<script>
const UI_CSRF = __UI_CSRF_JSON__;

let latestData = null;
let currentLang = "zh";
let currentView = "overview";
let auditFilter = "all";
let toastTimer = null;
let pendingConfirmFn = null;
let folderTarget = "workspace";
let fpState = { current: "", parent: "", is_drives: false, dirs: [] };
let obSelectedMode = "power";
let hdImportMode = "auto";
let haTab = "form";
let activeDiffCpId = "";
let discoveredSources = [];
const openJobIds = new Set();
const openAuditKeys = new Set();
const procDrafts = new Map();
let lastSig = {
  ovModes: "", glance: "", oauth: "",
  mounts: "", hub: "", procsList: "", jobs: "",
  checkpoints: "", audit: "", obModes: ""
};

try {
  const savedLang = localStorage.getItem("gembridge-lang");
  if (savedLang === "en" || savedLang === "zh") currentLang = savedLang;
  const savedView = localStorage.getItem("gembridge-view");
  if (["overview", "workspace", "hub", "runtime", "activity"].includes(savedView)) currentView = savedView;
} catch (e) {}

const I18N = {
  zh: {
    title: "GemBridge",
    nav: {
      overview: "总览",
      workspace: "工作区",
      hub: "MCP 聚合",
      runtime: "进程与任务",
      activity: "快照与记录"
    },
    themes: { light: "浅色", sage: "暖纸", dark: "深色" },
    railLock: "本机回环",
    refreshNow: "刷新",
    cancel: "取消",
    confirm: "确认",
    close: "关闭",
    save: "保存",
    browse: "更改目录...",
    browseShort: "浏览...",
    none: "无",
    // Onboarding
    obTitle: "初始化 GemBridge",
    obSub: "指定工作区与权限模式后启动网关。",
    obS1Title: "主工作区目录",
    obS1Desc: "默认读写、代码检索与 Git 操作均限定在该目录内。",
    obS1Ph: "选择或输入绝对路径...",
    obS2Title: "权限模式",
    obS2Desc: "之后可随时热切换。",
    obSubmit: "完成并启动",
    obNeedWs: "请先选择或输入主工作区目录。",
    obDone: "初始配置已保存",
    // Overview
    ovTitle: "总览",
    ovSub: "",
    stateOnline: "运行中",
    statePaused: "已暂停写入",
    stateRO: "只读",
    heroReady: "本地网关已就绪",
    heroPaused: "写入保护生效，远端修改返回 423",
    heroRO: "只读模式，仅放行查询与读取",
    pauseTitle: "暂停写入",
    pauseSub: "拦截远端修改",
    pauseSubRO: "只读模式已禁写",
    copyMcp: "复制地址",
    copyToken: "复制令牌",
    guideSummary: "连接方式",
    guideSteps: [
      "复制上方 MCP 地址（公网客户端请确保 Tailscale Funnel 或隧道已在线）。",
      "在 Gemini、Claude 或 Cursor 的 MCP 设置中填入该地址。",
      "首次弹出本地 OAuth 授权页时，点击「复制令牌」粘贴完成验证。"
    ],
    modeHeading: "权限模式",
    modeSub: "切换后即时生效，无需重启",
    modeLive: "",
    modes: [
      { id: "power", name: "全能开发", badge: "默认 · 零审批", desc: "完整文件读写、终端命令与常驻进程，变更前自动留存快照。" },
      { id: "standard", name: "标准平衡", badge: "受控工具", desc: "支持文件读写与白名单开发工具（git、pytest、npm 等），禁用自由终端。" },
      { id: "readonly", name: "只读审计", badge: "仅读取", desc: "仅放行检索与阅读，拦截所有写入、删除和修改类命令。" }
    ],
    toolsUnit: "工具",
    glanceWs: "主工作区",
    glanceHub: "本地 MCP",
    glanceRt: "进程与任务",
    glanceHubVal: (en, tot) => en + " / " + tot + " 已启用",
    glanceRtVal: (pr, jb) => pr + " 进程 · " + jb + " 任务",
    oauthHeading: "已授权客户端",
    oauthSub: "",
    activeTokUnit: "活跃令牌",
    revokeAll: "吊销全部",
    thClient: "客户端",
    thActiveTok: "活跃令牌",
    emptyOauth: "暂无已授权的 OAuth 2.1 客户端。",
    revokeTitle: "吊销全部 OAuth 令牌？",
    revokeDesc: "吊销后，已连接的远端客户端需要重新授权。本地文件不受影响。",
    revokeConfirm: "确认吊销",
    // Workspace
    wsTitle: "工作区",
    wsSub: "",
    wsPrimarySec: "根目录设置",
    wsPrimaryTitle: "主工作区",
    wsPrimaryDesc: "相对路径读写、代码检索与 Git 操作的默认根目录。",
    wsMountsTitle: "扩展目录 (@mount)",
    wsMountsDesc: "",
    wsAddMount: "+ 添加目录",
    wsEmptyMounts: "暂未挂载扩展目录。点击右上角按 @别名 添加额外目录。",
    wsModeRW: "RW 读写",
    wsModeRO: "RO 只读",
    wsRemove: "移除",
    wsShieldTitle: "",
    wsShieldDesc: "默认隔离控制目录、.env、.ssh、私钥证书及系统核心目录，并对工具输出自动脱敏。",
    wsBroadTitle: "整盘与根目录权限",
    wsBroadDesc: "允许选择 D:\\、C:\\、/ 或用户主目录；控制面、密钥文件与系统目录仍受隔离。",
    wsBroadActiveMsg: "建议保持主工作区指向项目目录，再挂载本机磁盘按 @drive_c / @drive_d 访问；也支持直接将主工作区设为盘符根。",
    wsMountAllBtn: "挂载全部磁盘",
    toastBroadOn: "已开启整盘与根目录权限",
    toastBroadOff: "已关闭整盘根目录权限",
    toastDrivesMounted: "已挂载本机全部可用磁盘",
    mdlgTitle: "添加扩展目录",
    mdlgSub: "挂载后通过 @别名 访问，可随时切换读写或只读。",
    mdlgPathLbl: "目录路径",
    mdlgPathPh: "选择或输入绝对路径...",
    mdlgAliasLbl: "别名 (不含 @)",
    mdlgAliasPh: "例如 docs",
    mdlgModeLbl: "权限",
    mdlgOptRW: "可读写 (RW)",
    mdlgOptRO: "仅只读 (RO)",
    mdlgNeedBoth: "请填写有效的目录路径和别名（字母、数字、下划线或短横线）。",
    mdlgDupAlias: "该别名已存在。",
    // Folder Picker
    fpTitleWs: "选择主工作区",
    fpTitleMount: "选择扩展目录",
    fpTitleCwd: "选择工作目录",
    fpSub: "点击文件夹进入下一级，确认后选择当前目录。",
    fpUp: "返回上级",
    fpDrives: "磁盘列表",
    fpGo: "跳转",
    fpFilterPh: "筛选子文件夹...",
    fpSelect: "选择当前目录",
    fpLoading: "正在读取...",
    fpEmpty: "没有可访问的子文件夹。",
    fpPickDriveHint: "请先进入一个具体磁盘与目录",
    // Hub
    hubTitle: "MCP 聚合",
    hubSub: "",
    hubDiscoverBtn: "扫描本机 MCP",
    hubAddBtn: "+ 手动添加",
    hubSummary: (en, tot, exposed, totalIdx) => en + " / " + tot + " 启用 · 暴露 " + exposed + " / 索引 " + totalIdx + " 工具",
    hubTooManyWarn: "直出工具超过 40 个，建议将大服务转为目录模式",
    hubOptimizeBtn: "智能精简",
    hubAllCatalogBtn: "全部转目录",
    hubRefreshAllBtn: "全部探测",
    toastHubOptimized: (n) => n > 0 ? ("已优化 " + n + " 个服务的暴露模式") : "当前已是最佳分配",
    toastHubRefreshAll: (ok, tot) => "探测完成：" + ok + " / " + tot + " 个服务就绪",
    hubEmpty: "尚未配置本地 stdio MCP 服务。点击右上角「扫描本机 MCP」可从本机客户端导入。",
    hubDirect: "直出",
    hubCatalog: "目录",
    hubRO: "只读",
    hubRefresh: "刷新",
    hubDelete: "删除",
    hubToolsDrawer: (n) => "工具 (" + n + ")",
    hubLogDrawer: "运行日志",
    hubErrDrawer: "错误与 Stderr",
    hubStRunning: "运行中",
    hubStIdle: "待机",
    hubStStopped: "停用",
    hubStError: "异常",
    hubDelConfirmTitle: (n) => "移除 MCP 服务 " + n + "？",
    hubDelConfirmDesc: "仅从 GemBridge 列表移除，不会修改原客户端配置。",
    hdTitle: "扫描本机 stdio MCP",
    hdSub: "仅展示服务名、启动命令与环境变量键名，密钥值保留在本地。",
    hdScanning: "正在扫描本机客户端配置...",
    hdEmpty: "未在本机常见客户端配置中发现可导入的 stdio MCP。",
    hdAlready: "已添加",
    hdImportBtn: "导入所选",
    hdNeedPick: "请至少勾选一个服务。",
    haTitle: "添加本地 MCP 服务",
    haSub: "填写单个 stdio 配置，或粘贴 mcpServers JSON。",
    haTabForm: "表单",
    haTabJson: "粘贴 JSON",
    haNameLbl: "服务名称",
    haCmdLbl: "启动命令",
    haArgsLbl: "参数 (空格或换行分隔)",
    haCwdLbl: "工作目录 (可选)",
    haEnvLbl: "环境变量 (可选，每行 KEY=VALUE)",
    haJsonLbl: "mcpServers 或 servers JSON",
    haModeLbl: "暴露模式",
    haOptDirect: "直出 (direct)",
    haOptCatalog: "目录 (catalog)",
    haRoLbl: "标记为只读服务 (暂停写入时仍放行)",
    haSave: "保存并探测",
    haNeedNameCmd: "请填写服务名称和启动命令。",
    haBadJson: "JSON 格式错误，或未找到包含 command 的条目。",
    // Runtime
    rtTitle: "进程与任务",
    rtSub: "",
    procsTitle: "后台进程",
    procsDesc: "实时输出与标准输入",
    procsUnit: "进程",
    procsEmpty: "当前没有运行中的后台进程。",
    procCtrlC: "Ctrl+C",
    procStop: "停止",
    procStdinPh: "发送到 stdin (Enter)...",
    procSend: "发送",
    procRunning: "运行中",
    procExited: "已退出",
    procStopped: "已停止",
    jobsTitle: "异步任务 (/jobs)",
    jobsDesc: "点击展开日志",
    jobsUnit: "条",
    jobsEmpty: "暂无异步任务记录。",
    jobLogBtn: "实时日志",
    jobLogTitle: "异步任务日志",
    jobLogLoading: "正在读取日志...",
    jobLogEmpty: "暂无输出。",
    jobLogCopy: "复制日志",
    jobLogCancel: "终止任务",
    connectCopyBtn: "复制配置",
    cancelJob: "终止",
    stLabels: {
      running: "运行中",
      queued: "排队中",
      succeeded: "成功",
      failed: "失败",
      timed_out: "超时",
      cancelled: "已取消"
    },
    // Activity
    actTitle: "快照与记录",
    actSub: "",
    cpTitle: "文件快照",
    cpDesc: "写入、补丁、移动或删除前自动保存",
    cpUnit: "快照",
    cpEmpty: "暂无文件快照。工作区文件变更后会自动记录。",
    cpDiffBtn: "差异",
    cpRestoreBtn: "回滚",
    cpRestoredTag: "已回滚",
    cpRestoreConfirmTitle: "回滚此次文件变更？",
    cpRestoreConfirmDesc: "受影响文件将恢复至操作前状态（该次新建的文件会被移除）。",
    diffTitle: "快照差异",
    diffLoading: "正在计算差异...",
    diffEmpty: "当前文件与快照一致，无差异。",
    auditTitle: "调用记录",
    auditDesc: "最近 40 条脱敏事件",
    filterAll: "全部",
    filterMut: "写入与执行",
    filterErr: "拦截与异常",
    searchPh: "筛选路径、操作或状态码...",
    thTime: "时间",
    thCode: "状态",
    thSummary: "操作",
    rawDetails: "原始数据",
    emptyAudit: "暂无匹配的调用记录。",
    // Toasts
    toastCopiedUrl: (u) => "已复制 MCP 地址: " + u,
    toastCopiedTok: "已复制访问令牌",
    toastCopiedSnippet: "已复制客户端配置",
    toastCopiedLog: "已复制任务日志",
    toastCopyErr: (m) => "复制失败: " + m,
    toastPaused: "已暂停远端写入 (423)",
    toastResumed: "已恢复写入",
    toastModeSwitched: (m) => "已切换模式: " + m,
    toastWsUpdated: "已更新主工作区",
    toastMountsUpdated: "已更新扩展目录",
    toastHubUpdated: "已更新 MCP 配置",
    toastHubRefreshed: (n) => "已刷新 " + n,
    toastHubImported: (n) => "已导入 " + n + " 个服务，正在后台探测...",
    toastHubDeleted: (n) => "已移除 " + n,
    toastProcSent: "已发送到 stdin",
    toastProcCtrlC: "已发送 Ctrl+C",
    toastProcStopped: "已停止进程",
    toastCancelled: (id) => "已终止任务 " + id,
    toastRestored: "已回滚所选快照",
    toastRevoked: (n) => "已吊销 " + n + " 个令牌",
    toastRefreshed: "已刷新",
    toastErr: (m) => "操作失败: " + m
  },
  en: {
    title: "GemBridge Local Console",
    nav: {
      overview: "Overview",
      workspace: "Workspace",
      hub: "MCP Hub",
      runtime: "Processes",
      activity: "History"
    },
    themes: { light: "Light", sage: "Paper", dark: "Dark" },
    railLock: "Loopback",
    refreshNow: "Refresh",
    cancel: "Cancel",
    confirm: "Confirm",
    close: "Close",
    save: "Save",
    browse: "Change...",
    browseShort: "Browse...",
    none: "None",
    obTitle: "Set up GemBridge",
    obSub: "Choose a workspace folder and permission profile to start.",
    obS1Title: "Primary Workspace",
    obS1Desc: "Default root for relative file access, search, and git.",
    obS1Ph: "Select or enter an absolute path...",
    obS2Title: "Permission Profile",
    obS2Desc: "Switch live anytime without restarting.",
    obSubmit: "Start Gateway",
    obNeedWs: "Choose or enter a workspace folder first.",
    obDone: "Configuration saved",
    ovTitle: "Overview",
    ovSub: "",
    stateOnline: "Running",
    statePaused: "Paused",
    stateRO: "Read-only",
    heroReady: "Gateway ready",
    heroPaused: "Write pause active (423 Locked)",
    heroRO: "Read-only mode active",
    pauseTitle: "Pause writes",
    pauseSub: "Block remote edits",
    pauseSubRO: "Writes disabled",
    copyMcp: "Copy URL",
    copyToken: "Copy token",
    guideSummary: "How to connect",
    guideSteps: [
      "Copy the MCP endpoint URL above (keep Tailscale Funnel or your tunnel running for cloud clients).",
      "Paste the URL into Gemini, Claude, or Cursor MCP settings.",
      "When the local OAuth consent page opens, paste the copied access token once."
    ],
    modeHeading: "Permission profile",
    modeSub: "Applies immediately without restart",
    modeLive: "",
    modes: [
      { id: "power", name: "Power", badge: "Default · Zero prompts", desc: "Full workspace editing, shell commands, background processes, and automatic snapshots." },
      { id: "standard", name: "Standard", badge: "Allowlisted tools", desc: "Workspace edits plus allowlisted dev runners (git, pytest, npm, go, cargo) without raw shell." },
      { id: "readonly", name: "Read-only", badge: "Inspect only", desc: "Search and read only. All file mutations, deletes, and write commands are blocked." }
    ],
    toolsUnit: "tools",
    glanceWs: "Workspace",
    glanceHub: "Local MCP",
    glanceRt: "Processes",
    glanceHubVal: (en, tot) => en + " / " + tot + " enabled",
    glanceRtVal: (pr, jb) => pr + " procs · " + jb + " jobs",
    oauthHeading: "Authorized clients",
    oauthSub: "",
    activeTokUnit: "active tokens",
    revokeAll: "Revoke all",
    thClient: "Client",
    thActiveTok: "Tokens",
    emptyOauth: "No authorized OAuth 2.1 clients.",
    revokeTitle: "Revoke all OAuth tokens?",
    revokeDesc: "Connected remote clients will need to re-authorize. Local files are untouched.",
    revokeConfirm: "Revoke all",
    wsTitle: "Workspace",
    wsSub: "",
    wsPrimarySec: "Root scope",
    wsPrimaryTitle: "Primary workspace",
    wsPrimaryDesc: "Default root for relative file access, code search, and git operations.",
    wsMountsTitle: "Extra mounts (@mount)",
    wsMountsDesc: "",
    wsAddMount: "+ Add folder",
    wsEmptyMounts: "No extra folders mounted. Add one via @alias.",
    wsModeRW: "RW",
    wsModeRO: "RO",
    wsRemove: "Remove",
    wsShieldTitle: "",
    wsShieldDesc: "Control dir, .env, .ssh, private keys, and OS system directories stay isolated; outputs are redacted.",
    wsBroadTitle: "Whole-drive & root access",
    wsBroadDesc: "Allow selecting D:\\, C:\\, /, or user home; control dir, secrets, and OS core folders remain isolated.",
    wsBroadActiveMsg: "Recommended: keep primary workspace on your project folder and mount drives as @drive_c / @drive_d; full-drive workspace is also supported.",
    wsMountAllBtn: "Mount all drives",
    toastBroadOn: "Whole-drive root access enabled",
    toastBroadOff: "Whole-drive root access disabled",
    toastDrivesMounted: "Mounted all available local drives",
    mdlgTitle: "Add extra folder",
    mdlgSub: "Mount a folder under @alias with independent RW/RO permissions.",
    mdlgPathLbl: "Folder path",
    mdlgPathPh: "Browse or enter an absolute path...",
    mdlgAliasLbl: "Alias (without @)",
    mdlgAliasPh: "e.g. docs",
    mdlgModeLbl: "Mode",
    mdlgOptRW: "Read-Write (RW)",
    mdlgOptRO: "Read-Only (RO)",
    mdlgNeedBoth: "Enter a valid folder path and alias (letters, digits, _ or -).",
    mdlgDupAlias: "Alias already exists.",
    fpTitleWs: "Select primary workspace",
    fpTitleMount: "Select extra folder",
    fpTitleCwd: "Select working directory",
    fpSub: "Open a folder, then confirm your selection.",
    fpUp: "Up",
    fpDrives: "Drives",
    fpGo: "Go",
    fpFilterPh: "Filter folders...",
    fpSelect: "Select folder",
    fpLoading: "Loading...",
    fpEmpty: "No accessible subfolders.",
    fpPickDriveHint: "Open a drive and folder first",
    hubTitle: "MCP Hub",
    hubSub: "",
    hubDiscoverBtn: "Scan local MCPs",
    hubAddBtn: "+ Add manually",
    hubSummary: (en, tot, exposed, totalIdx) => en + " / " + tot + " enabled · " + exposed + " exposed / " + totalIdx + " indexed",
    hubTooManyWarn: "Over 40 direct tools active. Switch large servers to Catalog mode.",
    hubOptimizeBtn: "Smart optimize",
    hubAllCatalogBtn: "All catalog",
    hubRefreshAllBtn: "Probe all",
    toastHubOptimized: (n) => n > 0 ? ("Optimized " + n + " server(s)") : "Already optimal",
    toastHubRefreshAll: (ok, tot) => "Probed: " + ok + " / " + tot + " ready",
    hubEmpty: "No local stdio MCP servers configured. Click Scan local MCPs to import.",
    hubDirect: "Direct",
    hubCatalog: "Catalog",
    hubRO: "RO",
    hubRefresh: "Refresh",
    hubDelete: "Delete",
    hubToolsDrawer: (n) => "Tools (" + n + ")",
    hubLogDrawer: "Log",
    hubErrDrawer: "Error & stderr",
    hubStRunning: "Running",
    hubStIdle: "Idle",
    hubStStopped: "Disabled",
    hubStError: "Error",
    hubDelConfirmTitle: (n) => "Remove " + n + "?",
    hubDelConfirmDesc: "Removes this server from GemBridge only. Source IDE configs stay untouched.",
    hdTitle: "Scan local stdio MCP servers",
    hdSub: "Only names, commands, and env keys are displayed. Secret values remain local.",
    hdScanning: "Scanning local client configs...",
    hdEmpty: "No importable stdio MCP servers found.",
    hdAlready: "Added",
    hdImportBtn: "Import selected",
    hdNeedPick: "Select at least one server.",
    haTitle: "Add local MCP server",
    haSub: "Configure a stdio server or paste mcpServers JSON.",
    haTabForm: "Form",
    haTabJson: "Paste JSON",
    haNameLbl: "Server name",
    haCmdLbl: "Command",
    haArgsLbl: "Arguments (space or newline separated)",
    haCwdLbl: "Working directory (optional)",
    haEnvLbl: "Environment variables (optional, KEY=VALUE per line)",
    haJsonLbl: "mcpServers or servers JSON",
    haModeLbl: "Exposure mode",
    haOptDirect: "Direct",
    haOptCatalog: "Catalog",
    haRoLbl: "Read-only server (allowed while writes are paused)",
    haSave: "Save & probe",
    haNeedNameCmd: "Enter both server name and command.",
    haBadJson: "Invalid JSON or no stdio entries with command found.",
    rtTitle: "Processes",
    rtSub: "",
    procsTitle: "Background processes",
    procsDesc: "Live output and stdin",
    procsUnit: "procs",
    procsEmpty: "No background processes running.",
    procCtrlC: "Ctrl+C",
    procStop: "Stop",
    procStdinPh: "Send to stdin (Enter)...",
    procSend: "Send",
    procRunning: "Running",
    procExited: "Exited",
    procStopped: "Stopped",
    jobsTitle: "Async jobs (/jobs)",
    jobsDesc: "Expand to inspect logs",
    jobsUnit: "jobs",
    jobsEmpty: "No async jobs recorded.",
    jobLogBtn: "Logs",
    jobLogTitle: "Async job output",
    jobLogLoading: "Loading output...",
    jobLogEmpty: "No output yet.",
    jobLogCopy: "Copy output",
    jobLogCancel: "Cancel job",
    connectCopyBtn: "Copy snippet",
    cancelJob: "Cancel",
    stLabels: {
      running: "Running",
      queued: "Queued",
      succeeded: "Succeeded",
      failed: "Failed",
      timed_out: "Timed out",
      cancelled: "Cancelled"
    },
    actTitle: "History",
    actSub: "",
    cpTitle: "Snapshots",
    cpDesc: "Saved automatically before edits, moves, or deletes",
    cpUnit: "snapshots",
    cpEmpty: "No file snapshots yet.",
    cpDiffBtn: "Diff",
    cpRestoreBtn: "Restore",
    cpRestoredTag: "Restored",
    cpRestoreConfirmTitle: "Restore this snapshot?",
    cpRestoreConfirmDesc: "Affected files will revert to their pre-change state (newly created files will be removed).",
    diffTitle: "Snapshot diff",
    diffLoading: "Computing diff...",
    diffEmpty: "No differences from disk.",
    auditTitle: "Activity log",
    auditDesc: "Latest 40 redacted events",
    filterAll: "All",
    filterMut: "Writes & Exec",
    filterErr: "Blocked & Errors",
    searchPh: "Filter path, action, or status...",
    thTime: "Time",
    thCode: "Status",
    thSummary: "Action",
    rawDetails: "Raw JSON",
    emptyAudit: "No matching events.",
    toastCopiedUrl: (u) => "Copied MCP URL: " + u,
    toastCopiedTok: "Copied access token",
    toastCopiedSnippet: "Copied client snippet",
    toastCopiedLog: "Copied job output",
    toastCopyErr: (m) => "Copy failed: " + m,
    toastPaused: "Remote writes paused (423)",
    toastResumed: "Writes resumed",
    toastModeSwitched: (m) => "Switched mode: " + m,
    toastWsUpdated: "Workspace updated",
    toastMountsUpdated: "Mounts updated",
    toastHubUpdated: "MCP Hub updated",
    toastHubRefreshed: (n) => "Refreshed " + n,
    toastHubImported: (n) => "Imported " + n + " server(s); probing...",
    toastHubDeleted: (n) => "Removed " + n,
    toastProcSent: "Sent to stdin",
    toastProcCtrlC: "Sent Ctrl+C",
    toastProcStopped: "Process stopped",
    toastCancelled: (id) => "Cancelled job " + id,
    toastRestored: "Snapshot restored",
    toastRevoked: (n) => "Revoked " + n + " token(s)",
    toastRefreshed: "Refreshed",
    toastErr: (m) => "Error: " + m
  }
};

function tr() { return I18N[currentLang] || I18N.zh; }

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function effectiveProfile(d) {
  if (!d) return "standard";
  if (d.security_profile === "power" || d.security_profile === "standard" || d.security_profile === "readonly") {
    return d.security_profile;
  }
  if (d.read_only) return "readonly";
  if (d.allow_shell) return "power";
  return "standard";
}

function normalizeMounts(d) {
  if (!d) return [];
  if (Array.isArray(d.extra_mounts)) {
    return d.extra_mounts.map(m => ({
      alias: String(m.alias || ""),
      path: String(m.path || ""),
      mode: String(m.mode || "rw").toLowerCase() === "ro" ? "ro" : "rw"
    })).filter(m => m.alias && m.path);
  }
  return Object.entries(d.extra_roots || {}).map(([alias, path]) => ({
    alias: String(alias),
    path: String(path),
    mode: "rw"
  }));
}

function normalizeHub(d) {
  const h = (d && (d.mcp_hub || d.hub)) || {};
  const servers = Array.isArray(h.servers) ? h.servers : [];
  const total = typeof h.total_bridged_tools === "number"
    ? h.total_bridged_tools
    : servers.reduce((acc, s) => acc + (s.enabled ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);
  return { servers, total_bridged_tools: total };
}

function applyTheme(t, persist) {
  if (t !== "light" && t !== "sage" && t !== "dark") t = "light";
  document.documentElement.dataset.theme = t;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = (t === "dark") ? "dark" : "light";
  document.querySelectorAll("[data-theme-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.themeBtn === t));
  });
  if (persist) {
    try { localStorage.setItem("gembridge-theme", t); } catch (e) {}
  }
}

function setLang(lang) {
  currentLang = (lang === "en") ? "en" : "zh";
  try { localStorage.setItem("gembridge-lang", currentLang); } catch (e) {}
  resetSigs();
  applyStaticLabels();
  if (latestData) render(latestData);
}

function resetSigs() {
  Object.keys(lastSig).forEach(k => { lastSig[k] = ""; });
}

function setView(v) {
  if (!["overview", "workspace", "hub", "runtime", "activity"].includes(v)) v = "overview";
  currentView = v;
  try { localStorage.setItem("gembridge-view", v); } catch (e) {}
  syncVisibleView();
}

function syncVisibleView() {
  const isSetup = !!(latestData && latestData.setup_required);
  document.getElementById("view-onboarding").hidden = !isSetup;
  ["overview", "workspace", "hub", "runtime", "activity"].forEach(v => {
    const sec = document.getElementById("view-" + v);
    if (sec) sec.hidden = isSetup || (currentView !== v);
  });
  document.querySelectorAll(".nav-btn").forEach(b => {
    if (!isSetup && b.dataset.view === currentView) {
      b.setAttribute("aria-current", "page");
    } else {
      b.removeAttribute("aria-current");
    }
    b.disabled = isSetup;
  });
}

function setText(id, txt) {
  const el = document.getElementById(id);
  if (el) el.textContent = txt;
}

function applyStaticLabels() {
  const L = tr();
  document.title = L.title;
  document.documentElement.lang = currentLang === "zh" ? "zh-CN" : "en";
  Object.entries(L.nav).forEach(([k, v]) => setText("nav-lbl-" + k, v));
  document.querySelector('[data-theme-btn="light"]').textContent = L.themes.light;
  document.querySelector('[data-theme-btn="sage"]').textContent = L.themes.sage;
  document.querySelector('[data-theme-btn="dark"]').textContent = L.themes.dark;
  document.querySelectorAll("[data-lang-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.langBtn === currentLang));
  });
  setText("rail-lock-note", L.railLock);

  // Onboarding
  setText("ob-title", L.obTitle);
  setText("ob-sub", L.obSub);
  setText("ob-s1-title", L.obS1Title);
  setText("ob-s1-desc", L.obS1Desc);
  document.getElementById("ob-ws-input").placeholder = L.obS1Ph;
  setText("ob-browse-btn", L.browse);
  setText("ob-s2-title", L.obS2Title);
  setText("ob-s2-desc", L.obS2Desc);
  setText("ob-submit-btn", L.obSubmit);

  // Overview
  setText("ov-title", L.ovTitle);
  setText("ov-sub", L.ovSub);
  setText("btn-refresh-ov", L.refreshNow);
  setText("pause-title", L.pauseTitle);
  setText("btn-copy-url", L.copyMcp);
  setText("btn-copy-tok-hero", L.copyToken);
  setText("guide-summary", L.guideSummary);
  document.getElementById("guide-steps").innerHTML = L.guideSteps.map(s => "<li>" + esc(s) + "</li>").join("");
  setText("btn-copy-snippet", L.connectCopyBtn);
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-copy", L.jobLogCopy);
  setText("job-log-cancel", L.jobLogCancel);
  setText("job-log-close", L.close);
  renderConnectSnippet();
  setText("mode-heading", L.modeHeading);
  setText("mode-sub", L.modeSub);
  setText("mode-live-pill", L.modeLive);
  setText("oauth-heading", L.oauthHeading);
  setText("oauth-sub", L.oauthSub);
  setText("btn-copy-tok-oauth", L.copyToken);
  setText("btn-revoke-all", L.revokeAll);
  setText("revoke-title", L.revokeTitle);
  setText("revoke-desc", L.revokeDesc);
  setText("revoke-cancel", L.cancel);
  setText("revoke-confirm", L.revokeConfirm);

  // Workspace
  setText("ws-title", L.wsTitle);
  setText("ws-sub", L.wsSub);
  setText("ws-primary-sec", L.wsPrimarySec);
  setText("ws-primary-title", L.wsPrimaryTitle);
  setText("ws-primary-desc", L.wsPrimaryDesc);
  setText("ws-browse-btn", L.browse);
  setText("ws-mounts-title", L.wsMountsTitle);
  setText("ws-mounts-desc", L.wsMountsDesc);
  setText("ws-add-mount-btn", L.wsAddMount);
  setText("ws-shield-title", L.wsShieldTitle);
  setText("ws-shield-desc", L.wsShieldDesc);
  setText("ws-broad-title", L.wsBroadTitle);
  setText("ws-broad-desc", L.wsBroadDesc);
  setText("ws-broad-active-msg", L.wsBroadActiveMsg);
  setText("ws-mount-all-btn", L.wsMountAllBtn);

  // Mount dialog
  setText("mdlg-title", L.mdlgTitle);
  setText("mdlg-sub", L.mdlgSub);
  setText("mdlg-path-lbl", L.mdlgPathLbl);
  document.getElementById("mdlg-path").placeholder = L.mdlgPathPh;
  setText("mdlg-browse-btn", L.browseShort);
  setText("mdlg-alias-lbl", L.mdlgAliasLbl);
  document.getElementById("mdlg-alias").placeholder = L.mdlgAliasPh;
  setText("mdlg-mode-lbl", L.mdlgModeLbl);
  setText("mdlg-opt-rw", L.mdlgOptRW);
  setText("mdlg-opt-ro", L.mdlgOptRO);
  setText("mdlg-cancel", L.cancel);
  setText("mdlg-save", L.save);

  // Folder picker
  setText("fp-sub", L.fpSub);
  setText("fp-go-btn", L.fpGo);
  document.getElementById("fp-filter-input").placeholder = L.fpFilterPh;
  setText("fp-cancel-btn", L.cancel);
  setText("fp-select-btn", L.fpSelect);

  // Hub
  setText("hub-title", L.hubTitle);
  setText("hub-sub", L.hubSub);
  setText("hub-discover-btn", L.hubDiscoverBtn);
  setText("hub-add-btn", L.hubAddBtn);
  setText("hd-title", L.hdTitle);
  setText("hd-sub", L.hdSub);
  setText("hd-cancel", L.cancel);
  setText("hd-import-btn", L.hdImportBtn);
  document.querySelector('[data-hd-mode="direct"]').textContent = L.haOptDirect;
  document.querySelector('[data-hd-mode="catalog"]').textContent = L.haOptCatalog;
  setText("ha-title", L.haTitle);
  setText("ha-sub", L.haSub);
  setText("ha-tab-form", L.haTabForm);
  setText("ha-tab-json", L.haTabJson);
  setText("ha-name-lbl", L.haNameLbl);
  setText("ha-cmd-lbl", L.haCmdLbl);
  setText("ha-args-lbl", L.haArgsLbl);
  setText("ha-cwd-lbl", L.haCwdLbl);
  setText("ha-cwd-browse", L.browseShort);
  setText("ha-env-lbl", L.haEnvLbl);
  setText("ha-json-lbl", L.haJsonLbl);
  setText("ha-mode-lbl", L.haModeLbl);
  setText("ha-opt-direct", L.haOptDirect);
  setText("ha-opt-catalog", L.haOptCatalog);
  setText("ha-ro-lbl", L.haRoLbl);
  setText("ha-cancel", L.cancel);
  setText("ha-save", L.haSave);

  // Runtime
  setText("rt-title", L.rtTitle);
  setText("rt-sub", L.rtSub);
  setText("btn-refresh-rt", L.refreshNow);
  setText("procs-title", L.procsTitle);
  setText("procs-desc", L.procsDesc);
  setText("jobs-title", L.jobsTitle);
  setText("jobs-desc", L.jobsDesc);

  // Activity
  setText("act-title", L.actTitle);
  setText("act-sub", L.actSub);
  setText("btn-refresh-act", L.refreshNow);
  setText("cp-title", L.cpTitle);
  setText("cp-desc", L.cpDesc);
  setText("audit-title", L.auditTitle);
  setText("audit-desc", L.auditDesc);
  document.querySelector('[data-filter="all"]').textContent = L.filterAll;
  document.querySelector('[data-filter="mut"]').textContent = L.filterMut;
  document.querySelector('[data-filter="err"]').textContent = L.filterErr;
  document.getElementById("audit-search").placeholder = L.searchPh;
  setText("diff-title", L.diffTitle);
  setText("diff-close", L.close);
  setText("diff-restore-btn", L.cpRestoreBtn);
  setText("confirm-cancel", L.cancel);

  renderOnboardingModes();
}

function announce(msg) {
  if (typeof document.ariaNotify === "function") {
    try { document.ariaNotify(msg); return; } catch (e) {}
  }
  const live = document.getElementById("aria-live-fallback");
  if (live) {
    live.textContent = "";
    setTimeout(() => { live.textContent = msg; }, 20);
  }
}

function hideToast() {
  clearTimeout(toastTimer);
  const el = document.getElementById("toast-pop");
  if (!el) return;
  if (typeof el.hidePopover === "function") {
    try { el.hidePopover(); } catch (e) {}
  } else {
    el.classList.remove(":popover-open");
  }
}

function showToast(msg) {
  announce(msg);
  if (document.querySelector("dialog[open]")) return;
  const el = document.getElementById("toast-pop");
  const txt = document.getElementById("toast-msg");
  if (!el || !txt) return;
  txt.textContent = msg;
  if (typeof el.showPopover === "function") {
    try { el.showPopover(); } catch (e) {}
  } else {
    el.classList.add(":popover-open");
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (el.contains(document.activeElement)) return;
    hideToast();
  }, 3200);
}

function setDlgErr(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = msg || "";
  el.classList.toggle("show", !!msg);
  if (msg) announce(msg);
}

async function apiPost(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-GemBridge-UI-CSRF": UI_CSRF },
    body: JSON.stringify(body || {})
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + r.status));
  }
  return data;
}

function openModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg) return;
  dlg.returnValue = "";
  if (!dlg.open) dlg.showModal();
}

function closeModal(id) {
  const dlg = document.getElementById(id);
  if (dlg && dlg.open) dlg.close("cancel");
}

function openConfirm(title, desc, confirmLabel, onConfirm) {
  setText("confirm-title", title);
  setText("confirm-desc", desc);
  setText("confirm-ok", confirmLabel || tr().confirm);
  pendingConfirmFn = onConfirm;
  openModal("confirm-dialog");
}

function wireAllDialogs() {
  document.querySelectorAll("dialog").forEach(dlg => {
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOut = false;
      dlg.addEventListener("pointerdown", (e) => { pressedOut = (e.target === dlg) && outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOut && e.target === dlg && outside(e)) dlg.close("cancel"); });
    }
  });

  const rev = document.getElementById("revoke-dialog");
  rev.addEventListener("close", async () => {
    const choice = rev.returnValue;
    rev.returnValue = "";
    if (choice !== "confirm") return;
    try {
      const d = await apiPost("/_local/api/oauth/revoke", {});
      showToast(tr().toastRevoked(d.revoked_tokens ?? 0));
      refresh(false);
    } catch (e) { showToast(tr().toastErr(e.message)); }
  });

  const cfm = document.getElementById("confirm-dialog");
  cfm.addEventListener("close", async () => {
    const choice = cfm.returnValue;
    cfm.returnValue = "";
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    if (choice === "confirm" && typeof fn === "function") {
      try { await fn(); } catch (e) { showToast(tr().toastErr(e.message)); }
    }
  });
}

function fmtTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleTimeString(currentLang === "zh" ? "zh-CN" : "en-US", { hour12: false });
    }
  } catch (e) {}
  return String(ts).slice(11, 19) || "-";
}

function fmtDateTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleString(currentLang === "zh" ? "zh-CN" : "en-US", {
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
      });
    }
  } catch (e) {}
  return fmtTime(ts);
}

function statusPillHtml(st, exitCode) {
  const L = tr();
  const label = (L.stLabels && L.stLabels[st]) || st;
  const cls = st === "succeeded" ? "ok" : (st === "running" || st === "queued" ? "info" : "danger");
  const code = (exitCode !== null && exitCode !== undefined) ? (" (" + esc(exitCode) + ")") : "";
  return '<span class="pill ' + cls + '">' + esc(label) + code + '</span>';
}

function httpStatusPill(code) {
  const n = Number(code) || 0;
  const cls = n >= 200 && n < 300 ? "ok" : (n === 423 || n === 403 ? "warn" : (n >= 400 ? "danger" : ""));
  const sym = n >= 200 && n < 300 ? "✓ " : (n === 423 ? "⏸ " : (n >= 400 ? "✕ " : ""));
  return '<span class="pill mono ' + cls + '">' + sym + esc(code) + '</span>';
}

function renderModeCardsHtml(activeId, actionName) {
  const L = tr();
  return L.modes.map(m => {
    const checked = (m.id === activeId);
    return '<button type="button" class="mode-card" role="radio" aria-checked="' + String(checked) + '" data-action="' + esc(actionName) + '" data-mode="' + esc(m.id) + '">' +
      '<div class="mode-card-top">' +
        '<span class="mode-name">' + esc(m.name) + '</span>' +
        '<span class="mode-check" aria-hidden="true">' + (checked ? "✓" : "") + '</span>' +
      '</div>' +
      '<span class="mode-tag">' + esc(m.badge) + '</span>' +
      '<span class="mode-desc">' + esc(m.desc) + '</span>' +
    '</button>';
  }).join("");
}

function renderOnboardingModes() {
  const sig = currentLang + "|" + obSelectedMode;
  if (sig === lastSig.obModes) return;
  lastSig.obModes = sig;
  const el = document.getElementById("ob-mode-group");
  if (el) el.innerHTML = renderModeCardsHtml(obSelectedMode, "select-ob-mode");
}

function humanizeCheckpointAction(act) {
  const mapZh = {
    write: "写入文件", files_write: "写入文件",
    patch: "修改文件补丁", files_patch: "修改文件补丁",
    patch_multi: "多文件原子补丁", files_patch_multi: "多文件原子补丁",
    move: "移动或重命名文件", files_move: "移动或重命名文件",
    delete: "删除文件或目录", files_delete: "删除文件或目录"
  };
  const mapEn = {
    write: "Write file", files_write: "Write file",
    patch: "Patch file", files_patch: "Patch file",
    patch_multi: "Multi-file patch", files_patch_multi: "Multi-file patch",
    move: "Move / rename", files_move: "Move / rename",
    delete: "Delete path", files_delete: "Delete path"
  };
  const k = String(act || "").toLowerCase();
  return (currentLang === "zh" ? mapZh[k] : mapEn[k]) || act || (currentLang === "zh" ? "文件变更" : "File change");
}

function humanizeAuditEvent(a) {
  const p = String(a.path || "");
  const m = String(a.method || "").toUpperCase();
  const det = (a.detail && typeof a.detail === "object") ? a.detail : {};
  const zh = currentLang === "zh";
  const target = det.path || det.target || det.src || det.tool || det.name || det.proc_id || det.job_id || det.cp_id || "";
  const suffix = target ? (" " + String(target)) : "";

  if (p === "/v1/files/read") return (zh ? "读取文件" : "Read file") + suffix;
  if (p === "/v1/files/read_batch") return (zh ? "批量读取文件" : "Batch read files") + (det.count ? (" (" + det.count + ")") : "");
  if (p === "/v1/files/read_image") return (zh ? "读取图片" : "Read image") + suffix;
  if (p === "/v1/files/patch" || p === "/v1/files/patch_multi") return (zh ? "修改文件补丁" : "Patch file") + suffix;
  if (p === "/v1/files/write") return (zh ? "写入文件" : "Write file") + suffix;
  if (p === "/v1/files/move") return (zh ? "移动或重命名文件" : "Move file") + (det.src ? (" " + det.src + (det.dst ? " -> " + det.dst : "")) : suffix);
  if (p === "/v1/files/delete") return (zh ? "删除文件" : "Delete path") + suffix;
  if (p === "/v1/files/search") return (zh ? "搜索代码内容" : "Search code") + (det.pattern ? (" [" + String(det.pattern).slice(0, 32) + "]") : "");
  if (p === "/v1/files/glob") return (zh ? "按模式查找文件" : "Glob files") + (det.pattern ? (" " + det.pattern) : "");
  if (p === "/v1/files/list") return (zh ? "列出目录内容" : "List directory") + suffix;
  if (p === "/v1/files/outline") return (zh ? "查看代码大纲" : "Inspect code outline") + suffix;
  if (p === "/v1/shell") return (zh ? "执行终端命令" : "Run shell command") + (det.command ? (" " + String(det.command).slice(0, 48)) : "");
  if (p === "/v1/exec") return (zh ? "运行开发工具" : "Run dev tool") + suffix;
  if (p.startsWith("/v1/procs")) return (zh ? "操作后台进程" : "Manage background process") + suffix;
  if (p === "/v1/net/local_http") return (zh ? "探测本机 HTTP 端口" : "Probe local HTTP") + (det.port ? (" :" + det.port) : "");
  if (p.startsWith("/jobs")) {
    if (m === "POST" && p.endsWith("/cancel")) return (zh ? "终止异步任务" : "Cancel async job") + suffix;
    if (m === "POST") return (zh ? "提交异步任务" : "Submit async job") + suffix;
    return (zh ? "查询异步任务状态" : "Inspect async job") + suffix;
  }
  if (p === "/mcp") {
    if (det.tool) return (zh ? "MCP 调用工具 " : "MCP tool ") + det.tool;
    if (det.method) return (zh ? "MCP 请求 " : "MCP ") + det.method;
    return zh ? "MCP 协议交互" : "MCP request";
  }
  if (p.startsWith("/oauth/")) return (zh ? "OAuth 授权操作 " : "OAuth ") + p.replace("/oauth/", "");
  if (p === "/_local/api/pause") return det.writes_paused ? (zh ? "开启紧急写入暂停" : "Enabled emergency write pause") : (zh ? "恢复工作区写入" : "Resumed workspace writes");
  if (p === "/_local/api/config") return zh ? "热更新网关配置" : "Updated live gateway config";
  if (p === "/_local/api/token") return zh ? "本机复制访问令牌" : "Copied access token locally";
  if (p === "/_local/api/oauth/revoke") return (zh ? "吊销全部 OAuth 令牌" : "Revoked all OAuth tokens") + (det.revoked_tokens !== undefined ? (" (" + det.revoked_tokens + ")") : "");
  if (p.startsWith("/_local/api/hub")) return (zh ? "管理本地 MCP 聚合" : "Manage local MCP Hub") + suffix;
  if (p.startsWith("/_local/api/checkpoints") && p.endsWith("/restore")) return (zh ? "回滚文件快照" : "Restored file snapshot") + suffix;
  if (p.startsWith("/_local/api/procs")) return (zh ? "控制后台进程" : "Control background process") + suffix;
  return (m ? m + " " : "") + p + suffix;
}

function renderOverview(d) {
  const L = tr();
  const profile = effectiveProfile(d);
  const paused = !!d.writes_paused && !d.read_only;
  const ro = !!d.read_only || profile === "readonly";

  const heroCard = document.getElementById("hero-card");
  heroCard.classList.toggle("is-paused", paused);

  const heroPill = document.getElementById("hero-pill");
  const heroDot = document.getElementById("hero-dot");
  const railDot = document.getElementById("rail-dot");
  const modeObj = L.modes.find(x => x.id === profile);
  heroPill.className = "pill " + (paused ? "danger" : (ro ? "warn" : ""));
  heroDot.className = "dot " + (paused ? "paused" : (ro ? "ro" : ""));
  railDot.className = heroDot.className;

  setText("hero-pill-text", paused ? L.statePaused : (modeObj ? modeObj.name : L.stateOnline));
  setText("hero-heading", ro ? L.heroRO : (paused ? L.heroPaused : L.heroReady));
  setText("hero-tools-pill", String(d.mcp_tools_count ?? 0) + " " + L.toolsUnit);
  setText("ov-mcp-url", d.mcp_url || ("http://127.0.0.1:" + d.port + "/mcp"));
  renderConnectSnippet();

  const pauseBox = document.getElementById("pause-box");
  const pauseSw = document.getElementById("pause-switch");
  pauseBox.classList.toggle("active", paused);
  pauseSw.setAttribute("aria-checked", String(paused));
  pauseSw.disabled = ro;
  setText("pause-sub", ro ? L.pauseSubRO : L.pauseSub);

  const badgeOv = document.getElementById("nav-badge-overview");
  badgeOv.hidden = !paused;

  const modeSig = currentLang + "|" + profile;
  if (modeSig !== lastSig.ovModes) {
    lastSig.ovModes = modeSig;
    document.getElementById("ov-mode-group").innerHTML = renderModeCardsHtml(profile, "switch-mode");
  }

  // Glance Tiles
  const wsRaw = String(d.workspace_root || "-");
  const wsTrimmed = wsRaw.replace(/[\\/]+$/, "");
  const wsBase = (!wsTrimmed || /^[A-Za-z]:$/.test(wsTrimmed))
    ? wsRaw
    : (wsTrimmed.split(/[\\/]/).pop() || wsRaw);
  const hub = normalizeHub(d);
  const enabledHub = hub.servers.filter(s => s.enabled !== false).length;
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  const glanceData = [
    { view: "workspace", k: L.glanceWs, v: wsBase },
    { view: "hub", k: L.glanceHub, v: L.glanceHubVal(enabledHub, hub.servers.length) },
    { view: "runtime", k: L.glanceRt, v: L.glanceRtVal(runningProcs, activeJobs) }
  ];
  const gSig = currentLang + "|" + JSON.stringify(glanceData);
  if (gSig !== lastSig.glance) {
    lastSig.glance = gSig;
    document.getElementById("ov-glance").innerHTML = glanceData.map(g =>
      '<button type="button" class="glance-tile" data-action="jump-view" data-view="' + esc(g.view) + '">' +
        '<div style="min-width:0"><div class="glance-k">' + esc(g.k) + '</div><div class="glance-v">' + esc(g.v) + '</div></div>' +
        '<span class="fp-chev" aria-hidden="true">›</span>' +
      '</button>'
    ).join("");
  }

  // OAuth clients
  const oc = d.oauth || {};
  const activeToks = oc.active_tokens || 0;
  const clients = oc.clients || [];
  setText("oauth-count-pill", activeToks + " " + L.activeTokUnit);
  const oSig = currentLang + "|" + JSON.stringify(clients);
  if (oSig !== lastSig.oauth) {
    lastSig.oauth = oSig;
    document.getElementById("oauth-wrap").innerHTML = clients.length
      ? '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr><th>' +
          esc(L.thClient) + '</th><th>' + esc(L.thActiveTok) + '</th></tr></thead><tbody>' +
          clients.map(c => {
            const cid = String(c.client_id || "");
            const shortId = cid.length > 18 ? (cid.slice(0, 10) + "..." + cid.slice(-4)) : cid;
            return '<tr><td><strong>' + esc(c.client_name || "MCP Client") + '</strong>' +
              (shortId ? '<span class="client-sub">' + esc(shortId) + '</span>' : '') +
              '</td><td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(c.active_tokens ?? 0) + '</td></tr>';
          }).join("") +
        '</tbody></table></div>'
      : '<div class="empty">' + esc(L.emptyOauth) + '</div>';
  }
}

function renderWorkspace(d) {
  const L = tr();
  setText("ws-root-val", d.workspace_root || "-");
  setText("ws-engine-pill", (d.search_engine || "auto"));

  const broadOn = !!d.allow_broad_roots;
  const broadSw = document.getElementById("ws-broad-switch");
  if (broadSw) broadSw.setAttribute("aria-checked", String(broadOn));
  const broadBar = document.getElementById("ws-broad-bar");
  if (broadBar) broadBar.hidden = !broadOn;

  const mounts = normalizeMounts(d);
  const bWs = document.getElementById("nav-badge-workspace");
  bWs.hidden = mounts.length === 0;
  bWs.textContent = String(mounts.length);

  const mSig = currentLang + "|" + JSON.stringify(mounts);
  if (mSig !== lastSig.mounts) {
    lastSig.mounts = mSig;
    document.getElementById("mounts-wrap").innerHTML = mounts.length
      ? '<div class="mount-list">' + mounts.map(m => {
          const isRo = m.mode === "ro";
          return '<div class="mount-row">' +
            '<div class="mount-info">' +
              '<span class="mount-alias">@' + esc(m.alias) + '</span>' +
              '<span class="mount-path">' + esc(m.path) + '</span>' +
            '</div>' +
            '<div class="mount-acts">' +
              '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="toggle-mount-mode" data-alias="' + esc(m.alias) + '">' +
                esc(isRo ? L.wsModeRO : L.wsModeRW) +
              '</button>' +
              '<button type="button" class="btn btn-ghost btn-xs" data-action="remove-mount" data-alias="' + esc(m.alias) + '">' + esc(L.wsRemove) + '</button>' +
            '</div>' +
          '</div>';
        }).join("") + '</div>'
      : '<div class="empty">' + esc(L.wsEmptyMounts) + '</div>';
  }
}

function renderHub(d) {
  const L = tr();
  const hub = normalizeHub(d);
  const servers = hub.servers;
  const enabledCnt = servers.filter(s => s.enabled !== false).length;
  const directTools = servers.reduce((acc, s) => acc + ((s.enabled !== false && (s.mode || "direct") === "direct") ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);

  const bHub = document.getElementById("nav-badge-hub");
  bHub.hidden = servers.length === 0;
  bHub.textContent = String(enabledCnt);

  const hSig = currentLang + "|" + JSON.stringify(hub);
  if (hSig === lastSig.hub) return;
  lastSig.hub = hSig;

  const sumEl = document.getElementById("hub-summary-bar");
  const totalExposed = typeof d.mcp_tools_count === "number" ? d.mcp_tools_count : (directTools + (servers.some(s => s.enabled !== false && s.mode === "catalog") ? 2 : 0));
  sumEl.innerHTML = servers.length
    ? '<div class="hub-stats">' +
        '<span class="mono">' + esc(L.hubSummary(enabledCnt, servers.length, totalExposed, hub.total_bridged_tools)) + '</span>' +
        (directTools > 40 ? '<span class="pill warn">' + esc(L.hubTooManyWarn) + '</span>' : '') +
      '</div>' +
      '<div class="hub-batch-acts">' +
        '<button type="button" class="btn ' + (directTools > 40 ? 'btn-primary' : '') + ' btn-xs" data-action="hub-batch" data-batch="optimize_smart">' + esc(L.hubOptimizeBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="all_catalog">' + esc(L.hubAllCatalogBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="refresh_all">' + esc(L.hubRefreshAllBtn) + '</button>' +
      '</div>'
    : "";

  const wrap = document.getElementById("hub-wrap");
  if (!servers.length) {
    wrap.innerHTML = '<div class="panel"><div class="empty">' + esc(L.hubEmpty) + '</div></div>';
    return;
  }

  wrap.innerHTML = '<div class="hub-list">' + servers.map(s => {
    const enabled = s.enabled !== false;
    const mode = (s.mode === "catalog") ? "catalog" : "direct";
    const isRo = !!s.read_only;
    const tools = Array.isArray(s.cached_tools) ? s.cached_tools : [];
    const tCount = s.tool_count ?? tools.length;
    const st = !enabled ? "stopped" : (s.last_error || s.status === "error" || s.status === "circuit_open" ? "error" : (s.status === "running" ? "running" : "idle"));
    const stText = st === "running" ? L.hubStRunning : (st === "error" ? L.hubStError : (st === "stopped" ? L.hubStStopped : L.hubStIdle));
    const stCls = st === "running" ? "ok" : (st === "error" ? "danger" : "idle");
    const cmdLine = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
    const envKeys = Array.isArray(s.env_keys) ? s.env_keys : [];
    const lastErr = String(s.last_error || "").trim();
    const stderrTail = String(s.stderr_tail || "").trim();
    const isErr = st === "error" || !!lastErr;
    const errHeadline = lastErr || (isErr ? stderrTail.split("\n")[0] : "");
    const errDetail = [lastErr, stderrTail].filter(Boolean).join("\n").trim();

    return '<article class="hub-row' + (enabled ? '' : ' is-disabled') + '">' +
      '<div class="hub-row-main">' +
        '<div class="hub-row-id">' +
          '<span class="dot ' + stCls + '" aria-hidden="true"></span>' +
          '<span class="hub-srv-name">' + esc(s.name) + '</span>' +
          '<span class="meta-tag' + (st === "error" ? ' err' : (st === "running" ? ' ok' : '')) + '">' + esc(stText) + '</span>' +
          '<span class="meta-tag">' + esc(tCount) + ' ' + esc(L.toolsUnit) + '</span>' +
        '</div>' +
        '<div class="hub-row-acts">' +
          '<div class="seg" role="group">' +
            '<button type="button" aria-pressed="' + String(mode === "direct") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="direct">' + esc(L.hubDirect) + '</button>' +
            '<button type="button" aria-pressed="' + String(mode === "catalog") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="catalog">' + esc(L.hubCatalog) + '</button>' +
          '</div>' +
          '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="hub-toggle-ro" data-name="' + esc(s.name) + '" data-next="' + String(!isRo) + '">' + esc(L.hubRO) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-refresh" data-name="' + esc(s.name) + '">' + esc(L.hubRefresh) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-delete" data-name="' + esc(s.name) + '">' + esc(L.hubDelete) + '</button>' +
          '<button type="button" class="switch sm" role="switch" aria-checked="' + String(enabled) + '" aria-label="' + esc(s.name) + '" data-action="hub-toggle-enable" data-name="' + esc(s.name) + '" data-next="' + String(!enabled) + '"></button>' +
        '</div>' +
      '</div>' +
      '<div class="hub-row-sub">' +
        '<span class="hub-cmd" title="' + esc(cmdLine) + '">' + esc(cmdLine || "-") + '</span>' +
        (envKeys.length ? '<span class="hub-env-inline">ENV: ' + esc(envKeys.join(", ")) + '</span>' : '') +
        (tools.length ? '<details class="raw-details"><summary>' + esc(L.hubToolsDrawer(tools.length)) + '</summary><div class="chip-row" style="margin-top:6px">' + tools.slice(0, 40).map(t => '<span class="chip">' + esc(typeof t === "string" ? t : (t.name || "")) + '</span>').join("") + '</div></details>' : '') +
        (!isErr && stderrTail ? '<details class="raw-details"><summary>' + esc(L.hubLogDrawer) + '</summary><pre>' + esc(stderrTail) + '</pre></details>' : '') +
      '</div>' +
      (isErr && errDetail ? '<div class="hub-err-line">' + esc(errHeadline.slice(0, 200)) + '</div><div style="padding-left:15px"><details class="raw-details"><summary style="color:var(--danger-text)">' + esc(L.hubErrDrawer) + '</summary><pre>' + esc(errDetail) + '</pre></details></div>' : '') +
    '</article>';
  }).join("") + '</div>';
}

function renderRuntime(d) {
  const L = tr();
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  const bRt = document.getElementById("nav-badge-runtime");
  const totalActive = runningProcs + activeJobs;
  bRt.hidden = totalActive === 0;
  bRt.textContent = String(totalActive);

  setText("procs-count-pill", procs.length + " " + L.procsUnit);
  setText("jobs-count-pill", jobs.length + " " + L.jobsUnit);

  // Keyed reconciliation for procs so stdin input focus & drafts survive 2s polls
  const pWrap = document.getElementById("procs-wrap");
  const structSig = currentLang + "|" + procs.map(p => (p.proc_id || p.id) + ":" + p.status + ":" + (p.exit_code ?? "")).join(",");
  if (structSig !== lastSig.procsList) {
    lastSig.procsList = structSig;
    if (!procs.length) {
      pWrap.innerHTML = '<div class="empty">' + esc(L.procsEmpty) + '</div>';
    } else {
      pWrap.innerHTML = procs.map(p => {
        const pidId = String(p.proc_id || p.id || "");
        const running = p.status === "running";
        const cmdStr = Array.isArray(p.command) ? p.command.join(" ") : String(p.command || p.label || pidId);
        const cwdStr = String(p.display_cwd || p.cwd || ".");
        const stCls = running ? "info" : (p.status === "exited" && p.exit_code === 0 ? "ok" : "warn");
        const stTxt = running ? L.procRunning : (p.status === "stopped" ? L.procStopped : (L.procExited + (p.exit_code !== null && p.exit_code !== undefined ? " (" + p.exit_code + ")" : "")));
        const draft = procDrafts.get(pidId) || "";
        return '<div class="proc-card" data-proc-card="' + esc(pidId) + '">' +
          '<div class="proc-head">' +
            '<div class="proc-meta">' +
              '<span class="pill ' + stCls + '">' + esc(stTxt) + '</span>' +
              (p.pid ? '<span class="pill mono">PID ' + esc(p.pid) + '</span>' : '') +
              '<span class="pill mono">' + esc(cwdStr) + '</span>' +
            '</div>' +
            (running ? '<div class="view-actions">' +
              '<button type="button" class="btn btn-xs" data-action="proc-ctrlc" data-id="' + esc(pidId) + '">' + esc(L.procCtrlC) + '</button>' +
              '<button type="button" class="btn btn-danger btn-xs" data-action="proc-stop" data-id="' + esc(pidId) + '">' + esc(L.procStop) + '</button>' +
            '</div>' : '') +
          '</div>' +
          '<div class="proc-cmd">' + esc(cmdStr) + '</div>' +
          '<pre class="terminal-pre" data-proc-pre="' + esc(pidId) + '">' + esc(p.tail ?? p.output ?? "") + '</pre>' +
          (running ? '<form class="stdin-form" data-proc-form="' + esc(pidId) + '">' +
            '<input type="text" class="input mono full" data-proc-input="' + esc(pidId) + '" value="' + esc(draft) + '" placeholder="' + esc(L.procStdinPh) + '">' +
            '<button type="submit" class="btn btn-primary btn-sm">' + esc(L.procSend) + '</button>' +
          '</form>' : '') +
        '</div>';
      }).join("");
    }
  } else {
    // Update output tails in place without touching focused stdin input
    procs.forEach(p => {
      const pidId = String(p.proc_id || p.id || "");
      const pre = pWrap.querySelector('[data-proc-pre="' + CSS.escape(pidId) + '"]');
      if (!pre) return;
      const nextText = String(p.tail ?? p.output ?? "");
      if (pre.textContent !== nextText) {
        const atBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 32;
        pre.textContent = nextText;
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      }
    });
  }

  // Collapsible Jobs
  const jSig = currentLang + "|" + JSON.stringify(jobs);
  if (jSig !== lastSig.jobs) {
    lastSig.jobs = jSig;
    const jWrap = document.getElementById("jobs-wrap");
    if (!jobs.length) {
      jWrap.innerHTML = '<div class="empty">' + esc(L.jobsEmpty) + '</div>';
    } else {
      jWrap.innerHTML = jobs.map(j => {
        const jid = String(j.job_id || "");
        const openAttr = openJobIds.has(jid) ? " open" : "";
        const active = j.status === "running" || j.status === "queued";
        const out = [j.stdout, j.stderr, j.error].filter(Boolean).join("\n--- stderr ---\n").slice(-1600);
        return '<details class="job-item" data-job-id="' + esc(jid) + '"' + openAttr + '>' +
          '<summary>' +
            '<div class="job-sum-left">' +
              statusPillHtml(j.status, j.exit_code) +
              '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
              '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(jid.slice(0, 12)) + '</span>' +
              (j.cwd ? '<span class="mono" style="font-size:0.76rem;color:var(--muted)">' + esc(j.cwd) + '</span>' : '') +
            '</div>' +
            '<div class="job-sum-right">' +
              '<span class="mono" style="font-size:0.77rem;color:var(--muted)">' + esc(fmtTime(j.started_at || j.created_at)) + '</span>' +
              '<button type="button" class="btn btn-xs" data-action="job-log" data-id="' + esc(jid) + '">' + esc(L.jobLogBtn) + '</button>' +
              (active ? '<button type="button" class="btn btn-danger btn-xs" data-action="cancel-job" data-id="' + esc(jid) + '">' + esc(L.cancelJob) + '</button>' : '') +
            '</div>' +
          '</summary>' +
          '<div class="job-body">' +
            (out ? '<pre class="terminal-pre">' + esc(out) + '</pre>' : '<span style="font-size:0.8rem;color:var(--muted)">' + esc(L.none) + '</span>') +
          '</div>' +
        '</details>';
      }).join("");
    }
  }
}

function renderCheckpoints(d) {
  const L = tr();
  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  setText("cp-count-pill", cps.length + " " + L.cpUnit);
  const bAct = document.getElementById("nav-badge-activity");
  bAct.hidden = cps.length === 0;
  bAct.textContent = String(cps.length);

  const sig = currentLang + "|" + JSON.stringify(cps);
  if (sig === lastSig.checkpoints) return;
  lastSig.checkpoints = sig;

  const wrap = document.getElementById("cp-wrap");
  if (!cps.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.cpEmpty) + '</div>';
    return;
  }
  wrap.innerHTML = cps.map(cp => {
    const id = String(cp.cp_id || cp.id || "");
    const files = Array.isArray(cp.files) ? cp.files.map(f => typeof f === "string" ? f : (f.path || f.rel_path || "")) : [];
    const shown = files.slice(0, 4);
    const more = files.length - shown.length;
    return '<div class="cp-item">' +
      '<div class="cp-main">' +
        '<div class="cp-top">' +
          '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(fmtDateTime(cp.created_at || cp.ts)) + '</span>' +
          '<span class="cp-title">' + esc(cp.summary || humanizeCheckpointAction(cp.action)) + '</span>' +
          (cp.restored ? '<span class="pill ok">' + esc(L.cpRestoredTag) + '</span>' : '') +
        '</div>' +
        (shown.length ? '<div class="chip-row">' + shown.map(f => '<span class="chip">' + esc(f) + '</span>').join("") + (more > 0 ? '<span class="chip">+' + more + '</span>' : '') + '</div>' : '') +
      '</div>' +
      '<div class="cp-acts">' +
        '<button type="button" class="btn btn-sm" data-action="cp-diff" data-id="' + esc(id) + '">' + esc(L.cpDiffBtn) + '</button>' +
        '<button type="button" class="btn btn-danger btn-sm" data-action="cp-restore" data-id="' + esc(id) + '">' + esc(L.cpRestoreBtn) + '</button>' +
      '</div>' +
    '</div>';
  }).join("");
}

function renderAuditOnly() {
  if (!latestData) return;
  const L = tr();
  const q = (document.getElementById("audit-search").value || "").trim().toLowerCase();
  const mutPaths = [
    "/v1/files/patch", "/v1/files/write", "/v1/files/move", "/v1/files/delete",
    "/v1/shell", "/v1/exec", "/v1/procs", "/jobs", "/v1/retro/write",
    "/_local/api/pause", "/_local/api/config", "/_local/api/oauth/revoke",
    "/_local/api/checkpoints", "/_local/api/hub", "/_local/api/procs"
  ];
  const all = Array.isArray(latestData.audit) ? latestData.audit : [];
  const list = all.filter(a => {
    const p = String(a.path || "");
    const st = Number(a.status) || 0;
    const summary = humanizeAuditEvent(a);
    if (auditFilter === "err" && st < 400) return false;
    if (auditFilter === "mut" && !mutPaths.some(mp => p.startsWith(mp))) return false;
    if (q) {
      const hay = (String(a.ts || "") + " " + st + " " + (a.method || "") + " " + p + " " + summary + " " + JSON.stringify(a.detail || {})).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const wrap = document.getElementById("audit-wrap");
  const sig = currentLang + "|" + auditFilter + "|" + q + "|" + JSON.stringify(list);
  if (sig === lastSig.audit) return;
  lastSig.audit = sig;

  const prevBox = wrap.querySelector(".table-wrapper");
  const prevTop = prevBox ? prevBox.scrollTop : 0;
  if (!list.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.emptyAudit) + '</div>';
    return;
  }

  wrap.innerHTML =
    '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="audit-title">' +
    '<table class="resp-table"><thead><tr>' +
      '<th>' + esc(L.thTime) + '</th>' +
      '<th>' + esc(L.thCode) + '</th>' +
      '<th>' + esc(L.thSummary) + '</th>' +
    '</tr></thead><tbody>' +
    list.map((a, idx) => {
      const evKey = String(a.ts || "") + "|" + (a.path || "") + "|" + idx;
      const openAttr = openAuditKeys.has(evKey) ? " open" : "";
      const summary = humanizeAuditEvent(a);
      const rawObj = { method: a.method, path: a.path, status: a.status, detail: a.detail || {} };
      return '<tr>' +
        '<th class="mono" style="white-space:nowrap">' + esc(fmtTime(a.ts)) + '</th>' +
        '<td data-label="' + esc(L.thCode) + '">' + httpStatusPill(a.status) + '</td>' +
        '<td class="stack-val" data-label="' + esc(L.thSummary) + '">' +
          '<div style="font-weight:500">' + esc(summary) + '</div>' +
          '<details class="raw-details" data-audit-key="' + esc(evKey) + '"' + openAttr + '>' +
            '<summary>' + esc(L.rawDetails) + '</summary>' +
            '<pre>' + esc(JSON.stringify(rawObj, null, 2)) + '</pre>' +
          '</details>' +
        '</td>' +
      '</tr>';
    }).join("") +
    '</tbody></table></div>';

  const nextBox = wrap.querySelector(".table-wrapper");
  if (nextBox && prevTop > 0) nextBox.scrollTop = prevTop;
}

function render(d) {
  latestData = d;
  const fullVer = "v" + (d.version || "0.6.2");
  const shortVer = fullVer.split("-")[0];
  const verEl = document.getElementById("rail-ver");
  if (verEl) {
    verEl.textContent = shortVer;
    verEl.title = fullVer;
  }
  setText("rail-port", "127.0.0.1:" + (d.port || ""));
  setText("rail-sync", fmtTime(Date.now() / 1000));
  syncVisibleView();

  if (d.setup_required) {
    renderOnboardingModes();
    const obIn = document.getElementById("ob-ws-input");
    if (obIn && !obIn.value && d.workspace_root) obIn.value = d.workspace_root;
    return;
  }

  renderOverview(d);
  renderWorkspace(d);
  renderHub(d);
  renderRuntime(d);
  renderCheckpoints(d);
  renderAuditOnly();
}

async function refresh(manual) {
  try {
    const r = await fetch("/_local/api/overview", { cache: "no-store" });
    if (r.ok) {
      render(await r.json());
      if (manual) showToast(tr().toastRefreshed);
    }
  } catch (e) {}
}

// Folder Picker Controller
async function openFolderPicker(target, initialPath) {
  folderTarget = target;
  const L = tr();
  setText("fp-title", target === "mount" ? L.fpTitleMount : (target === "hub-cwd" ? L.fpTitleCwd : L.fpTitleWs));
  setDlgErr("fp-err", "");
  document.getElementById("fp-filter-input").value = "";
  openModal("folder-dialog");
  const startPath = initialPath !== undefined
    ? initialPath
    : (target === "workspace" ? (latestData && latestData.workspace_root || "") : "");
  await loadFolderPath(startPath);
}

async function loadFolderPath(pathStr) {
  const L = tr();
  setDlgErr("fp-err", "");
  document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(L.fpLoading) + '</div>';
  try {
    const res = await apiPost("/_local/api/fs/browse", { path: pathStr || "" });
    fpState = {
      current: String(res.current || ""),
      parent: String(res.parent || ""),
      is_drives: !!res.is_drives,
      dirs: Array.isArray(res.dirs) ? res.dirs : []
    };
    document.getElementById("fp-path-input").value = fpState.current;
    setText("fp-up-btn", (!fpState.current || fpState.is_drives) ? L.fpDrives : L.fpUp);
    document.getElementById("fp-up-btn").disabled = !!fpState.is_drives && !fpState.current;
    document.getElementById("fp-select-btn").disabled = !!fpState.is_drives || !fpState.current;
    setText("fp-selected-preview", fpState.is_drives ? L.fpPickDriveHint : fpState.current);
    renderFolderList();
  } catch (e) {
    setDlgErr("fp-err", e.message);
    document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

function renderFolderList() {
  const L = tr();
  const q = (document.getElementById("fp-filter-input").value || "").trim().toLowerCase();
  const dirs = fpState.dirs.filter(d => !q || String(d.name || "").toLowerCase().includes(q));
  const box = document.getElementById("fp-list");
  if (!dirs.length) {
    box.innerHTML = '<div class="empty">' + esc(L.fpEmpty) + '</div>';
    return;
  }
  box.innerHTML = dirs.map(d =>
    '<button type="button" class="fp-item" data-action="fp-enter" data-path="' + esc(d.path) + '">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>' +
      '<span class="fp-item-name">' + esc(d.name) + '</span>' +
      '<span class="fp-chev" aria-hidden="true">›</span>' +
    '</button>'
  ).join("");
}

async function selectCurrentFolder() {
  const chosen = fpState.current;
  if (!chosen || fpState.is_drives) return;
  if (folderTarget === "workspace") {
    try {
      await apiPost("/_local/api/config", { workspace_root: chosen });
      closeModal("folder-dialog");
      showToast(tr().toastWsUpdated);
      refresh(false);
    } catch (e) { setDlgErr("fp-err", e.message); }
  } else if (folderTarget === "onboarding") {
    document.getElementById("ob-ws-input").value = chosen;
    closeModal("folder-dialog");
  } else if (folderTarget === "mount") {
    document.getElementById("mdlg-path").value = chosen;
    const aliasEl = document.getElementById("mdlg-alias");
    if (!aliasEl.value.trim()) {
      const base = chosen.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
      aliasEl.value = base.toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "hub-cwd") {
    document.getElementById("ha-cwd").value = chosen;
    closeModal("folder-dialog");
  }
}

// Hub Discover Controller
async function openHubDiscover() {
  const L = tr();
  setDlgErr("hd-err", "");
  discoveredSources = [];
  document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdScanning) + '</div>';
  openModal("hub-discover-dialog");
  try {
    const res = await apiPost("/_local/api/hub/discover", {});
    const list = Array.isArray(res) ? res : (res.sources || res.discovered || []);
    discoveredSources = list.filter(g => g && Array.isArray(g.servers) && g.servers.length > 0);
    if (!discoveredSources.length) {
      document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdEmpty) + '</div>';
      return;
    }
    document.getElementById("hd-list").innerHTML = discoveredSources.map((g, gi) =>
      '<div class="disc-group">' +
        '<div class="disc-source"><span>' + esc(g.source || "Local Client") + '</span><span class="mono" style="font-weight:400;color:var(--muted);font-size:0.74rem">' + esc(g.path || "") + '</span></div>' +
        g.servers.map((s, si) => {
          const added = !!s.already_added;
          const cmdStr = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
          const keys = Array.isArray(s.env_keys) ? s.env_keys : [];
          return '<label class="disc-row">' +
            '<input type="checkbox" data-disc-pick="' + gi + ':' + si + '"' + (added ? ' disabled' : ' checked') + ' style="margin-top:3px">' +
            '<div class="disc-info">' +
              '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><strong>' + esc(s.name) + '</strong>' +
              (added ? '<span class="pill ok">' + esc(L.hdAlready) + '</span>' : '') + '</div>' +
              '<div class="mono" style="font-size:0.75rem;color:var(--muted);word-break:break-all">' + esc(cmdStr) + '</div>' +
              (keys.length ? '<div class="chip-row">' + keys.map(k => '<span class="chip">ENV: ' + esc(k) + '</span>').join("") + '</div>' : '') +
            '</div>' +
          '</label>';
        }).join("") +
      '</div>'
    ).join("");
  } catch (e) {
    setDlgErr("hd-err", e.message);
    document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

async function doHubImport() {
  setDlgErr("hd-err", "");
  const picks = Array.from(document.querySelectorAll('[data-disc-pick]:checked:not(:disabled)'));
  if (!picks.length) {
    setDlgErr("hd-err", tr().hdNeedPick);
    return;
  }
  const bySource = new Map();
  picks.forEach(cb => {
    const [gi, si] = cb.dataset.discPick.split(":").map(Number);
    const g = discoveredSources[gi];
    const s = g && g.servers && g.servers[si];
    if (!g || !s) return;
    if (!bySource.has(g.path)) bySource.set(g.path, []);
    bySource.get(g.path).push(s.name);
  });
  let totalImported = 0;
  try {
    for (const [source_path, names] of bySource.entries()) {
      await apiPost("/_local/api/hub/import", { source_path, names, mode: hdImportMode });
      totalImported += names.length;
    }
    closeModal("hub-discover-dialog");
    showToast(tr().toastHubImported(totalImported));
    refresh(false);
    setTimeout(() => refresh(false), 3000);
  } catch (e) {
    setDlgErr("hd-err", e.message);
  }
}

function parseSimpleArgs(raw) {
  const s = String(raw || "").trim();
  if (!s) return [];
  if (s.includes("\n")) return s.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(s)) !== null) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

async function doHubUpsert() {
  const L = tr();
  setDlgErr("ha-err", "");
  const mode = document.getElementById("ha-mode").value === "catalog" ? "catalog" : "direct";
  const read_only = !!document.getElementById("ha-ro").checked;
  const entries = [];

  if (haTab === "form") {
    const name = document.getElementById("ha-name").value.trim();
    const command = document.getElementById("ha-cmd").value.trim();
    if (!name || !command) { setDlgErr("ha-err", L.haNeedNameCmd); return; }
    const args = parseSimpleArgs(document.getElementById("ha-args").value);
    const cwd = document.getElementById("ha-cwd").value.trim();
    const env = {};
    document.getElementById("ha-env").value.split(/\r?\n/).forEach(line => {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) env[k] = v;
      }
    });
    entries.push({ name, command, args, cwd, env, mode, read_only, enabled: true });
  } else {
    let parsed;
    try { parsed = JSON.parse(document.getElementById("ha-json").value || ""); }
    catch (e) { setDlgErr("ha-err", L.haBadJson); return; }
    const mapObj = (parsed && (parsed.mcpServers || parsed.servers)) || parsed;
    if (!mapObj || typeof mapObj !== "object" || Array.isArray(mapObj)) {
      setDlgErr("ha-err", L.haBadJson);
      return;
    }
    for (const [k, v] of Object.entries(mapObj)) {
      if (v && typeof v === "object" && typeof v.command === "string" && v.command.trim()) {
        entries.push({
          name: k,
          command: v.command.trim(),
          args: Array.isArray(v.args) ? v.args.map(String) : [],
          env: (v.env && typeof v.env === "object" && !Array.isArray(v.env)) ? v.env : {},
          cwd: typeof v.cwd === "string" ? v.cwd : "",
          mode,
          read_only,
          enabled: !v.disabled
        });
      }
    }
    if (!entries.length) { setDlgErr("ha-err", L.haBadJson); return; }
  }

  try {
    for (const entry of entries) {
      await apiPost("/_local/api/hub/upsert", entry);
    }
    closeModal("hub-add-dialog");
    showToast(L.toastHubUpdated);
    refresh(false);
  } catch (e) {
    setDlgErr("ha-err", e.message);
  }
}

function renderDiffTextHtml(diffText) {
  return String(diffText || "").split(/\r?\n/).map(line => {
    let cls = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-del";
    else if (line.startsWith("@@")) cls += " diff-hunk";
    return '<div class="' + cls + '">' + esc(line || " ") + '</div>';
  }).join("");
}

async function openCheckpointDiff(cpId) {
  const L = tr();
  activeDiffCpId = cpId;
  setDlgErr("diff-err", "");
  setText("diff-sub", cpId);
  document.getElementById("diff-content").innerHTML = '<div style="color:var(--muted)">' + esc(L.diffLoading) + '</div>';
  openModal("diff-dialog");
  try {
    const res = await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/diff", {});
    const diffs = Array.isArray(res.diffs) ? res.diffs : [];
    const box = document.getElementById("diff-content");
    if (diffs.length) {
      box.innerHTML = diffs.map(item =>
        '<div class="diff-file-hdr">' + esc(item.path || "") + (item.status ? (' (' + esc(item.status) + ')') : '') + '</div>' +
        (item.diff ? renderDiffTextHtml(item.diff) : '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>')
      ).join("");
    } else if (res.diff) {
      box.innerHTML = renderDiffTextHtml(res.diff);
    } else {
      box.innerHTML = '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>';
    }
  } catch (e) {
    setDlgErr("diff-err", e.message);
    document.getElementById("diff-content").innerHTML = "";
  }
}

async function triggerCheckpointRestore(cpId) {
  const L = tr();
  openConfirm(L.cpRestoreConfirmTitle, L.cpRestoreConfirmDesc, L.cpRestoreBtn, async () => {
    await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/restore", {});
    closeModal("diff-dialog");
    showToast(L.toastRestored);
    refresh(false);
  });
}

let connectTab = "web";
function buildConnectSnippet(tab) {
  const url = (latestData && (latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp"))) || "http://127.0.0.1:8787/mcp";
  if (tab === "web") {
    return (currentLang === "zh"
      ? "# 在 Gemini 网页端 / Claude 网页端添加自定义 MCP：\n"
      : "# Add Custom MCP in Gemini Web / Claude Web:\n") +
      "URL: " + url + "\n" +
      (currentLang === "zh"
        ? "# 首次弹出 OAuth 授权页时，点上方「复制令牌」粘贴一次即可。"
        : "# On the OAuth consent prompt, paste your copied token once.");
  }
  if (tab === "cli") {
    return 'claude mcp add --transport http gembridge "' + url + '" \\\n  --header "Authorization: Bearer <YOUR_TASK_GATEWAY_TOKEN>"';
  }
  return JSON.stringify({
    mcpServers: {
      gembridge: {
        url: url,
        headers: {
          Authorization: "Bearer <YOUR_TASK_GATEWAY_TOKEN>"
        }
      }
    }
  }, null, 2);
}

function renderConnectSnippet() {
  const pre = document.getElementById("connect-snippet");
  if (!pre) return;
  document.querySelectorAll("[data-conn-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.connTab === connectTab));
  });
  pre.textContent = buildConnectSnippet(connectTab);
}

let activeJobLogId = "";
let jobLogTimer = null;

function stopJobLogPoll() {
  if (jobLogTimer) { clearInterval(jobLogTimer); jobLogTimer = null; }
}

async function fetchJobLogOnce(jid, initial) {
  const L = tr();
  const pre = document.getElementById("job-log-pre");
  const meta = document.getElementById("job-log-meta");
  const cmdEl = document.getElementById("job-log-cmd");
  const cancelBtn = document.getElementById("job-log-cancel");
  try {
    const r = await fetch("/_local/api/jobs/" + encodeURIComponent(jid) + "/output", { cache: "no-store" });
    const d = await r.json();
    if (!r.ok || d.ok === false || !d.job) {
      throw new Error(d.error || ("HTTP " + r.status));
    }
    const j = d.job;
    setDlgErr("job-log-err", "");
    setText("job-log-sub", jid + (j.cwd ? (" · " + j.cwd) : ""));
    const active = j.status === "running" || j.status === "queued";
    cancelBtn.hidden = !active;
    meta.innerHTML = statusPillHtml(j.status, j.exit_code) +
      '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
      (j.elapsed_sec !== undefined && j.elapsed_sec !== null ? '<span class="pill mono">' + esc(j.elapsed_sec + "s") + '</span>' : '');
    const argStr = Array.isArray(j.args) && j.args.length ? (j.tool + " " + j.args.join(" ")) : "";
    cmdEl.hidden = !argStr;
    cmdEl.textContent = argStr;
    const combined = [j.stdout, j.stderr ? ("--- stderr ---\n" + j.stderr) : "", j.error ? ("--- error ---\n" + j.error) : ""].filter(Boolean).join("\n");
    const nextText = combined || L.jobLogEmpty;
    const atBottom = initial || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 36;
    if (pre.textContent !== nextText) {
      pre.textContent = nextText;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
    if (!active) stopJobLogPoll();
  } catch (e) {
    setDlgErr("job-log-err", e.message);
    stopJobLogPoll();
  }
}

async function openJobLog(jid) {
  const L = tr();
  activeJobLogId = jid;
  stopJobLogPoll();
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-sub", jid);
  document.getElementById("job-log-meta").innerHTML = "";
  document.getElementById("job-log-cmd").hidden = true;
  document.getElementById("job-log-cancel").hidden = true;
  setDlgErr("job-log-err", "");
  document.getElementById("job-log-pre").textContent = L.jobLogLoading;
  openModal("job-log-dialog");
  await fetchJobLogOnce(jid, true);
  const dlg = document.getElementById("job-log-dialog");
  if (dlg && dlg.open && !document.getElementById("job-log-cancel").hidden) {
    jobLogTimer = setInterval(() => {
      if (!dlg.open || activeJobLogId !== jid) { stopJobLogPoll(); return; }
      fetchJobLogOnce(jid, false);
    }, 1500);
  }
}
document.getElementById("job-log-dialog").addEventListener("close", () => {
  stopJobLogPoll();
  activeJobLogId = "";
});

// Central Event Delegation
document.addEventListener("click", async (ev) => {
  const themeBtn = ev.target.closest("[data-theme-btn]");
  if (themeBtn) { applyTheme(themeBtn.dataset.themeBtn, true); return; }

  const langBtn = ev.target.closest("[data-lang-btn]");
  if (langBtn) { setLang(langBtn.dataset.langBtn); return; }

  const navBtn = ev.target.closest(".nav-btn");
  if (navBtn && !navBtn.disabled) { setView(navBtn.dataset.view); return; }

  const filterBtn = ev.target.closest("[data-filter]");
  if (filterBtn) {
    auditFilter = filterBtn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.filter === auditFilter)));
    renderAuditOnly();
    return;
  }

  const hdModeBtn = ev.target.closest("[data-hd-mode]");
  if (hdModeBtn) {
    const m = hdModeBtn.dataset.hdMode;
    hdImportMode = (m === "catalog" || m === "direct") ? m : "auto";
    document.querySelectorAll("[data-hd-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.hdMode === hdImportMode)));
    return;
  }

  const haTabBtn = ev.target.closest("[data-ha-tab]");
  if (haTabBtn) {
    haTab = haTabBtn.dataset.haTab === "json" ? "json" : "form";
    document.querySelectorAll("[data-ha-tab]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.haTab === haTab)));
    document.getElementById("ha-panel-form").hidden = haTab !== "form";
    document.getElementById("ha-panel-json").hidden = haTab !== "json";
    setDlgErr("ha-err", "");
    return;
  }

  const connTabBtn = ev.target.closest("[data-conn-tab]");
  if (connTabBtn) {
    connectTab = connTabBtn.dataset.connTab;
    renderConnectSnippet();
    return;
  }

  const actEl = ev.target.closest("[data-action]");
  if (!actEl) return;
  const act = actEl.dataset.action;
  const L = tr();

  if (act === "cancel-job" || act === "job-log") { ev.preventDefault(); ev.stopPropagation(); }

  try {
    if (act === "hide-toast") { hideToast(); return; }
    if (act === "close-dialog") { closeModal(actEl.dataset.dialog); return; }
    if (act === "manual-refresh") { await refresh(true); return; }
    if (act === "jump-view") { setView(actEl.dataset.view); return; }
    if (act === "open-revoke") { openModal("revoke-dialog"); return; }

    if (act === "copy-mcp") {
      if (!latestData) return;
      const u = latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp");
      await navigator.clipboard.writeText(u);
      showToast(L.toastCopiedUrl(u));
      return;
    }

    if (act === "copy-token") {
      const d = await apiPost("/_local/api/token", {});
      await navigator.clipboard.writeText(d.token);
      showToast(L.toastCopiedTok);
      return;
    }

    if (act === "toggle-pause") {
      if (!latestData || latestData.read_only) return;
      const next = !latestData.writes_paused;
      await apiPost("/_local/api/pause", { paused: next });
      showToast(next ? L.toastPaused : L.toastResumed);
      refresh(false);
      return;
    }

    if (act === "switch-mode") {
      const mode = actEl.dataset.mode;
      await apiPost("/_local/api/config", { security_profile: mode });
      const mObj = L.modes.find(x => x.id === mode);
      showToast(L.toastModeSwitched(mObj ? mObj.name : mode));
      refresh(false);
      return;
    }

    if (act === "select-ob-mode") {
      obSelectedMode = actEl.dataset.mode;
      renderOnboardingModes();
      return;
    }

    if (act === "complete-onboarding") {
      setDlgErr("ob-err", "");
      const ws = (document.getElementById("ob-ws-input").value || "").trim();
      if (!ws) { setDlgErr("ob-err", L.obNeedWs); return; }
      await apiPost("/_local/api/config", { workspace_root: ws, security_profile: obSelectedMode, complete_setup: true });
      showToast(L.obDone);
      await refresh(false);
      setView("overview");
      return;
    }

    if (act === "open-folder") {
      const target = actEl.dataset.target || "workspace";
      const initP = target === "onboarding"
        ? document.getElementById("ob-ws-input").value.trim()
        : (target === "mount" ? document.getElementById("mdlg-path").value.trim()
        : (target === "hub-cwd" ? document.getElementById("ha-cwd").value.trim() : undefined));
      await openFolderPicker(target, initP);
      return;
    }
    if (act === "fp-up") { await loadFolderPath(fpState.parent); return; }
    if (act === "fp-go") { await loadFolderPath(document.getElementById("fp-path-input").value.trim()); return; }
    if (act === "fp-enter") { await loadFolderPath(actEl.dataset.path); return; }
    if (act === "fp-select") { await selectCurrentFolder(); return; }

    if (act === "toggle-broad-roots") {
      const next = !(latestData && latestData.allow_broad_roots);
      await apiPost("/_local/api/config", { allow_broad_roots: next });
      showToast(next ? L.toastBroadOn : L.toastBroadOff);
      refresh(false);
      return;
    }
    if (act === "mount-all-drives") {
      await apiPost("/_local/api/config", { mount_all_drives: true });
      showToast(L.toastDrivesMounted);
      refresh(false);
      return;
    }
    if (act === "open-add-mount") {
      setDlgErr("mdlg-err", "");
      document.getElementById("mdlg-path").value = "";
      document.getElementById("mdlg-alias").value = "";
      document.getElementById("mdlg-mode").value = "rw";
      openModal("mount-dialog");
      return;
    }

    if (act === "save-mount") {
      setDlgErr("mdlg-err", "");
      const path = document.getElementById("mdlg-path").value.trim();
      const alias = document.getElementById("mdlg-alias").value.trim();
      const mode = document.getElementById("mdlg-mode").value === "ro" ? "ro" : "rw";
      if (!path || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(alias)) {
        setDlgErr("mdlg-err", L.mdlgNeedBoth);
        return;
      }
      const mounts = normalizeMounts(latestData);
      if (mounts.some(m => m.alias.toLowerCase() === alias.toLowerCase())) {
        setDlgErr("mdlg-err", L.mdlgDupAlias);
        return;
      }
      mounts.push({ alias, path, mode });
      try {
        await apiPost("/_local/api/config", { extra_mounts: mounts });
        closeModal("mount-dialog");
        showToast(L.toastMountsUpdated);
        refresh(false);
      } catch (e) { setDlgErr("mdlg-err", e.message); }
      return;
    }

    if (act === "toggle-mount-mode") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).map(m =>
        m.alias === alias ? { ...m, mode: (m.mode === "ro" ? "rw" : "ro") } : m
      );
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "remove-mount") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).filter(m => m.alias !== alias);
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "open-hub-discover") { await openHubDiscover(); return; }
    if (act === "hub-do-import") { await doHubImport(); return; }

    if (act === "open-hub-add") {
      setDlgErr("ha-err", "");
      document.getElementById("ha-name").value = "";
      document.getElementById("ha-cmd").value = "";
      document.getElementById("ha-args").value = "";
      document.getElementById("ha-cwd").value = "";
      document.getElementById("ha-env").value = "";
      document.getElementById("ha-json").value = "";
      document.getElementById("ha-mode").value = "direct";
      document.getElementById("ha-ro").checked = false;
      openModal("hub-add-dialog");
      return;
    }
    if (act === "hub-do-upsert") { await doHubUpsert(); return; }

    if (act === "hub-toggle-enable") {
      const name = actEl.dataset.name;
      const enabled = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { enabled });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-set-mode") {
      const name = actEl.dataset.name;
      const mode = actEl.dataset.mode === "catalog" ? "catalog" : "direct";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { mode });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-toggle-ro") {
      const name = actEl.dataset.name;
      const read_only = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { read_only });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-batch") {
      const batchAct = actEl.dataset.batch || "optimize_smart";
      actEl.disabled = true;
      try {
        const res = await apiPost("/_local/api/hub/batch", { action: batchAct });
        if (batchAct === "refresh_all") {
          showToast(L.toastHubRefreshAll(res.succeeded ?? 0, res.total ?? 0));
        } else {
          showToast(L.toastHubOptimized(res.changed_count ?? 0));
        }
        refresh(false);
      } finally {
        actEl.disabled = false;
      }
      return;
    }
    if (act === "hub-refresh") {
      const name = actEl.dataset.name;
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/refresh", {});
      showToast(L.toastHubRefreshed(name));
      refresh(false);
      return;
    }
    if (act === "hub-delete") {
      const name = actEl.dataset.name;
      openConfirm(L.hubDelConfirmTitle(name), L.hubDelConfirmDesc, L.hubDelete, async () => {
        await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/delete", {});
        showToast(L.toastHubDeleted(name));
        refresh(false);
      });
      return;
    }

    if (act === "proc-ctrlc") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: "", send_ctrl_c: true });
      showToast(L.toastProcCtrlC);
      refresh(false);
      return;
    }
    if (act === "proc-stop") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/stop", {});
      showToast(L.toastProcStopped);
      refresh(false);
      return;
    }
    if (act === "copy-snippet") {
      await navigator.clipboard.writeText(buildConnectSnippet(connectTab));
      showToast(L.toastCopiedSnippet);
      return;
    }

    if (act === "job-log") {
      await openJobLog(actEl.dataset.id);
      return;
    }

    if (act === "job-log-copy") {
      const txt = document.getElementById("job-log-pre").textContent || "";
      await navigator.clipboard.writeText(txt);
      showToast(L.toastCopiedLog);
      return;
    }

    if (act === "job-log-cancel" && activeJobLogId) {
      await apiPost("/_local/api/jobs/" + encodeURIComponent(activeJobLogId) + "/cancel", {});
      showToast(L.toastCancelled(activeJobLogId));
      await fetchJobLogOnce(activeJobLogId, false);
      refresh(false);
      return;
    }

    if (act === "cancel-job") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/jobs/" + encodeURIComponent(id) + "/cancel", {});
      showToast(L.toastCancelled(id));
      refresh(false);
      return;
    }
    if (act === "cp-diff") { await openCheckpointDiff(actEl.dataset.id); return; }
    if (act === "cp-restore") { await triggerCheckpointRestore(actEl.dataset.id); return; }
    if (act === "diff-trigger-restore" && activeDiffCpId) { await triggerCheckpointRestore(activeDiffCpId); return; }
  } catch (e) {
    if (act === "complete-onboarding") setDlgErr("ob-err", e.message);
    else showToast(L.toastErr(e.message));
  }
});

// Input & Form Handlers
document.getElementById("audit-search").addEventListener("input", renderAuditOnly);
document.getElementById("fp-filter-input").addEventListener("input", renderFolderList);
document.getElementById("fp-path-input").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    loadFolderPath(ev.target.value.trim());
  }
});

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest("[data-proc-input]");
  if (inp) procDrafts.set(inp.dataset.procInput, inp.value);
});

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("[data-proc-form]");
  if (!form) return;
  ev.preventDefault();
  const id = form.dataset.procForm;
  const inp = form.querySelector("[data-proc-input]");
  if (!inp) return;
  const val = inp.value;
  try {
    await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: val + "\n", send_ctrl_c: false });
    inp.value = "";
    procDrafts.set(id, "");
    showToast(tr().toastProcSent);
    refresh(false);
  } catch (e) {
    showToast(tr().toastErr(e.message));
  }
});

// Track <details> open states across polls
document.addEventListener("toggle", (ev) => {
  const el = ev.target;
  if (!(el instanceof HTMLDetailsElement)) return;
  if (el.dataset.jobId) {
    if (el.open) openJobIds.add(el.dataset.jobId);
    else openJobIds.delete(el.dataset.jobId);
  }
  if (el.dataset.auditKey) {
    if (el.open) openAuditKeys.add(el.dataset.auditKey);
    else openAuditKeys.delete(el.dataset.auditKey);
  }
}, true);

// Cross-tab Sync & Smart Visibility/Dialog-Aware Polling
window.addEventListener("storage", (ev) => {
  if (ev.key === "gembridge-theme") applyTheme(ev.newValue || "light", false);
  if (ev.key === "gembridge-lang") {
    currentLang = (ev.newValue === "en") ? "en" : "zh";
    resetSigs();
    applyStaticLabels();
    if (latestData) render(latestData);
  }
});

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !document.querySelector("dialog[open]")) {
    refresh(false);
  }
});

wireAllDialogs();
applyTheme(document.documentElement.dataset.theme || "light", false);
applyStaticLabels();
syncVisibleView();
refresh(false);
setInterval(() => {
  if (document.hidden || document.querySelector("dialog[open]")) return;
  refresh(false);
}, 2000);
</script>
</body>
</html>"""


def _render_dashboard_html(ui_csrf: str) -> str:
    return _DASHBOARD_TEMPLATE.replace("__UI_CSRF_JSON__", json.dumps(ui_csrf))


async def _invoke_cb(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Invoke a sync or async callback safely without blocking the event loop."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args, **kwargs)
    res = await asyncio.to_thread(fn, *args, **kwargs)
    if inspect.isawaitable(res):
        return await res
    return res


async def _read_json_object(request: Request) -> tuple[dict[str, Any] | None, Response | None]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}, None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_NO_STORE)
    if not isinstance(obj, dict):
        return None, JSONResponse({"ok": False, "error": "JSON body must be an object"}, status_code=400, headers=_NO_STORE)
    return obj, None


def _result_response(res: Any, *, default_error_status: int = 400) -> JSONResponse:
    if isinstance(res, dict):
        out = dict(res)
        explicit_status = out.pop("status_code", None)
        ok = bool(out.setdefault("ok", True))
        status = int(explicit_status) if isinstance(explicit_status, int) else (200 if ok else default_error_status)
        return JSONResponse(out, status_code=status, headers=_NO_STORE)
    return JSONResponse({"ok": True, "result": res}, status_code=200, headers=_NO_STORE)


def build_local_ui_routes(
    *,
    bind_port: int,
    api_token: str | Callable[[], str],
    get_overview: Callable[[], dict[str, Any]],
    set_writes_paused: Callable[[bool], bool],
    cancel_job: Callable[[str], Awaitable[dict[str, Any]]],
    get_job_output: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    revoke_all_oauth: Callable[[], int],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    update_config: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    browse_fs: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    write_proc: Callable[[str, str, bool], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    stop_proc: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    diff_checkpoint: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    restore_checkpoint: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_discover: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_upsert: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_import: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_toggle: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_refresh: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_delete: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_batch: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
) -> list[Route]:
    """Build loopback-only Local Control Center & local control API routes."""
    ui_csrf = secrets.token_urlsafe(32)
    page_html = _render_dashboard_html(ui_csrf)

    def _guard_local(request: Request, *, require_csrf: bool = False) -> Response | None:
        if not is_strict_local_request(request, bind_port):
            return Response(status_code=404)
        if require_csrf:
            if not _is_valid_local_origin(request, bind_port):
                return JSONResponse({"ok": False, "error": "Invalid local origin"}, status_code=403, headers=_NO_STORE)
            got = (request.headers.get("x-gembridge-ui-csrf") or "").strip()
            if not got or not hmac.compare_digest(got, ui_csrf):
                return JSONResponse({"ok": False, "error": "Invalid UI CSRF token"}, status_code=403, headers=_NO_STORE)
        return None

    def _not_configured(feature: str) -> JSONResponse:
        return JSONResponse(
            {"ok": False, "error": f"Feature not enabled on this gateway instance: {feature}"},
            status_code=501,
            headers=_NO_STORE,
        )

    async def handle_ui(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        return HTMLResponse(
            page_html,
            status_code=200,
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            },
        )

    async def handle_overview(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        data = await _invoke_cb(get_overview)
        return JSONResponse(data, headers=_NO_STORE)

    async def handle_pause(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        paused = bool((body or {}).get("paused", False))
        cur = await _invoke_cb(set_writes_paused, paused)
        audit_event("127.0.0.1", "POST", "/_local/api/pause", 200, {"writes_paused": bool(cur)})
        return JSONResponse({"ok": True, "writes_paused": bool(cur)}, headers=_NO_STORE)

    async def handle_token(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        tok = api_token() if callable(api_token) else api_token
        audit_event("127.0.0.1", "POST", "/_local/api/token", 200, {"action": "copied_local"})
        return JSONResponse({"ok": True, "token": tok}, headers=_NO_STORE)

    async def handle_job_output(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        if get_job_output is None:
            return _not_configured("get_job_output")
        jid = (request.path_params.get("job_id") or "").strip()
        if not jid:
            return JSONResponse({"ok": False, "error": "Missing job_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(get_job_output, jid)
        return _result_response(res, default_error_status=404)

    async def handle_cancel_job(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        jid = (request.path_params.get("job_id") or "").strip()
        if not jid:
            return JSONResponse({"ok": False, "error": "Missing job_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(cancel_job, jid)
        return _result_response(res, default_error_status=404)

    async def handle_revoke_oauth(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        revoked = await _invoke_cb(revoke_all_oauth)
        audit_event("127.0.0.1", "POST", "/_local/api/oauth/revoke", 200, {"revoked_tokens": revoked})
        return JSONResponse({"ok": True, "revoked_tokens": revoked}, headers=_NO_STORE)

    async def handle_update_config(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if update_config is None:
            return _not_configured("update_config")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(update_config, payload)
        except ValueError as exc:
            audit_event("127.0.0.1", "POST", "/_local/api/config", 400, {"keys": sorted(payload.keys()), "error": str(exc)})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_meta: dict[str, Any] = {"keys": sorted(payload.keys())}
        if "security_profile" in payload:
            audit_meta["security_profile"] = str(payload["security_profile"])
        audit_event("127.0.0.1", "POST", "/_local/api/config", resp.status_code, audit_meta)
        return resp

    async def handle_browse_fs(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if browse_fs is None:
            return _not_configured("browse_fs")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        raw_path = str((body or {}).get("path") or "")
        try:
            res = await _invoke_cb(browse_fs, raw_path)
        except (ValueError, OSError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        return _result_response(res, default_error_status=400)

    async def handle_write_proc(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if write_proc is None:
            return _not_configured("write_proc")
        proc_id = (request.path_params.get("proc_id") or "").strip()
        if not proc_id:
            return JSONResponse({"ok": False, "error": "Missing proc_id"}, status_code=400, headers=_NO_STORE)
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        text = str(payload.get("input") if "input" in payload else payload.get("data", ""))
        send_ctrl_c = bool(payload.get("send_ctrl_c", False))
        try:
            res = await _invoke_cb(write_proc, proc_id, text, send_ctrl_c)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/procs/{proc_id}/write", resp.status_code, {"proc_id": proc_id, "ctrl_c": send_ctrl_c})
        return resp

    async def handle_stop_proc(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if stop_proc is None:
            return _not_configured("stop_proc")
        proc_id = (request.path_params.get("proc_id") or "").strip()
        if not proc_id:
            return JSONResponse({"ok": False, "error": "Missing proc_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(stop_proc, proc_id)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/procs/{proc_id}/stop", resp.status_code, {"proc_id": proc_id})
        return resp

    async def handle_diff_checkpoint(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if diff_checkpoint is None:
            return _not_configured("diff_checkpoint")
        cp_id = (request.path_params.get("cp_id") or "").strip()
        if not cp_id:
            return JSONResponse({"ok": False, "error": "Missing cp_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(diff_checkpoint, cp_id)
        return _result_response(res, default_error_status=404)

    async def handle_restore_checkpoint(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if restore_checkpoint is None:
            return _not_configured("restore_checkpoint")
        cp_id = (request.path_params.get("cp_id") or "").strip()
        if not cp_id:
            return JSONResponse({"ok": False, "error": "Missing cp_id"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(restore_checkpoint, cp_id)
        except ValueError as exc:
            audit_event("127.0.0.1", "POST", f"/_local/api/checkpoints/{cp_id}/restore", 400, {"cp_id": cp_id, "error": str(exc)})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/checkpoints/{cp_id}/restore", resp.status_code, {"cp_id": cp_id})
        return resp

    async def handle_hub_discover(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_discover is None:
            return _not_configured("hub_discover")
        res = await _invoke_cb(hub_discover)
        if isinstance(res, list):
            return JSONResponse({"ok": True, "sources": res}, headers=_NO_STORE)
        return _result_response(res, default_error_status=400)

    async def handle_hub_import(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_import is None:
            return _not_configured("hub_import")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_import, payload)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        names = payload.get("names") if isinstance(payload.get("names"), list) else []
        audit_event("127.0.0.1", "POST", "/_local/api/hub/import", resp.status_code, {"names": [str(x) for x in names[:20]]})
        return resp

    async def handle_hub_upsert(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_upsert is None:
            return _not_configured("hub_upsert")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_upsert, payload)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_event("127.0.0.1", "POST", "/_local/api/hub/upsert", resp.status_code, {"name": str(payload.get("name") or ""), "mode": str(payload.get("mode") or "")})
        return resp

    async def handle_hub_toggle(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_toggle is None:
            return _not_configured("hub_toggle")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_toggle, name, payload)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/hub/{name}/toggle", resp.status_code, {"name": name, "keys": sorted(payload.keys())})
        return resp

    async def handle_hub_refresh(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_refresh is None:
            return _not_configured("hub_refresh")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(hub_refresh, name)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/hub/{name}/refresh", resp.status_code, {"name": name})
        return resp

    async def handle_hub_delete(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_delete is None:
            return _not_configured("hub_delete")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(hub_delete, name)
        resp = _result_response(res, default_error_status=404)
        audit_event("127.0.0.1", "POST", f"/_local/api/hub/{name}/delete", resp.status_code, {"name": name})
        return resp

    async def handle_hub_batch(request: Request) -> Response:
        blocked = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_batch is None:
            return _not_configured("hub_batch")
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(hub_batch, payload)
        resp = _result_response(res, default_error_status=400)
        audit_event("127.0.0.1", "POST", "/_local/api/hub/batch", resp.status_code, {"action": str(payload.get("action", ""))[:40]})
        return resp

    return [
        Route("/ui", handle_ui, methods=["GET"]),
        Route("/_local/api/overview", handle_overview, methods=["GET"]),
        Route("/_local/api/pause", handle_pause, methods=["POST"]),
        Route("/_local/api/token", handle_token, methods=["POST"]),
        Route("/_local/api/jobs/{job_id}/output", handle_job_output, methods=["GET"]),
        Route("/_local/api/jobs/{job_id}/cancel", handle_cancel_job, methods=["POST"]),
        Route("/_local/api/oauth/revoke", handle_revoke_oauth, methods=["POST"]),
        Route("/_local/api/config", handle_update_config, methods=["POST"]),
        Route("/_local/api/fs/browse", handle_browse_fs, methods=["POST"]),
        Route("/_local/api/procs/{proc_id}/write", handle_write_proc, methods=["POST"]),
        Route("/_local/api/procs/{proc_id}/stop", handle_stop_proc, methods=["POST"]),
        Route("/_local/api/checkpoints/{cp_id}/diff", handle_diff_checkpoint, methods=["POST"]),
        Route("/_local/api/checkpoints/{cp_id}/restore", handle_restore_checkpoint, methods=["POST"]),
        Route("/_local/api/hub/discover", handle_hub_discover, methods=["POST"]),
        Route("/_local/api/hub/import", handle_hub_import, methods=["POST"]),
        Route("/_local/api/hub/upsert", handle_hub_upsert, methods=["POST"]),
        Route("/_local/api/hub/batch", handle_hub_batch, methods=["POST"]),
        Route("/_local/api/hub/{name}/toggle", handle_hub_toggle, methods=["POST"]),
        Route("/_local/api/hub/{name}/refresh", handle_hub_refresh, methods=["POST"]),
        Route("/_local/api/hub/{name}/delete", handle_hub_delete, methods=["POST"]),
    ]
