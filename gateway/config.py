#!/usr/bin/env python3
"""
Centralized configuration loader for local-agent-gateway-kit.

Resolution order (highest precedence first):
1. Process environment variables
2. `LAGK_HOME/gateway.env` (or `LAGK_ENV_FILE`)
3. `<repo_root>/gateway.env` (if present for local dev/testing)
4. Safe generic defaults anchored under `~/.local-agent-gateway`

Never prints or logs secret values.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent


def _strip_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def resolve_home() -> Path:
    raw = os.environ.get("LAGK_HOME", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    local_env = REPO_ROOT / "gateway.env"
    if local_env.exists():
        return REPO_ROOT.resolve()
    return (Path.home() / ".local-agent-gateway").resolve()


def resolve_env_file(home: Path | None = None) -> Path:
    override = os.environ.get("LAGK_ENV_FILE", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    base = home or resolve_home()
    return base / "gateway.env"


def parse_env_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, v = line.split("=", 1)
        key = k.strip()
        if key:
            data[key] = _strip_quotes(v)
    return data


def get_setting(key: str, default: str = "", *, home: Path | None = None) -> str:
    val = os.environ.get(key)
    if val is not None and val.strip() != "":
        return val.strip()
    env_map = parse_env_file(resolve_env_file(home))
    if key in env_map and env_map[key].strip() != "":
        return env_map[key].strip()
    return default


def get_workspace_root(home: Path | None = None) -> Path:
    raw = get_setting("TASK_GATEWAY_WORKSPACE_ROOT", "", home=home) or get_setting(
        "LSM_WORKSPACE_ROOT", "", home=home
    )
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.cwd().resolve()


def get_retro_root(home: Path | None = None) -> Path:
    base = home or resolve_home()
    raw = get_setting("TASK_GATEWAY_RETRO_ROOT", "", home=home)
    if raw:
        return Path(raw).expanduser().resolve()
    return (base / "retrospectives").resolve()


def get_extra_dirs(home: Path | None = None) -> tuple[Path, ...]:
    raw = get_setting("LAGK_EXTRA_DIRS", "", home=home)
    if not raw:
        return ()
    parts = [p.strip() for p in re.split(r"[;,]+", raw) if p.strip()]
    return tuple(Path(p).expanduser().resolve() for p in parts)


def get_bind_port(home: Path | None = None) -> int:
    raw = get_setting("TASK_GATEWAY_PORT", "8787", home=home)
    try:
        port = int(raw)
        if 1024 <= port <= 65535:
            return port
    except ValueError:
        pass
    return 8787


def find_real_rg(shim_dir: Path | None = None) -> str | None:
    """Locate the real ripgrep binary while avoiding recursion into our own shim_dir."""
    explicit = os.environ.get("LAGK_REAL_RG_PATH", "").strip()
    if explicit and Path(explicit).is_file():
        return str(Path(explicit).resolve())

    shim_norm = os.path.normcase(str(shim_dir.resolve())) if shim_dir else ""
    path_entries = os.environ.get("PATH", "").split(os.pathsep)
    names = ("rg.exe", "rg") if os.name == "nt" else ("rg",)
    for entry in path_entries:
        if not entry.strip():
            continue
        ep = Path(entry.strip())
        try:
            if shim_norm and os.path.normcase(str(ep.resolve())) == shim_norm:
                continue
        except OSError:
            continue
        for name in names:
            cand = ep / name
            if cand.is_file():
                return str(cand.resolve())

    for fallback in (
        Path.home() / ".local" / "bin" / ("rg.exe" if os.name == "nt" else "rg"),
        Path("/usr/local/bin/rg"),
        Path("/usr/bin/rg"),
    ):
        if fallback.is_file():
            return str(fallback.resolve())
    return shutil.which("rg")


SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"LOCAL_SHELL_MCP_[A-Z0-9_]+=\S+"),
    re.compile(r"TASK_GATEWAY_TOKEN=\S+"),
]


def redact_secrets(text: str, extra_tokens: tuple[str, ...] = ()) -> str:
    if not text:
        return ""
    out = text
    for tok in extra_tokens:
        if tok and len(tok) >= 12:
            out = out.replace(tok, "[REDACTED_GATEWAY_TOKEN]")
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out
