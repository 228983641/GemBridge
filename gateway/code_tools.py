#!/usr/bin/env python3
"""
Zero-dependency code intelligence & bounded workspace search helpers for GemBridge.

Provides:
- `extract_code_outline`: Python AST + multi-language regex symbol/heading outline
- `find_closest_patch_hint`: difflib sliding-window hint when files_patch returns 409
- `glob_workspace_files`: fast bounded recursive glob matching with brace expansion
- `clean_terminal_output`: strips PowerShell CLIXML progress noise, ANSI codes, and CR spinners
"""

from __future__ import annotations

import ast
import difflib
import fnmatch
import html
import os
from pathlib import Path
import re
import time
from typing import Any, Callable
import xml.etree.ElementTree as ET

_BRACE_RE = re.compile(r"\{([^{}]+)\}")

_TS_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
    ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=")),
    ("enum", re.compile(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)")),
    ("function", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\*?\s+([A-Za-z_$][\w$]*)")),
    ("const_fn", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>")),
)

_GO_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("method", re.compile(r"^\s*func\s+\([^)]+\)\s+([A-Za-z_]\w*)\s*\(")),
    ("function", re.compile(r"^\s*func\s+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")),
    ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b")),
)

_RUST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mod", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)")),
    ("struct", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)")),
    ("enum", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_]\w*)")),
    ("trait", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_]\w*)")),
    ("impl", re.compile(r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+([A-Za-z_][\w:<>,\s]*?)\s*(?:where|\{)")),
    ("function", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_]\w*)")),
)

_CLINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("class", re.compile(r"^\s*(?:public|private|protected|internal|final|abstract|sealed|data|open|static|\s)*(?:class|interface|enum|record|struct|protocol|actor)\s+([A-Za-z_]\w*)")),
    ("function", re.compile(r"^\s*(?:public|private|protected|internal|static|final|override|virtual|async|inline|extern|func|fun|\s)+(?:[\w<>\[\]*&:,?]+\s+)+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:\{|->|where|:|\s*$)")),
)

_PY_FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("class", re.compile(r"^(\s*)class\s+([A-Za-z_]\w*)")),
    ("function", re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)")),
)


def _trim_sig(line: str, max_chars: int = 120) -> str:
    s = line.strip()
    if len(s) > max_chars:
        return s[: max_chars - 3] + "..."
    return s


def _outline_python_ast(text: str, max_symbols: int) -> list[dict[str, Any]] | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    lines = text.splitlines()
    symbols: list[dict[str, Any]] = []

    def _visit(nodes: list[ast.stmt], parent: str = "", *, fn_depth: int = 0) -> None:
        for node in nodes:
            if len(symbols) >= max_symbols:
                return
            if isinstance(node, ast.ClassDef):
                full_name = f"{parent}.{node.name}" if parent else node.name
                dec_lines = [getattr(d, "lineno", node.lineno) for d in getattr(node, "decorator_list", ())]
                start_ln = min([node.lineno, *dec_lines])
                sig = _trim_sig(lines[node.lineno - 1]) if 1 <= node.lineno <= len(lines) else f"class {node.name}:"
                symbols.append(
                    {
                        "kind": "class",
                        "name": full_name,
                        "line": node.lineno,
                        "start_line": start_ln,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                        "signature": sig,
                    }
                )
                _visit(node.body, full_name, fn_depth=fn_depth)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                full_name = f"{parent}.{node.name}" if parent else node.name
                dec_lines = [getattr(d, "lineno", node.lineno) for d in getattr(node, "decorator_list", ())]
                start_ln = min([node.lineno, *dec_lines])
                is_async = isinstance(node, ast.AsyncFunctionDef)
                if fn_depth > 0:
                    kind = "nested_async_function" if is_async else "nested_function"
                elif parent:
                    kind = "method"
                else:
                    kind = "async_function" if is_async else "function"
                sig = _trim_sig(lines[node.lineno - 1]) if 1 <= node.lineno <= len(lines) else f"def {node.name}(...):"
                symbols.append(
                    {
                        "kind": kind,
                        "name": full_name,
                        "line": node.lineno,
                        "start_line": start_ln,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                        "signature": sig,
                    }
                )
                if fn_depth < 1:
                    _visit(node.body, full_name, fn_depth=fn_depth + 1)

    _visit(tree.body)
    return symbols


def extract_code_outline(path: Path, text: str, *, max_symbols: int = 200) -> dict[str, Any]:
    """Extract classes, functions, headings, or top-level keys without external dependencies."""
    ext = path.suffix.lower()
    lines = text.splitlines()
    total_lines = len(lines)
    symbols: list[dict[str, Any]] = []
    parser = "regex"

    if ext in (".py", ".pyi"):
        ast_syms = _outline_python_ast(text, max_symbols)
        if ast_syms is not None:
            symbols = ast_syms
            parser = "python_ast"
        else:
            for idx, ln in enumerate(lines, 1):
                if len(symbols) >= max_symbols:
                    break
                for kind, pat in _PY_FALLBACK_PATTERNS:
                    m = pat.match(ln)
                    if m:
                        indent = len(m.group(1))
                        symbols.append(
                            {
                                "kind": "method" if (kind == "function" and indent > 0) else kind,
                                "name": m.group(2),
                                "line": idx,
                                "signature": _trim_sig(ln),
                            }
                        )
                        break
    elif ext in (".md", ".mdx", ".markdown"):
        parser = "markdown"
        in_fence = False
        for idx, ln in enumerate(lines, 1):
            if len(symbols) >= max_symbols:
                break
            st = ln.lstrip()
            if st.startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            m = re.match(r"^(#{1,4})\s+(.+?)\s*$", ln)
            if m:
                symbols.append(
                    {
                        "kind": f"h{len(m.group(1))}",
                        "name": _trim_sig(m.group(2), 100),
                        "line": idx,
                        "signature": _trim_sig(ln, 120),
                    }
                )
    elif ext == ".json":
        parser = "json_keys"
        for idx, ln in enumerate(lines, 1):
            if len(symbols) >= max_symbols:
                break
            m = re.match(r'^\s{1,2}"([^"]{1,80})"\s*:', ln)
            if m:
                symbols.append({"kind": "key", "name": m.group(1), "line": idx, "signature": _trim_sig(ln, 100)})
    elif ext in (".yml", ".yaml"):
        parser = "yaml_keys"
        for idx, ln in enumerate(lines, 1):
            if len(symbols) >= max_symbols:
                break
            m = re.match(r"^([A-Za-z0-9_.-]{1,80})\s*:", ln)
            if m and not ln.startswith("#"):
                symbols.append({"kind": "key", "name": m.group(1), "line": idx, "signature": _trim_sig(ln, 100)})
    else:
        if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"):
            patterns = _TS_JS_PATTERNS
            parser = "ts_js"
        elif ext == ".go":
            patterns = _GO_PATTERNS
            parser = "go"
        elif ext == ".rs":
            patterns = _RUST_PATTERNS
            parser = "rust"
        else:
            patterns = _CLINE_PATTERNS
            parser = "generic"

        skip_names = {"if", "for", "while", "switch", "catch", "return", "else", "sizeof"}
        for idx, ln in enumerate(lines, 1):
            if len(symbols) >= max_symbols:
                break
            if not ln.strip() or ln.lstrip().startswith(("//", "/*", "*", "#")):
                continue
            for kind, pat in patterns:
                m = pat.match(ln)
                if m:
                    name = m.group(1).strip()
                    if name.lower() not in skip_names:
                        symbols.append(
                            {
                                "kind": kind,
                                "name": name,
                                "line": idx,
                                "signature": _trim_sig(ln),
                            }
                        )
                    break

    return {
        "parser": parser,
        "total_lines": total_lines,
        "count": len(symbols),
        "truncated": len(symbols) >= max_symbols,
        "symbols": symbols,
    }


_BRACE_LANG_EXTS = frozenset(
    {
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
        ".go", ".rs", ".java", ".cs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        ".swift", ".kt", ".kts", ".dart", ".php", ".sol",
    }
)


def _scan_brace_block_end(lines: list[str], start_line: int, max_scan_lines: int = 2000) -> int | None:
    """Find closing '}' line for a brace-delimited symbol starting at 1-based start_line."""
    n_lines = len(lines)
    limit_idx = min(n_lines, start_line - 1 + max_scan_lines)
    depth = 0
    seen_open = False
    in_block_comment = False
    for idx in range(max(0, start_line - 1), limit_idx):
        ln = lines[idx]
        i = 0
        ln_len = len(ln)
        in_str = ""
        while i < ln_len:
            ch = ln[i]
            nxt = ln[i + 1] if i + 1 < ln_len else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = ""
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch in ('"', "'", "`"):
                in_str = ch
                i += 1
                continue
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}" and seen_open:
                depth -= 1
                if depth <= 0:
                    return idx + 1
            i += 1
        if not seen_open and (idx - (start_line - 1)) >= 6:
            return None
    return None


def resolve_symbol_range(path: Path, text: str, symbol: str) -> dict[str, Any]:
    """Resolve a symbol name (class, function, method, or heading) to an exact 1-based [start_line, end_line]."""
    query = str(symbol or "").strip()
    if not query:
        return {"ok": False, "code": "invalid_symbol", "error": "'symbol' must be a non-empty string"}
    outline = extract_code_outline(path, text, max_symbols=500)
    syms: list[dict[str, Any]] = outline.get("symbols") or []
    lines = text.splitlines()
    total_lines = len(lines)
    parser = str(outline.get("parser") or "regex")

    if not syms:
        return {
            "ok": False,
            "code": "symbol_not_found",
            "error": f"No symbols extracted from {path.name} ({parser}); use start_line/end_line instead.",
            "available_symbols": [],
        }

    # 1. Exact match -> 2. Unique case-insensitive match -> 3. Unique '.suffix' match
    matches = [s for s in syms if s.get("name") == query]
    if not matches:
        q_low = query.lower()
        ci = [s for s in syms if str(s.get("name") or "").lower() == q_low]
        if ci:
            matches = ci
    if not matches:
        suffix = f".{query}"
        suf = [s for s in syms if str(s.get("name") or "").endswith(suffix)]
        if not suf:
            suffix_low = suffix.lower()
            suf = [s for s in syms if str(s.get("name") or "").lower().endswith(suffix_low)]
        if suf:
            matches = suf

    if not matches:
        names = [str(s.get("name") or "") for s in syms if s.get("name")]
        close = difflib.get_close_matches(query, names, n=8, cutoff=0.45)
        avail = close if close else names[:12]
        return {
            "ok": False,
            "code": "symbol_not_found",
            "error": f"Symbol {query!r} not found in {path.name}.",
            "available_symbols": avail,
        }
    if len(matches) > 1:
        return {
            "ok": False,
            "code": "symbol_ambiguous",
            "error": f"Symbol {query!r} matched {len(matches)} definitions; pass a qualified name or explicit line range.",
            "matches": [
                {"name": m.get("name"), "kind": m.get("kind"), "line": m.get("line")}
                for m in matches[:10]
            ],
        }

    hit = matches[0]
    start_ln = max(1, int(hit.get("start_line") or hit.get("line") or 1))
    end_ln_raw = hit.get("end_line")
    if isinstance(end_ln_raw, int) and end_ln_raw >= start_ln:
        end_ln = min(total_lines, end_ln_raw)
    else:
        ext = path.suffix.lower()
        idx_in_syms = syms.index(hit)
        end_ln = total_lines
        if parser == "markdown":
            lvl = int(str(hit.get("kind") or "h1")[1:] or 1) if str(hit.get("kind") or "").startswith("h") else 1
            for nxt in syms[idx_in_syms + 1 :]:
                nk = str(nxt.get("kind") or "")
                if nk.startswith("h") and nk[1:].isdigit() and int(nk[1:]) <= lvl:
                    end_ln = max(start_ln, int(nxt["line"]) - 1)
                    break
        elif ext in _BRACE_LANG_EXTS:
            brace_end = _scan_brace_block_end(lines, start_ln)
            if brace_end is not None and brace_end >= start_ln:
                end_ln = min(total_lines, brace_end)
            elif idx_in_syms + 1 < len(syms):
                end_ln = max(start_ln, int(syms[idx_in_syms + 1]["line"]) - 1)
        elif idx_in_syms + 1 < len(syms):
            end_ln = max(start_ln, int(syms[idx_in_syms + 1]["line"]) - 1)

    return {
        "ok": True,
        "symbol": {
            "name": hit.get("name"),
            "kind": hit.get("kind"),
            "line": int(hit.get("line") or start_ln),
            "start_line": start_ln,
            "end_line": min(total_lines, max(start_ln, end_ln)),
            "parser": parser,
        },
        "total_lines": total_lines,
    }


def find_closest_patch_hint(text: str, target: str, *, max_file_chars: int = 1048576) -> str:
    """Return a concise fuzzy-match line hint when files_patch fails with 409 target not found."""
    if not text or not target or len(text) > max_file_chars or len(target) > 16384:
        return "Re-read the surrounding lines with files_read and pass the exact existing target text."

    file_lines = text.splitlines()
    target_lines = target.splitlines()
    if not file_lines or not target_lines:
        return "Re-read the file with files_read and pass the exact existing target text."

    win = len(target_lines)
    norm_target = "\n".join(ln.strip() for ln in target_lines)
    if not norm_target.strip():
        return "Re-read the file with files_read and pass a non-whitespace target block."

    # Limit candidate scan cost on larger files
    first_nonempty = next((ln.strip() for ln in target_lines if ln.strip()), "")
    best_ratio = 0.0
    best_start = 0

    max_starts = max(1, len(file_lines) - win + 1)
    step = 1 if max_starts <= 800 else max(1, max_starts // 800)
    candidate_starts: list[int] = list(range(0, max_starts, step))
    if first_nonempty:
        needle_tok = first_nonempty[:24]
        for idx, ln in enumerate(file_lines[:max_starts]):
            if needle_tok in ln.strip() and idx not in candidate_starts:
                candidate_starts.append(idx)

    for start in candidate_starts[:1200]:
        chunk = "\n".join(ln.strip() for ln in file_lines[start : start + win])
        ratio = difflib.SequenceMatcher(None, norm_target, chunk, autojunk=False).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_start = start

    if best_ratio < 0.45:
        return "Target block not found. Use files_search or files_read to verify exact lines before retrying files_patch."

    end_line = min(len(file_lines), best_start + win)
    preview_lines = file_lines[best_start : min(end_line, best_start + 6)]
    preview = "\n".join(f"L{best_start + 1 + i}: {ln[:120]}" for i, ln in enumerate(preview_lines))
    if len(preview) > 420:
        preview = preview[:417] + "..."
    pct = int(round(best_ratio * 100))
    return f"Closest match near L{best_start + 1}-L{end_line} ({pct}% similar):\n{preview}"


def _expand_braces(pat: str) -> list[str]:
    m = _BRACE_RE.search(pat)
    if not m:
        return [pat]
    alts = [a.strip() for a in m.group(1).split(",") if a.strip()][:16]
    if not alts:
        return [pat]
    return [f"{pat[:m.start()]}{a}{pat[m.end():]}" for a in alts]


def _compile_glob_variants(raw_pat: str) -> tuple[bool, list[str], bool]:
    s = raw_pat.replace("\\", "/").strip()
    if s.startswith("./"):
        s = s[2:]
    negate = False
    if s.startswith("!"):
        negate = True
        s = s[1:]
    has_slash = "/" in s
    variants: list[str] = []
    for exp in _expand_braces(s):
        variants.append(exp)
        if "/**/" in exp:
            variants.append(exp.replace("/**/", "/"))
        if exp.startswith("**/"):
            variants.append(exp[3:])
    return negate, variants, has_slash


def glob_workspace_files(
    root: Path,
    base_dir: Path,
    pattern: str,
    *,
    max_results: int = 200,
    max_scanned: int = 15000,
    timeout_s: float = 10.0,
    is_sensitive_fn: Callable[[Path, str], bool],
    is_link_fn: Callable[[Path], bool],
    skip_dirs: frozenset[str],
    rel_prefix: str = "",
) -> tuple[list[str], bool]:
    """Bounded recursive filename/path glob search strictly inside root."""
    negate, variants, has_slash = _compile_glob_variants(pattern)
    deadline = time.monotonic() + timeout_s
    matches: list[str] = []
    scanned = 0
    truncated = False

    def _fmt(rel_posix: str) -> str:
        return f"{rel_prefix}/{rel_posix}" if (rel_prefix and rel_posix) else (rel_prefix or rel_posix)

    def _matches(name: str, rel_from_base: str, rel_from_root: str) -> bool:
        cands = (rel_from_base, rel_from_root) if has_slash else (name, rel_from_base)
        hit = any(fnmatch.fnmatch(c, v) for v in variants for c in cands)
        return (not hit) if negate else hit

    stack: list[Path] = [base_dir]
    while stack:
        if len(matches) >= max_results or scanned >= max_scanned or time.monotonic() >= deadline:
            truncated = True
            break
        cur = stack.pop()
        try:
            children = sorted(cur.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except OSError:
            continue
        subdirs: list[Path] = []
        for child in children:
            if len(matches) >= max_results or scanned >= max_scanned or time.monotonic() >= deadline:
                truncated = True
                break
            scanned += 1
            if is_link_fn(child):
                continue
            c_res = child.resolve(strict=False)
            try:
                c_rel_root = c_res.relative_to(root).as_posix()
                c_rel_base = c_res.relative_to(base_dir).as_posix()
            except ValueError:
                continue
            if is_sensitive_fn(c_res, c_rel_root):
                continue
            if child.is_dir():
                if child.name.lower() in skip_dirs:
                    continue
                subdirs.append(child)
            elif child.is_file():
                try:
                    if os.stat(child).st_nlink > 1:
                        continue
                except OSError:
                    continue
                if _matches(child.name, c_rel_base, c_rel_root):
                    matches.append(_fmt(c_rel_root))
        for sd in reversed(subdirs):
            stack.append(sd)

    return matches, truncated


_CLIXML_BLOCK_RE = re.compile(r"(?:#<\s*CLIXML\r?\n?)?<Objs\b[^>]*>[\s\S]*?</Objs>", re.IGNORECASE)
_CLIXML_UNCLOSED_RE = re.compile(r"(?:#<\s*CLIXML\r?\n?)?<Objs\b[^>]*>[\s\S]*$", re.IGNORECASE)
_CLIXML_S_FALLBACK_RE = re.compile(r'<S\b(?:\s+S="([^"]*)")?[^>]*>([\s\S]*?)</S>', re.IGNORECASE)
_CLIXML_ESC_RE = re.compile(r"_x([0-9A-Fa-f]{4})_")
_CLIXML_HEADER_ONLY_RE = re.compile(r"(?m)^#<\s*CLIXML\r?\n?")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_OTHER_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[()][A-Za-z0-9])")


def _decode_clixml_escapes(val: str) -> str:
    if "_x" not in val:
        return val
    return _CLIXML_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), val)


def _extract_clixml_readable(block: str) -> str:
    start = block.find("<Objs")
    if start < 0:
        start = block.lower().find("<objs")
    xml_text = block[start:] if start >= 0 else block
    chunks: list[str] = []
    try:
        root = ET.fromstring(xml_text)
        for child in root:
            tag = child.tag.rsplit("}", 1)[-1]
            stream = (child.attrib.get("S") or "").strip().lower()
            if tag == "S" and stream != "progress":
                if child.text:
                    chunks.append(_decode_clixml_escapes(child.text))
            elif tag == "Obj" and stream == "progress":
                continue
        return "".join(chunks)
    except ET.ParseError:
        for m in _CLIXML_S_FALLBACK_RE.finditer(xml_text):
            stream = (m.group(1) or "").strip().lower()
            if stream == "progress":
                continue
            chunks.append(_decode_clixml_escapes(html.unescape(m.group(2))))
        return "".join(chunks)


def clean_terminal_output(text: str) -> str:
    """
    Strip Windows PowerShell CLIXML progress spam (preserving readable error/warning strings),
    ANSI terminal escape sequences, and carriage-return (\\r) spinner overwrite noise.
    """
    if not text:
        return ""

    out = text
    if "<Objs" in out or "<objs" in out or "#< CLIXML" in out or "#<CLIXML" in out:
        out = _CLIXML_BLOCK_RE.sub(lambda m: _extract_clixml_readable(m.group(0)), out)
        out = _CLIXML_UNCLOSED_RE.sub(lambda m: _extract_clixml_readable(m.group(0)), out)
        out = _CLIXML_HEADER_ONLY_RE.sub("", out)

    if "\x1b" in out:
        out = _ANSI_OSC_RE.sub("", out)
        out = _ANSI_CSI_RE.sub("", out)
        out = _ANSI_OTHER_RE.sub("", out)

    if "\r" in out:
        out = out.replace("\r\n", "\n")
        if "\r" in out:
            cleaned_lines: list[str] = []
            for line in out.split("\n"):
                if "\r" in line:
                    parts = [p for p in line.split("\r") if p != ""]
                    cleaned_lines.append(parts[-1] if parts else "")
                else:
                    cleaned_lines.append(line)
            out = "\n".join(cleaned_lines)

    return out
