#!/usr/bin/env python3
"""
Zero-dependency opt-in vision description and local offline OS OCR helper for `files_read_image`.

Design invariants:
- Strictly Python stdlib (`urllib.request`, `subprocess`, `json`, `base64`) — zero third-party SDKs.
- Disabled by default (`TASK_GATEWAY_VISION_PROVIDER=off`); zero outbound traffic unless explicitly configured.
- API keys travel only in HTTP headers (`x-goog-api-key` / `Authorization: Bearer ...`), never URL query strings.
- Redirects are disabled on outbound vision HTTP calls so credentials can never leak across origins.
- Local offline OS OCR passes the verified file path via environment variable or argv with `shell=False`.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request


VALID_VISION_PROVIDERS: tuple[str, ...] = ("off", "gemini", "openai", "ocr")

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OPENAI_BASE_URL = "http://127.0.0.1:11434/v1"

DEFAULT_VISION_PROMPT = (
    "Describe this image accurately and concisely for a software developer. "
    "Transcribe any visible text, error messages, codes, labels, and numbers verbatim, "
    "and note key UI layout, visual shapes, and colors."
)

MAX_VISION_QUESTION_CHARS = 1000
MAX_VISION_OUTPUT_CHARS = 8000
DEFAULT_VISION_TIMEOUT_SEC = 45.0
OCR_TIMEOUT_SEC = 15.0

_MODEL_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Static PowerShell script for built-in Windows 10/11 WinRT OCR.
# Image path is passed strictly via GEMBRIDGE_OCR_IMG env var (never string-interpolated).
_WINDOWS_WINRT_OCR_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$imgPath = $env:GEMBRIDGE_OCR_IMG
if (-not $imgPath -or -not (Test-Path -LiteralPath $imgPath)) {
    throw 'Image path not found'
}
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and
    $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function AwaitWinRT($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}
$file = AwaitWinRT ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = AwaitWinRT ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$bitmap = $null
try {
    $decoder = AwaitWinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = AwaitWinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
    if ($null -eq $engine) {
        throw 'No Windows OCR language pack available'
    }
    $res = AwaitWinRT ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    if ($null -ne $res -and $null -ne $res.Lines) {
        foreach ($line in $res.Lines) {
            Write-Output $line.Text
        }
    }
} finally {
    if ($null -ne $bitmap) { $bitmap.Dispose() }
    if ($null -ne $stream) { $stream.Dispose() }
}
""".strip()

_MACOS_VISION_OCR_SWIFT = r"""
import Foundation
import Vision
import AppKit

guard let imgPath = ProcessInfo.processInfo.environment["GEMBRIDGE_OCR_IMG"], !imgPath.isEmpty else {
    fputs("Image path missing\n", stderr)
    exit(2)
}
guard let image = NSImage(contentsOfFile: imgPath),
      let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("Failed to decode image\n", stderr)
    exit(3)
}
let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.usesLanguageCorrection = true
let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
try handler.perform([req])
for obs in (req.results ?? []) {
    if let top = obs.topCandidates(1).first {
        print(top.string)
    }
}
""".strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so API credentials are never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


def normalize_vision_provider(raw: Any, *, strict: bool = False) -> str:
    val = str(raw or "").strip().lower()
    if val in ("", "off", "none", "disabled", "false", "0"):
        return "off"
    if val in ("gemini", "openai", "ocr"):
        return val
    if strict:
        raise ValueError(
            f"Invalid vision_provider: {raw!r} (expected 'off', 'gemini', 'openai', or 'ocr')"
        )
    return "off"


def validate_vision_base_url(raw: Any, *, strict: bool = False) -> str:
    val = str(raw or "").strip().rstrip("/")
    if not val:
        return ""
    if any(ch in val for ch in ("\x00", "\r", "\n", "\t", " ")):
        if strict:
            raise ValueError("vision_base_url must not contain whitespace or control characters")
        return ""
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        if strict:
            raise ValueError("vision_base_url must be a valid http:// or https:// URL")
        return ""
    if parsed.username or parsed.password:
        if strict:
            raise ValueError("vision_base_url must not embed credentials in the URL; use vision_api_key instead")
        return ""
    return val


def validate_vision_model(raw: Any, *, strict: bool = False) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if not _MODEL_SAFE_RE.fullmatch(val):
        if strict:
            raise ValueError(
                f"Invalid vision_model: {raw!r} (allowed: letters, digits, and . _ : / @ -, max 128 chars)"
            )
        return ""
    return val


def validate_vision_api_key(raw: Any, *, strict: bool = False) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if any(ch in val for ch in ("\x00", "\r", "\n")) or len(val) > 512:
        if strict:
            raise ValueError("vision_api_key must be a single-line string (<= 512 chars)")
        return ""
    return val


def _cap_vision_text(text: str, limit: int = MAX_VISION_OUTPUT_CHARS) -> str:
    cleaned = (text or "").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit].rstrip() + f"\n...[truncated {len(cleaned) - limit} chars]"


def _build_prompt(question: str | None) -> str:
    q = str(question or "").strip()
    if not q:
        return DEFAULT_VISION_PROMPT
    if len(q) > MAX_VISION_QUESTION_CHARS:
        q = q[:MAX_VISION_QUESTION_CHARS].rstrip()
    return (
        f"Answer the user's question about this image accurately and concisely. "
        f"Transcribe relevant visible text verbatim and do not invent details not visible in the image.\n"
        f"Question: {q}"
    )


def _post_json_no_redirect(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout_sec: float = DEFAULT_VISION_TIMEOUT_SEC,
    opener: Any = None,
) -> dict[str, Any]:
    raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "GemBridge-Vision/1.0",
        **headers,
    }
    req = urllib.request.Request(url, data=raw_body, headers=req_headers, method="POST")
    active_opener = opener if opener is not None else urllib.request.build_opener(_NoRedirectHandler())
    try:
        with active_opener.open(req, timeout=timeout_sec) as resp:
            raw_resp = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        err_detail = ""
        try:
            err_raw = exc.read(1024).decode("utf-8", errors="replace").strip()
            if err_raw:
                try:
                    err_obj = json.loads(err_raw)
                    if isinstance(err_obj, dict):
                        err_inner = err_obj.get("error")
                        if isinstance(err_inner, dict) and err_inner.get("message"):
                            err_detail = str(err_inner["message"])
                        elif isinstance(err_inner, str):
                            err_detail = err_inner
                        else:
                            err_detail = err_raw
                    else:
                        err_detail = err_raw
                except Exception:
                    err_detail = err_raw
        except Exception:
            err_detail = ""
        suffix = f": {err_detail[:240]}" if err_detail else ""
        raise RuntimeError(f"Vision API HTTP {exc.code}{suffix}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Vision API unreachable: {exc.reason}") from None
    except TimeoutError:
        raise RuntimeError(f"Vision API timed out after {int(timeout_sec)}s") from None

    try:
        parsed = json.loads(raw_resp.decode("utf-8", errors="replace"))
    except Exception as exc:
        raise RuntimeError(f"Vision API returned invalid JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise RuntimeError("Vision API returned a non-object JSON payload")
    return parsed


def _call_gemini_vision(
    *,
    mime: str,
    b64: str,
    prompt: str,
    base_url: str,
    model: str,
    api_key: str,
    timeout_sec: float = DEFAULT_VISION_TIMEOUT_SEC,
    opener: Any = None,
) -> tuple[str, str]:
    if not api_key:
        raise RuntimeError("Gemini vision requires TASK_GATEWAY_VISION_API_KEY")
    eff_base = (base_url or DEFAULT_GEMINI_BASE_URL).rstrip("/")
    eff_model = model or DEFAULT_GEMINI_MODEL
    safe_model = urllib.parse.quote(eff_model, safe=".-_:@")
    url = f"{eff_base}/models/{safe_model}:generateContent"
    payload = {
        "contents": [
            {
                "parts": [
                    {"text": prompt},
                    {"inlineData": {"mimeType": mime, "data": b64}},
                ]
            }
        ],
        "generationConfig": {"maxOutputTokens": 2048},
    }
    data = _post_json_no_redirect(
        url,
        payload,
        {"x-goog-api-key": api_key},
        timeout_sec=timeout_sec,
        opener=opener,
    )
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise RuntimeError("Gemini API returned no candidates")
    first = candidates[0] if isinstance(candidates[0], dict) else {}
    content = first.get("content") if isinstance(first.get("content"), dict) else {}
    parts = content.get("parts") if isinstance(content.get("parts"), list) else []
    texts: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if part.get("thought") is True:
            continue
        t = part.get("text")
        if isinstance(t, str) and t.strip():
            texts.append(t.strip())
    if not texts:
        finish = first.get("finishReason") or "empty_response"
        raise RuntimeError(f"Gemini API returned no text ({finish})")
    return "\n".join(texts), eff_model


def _call_openai_vision(
    *,
    mime: str,
    b64: str,
    prompt: str,
    base_url: str,
    model: str,
    api_key: str,
    timeout_sec: float = DEFAULT_VISION_TIMEOUT_SEC,
    opener: Any = None,
) -> tuple[str, str]:
    eff_base = (base_url or DEFAULT_OPENAI_BASE_URL).rstrip("/")
    eff_model = model.strip()
    if not eff_model:
        raise RuntimeError("OpenAI-compatible vision requires TASK_GATEWAY_VISION_MODEL (e.g. qwen2.5vl:7b or gpt-4o-mini)")
    url = eff_base if eff_base.endswith("/chat/completions") else f"{eff_base}/chat/completions"
    headers: dict[str, str] = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": eff_model,
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}},
                ],
            }
        ],
        "max_tokens": 2048,
    }
    data = _post_json_no_redirect(
        url,
        payload,
        headers,
        timeout_sec=timeout_sec,
        opener=opener,
    )
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise RuntimeError("OpenAI-compatible API returned no choices")
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, str) and content.strip():
        return content.strip(), eff_model
    if isinstance(content, list):
        texts = [
            str(item.get("text")).strip()
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str) and item.get("text", "").strip()
        ]
        if texts:
            return "\n".join(texts), eff_model
    raise RuntimeError("OpenAI-compatible API returned empty content")


def run_local_os_ocr(
    image_path: Path,
    *,
    timeout_sec: float = OCR_TIMEOUT_SEC,
    subprocess_run: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, str]:
    """Run built-in offline OS OCR (Windows.Media.Ocr, macOS Vision, or tesseract). Returns `(text, engine)`."""
    runner = subprocess_run or subprocess.run
    resolved = str(image_path.resolve())
    creationflags = _CREATE_NO_WINDOW if os.name == "nt" else 0

    if os.name == "nt":
        ps_bin = shutil.which("powershell.exe") or shutil.which("powershell")
        if ps_bin:
            enc = base64.b64encode(_WINDOWS_WINRT_OCR_PS.encode("utf-16le")).decode("ascii")
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "COMSPEC")
            }
            env["GEMBRIDGE_OCR_IMG"] = resolved
            proc = runner(
                [ps_bin, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                return _cap_vision_text(proc.stdout or ""), "windows_media_ocr"
            err_msg = (proc.stderr or proc.stdout or "").strip()
            # Fall through to tesseract if installed on Windows and WinRT failed (e.g. WebP codec missing)
            tess = shutil.which("tesseract")
            if not tess:
                raise RuntimeError(f"Windows.Media.Ocr failed: {err_msg[:220] or f'exit {proc.returncode}'}")
        else:
            tess = shutil.which("tesseract")
            if not tess:
                raise RuntimeError("Neither powershell.exe nor tesseract is available for local OCR")
        return _run_tesseract(tess, resolved, timeout_sec=timeout_sec, runner=runner, creationflags=creationflags)

    if sys.platform == "darwin":
        swift_bin = shutil.which("swift")
        if swift_bin:
            env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
            env["GEMBRIDGE_OCR_IMG"] = resolved
            proc = runner(
                [swift_bin, "-e", _MACOS_VISION_OCR_SWIFT],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
            if proc.returncode == 0:
                return _cap_vision_text(proc.stdout or ""), "apple_vision_ocr"
            tess = shutil.which("tesseract")
            if not tess:
                err_msg = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(f"Apple Vision OCR failed: {err_msg[:220] or f'exit {proc.returncode}'}")
            return _run_tesseract(tess, resolved, timeout_sec=timeout_sec, runner=runner, creationflags=0)

    tess = shutil.which("tesseract")
    if tess:
        return _run_tesseract(tess, resolved, timeout_sec=timeout_sec, runner=runner, creationflags=0)
    raise RuntimeError("Local OCR unavailable (install tesseract on Linux, or use Windows 10/11 / macOS built-in OCR)")


def _run_tesseract(
    tess_bin: str,
    resolved_path: str,
    *,
    timeout_sec: float,
    runner: Callable[..., subprocess.CompletedProcess[str]],
    creationflags: int,
) -> tuple[str, str]:
    proc = runner(
        [tess_bin, resolved_path, "stdout", "--psm", "6"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=creationflags,
    )
    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"tesseract failed: {err_msg[:220] or f'exit {proc.returncode}'}")
    return _cap_vision_text(proc.stdout or ""), "tesseract"


def analyze_image_fallback(
    *,
    image_path: Path,
    mime: str,
    b64: str,
    provider: str,
    base_url: str = "",
    model: str = "",
    api_key: str = "",
    question: str | None = None,
    force_ocr: bool = False,
    redact_fn: Callable[[str], str] | None = None,
    timeout_sec: float = DEFAULT_VISION_TIMEOUT_SEC,
    opener: Any = None,
    subprocess_run: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """
    Fail-open visual analysis helper returning extra metadata fields for `files_read_image`.

    Returns a dict subset of:
      - vision_provider, vision_model, vision_description (for gemini/openai)
      - ocr_engine, ocr_text (for ocr / force_ocr)
      - vision_error (redacted short string on failure; never raises)
    """
    scrub = redact_fn or (lambda s: s)
    eff_provider = "ocr" if force_ocr else normalize_vision_provider(provider)
    if eff_provider == "off":
        return {}
    try:
        if eff_provider == "ocr":
            ocr_text, engine = run_local_os_ocr(image_path, subprocess_run=subprocess_run)
            return {
                "vision_provider": "ocr",
                "ocr_engine": engine,
                "ocr_text": scrub(ocr_text),
            }
        prompt = _build_prompt(question)
        if eff_provider == "gemini":
            desc, used_model = _call_gemini_vision(
                mime=mime,
                b64=b64,
                prompt=prompt,
                base_url=base_url,
                model=model,
                api_key=api_key,
                timeout_sec=timeout_sec,
                opener=opener,
            )
            return {
                "vision_provider": "gemini",
                "vision_model": used_model,
                "vision_description": scrub(_cap_vision_text(desc)),
            }
        if eff_provider == "openai":
            desc, used_model = _call_openai_vision(
                mime=mime,
                b64=b64,
                prompt=prompt,
                base_url=base_url,
                model=model,
                api_key=api_key,
                timeout_sec=timeout_sec,
                opener=opener,
            )
            return {
                "vision_provider": "openai",
                "vision_model": used_model,
                "vision_description": scrub(_cap_vision_text(desc)),
            }
    except subprocess.TimeoutExpired:
        return {"vision_provider": eff_provider, "vision_error": "Local OCR timed out"}
    except Exception as exc:
        msg = scrub(str(exc)).strip()
        if api_key and api_key in msg:
            msg = msg.replace(api_key, "[REDACTED_SECRET]")
        return {"vision_provider": eff_provider, "vision_error": msg[:280] or "Vision analysis failed"}
    return {}
