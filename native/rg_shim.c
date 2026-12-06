/*
 * rg_shim.c - Universal Windows Unicode ripgrep stdout line-length guard.
 *
 * Why this exists:
 *   ripgrep's `--json` printer intentionally ignores `--max-columns`. When an
 *   MCP server (such as local-shell-mcp) reads `rg --json` stdout via Python's
 *   asyncio StreamReader.readline() (default 64 KiB buffer), a single minified
 *   JSON/JS/JSONL line >64 KiB crashes the search with:
 *     "Separator is not found, and chunk exceed the limit"
 *
 * What this shim does:
 *   - Resolves the real `rg.exe` via env var `LAGK_REAL_RG_PATH`, or scans PATH
 *     while skipping its own executable directory (zero hardcoded user paths).
 *   - Forwards all Unicode arguments losslessly via CreateProcessW.
 *   - Passes stdout lines <= 32768 bytes through byte-for-byte unchanged.
 *   - Safely truncates stdout lines > 32768 bytes:
 *       * `rg --json` match lines: keeps valid UTF-8 & JSON escapes up to 1024 B
 *         plus exact `line_number`, `absolute_offset`, and first match start/end.
 *       * Plain/vimgrep lines: keeps valid UTF-8 up to 2048 B + `... [line truncated]`.
 *
 * Compile with MinGW-w64:
 *   gcc -O2 -municode -Wall -Wextra -o rg.exe native/rg_shim.c
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PASS_LINE 32768
#define MAX_PREVIEW_BYTES 1024

static void write_all(HANDLE h, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off > 65536) ? 65536 : (DWORD)(len - off);
        DWORD written = 0;
        if (!WriteFile(h, buf + off, chunk, &written, NULL) || written == 0) {
            break;
        }
        off += written;
    }
}

static size_t utf8_char_len(unsigned char c) {
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) return 2;
    if ((c & 0xF0) == 0xE0) return 3;
    if ((c & 0xF8) == 0xF0) return 4;
    return 1;
}

static const char *find_mem(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) return NULL;
    for (size_t i = 0; i <= hay_len - nlen; ++i) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static int file_exists_w(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static int resolve_real_rg(wchar_t *out, DWORD out_cap) {
    DWORD n = GetEnvironmentVariableW(L"LAGK_REAL_RG_PATH", out, out_cap);
    if (n > 0 && n < out_cap && file_exists_w(out)) {
        return 1;
    }

    wchar_t self_path[MAX_PATH * 2];
    DWORD slen = GetModuleFileNameW(NULL, self_path, MAX_PATH * 2);
    wchar_t self_dir[MAX_PATH * 2];
    self_dir[0] = L'\0';
    if (slen > 0 && slen < MAX_PATH * 2) {
        wcscpy(self_dir, self_path);
        wchar_t *slash = wcsrchr(self_dir, L'\\');
        if (slash) *slash = L'\0';
    }

    DWORD plen = GetEnvironmentVariableW(L"PATH", NULL, 0);
    if (plen > 0) {
        wchar_t *pbuf = (wchar_t *)malloc((plen + 2) * sizeof(wchar_t));
        if (pbuf) {
            GetEnvironmentVariableW(L"PATH", pbuf, plen + 1);
            wchar_t *cur = pbuf;
            while (*cur) {
                wchar_t *sep = wcschr(cur, L';');
                if (sep) *sep = L'\0';
                size_t dlen = wcslen(cur);
                while (dlen > 0 && (cur[dlen - 1] == L'\\' || cur[dlen - 1] == L'/')) {
                    cur[--dlen] = L'\0';
                }
                if (dlen > 0 && _wcsicmp(cur, self_dir) != 0) {
                    swprintf(out, out_cap, L"%ls\\rg.exe", cur);
                    if (file_exists_w(out)) {
                        free(pbuf);
                        return 1;
                    }
                }
                if (!sep) break;
                cur = sep + 1;
            }
            free(pbuf);
        }
    }
    return 0;
}

static void emit_truncated_line(HANDLE h_out, const char *line, size_t len) {
    if (len <= MAX_PASS_LINE) {
        write_all(h_out, line, len);
        return;
    }

    int has_nl = (len > 0 && line[len - 1] == '\n');

    if (len > 20 && memcmp(line, "{\"type\":\"match\",", 16) == 0) {
        const char *lkey = "\"lines\":{\"text\":\"";
        const char *lpos = find_mem(line, len, lkey);
        const char *ln_key = ",\"line_number\":";
        const char *ln_pos = lpos ? find_mem(lpos, len - (size_t)(lpos - line), ln_key) : NULL;

        if (lpos && ln_pos) {
            const char *txt_start = lpos + strlen(lkey);
            size_t max_avail = (size_t)(ln_pos - txt_start);
            size_t limit = max_avail < MAX_PREVIEW_BYTES ? max_avail : MAX_PREVIEW_BYTES;
            size_t i = 0;
            while (i < limit) {
                unsigned char c = (unsigned char)txt_start[i];
                if (c == '"') break;
                if (c == '\\') {
                    size_t step = (i + 1 < max_avail && txt_start[i + 1] == 'u') ? 6 : 2;
                    if (i + step > limit) break;
                    i += step;
                } else {
                    size_t clen = utf8_char_len(c);
                    if (i + clen > limit) break;
                    i += clen;
                }
            }

            write_all(h_out, line, (size_t)(txt_start - line) + i);
            const char *suffix_txt = "... [truncated]\\n\"}";
            write_all(h_out, suffix_txt, strlen(suffix_txt));

            const char *sub_key = ",\"submatches\":[";
            const char *sub_pos = find_mem(ln_pos, len - (size_t)(ln_pos - line), sub_key);
            if (sub_pos && (size_t)(sub_pos - ln_pos) < 512) {
                write_all(h_out, ln_pos, (size_t)(sub_pos - ln_pos));

                const char *st_pos = find_mem(sub_pos, len - (size_t)(sub_pos - line), "\"start\":");
                const char *en_pos = st_pos ? find_mem(st_pos, len - (size_t)(st_pos - line), ",\"end\":") : NULL;
                char sub_buf[256];
                if (st_pos && en_pos && (size_t)(en_pos - st_pos) < 32) {
                    long long s_val = _strtoi64(st_pos + 8, NULL, 10);
                    long long e_val = _strtoi64(en_pos + 7, NULL, 10);
                    int n = snprintf(
                        sub_buf,
                        sizeof(sub_buf),
                        ",\"submatches\":[{\"match\":{\"text\":\"[truncated]\"},\"start\":%lld,\"end\":%lld}]}}%s",
                        s_val,
                        e_val,
                        has_nl ? "\n" : ""
                    );
                    if (n > 0) {
                        write_all(h_out, sub_buf, (size_t)n);
                        return;
                    }
                }
                const char *empty_sub = has_nl ? ",\"submatches\":[]}}\n" : ",\"submatches\":[]}}";
                write_all(h_out, empty_sub, strlen(empty_sub));
                return;
            }
        }
    }

    size_t limit = len < 2048 ? len : 2048;
    size_t i = 0;
    while (i < limit) {
        unsigned char c = (unsigned char)line[i];
        if (c == '\r' || c == '\n') break;
        size_t clen = utf8_char_len(c);
        if (i + clen > limit) break;
        i += clen;
    }
    write_all(h_out, line, i);
    const char *tail = has_nl ? " ... [line truncated]\n" : " ... [line truncated]";
    write_all(h_out, tail, strlen(tail));
}

static const wchar_t *skip_program_name(const wchar_t *cmd) {
    const wchar_t *p = cmd;
    while (*p == L' ' || *p == L'\t') p++;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p == L'"') p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t') p++;
    }
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

int wmain(void) {
    wchar_t real_rg[MAX_PATH * 4];
    if (!resolve_real_rg(real_rg, MAX_PATH * 4)) {
        fprintf(stderr, "rg_shim: real rg.exe not found (set LAGK_REAL_RG_PATH or install ripgrep on PATH)\n");
        return 2;
    }

    const wchar_t *orig_cmd = GetCommandLineW();
    const wchar_t *args_part = skip_program_name(orig_cmd);

    size_t real_len = wcslen(real_rg);
    size_t args_len = wcslen(args_part);
    size_t total = real_len + args_len + 16;
    wchar_t *new_cmd = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (!new_cmd) return 2;

    if (args_len > 0) {
        swprintf(new_cmd, total, L"\"%ls\" %ls", real_rg, args_part);
    } else {
        swprintf(new_cmd, total, L"\"%ls\"", real_rg);
    }

    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE h_read = NULL, h_write = NULL;
    if (!CreatePipe(&h_read, &h_write, &sa, 256 * 1024)) {
        free(new_cmd);
        return 2;
    }
    SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdOutput = h_write;

    BOOL ok = CreateProcessW(real_rg, new_cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(h_write);
    free(new_cmd);

    if (!ok) {
        CloseHandle(h_read);
        return 2;
    }

    HANDLE h_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    size_t cap = 65536;
    size_t used = 0;
    char *line_buf = (char *)malloc(cap);
    char chunk[32768];
    DWORD nread = 0;

    while (line_buf && ReadFile(h_read, chunk, sizeof(chunk), &nread, NULL) && nread > 0) {
        size_t pos = 0;
        while (pos < (size_t)nread) {
            char *nl = (char *)memchr(chunk + pos, '\n', (size_t)nread - pos);
            size_t seg = nl ? (size_t)(nl - (chunk + pos)) + 1 : ((size_t)nread - pos);
            if (used + seg > cap) {
                size_t new_cap = cap * 2;
                while (new_cap < used + seg) new_cap *= 2;
                char *nb = (char *)realloc(line_buf, new_cap);
                if (!nb) {
                    free(line_buf);
                    line_buf = NULL;
                    break;
                }
                line_buf = nb;
                cap = new_cap;
            }
            memcpy(line_buf + used, chunk + pos, seg);
            used += seg;
            pos += seg;
            if (nl) {
                emit_truncated_line(h_stdout, line_buf, used);
                used = 0;
            }
        }
    }
    if (line_buf && used > 0) {
        emit_truncated_line(h_stdout, line_buf, used);
    }
    free(line_buf);
    CloseHandle(h_read);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)exit_code;
}
