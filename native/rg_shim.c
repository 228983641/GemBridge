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
 *     (stripping surrounding quotes) while skipping itself via Win32 file
 *     identity (`GetFileInformationByHandle` volume serial + file index) so
 *     forward slashes, symlinks/junctions, 8.3 short paths, or misconfigured
 *     env vars can never trigger a self-exec fork bomb.
 *   - Forwards all Unicode arguments losslessly via CreateProcessW.
 *   - Passes stdout lines <= 32768 bytes through byte-for-byte unchanged.
 *   - Uses constant O(1) memory (~50 KiB, zero realloc) for arbitrarily large
 *     lines via a fixed head + rolling tail + streaming metadata capture buffer.
 *   - Safely truncates stdout lines > 32768 bytes:
 *       * `rg --json` `match` and `context` lines (both `"lines":{"text":...}`
 *         and non-UTF-8 `"lines":{"bytes":...}`): preserves valid JSON, UTF-8,
 *         UTF-16 surrogate pairs, valid Base64 multiples of 4, `line_number`,
 *         `absolute_offset`, and in-bounds `submatches` (clearing out-of-range
 *         submatches so downstream slicers never panic).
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
#define HEAD_KEEP 8192
#define TAIL_KEEP 8192
#define META_KEEP 1024
#define MAX_PREVIEW_BYTES 1024
#define PATH_BUF_CAP 4096

static const char LN_KEY[] = ",\"line_number\":";
#define LN_KEY_LEN 15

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

static int is_hex4(const char *s) {
    for (int k = 0; k < 4; ++k) {
        unsigned char h = (unsigned char)s[k];
        if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

static unsigned int parse_hex4(const char *s) {
    unsigned int v = 0;
    for (int k = 0; k < 4; ++k) {
        unsigned char h = (unsigned char)s[k];
        v <<= 4;
        if (h >= '0' && h <= '9') v |= (unsigned int)(h - '0');
        else if (h >= 'a' && h <= 'f') v |= (unsigned int)(h - 'a' + 10);
        else v |= (unsigned int)(h - 'A' + 10);
    }
    return v;
}

static int is_b64_data_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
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

static int get_file_id_w(const wchar_t *path, BY_HANDLE_FILE_INFORMATION *info) {
    HANDLE h = CreateFileW(
        path,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }
    BOOL ok = GetFileInformationByHandle(h, info);
    CloseHandle(h);
    if (!ok) {
        return 0;
    }
    if (info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return 0;
    }
    return 1;
}

static int same_file_id(const BY_HANDLE_FILE_INFORMATION *a, const BY_HANDLE_FILE_INFORMATION *b) {
    return (
        a->dwVolumeSerialNumber == b->dwVolumeSerialNumber &&
        a->nFileIndexHigh == b->nFileIndexHigh &&
        a->nFileIndexLow == b->nFileIndexLow
    );
}

static int is_other_rg_file(
    const wchar_t *cand,
    int have_self_id,
    const BY_HANDLE_FILE_INFORMATION *self_id,
    const wchar_t *self_path
) {
    BY_HANDLE_FILE_INFORMATION cid;
    if (!get_file_id_w(cand, &cid)) {
        return 0;
    }
    if (have_self_id && same_file_id(&cid, self_id)) {
        return 0;
    }
    if (self_path[0] != L'\0' && _wcsicmp(cand, self_path) == 0) {
        return 0;
    }
    return 1;
}

static wchar_t *trim_path_entry(wchar_t *s) {
    while (*s == L' ' || *s == L'\t') s++;
    size_t len = wcslen(s);
    while (len > 0 && (s[len - 1] == L' ' || s[len - 1] == L'\t')) {
        s[--len] = L'\0';
    }
    if (len >= 2 && s[0] == L'"' && s[len - 1] == L'"') {
        s[len - 1] = L'\0';
        s++;
        len -= 2;
    }
    while (len > 0 && (s[len - 1] == L'\\' || s[len - 1] == L'/')) {
        s[--len] = L'\0';
    }
    return s;
}

static int resolve_real_rg(wchar_t *out, DWORD out_cap) {
    wchar_t self_path[PATH_BUF_CAP];
    self_path[0] = L'\0';
    DWORD slen = GetModuleFileNameW(NULL, self_path, PATH_BUF_CAP);
    if (slen == 0 || slen >= PATH_BUF_CAP) {
        self_path[0] = L'\0';
    }

    BY_HANDLE_FILE_INFORMATION self_id;
    int have_self_id = (self_path[0] != L'\0') ? get_file_id_w(self_path, &self_id) : 0;

    wchar_t env_rg[PATH_BUF_CAP];
    DWORD n = GetEnvironmentVariableW(L"LAGK_REAL_RG_PATH", env_rg, PATH_BUF_CAP);
    if (n > 0 && n < PATH_BUF_CAP) {
        wchar_t *trimmed = trim_path_entry(env_rg);
        if (trimmed[0] != L'\0' && is_other_rg_file(trimmed, have_self_id, &self_id, self_path)) {
            int wn = swprintf(out, out_cap, L"%ls", trimmed);
            if (wn > 0 && (DWORD)wn < out_cap) {
                return 1;
            }
        }
    }

    DWORD plen = GetEnvironmentVariableW(L"PATH", NULL, 0);
    if (plen > 0) {
        wchar_t *pbuf = (wchar_t *)calloc((size_t)plen + 2, sizeof(wchar_t));
        if (pbuf) {
            DWORD got = GetEnvironmentVariableW(L"PATH", pbuf, plen + 1);
            if (got > 0 && got <= plen) {
                pbuf[got] = L'\0';
                wchar_t *cur = pbuf;
                while (*cur) {
                    wchar_t *sep = wcschr(cur, L';');
                    if (sep) *sep = L'\0';
                    wchar_t *dir = trim_path_entry(cur);
                    if (dir[0] != L'\0') {
                        int wn = swprintf(out, out_cap, L"%ls\\rg.exe", dir);
                        if (wn > 0 && (DWORD)wn < out_cap && is_other_rg_file(out, have_self_id, &self_id, self_path)) {
                            free(pbuf);
                            return 1;
                        }
                    }
                    if (!sep) break;
                    cur = sep + 1;
                }
            }
            free(pbuf);
        }
    }
    return 0;
}

typedef struct {
    char pass_buf[MAX_PASS_LINE];
    size_t pass_used;
    int overflow;
    char head_buf[HEAD_KEEP];
    size_t head_len;
    char tail_buf[TAIL_KEEP];
    size_t tail_len;
    size_t tail_pos;
    char meta_buf[META_KEEP];
    size_t meta_len;
    int meta_found;
    char prev_tail[LN_KEY_LEN];
    size_t prev_len;
} LineState;

static void line_state_reset(LineState *st) {
    st->pass_used = 0;
    st->overflow = 0;
    st->head_len = 0;
    st->tail_len = 0;
    st->tail_pos = 0;
    st->meta_len = 0;
    st->meta_found = 0;
    st->prev_len = 0;
}

static void overflow_feed(LineState *st, const char *data, size_t len) {
    if (len == 0) return;

    if (st->head_len < HEAD_KEEP) {
        size_t take = HEAD_KEEP - st->head_len;
        if (take > len) take = len;
        memcpy(st->head_buf + st->head_len, data, take);
        st->head_len += take;
    }

    if (len >= TAIL_KEEP) {
        memcpy(st->tail_buf, data + (len - TAIL_KEEP), TAIL_KEEP);
        st->tail_pos = 0;
        st->tail_len = TAIL_KEEP;
    } else {
        size_t first = TAIL_KEEP - st->tail_pos;
        if (first > len) first = len;
        memcpy(st->tail_buf + st->tail_pos, data, first);
        if (len > first) {
            memcpy(st->tail_buf, data + first, len - first);
        }
        st->tail_pos = (st->tail_pos + len) % TAIL_KEEP;
        st->tail_len = (st->tail_len + len < TAIL_KEEP) ? (st->tail_len + len) : TAIL_KEEP;
    }

    int is_mc = (
        (st->head_len >= 16 && memcmp(st->head_buf, "{\"type\":\"match\",", 16) == 0) ||
        (st->head_len >= 18 && memcmp(st->head_buf, "{\"type\":\"context\",", 18) == 0)
    );
    if (is_mc) {
        if (st->meta_found) {
            if (st->meta_len < META_KEEP) {
                size_t take = META_KEEP - st->meta_len;
                if (take > len) take = len;
                memcpy(st->meta_buf + st->meta_len, data, take);
                st->meta_len += take;
            }
        } else {
            char bridge[LN_KEY_LEN * 2];
            size_t head_snip = len < (LN_KEY_LEN - 1) ? len : (LN_KEY_LEN - 1);
            memcpy(bridge, st->prev_tail, st->prev_len);
            memcpy(bridge + st->prev_len, data, head_snip);
            size_t blen = st->prev_len + head_snip;

            const char *bpos = find_mem(bridge, blen, LN_KEY);
            if (bpos) {
                st->meta_found = 1;
                size_t boff = (size_t)(bpos - bridge);
                if (boff < st->prev_len) {
                    size_t from_prev = st->prev_len - boff;
                    if (from_prev > META_KEEP) from_prev = META_KEEP;
                    memcpy(st->meta_buf, st->prev_tail + boff, from_prev);
                    st->meta_len = from_prev;
                    size_t take = META_KEEP - st->meta_len;
                    if (take > len) take = len;
                    memcpy(st->meta_buf + st->meta_len, data, take);
                    st->meta_len += take;
                } else {
                    size_t doff = boff - st->prev_len;
                    size_t rem = len - doff;
                    size_t take = rem < META_KEEP ? rem : META_KEEP;
                    memcpy(st->meta_buf, data + doff, take);
                    st->meta_len = take;
                }
            } else {
                const char *dpos = find_mem(data, len, LN_KEY);
                if (dpos) {
                    st->meta_found = 1;
                    size_t rem = (size_t)((data + len) - dpos);
                    size_t take = rem < META_KEEP ? rem : META_KEEP;
                    memcpy(st->meta_buf, dpos, take);
                    st->meta_len = take;
                }
            }
        }
    }

    size_t keep_prev = LN_KEY_LEN - 1;
    if (len >= keep_prev) {
        memcpy(st->prev_tail, data + (len - keep_prev), keep_prev);
        st->prev_len = keep_prev;
    } else {
        size_t total_prev = st->prev_len + len;
        if (total_prev > keep_prev) {
            size_t drop = total_prev - keep_prev;
            memmove(st->prev_tail, st->prev_tail + drop, st->prev_len - drop);
            st->prev_len -= drop;
        }
        memcpy(st->prev_tail + st->prev_len, data, len);
        st->prev_len += len;
    }
}

static size_t linearize_tail(const LineState *st, char *dst) {
    if (st->tail_len < TAIL_KEEP) {
        memcpy(dst, st->tail_buf, st->tail_len);
        return st->tail_len;
    }
    size_t first = TAIL_KEEP - st->tail_pos;
    memcpy(dst, st->tail_buf + st->tail_pos, first);
    if (st->tail_pos > 0) {
        memcpy(dst + first, st->tail_buf, st->tail_pos);
    }
    return TAIL_KEEP;
}

static void emit_overflow_line(HANDLE h_out, const LineState *st, int has_nl) {
    int is_match = (st->head_len > 20 && memcmp(st->head_buf, "{\"type\":\"match\",", 16) == 0);
    int is_ctx = (st->head_len > 22 && memcmp(st->head_buf, "{\"type\":\"context\",", 18) == 0);

    if (is_match || is_ctx) {
        const char *lkey_text = "\"lines\":{\"text\":\"";
        const char *lkey_bytes = "\"lines\":{\"bytes\":\"";
        int is_bytes = 0;
        const char *lpos = find_mem(st->head_buf, st->head_len, lkey_text);
        size_t lkey_len = strlen(lkey_text);
        if (!lpos) {
            lpos = find_mem(st->head_buf, st->head_len, lkey_bytes);
            if (lpos) {
                is_bytes = 1;
                lkey_len = strlen(lkey_bytes);
            }
        }

        if (lpos) {
            char tail_lin[TAIL_KEEP];
            size_t tail_lin_len = linearize_tail(st, tail_lin);

            const char *meta_src = NULL;
            size_t meta_src_len = 0;
            const char *ln_pos = NULL;
            const char *sub_pos = NULL;
            const char *sub_key = ",\"submatches\":[";

            if (st->meta_found && st->meta_len > 0) {
                meta_src = st->meta_buf;
                meta_src_len = st->meta_len;
                ln_pos = find_mem(meta_src, meta_src_len, LN_KEY);
                if (ln_pos) {
                    sub_pos = find_mem(ln_pos, meta_src_len - (size_t)(ln_pos - meta_src), sub_key);
                }
            }
            if (!ln_pos || !sub_pos || (size_t)(sub_pos - ln_pos) >= 512) {
                meta_src = tail_lin;
                meta_src_len = tail_lin_len;
                ln_pos = find_mem(meta_src, meta_src_len, LN_KEY);
                sub_pos = ln_pos ? find_mem(ln_pos, meta_src_len - (size_t)(ln_pos - meta_src), sub_key) : NULL;
            }

            int have_meta = (ln_pos != NULL && sub_pos != NULL && (size_t)(sub_pos - ln_pos) < 512);

            const char *txt_start = lpos + lkey_len;
            size_t max_avail = st->head_len - (size_t)(txt_start - st->head_buf);
            size_t limit = max_avail < MAX_PREVIEW_BYTES ? max_avail : MAX_PREVIEW_BYTES;
            size_t i = 0;
            size_t dec_bytes = 0;

            if (is_bytes) {
                while (i < limit) {
                    unsigned char c = (unsigned char)txt_start[i];
                    if (c == '"' || c == '=' || !is_b64_data_char(c)) break;
                    i++;
                }
                i &= ~(size_t)3;
                dec_bytes = (i / 4) * 3;
            } else {
                while (i < limit) {
                    unsigned char c = (unsigned char)txt_start[i];
                    if (c == '"') break;
                    if (c == '\\') {
                        if (i + 1 >= max_avail) break;
                        if (txt_start[i + 1] == 'u') {
                            if (i + 6 > limit || !is_hex4(txt_start + i + 2)) break;
                            unsigned int cp = parse_hex4(txt_start + i + 2);
                            if (cp >= 0xD800 && cp <= 0xDBFF) {
                                if (i + 12 > limit || txt_start[i + 6] != '\\' || txt_start[i + 7] != 'u' || !is_hex4(txt_start + i + 8)) {
                                    break;
                                }
                                unsigned int low = parse_hex4(txt_start + i + 8);
                                if (low < 0xDC00 || low > 0xDFFF) break;
                                i += 12;
                                dec_bytes += 4;
                            } else {
                                i += 6;
                                dec_bytes += (cp < 0x80) ? 1 : (cp < 0x800 ? 2 : 3);
                            }
                        } else {
                            if (i + 2 > limit) break;
                            i += 2;
                            dec_bytes += 1;
                        }
                    } else {
                        if (c >= 0x80 && c < 0xC0) break;
                        size_t clen = utf8_char_len(c);
                        if (i + clen > limit) break;
                        i += clen;
                        dec_bytes += clen;
                    }
                }
            }

            /* All checks complete before writing any bytes to stdout. */
            write_all(h_out, st->head_buf, (size_t)(txt_start - st->head_buf) + i);
            if (is_bytes) {
                write_all(h_out, "\"}", 2);
            } else {
                const char *suffix_txt = "... [truncated]\\n\"}";
                write_all(h_out, suffix_txt, strlen(suffix_txt));
            }

            if (have_meta) {
                write_all(h_out, ln_pos, (size_t)(sub_pos - ln_pos));
                if (is_match && !is_bytes) {
                    size_t sub_avail = meta_src_len - (size_t)(sub_pos - meta_src);
                    const char *st_pos = find_mem(sub_pos, sub_avail, "\"start\":");
                    const char *en_pos = st_pos ? find_mem(st_pos, meta_src_len - (size_t)(st_pos - meta_src), ",\"end\":") : NULL;
                    if (st_pos && en_pos && (size_t)(en_pos - st_pos) < 32) {
                        long long s_val = _strtoi64(st_pos + 8, NULL, 10);
                        long long e_val = _strtoi64(en_pos + 7, NULL, 10);
                        if (s_val >= 0 && e_val >= s_val && (size_t)e_val <= dec_bytes) {
                            char sub_buf[256];
                            int n = snprintf(
                                sub_buf,
                                sizeof(sub_buf),
                                ",\"submatches\":[{\"match\":{\"text\":\"[truncated]\"},\"start\":%lld,\"end\":%lld}]}}%s",
                                s_val,
                                e_val,
                                has_nl ? "\n" : ""
                            );
                            if (n > 0 && (size_t)n < sizeof(sub_buf)) {
                                write_all(h_out, sub_buf, (size_t)n);
                                return;
                            }
                        }
                    }
                }
                const char *empty_sub = has_nl ? ",\"submatches\":[]}}\n" : ",\"submatches\":[]}}";
                write_all(h_out, empty_sub, strlen(empty_sub));
                return;
            }

            const char *fallback_meta = has_nl
                ? ",\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}\n"
                : ",\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}";
            write_all(h_out, fallback_meta, strlen(fallback_meta));
            return;
        }

        const char *fallback_obj = is_ctx
            ? (has_nl
                ? "{\"type\":\"context\",\"data\":{\"path\":{\"text\":\"[truncated]\"},\"lines\":{\"text\":\"... [truncated]\\n\"},\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}\n"
                : "{\"type\":\"context\",\"data\":{\"path\":{\"text\":\"[truncated]\"},\"lines\":{\"text\":\"... [truncated]\\n\"},\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}")
            : (has_nl
                ? "{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"[truncated]\"},\"lines\":{\"text\":\"... [truncated]\\n\"},\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}\n"
                : "{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"[truncated]\"},\"lines\":{\"text\":\"... [truncated]\\n\"},\"line_number\":null,\"absolute_offset\":0,\"submatches\":[]}}");
        write_all(h_out, fallback_obj, strlen(fallback_obj));
        return;
    }

    size_t limit = st->head_len < 2048 ? st->head_len : 2048;
    size_t i = 0;
    while (i < limit) {
        unsigned char c = (unsigned char)st->head_buf[i];
        if (c == '\r' || c == '\n') break;
        size_t clen = utf8_char_len(c);
        if (i + clen > limit) break;
        i += clen;
    }
    write_all(h_out, st->head_buf, i);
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
    wchar_t depth_buf[16];
    DWORD dlen = GetEnvironmentVariableW(L"LAGK_RG_SHIM_DEPTH", depth_buf, 16);
    int depth = (dlen > 0 && dlen < 16) ? _wtoi(depth_buf) : 0;
    if (depth >= 2) {
        fprintf(stderr, "rg_shim: recursion loop detected (LAGK_RG_SHIM_DEPTH=%d); aborting\n", depth);
        return 2;
    }
    wchar_t next_depth[16];
    swprintf(next_depth, 16, L"%d", depth + 1);
    SetEnvironmentVariableW(L"LAGK_RG_SHIM_DEPTH", next_depth);

    wchar_t real_rg[PATH_BUF_CAP];
    if (!resolve_real_rg(real_rg, PATH_BUF_CAP)) {
        fprintf(stderr, "rg_shim: real rg.exe not found (set LAGK_REAL_RG_PATH or install ripgrep on PATH)\n");
        return 2;
    }

    const wchar_t *orig_cmd = GetCommandLineW();
    const wchar_t *args_part = skip_program_name(orig_cmd);

    size_t real_len = wcslen(real_rg);
    size_t args_len = wcslen(args_part);
    size_t total = real_len + args_len + 16;
    wchar_t *new_cmd = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (!new_cmd) {
        fprintf(stderr, "rg_shim: out of memory allocating command line\n");
        return 2;
    }

    int wn = (args_len > 0)
        ? swprintf(new_cmd, total, L"\"%ls\" %ls", real_rg, args_part)
        : swprintf(new_cmd, total, L"\"%ls\"", real_rg);
    if (wn <= 0 || (size_t)wn >= total) {
        free(new_cmd);
        fprintf(stderr, "rg_shim: failed to format command line\n");
        return 2;
    }

    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE h_read = NULL, h_write = NULL;
    if (!CreatePipe(&h_read, &h_write, &sa, 256 * 1024)) {
        DWORD err = GetLastError();
        free(new_cmd);
        fprintf(stderr, "rg_shim: CreatePipe failed (err=%lu)\n", (unsigned long)err);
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
    DWORD spawn_err = ok ? 0 : GetLastError();
    CloseHandle(h_write);
    free(new_cmd);

    if (!ok) {
        CloseHandle(h_read);
        fprintf(stderr, "rg_shim: CreateProcessW failed (err=%lu)\n", (unsigned long)spawn_err);
        return 2;
    }

    HANDLE h_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    LineState *st = (LineState *)malloc(sizeof(LineState));
    if (!st) {
        CloseHandle(h_read);
        TerminateProcess(pi.hProcess, 2);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        fprintf(stderr, "rg_shim: out of memory allocating line buffer\n");
        return 2;
    }
    line_state_reset(st);

    char chunk[32768];
    DWORD nread = 0;

    while (ReadFile(h_read, chunk, sizeof(chunk), &nread, NULL) && nread > 0) {
        size_t pos = 0;
        while (pos < (size_t)nread) {
            char *nl = (char *)memchr(chunk + pos, '\n', (size_t)nread - pos);
            size_t seg = nl ? (size_t)(nl - (chunk + pos)) + 1 : ((size_t)nread - pos);

            if (!st->overflow) {
                if (st->pass_used + seg <= MAX_PASS_LINE) {
                    memcpy(st->pass_buf + st->pass_used, chunk + pos, seg);
                    st->pass_used += seg;
                } else {
                    st->overflow = 1;
                    overflow_feed(st, st->pass_buf, st->pass_used);
                    st->pass_used = 0;
                    overflow_feed(st, chunk + pos, seg);
                }
            } else {
                overflow_feed(st, chunk + pos, seg);
            }

            pos += seg;
            if (nl) {
                if (!st->overflow) {
                    write_all(h_stdout, st->pass_buf, st->pass_used);
                } else {
                    emit_overflow_line(h_stdout, st, 1);
                }
                line_state_reset(st);
            }
        }
    }

    if (!st->overflow && st->pass_used > 0) {
        write_all(h_stdout, st->pass_buf, st->pass_used);
    } else if (st->overflow) {
        emit_overflow_line(h_stdout, st, 0);
    }

    free(st);
    CloseHandle(h_read);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)exit_code;
}
