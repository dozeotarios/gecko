# ROW 28 Independent Re-Review (Frozen Fix, Round 3 of 3/3)

**PASS - 0 findings**

---

## Q1. Workspace Match & Premises Verification

- **Diff identical to workspace:** Confirmed (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r26.diff` byte-for-byte, `DIFF_EXACT=YES`; only `Gecko/kexploit/pe/sbx.m` is modified: `+63/-14`).
  - `sha256(/tmp/sbxfix/r26.diff) = 71537ddcd9aaf076b8216e07d41e6007307109815f62899083d3bbe958d4f003`
  - `sha256(/root/gecko/Gecko/kexploit/pe/sbx.m) = d286e49cb7d6188aec42acb7a405409b15eaac495b1781c470269b57b58ee96b`
- **Compiled profile premises (`container_ipsw.sb`, `dag.txt`, `platform.sb`):**
  - Bare `.../Documents` matches Rule 5 (`C:9520`, `_filter19` at `C:296`, `C:310-312`, `_filter20` at `C:329-331`; `5dad -> a07e`) and is refused with `EPERM`.
  - Child `.../Documents/.sbx_rw` clears all 5 `(deny file-issue-extension ...)` rules in `container` (`C:9215`, `C:9225`, `C:9375`, `C:9381`, `C:9520`; all 9 `a07e` transitions in `dag.txt`) and `platform.sb:10855-10870`, and matches `_filter79` (`C:2000`, `C:2011`, allow rule `C:9406`) -> `allow`.
  - `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are allowed.
- **Decompiled path resolution & unlink safety (`sandbox_decomp.c`):**
  - `FUN_fffffff009faf05c` (`D:3240-3321`) looks up the path via `vnode_lookup` (`D:3258`) and stores a `NULL` residual path on first-try success (`D:3290`, `D:3303-3304`) into `ctx+0xf8` (`FUN_fffffff009fd04a8:44381`). Path and extension filters (`FUN_fffffff009fc06d0:32048, 32304`) resolve the canonical vnode path via `FUN_fffffff009fbfa44` -> `FUN_fffffff009faeedc` (`D:31254`) -> `vn_getpath_ext_with_mntlen` (`D:3205`), so trailing slashes on `.../Documents/` still hit the anchored deny regex, while `.../Documents/.sbx_rw` is evaluated literally.
  - `case 6` (`D:23761-23860`) -> `FUN_fffffff009fcef8c` (`D:43186-43227`) -> `FUN_fffffff009fcf244` (`D:43348-43555`) stores only a copied path string and scalar IDs with no vnode reference and no unlink-triggered revocation hook, so unlinking `child` after consume is safe.

---

## Q2. Independent Line-by-Line Audit (`sbx.m:490-745, 950-977`)

- **Comments & anchors (`494-513, 647-651, 655-659, 671-673`):** All `C:` (`2000`, `2011`, `296`, `310-312`, `329-331`, `9520`) and `D:` (`3290`, `3303-3304`, `31254`) anchors verified exact; comments match control flow.
- **`PATH_MAX` / `snprintf` (`652-654`):** `PATH_MAX` (`1024`) matches kernel `copyinstr(..., 0x400, ...)`; `cn > 0 && (size_t)cn < sizeof(child)` guards negative returns and truncation.
- **`open` / `close` / `unlink` / `errno` (`660-684, 968-976`):**
  - `open(child, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)` closes `fd` immediately when `fd >= 0` (no FD leak), logs non-`EEXIST` create failures, and still attempts `sbx_consume_own_readwrite(child)`.
  - `if (cres == 0 || created)` unlinks after consume and before returning, capturing `int uerr = errno;` once and suppressing `ENOENT`.
  - `sbx_issue_token` resets `errno = 0` before `issue(extension_class, path, 0)` (`968`) and preserves `errno` across `free(token)` (`973-975`), also safe for its other caller `vfs.m:891`.
- **Dedupe / `issued` / caller / UB (`597-598, 645-646, 682-689, 728-735`):** Exact 2-candidate dedupe; `issued` set only on success; called prior to `rewrite_table` (`728-735`); all headers/format specifiers match; no shadowed locals, no FD leaks, no UB.

**Findings:** **PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Release Readiness

Clear to commit -> CI IPA -> device test (3/3 zero-finding rounds complete: R26, R27, R28).
