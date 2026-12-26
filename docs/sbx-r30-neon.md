# ROW 30 Independent Re-Review (Frozen Lane-P Fix, Round 2 of 3/3)

**PASS - 0 findings**

---

## Q1. Workspace Match & Premises Verification

- **Diff identical to workspace:** Confirmed (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r29.diff` byte-for-byte, `DIFF_EXACT=YES`; only `Gecko/kexploit/pe/sbx.m` is modified: `+68/-15`).
  - `sha256(/tmp/sbxfix/r29.diff) = d586022b94897216aeb848ce3f73775149a13822447758d22a731c46b902a9d0`
  - `sha256(/root/gecko/Gecko/kexploit/pe/sbx.m) = 10bd60a9cdaf1a25aa63e078f48652364e69e3709145d0eacb793be5ee008c1a`
- **Compiled profile premises (`container_ipsw.sb`, `dag.txt`, `platform.sb`):**
  - Bare `.../Documents` hits Rule 5's `$`-anchored deny regex (`C:296`, `C:310-312`, `C:322`, `C:329-331`, `C:9520`; `5dad -> a07e`) and is refused with `EPERM`.
  - Child `.../Documents/.sbx_rw` clears all 5 `(deny file-issue-extension ...)` rules in `container` (all 9 `a07e` transitions in `dag.txt`) and `platform.sb:10855-10870`, and matches `_filter79` (`C:2000`, `C:2011`, allow rule `C:9406`) -> `allow`.
  - `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are allowed.
- **Decompiled path resolution & post-consume `unlink` safety (`sandbox_decomp.c`):**
  - `FUN_fffffff009faf05c` (`D:3240-3321`) resolves via `vnode_lookup` (`D:3258`) and stores a `NULL` residual path on first-try lookup success (`D:3290`, `D:3303-3304`) into `ctx+0xf8` (`FUN_fffffff009fd04a8:44381`); path/extension filters (`FUN_fffffff009fc06d0:32048, 32304`) reconstruct the canonical vnode path via `FUN_fffffff009fbfa44` -> `FUN_fffffff009faeedc` (`D:31254`) -> `vn_getpath_ext_with_mntlen` (`D:3205`), so trailing slashes on `.../Documents/` still hit the anchored deny regex while `.../Documents/.sbx_rw` is evaluated literally.
  - `case 6` (`D:23761-23860`) -> `FUN_fffffff009fcef8c` (`D:43186-43227`) -> `FUN_fffffff009fcf244` (`D:43348-43555`) copies only the path string and scalar IDs with no vnode reference and no unlink-triggered revocation hook.

---

## Q2. Independent Line-by-Line Audit (`sbx.m:490-710, 950-981`)

- **Comments & anchors (`494-513, 648-652, 656-660, 675-677`):** All `C:` (`2000`, `2011`, `296`, `310-312`, `322`, `329-331`, `9520`) and `D:` (`3290`, `3303-3304`, `31254`) anchors verified exact; comments match control flow.
- **`PATH_MAX` / `snprintf` (`653-655`):** `PATH_MAX` (`1024`) matches kernel `copyinstr(..., 0x400, ...)`; `cn > 0 && (size_t)cn < sizeof(child)` guards negative returns and truncation.
- **`open` / `close` / `unlink` / `errno` (`570-575, 661-688, 972-980`):**
  - `open(child, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)` closes `fd` immediately on `fd >= 0` (no FD leak); non-`EEXIST` failure captured once in `int cerr = errno;` and logged.
  - `if (cres == 0 || created)` runs after `sbx_consume_own_readwrite(child)` and before `if (cres == 0) { issued = true; return 0; }`, capturing `int uerr = errno;` once and suppressing `ENOENT`.
  - `sbx_consume_own_readwrite` captures `int ierr = errno;` once before logging (`571-573`); `sbx_issue_token` resets `errno = 0` before `issue(extension_class, path, 0)` (`972`) and preserves `errno` across `free(token)` (`977-979`).
- **Dedupe / `issued` / UB (`598-599, 646-647, 686-693`):** Exact 2-candidate dedupe; `issued` set only on success; all headers and format specifiers match; no shadowing, no FD leaks, no UB.

**Findings:** **PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Release Readiness

Clear to commit -> CI IPA -> device test.
