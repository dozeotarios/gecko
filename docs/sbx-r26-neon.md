# ROW 26 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**PASS - 0 findings**

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r26.diff`, exit 0). All three polish deltas since `r25.diff` are accurate and clean; no remaining findings (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT). Ready to commit -> CI IPA -> device test.

---

## Verification of R25 -> R26 Deltas

1. **Deny rule anchors (`sbx.m:499-500`):**
   - Added `C:329-331` alongside `C:296`, `C:310-312`, and `C:9520`.
   - Verified directly in `/tmp/sbxfix/r20/container_ipsw.sb`:
     - `C:2000`, `C:2011`: `_filter79` definition and allow regex `...(/tmp|/Library|/Documents)(/|$)`.
     - `C:296`, `C:310-312`: `_filter19` definition and `(/Documents|/Documents/Inbox)$` / `Documents/Inbox(/|$)` deny regexes.
     - `C:329-331`: `_filter20` branch containing the exact-directory Library deny regex `...(/Library|/Library/Caches|/Library/Caches/Snapshots|/Library/Preferences|/Library/SyncedPreferences)$`.
     - `C:9520`: top-level `(deny file-issue-extension ...)` rule (lines `9520-9555`).
2. **Residual-path wording (`sbx.m:507-508`):**
   - Updated to `"FUN_9faf05c stores a NULL residual path on a first-try lookup success (D:3290, D:3303-3304)"`.
   - Verified exact against `/tmp/sbxfix/sandbox_decomp.c:3290` (`pcVar5 = NULL`) and `3303-3304` (`*param_3 = (long)pcVar5`), which `FUN_fffffff009fd04a8:44381` places in `ctx+0xf8` before `FUN_fffffff009fbfa44:31254` calls `FUN_fffffff009faeedc`.
3. **Single-read `errno` capture on `unlink()` failure (`sbx.m:675-681`):**
   ```c
   if (unlink(child) != 0) {
       int uerr = errno;
       if (uerr != ENOENT) {
           sbx_log("own read-write extension: unlink failed for %s (errno=%d: %s)",
                   child, uerr, strerror(uerr));
       }
   }
   ```
   - Reads `errno` once immediately after `unlink(child) != 0` into `uerr`, suppresses `ENOENT`, and passes `uerr` consistently to both `%d` and `strerror(uerr)`.
   - Ordering (`sbx_consume_own_readwrite(child)` -> `if (cres == 0 || created)` unlink -> `if (cres == 0) { issued = true; return 0; }`) is preserved and verified safe against `sandbox_decomp.c` (`case 6`, `FUN_fffffff009fcef8c`, `FUN_fffffff009fcf244`).

---

## Line-by-Line Full-Diff Check (`r26.diff`)

- **Rule correctness:** Confirmed `.../Documents/.sbx_rw` clears all 5 `(deny file-issue-extension ...)` rules in `container_ipsw.sb` (all 9 `a07e` transitions in `dag.txt`) and `platform.sb:10855-10870`, and matches `_filter79` -> `allow`; bare `.../Documents` (and `.../Documents/`) is denied by Rule 5.
- **`PATH_MAX` / `snprintf` (`sbx.m:653-655`):** `PATH_MAX` (`1024`) matches kernel `copyinstr(..., 0x400, ...)`; `cn > 0 && (size_t)cn < sizeof(child)` guards negative returns and truncation.
- **`open` / `close` / `created` (`sbx.m:661-669`):** `O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW`, `0600`, immediate `close(fd)` on `fd >= 0` (no FD leak), non-`EEXIST` create failure logged.
- **`errno` / `issued` / dedupe / UB (`sbx.m:597-598, 645-646, 682-689, 968-976`):** `errno = 0` before `issue()`, `errno` preserved across `free(token)`, exact 2-candidate dedupe, `issued = true` only on success, no UB.

**Result:** **PASS - 0 findings.** No blockers before commit -> CI IPA -> device test.
