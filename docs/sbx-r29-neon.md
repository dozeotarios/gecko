# ROW 29 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**PASS - 0 findings**

---

## Q1. Workspace Match & Delta Verification

- **Diff identical to workspace:** Confirmed (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r29.diff` byte-for-byte, `DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r29.diff) = d586022b94897216aeb848ce3f73775149a13822447758d22a731c46b902a9d0`
  - `sha256(/root/gecko/Gecko/kexploit/pe/sbx.m) = 10bd60a9cdaf1a25aa63e078f48652364e69e3709145d0eacb793be5ee008c1a`
- **All three deltas from `r26.diff` -> `r29.diff` verified accurate and complete:**
  1. **Deny anchor update (`sbx.m:499-500`):** `(C:296, C:310-312, C:322, C:329-331, C:9520: _filter20/_filter19)`. Verified in `/tmp/sbxfix/r20/container_ipsw.sb`: `C:296` (`_filter19`), `C:310-312` (Documents/Inbox deny regexes), `C:322` (`_filter20`), `C:329-331` (Library exact-dir deny regex branch), `C:9520` (`(deny file-issue-extension ...)`), alongside `C:2000`, `C:2011` (`_filter79`) on line `496`.
  2. **Single-read `errno` in `sbx_consume_own_readwrite` (`sbx.m:571-573`):** `int ierr = errno;` captured once before `sbx_log(..., path, ierr, strerror(ierr))` — clean, no shadowing, matches `err` (`583-586`) and `uerr` (`679-683`).
  3. **Single-read `errno` on `open()` failure (`sbx.m:666-672`):** `else { int cerr = errno; if (cerr != EEXIST) { sbx_log(..., child, cerr, strerror(cerr)); } }` — clean, no shadowing, consistent across all three `sbx_log` call sites (`ierr`, `cerr`, `uerr`).

---

## Q2. Remaining Findings Check

Full line-by-line review of `r29.diff` (`sbx.m:490-710, 950-981`) confirms all earlier checks still hold (`PATH_MAX`/`snprintf` truncation guard, `O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW`, immediate `close(fd)`, post-consume `if (cres == 0 || created)` `unlink` with `uerr != ENOENT`, `errno = 0` before `issue()`, candidate dedupe, `issued` flag, no FD leaks, no UB).

**Findings:** **PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Commit Readiness

Clear to commit -> CI IPA -> device test.
