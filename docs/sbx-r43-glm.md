# Row 43 review (GLM) — TCC capture/restore diff, verification round 2 of 3

Read-only. Only this file was written. Scratch harnesses: `/tmp/sbxr43glm/`.

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT (pre-existing, outside the changed lines), 10 INFO.**

## Q1 — Identity and verification

**Identity — exact.**

| Item | Result |
|---|---|
| Frozen diff `/tmp/sbxfix/r42.diff` | sha256 `896aae01…b07d` = notes |
| `Gecko/classes/ProfileEngine.swift` | sha256 `2e58fdd8…275f` = notes |
| `Gecko/kexploit/pe/rc.m` | sha256 `9035cac0…386d` = notes |
| HEAD | `0a804d6` |
| `git diff HEAD` (both files) vs frozen diff | identical, 44189 bytes (also after CR stripping) |
| Modified files in the tree | only those two |
| Both files vs the R42 copies | byte-identical |

**Verification, re-run from scratch on this tree.**

- **Whole `rc.m` as Objective-C under ARC (`arm64-apple-ios15.0`, `-Wall -Wextra`):** objects built at `-O0` (105552 bytes) and `-O2` (91184 bytes); one diagnostic, rc.m:129 `-Wnontrivial-memaccess` (INFO-1). With `-Wsign-conversion` added: 13 diagnostics, every one on a line the diff does not change (INFO-2).
- **Static analyzer** (`clang --analyze`, checkers `core,unix,deadcode,security,osx.cocoa.*`), run on this tree and on HEAD for attribution:
  - This tree: two dead stores (rc.m:393, rc.m:401) and `strcpy`/`strcat` in `rc_tcc_delete_clients` (rc.m:839-857). No leak, no uninitialized-value report.
  - HEAD: the same, plus `Potential leak of memory pointed to by 'data'` (rc.m:318) and two `Branch condition evaluates to a garbage value` (rc.m:757, rc.m:758). Both are gone here — the analyzer independently confirms the R41 leak fix and the R36 `goto cleanup` fix.
- **`rc_tcc_read_remote_file`** re-extracted from the R43 file: rc.m:245-413, 169 lines, one contiguous block (whitespace-insensitive proof), 2 message sends and 11 property reads rewritten to plain C. 19 scenarios (R41's 0-7 plus R42's 8-18) under ASan+LSan: all clean, results identical to R42.
  - Control: the HEAD version of the same function leaks in 4 of the first 8 scenarios (131072 bytes in 0, 2, 4; 16777216 bytes in 3). The harness still sees the R41 leak.
- **Swift:** `swiftc -parse` on the 8198-line file: 0 errors.
  - Verbatim-slice harness regenerated from the R43 file (66 statement-level lines compared, all equal), control generated from the R41 file, SQLite 3.45.1 on the host: **26/26 checks pass** (rowid reuse, no rowid in the INSERT, negative verification cases, duplicates refused, empty archive, value kinds, natural-key conflict, order independence).
  - Float probe added this round, 20 values through the real `tccSQLLiteral` into SQLite: 19 round-trip bit-exactly, NaN becomes NULL. The one exception is `-0.0` (INFO-9).
- **Full re-read, no new defect:** `rc_tcc_session_begin` rc.m:126-232, `rc_tcc_read_remote_file` 245-413, `rc_tcc_read_probe` 415-618, `rc_tcc_exec_sql` 643-827, `rc_tcc_db_snapshot` 869-1066; `ProfileEngine.swift` `tccSQLLiteral` 4478-4513, `tccCaptureRowsFromCopy` 4535-4596, `captureAndResetTCC` 4599-4643, `restoreTCC` 4646-4777, final verification 6251-6279, call sites 6601-6608, 6826-6830, 7439-7443, 7563-7571, 7709-7721. R42 MINOR-1 (leak) and MINOR-2 (rowid pin) remain fixed: no `*outData = data` before the `!ok` block (rc.m:404-413); INSERT carries no rowid (ProfileEngine.swift:4743); both exact-TCC sites use `canonicalTCCRow` (4759-4773, 6264-6276), which drops `_rowid` and `rowid`.
- Capture and reset still select the same rows: capture binds `"%\(keyword)%"` (ProfileEngine.swift:4559), reset interpolates the same pattern with quotes doubled (4632-4633), both over `access` and `clientversions` (4549), which both have a `client` column.

## Q2 — Findings

**NIT-1 (pre-existing at HEAD, not introduced by the diff) — `rc_tcc_read_remote_file` still makes remote calls after a timed-out one.** rc.m:371-403.
- `*transportHealthy` is tested once (rc.m:371). If `close` times out, rc.m:382 sets it false, yet `free(remoteBuffer)` (rc.m:388) and `free(remotePath)` (rc.m:396) still run. If the first `free` times out, the second still runs.
- Measured in the harness: scenario 13 (timed-out close) issues `malloc malloc open read read close* free free` — 2 calls after the dead one; scenario 14 (timed-out first free) issues 1 more.
- This contradicts the function's own comment (rc.m:368-370, "a timed-out trap cannot safely be followed by more remote calls") and the per-call guards used in `rc_tcc_read_probe` (rc.m:575, 582, 588) and `rc_tcc_exec_sql` (rc.m:796-806).
- Effect: each extra call can wait the 10 s timeout floor while `g_tcc_remote_lock` is held, on a path that has already failed. No leak and no wrong state — the resources are reported unretired either way.
- HEAD is identical (rc_head.m:372-404). The diff only removed lines here (rc.m:357-358) and rewrote the `!ok` block (404-413).
- Fix when convenient: `if (*transportHealthy)` before rc.m:388 and rc.m:396.

**INFO — none is a defect in the diff.**
- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`. At HEAD rc.m:128.
- **INFO-2** `-Wsign-conversion` (only with that warning enabled) — **corrects the R42 report, which cited rc.m:333 and rc.m:392.** The real lines in the TCC functions are rc.m:317 and 374 (`rc_tcc_read_remote_file`), 514 and 573 (`rc_tcc_read_probe`); 9 more elsewhere (rc.m:836, 1142 twice, 1225, 1244, 1369, 1900, 1902). R42's own strict-compile output (`/tmp/sbxr42glm/cs.err`) shows the same lines.
- **INFO-3** rc.m:812-816 — the `@catch` path of `rc_tcc_exec_sql` does not trace the dealloc-driven `destroyRemoteCall`.
- **INFO-4** rc.m:434, rc.m:878 — `remote` locals in `rc_tcc_read_probe` / `rc_tcc_db_snapshot` have no `objc_precise_lifetime`.
- **INFO-5** `project.pbxproj:231, 296` — `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` is not set in the project (the review compiles with `-fobjc-arc-exceptions`).
- **INFO-6** Notes wording — an archived `_rowid` is not "used to dedup archive entries": a duplicate `(table, rowid)` refuses the whole restore (ProfileEngine.swift:4714-4721). Deduplication happens only in the capture (4570-4572).
- **INFO-7** `rc_tcc_delete_clients` rc.m:832-862 has no caller anywhere (only the declaration, rc.h:93). Dead code with a latent overflow: `sqlCap = 64 + count * 80` (rc.m:836) against up to about 270 bytes per pattern. Pre-existing; the diff touches only a comment near it.
- **INFO-8** rc.m:393, rc.m:401 — dead stores (`remoteBuffer = 0; remotePath = 0;` at the end of the done block). Harmless.
- **INFO-9** `tccSQLLiteral` emits `-0.0` for a negative zero, but SQLite cannot store `-0.0`: a REAL that equals an integer is stored as an integer and read back as `0.0` (checked on the host: `insert into t values(-0.0)` → bits `0x0`). A real capture can therefore never contain `-0.0`. No action needed.
- **INFO-10** Capture and reset use `LIKE` with no `ESCAPE`, so a keyword containing `%` or `_` matches more than its literal text (ProfileEngine.swift:4559, 4633). Same convention as the HEAD sweep, and capture and reset agree with each other.

## Q3 — Verdict

Clear to build, commit and device-test.

- Nothing in the changed lines is wrong, and the two R42 MINORs are still fixed.
- The one NIT is older than the diff and is a timing issue on an already-failed path. Fix it in this change or leave it for a follow-up, as you prefer.
- The six R41/R42 verification properties hold on this tree: no leak in any failure path of `rc_tcc_read_remote_file`, no double free, `remote` released once per session, WAL gate and stability block byte-identical, restore independent of rowids, exact verification rowid-insensitive.
