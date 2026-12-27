# Row 44 review (GLM) — transport guards in `rc_tcc_read_remote_file` (rc.m only)

Read-only. Only this file was written. Scratch harnesses: `/tmp/sbxr44glm/`.

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT. Clear to build, commit and device-test.**

## Q1 — Verification

**Identity — exact.**

| Item | Result |
|---|---|
| Frozen diff `/tmp/sbxfix/r44.diff` | sha256 `f6247db0…e07a` = notes |
| `Gecko/classes/ProfileEngine.swift` | sha256 `2e58fdd8…275f` = notes, byte-identical to the R42/R43 copy |
| `Gecko/kexploit/pe/rc.m` | sha256 `85d58304…bf47` = notes; CRCRLF endings preserved (4378 CR for 2189 lines) |
| HEAD | `0a804d6` |
| `git diff HEAD` (both files) vs frozen diff | identical, 44871 bytes |
| Modified tracked files | only those two |
| `r44.diff` vs `r43`/`r42.diff` | only the index line and the two guard hunks differ |
| `rc.m` vs the R43 copy | only rc.m:387 and rc.m:395 differ |

**The two guards are correct, and both are needed.**

- rc.m:387 `if (*transportHealthy && remoteBuffer) {` and rc.m:395 `if (*transportHealthy && remotePath) {`. Nothing else in the function changed.
- Every place a trap call can time out sets `*transportHealthy = false` before reaching `done:` — rc.m:270, 278, 288, 295, 319, 327 on the main path; rc.m:382 (close), 390 (first free), 398 (second free) in the done block.
- The three trap calls in the done block (close rc.m:373, free rc.m:388, free rc.m:396) are each preceded by a fresh read of `*transportHealthy` — rc.m:371, 387, 395. So no trap call can follow a timed-out one.
- The main path already had this property: the first call (rc.m:267) has no predecessor, and every later call sits behind a `lastCallCompleted` check.
- `remote_write` (rc.m:269) and `remoteRead` (rc.m:351) are not trap calls: they copy through shared pages (`RemoteCall.m:1426-1451`, `1352-1375`) and cannot time out. So the seven `RemoteArbCallWithTimeout` sites are the complete set.

**Measured, with the function re-extracted from this tree** (rc.m:245-413, 169 lines, one contiguous block, 2 message sends and 11 property reads rewritten to C). The harness forces a transport timeout at remote call #k and counts the calls that follow.

| Build | Calls after the timed-out one, per position (9-call sequence) | Max |
|---|---|---|
| **R44 tree** | `0 0 0 0 0 0 0 0 0` | **0** |
| R43 (both guards absent) | `0 0 0 0 0 0 2 1 0` | 2 |
| Guard at rc.m:387 reverted | `0 0 0 0 0 0 1 0 0` | 1 |
| Guard at rc.m:395 reverted | `0 0 0 0 0 0 1 1 0` | 1 |

- The sequence is `malloc malloc open read read read close free free`. A second scenario (8 calls) gives the same picture. The R44 result is identical at `-O0`, `-O1`, `-O2` and `-Os`.
- Each guard is therefore individually necessary, and the harness detects the loss of either one.
- In every forced-timeout case the function returns `ok=0`, status FAILED, `bytes=0`, `data=NULL`, and reports the transport as dead.

**The old ok/free path is unchanged and correct** (rc.m:404-412).

- On failure: `free(data)` locally, then `*outData = NULL`, `*outBytes = 0`, and a status that was OK is reset to FAILED (rc.m:405-409). Ownership never leaves the function.
- On success: `*outData = data` exactly once (rc.m:411), nothing freed locally.
- Read succeeds, then `close` returns an error (call completed): trace `FAIL file close rc=9`, returns `ok=0 status=2 bytes=0 data=NULL transport=1`, and both frees still run. That is the intended behaviour and it shows the new guards do not block cleanup after a completed call.

**Regression runs on this tree — all clean.**

- The 19 standard scenarios (R41's 0-7, R42's 8-18) under ASan+LSan: no leak, no double free, no use-after-free. The HEAD control still leaks in scenarios 0, 2, 3, 4, so the detector works.
- Whole `rc.m` as Objective-C under ARC for `arm64-apple-ios15.0`: objects built at `-O0` and `-O2`; one diagnostic with `-Wall -Wextra` (rc.m:129); the 13 `-Wsign-conversion` diagnostics are the same list as in R43, all on unchanged lines.
- Static analyzer: the same eight notes as R43 (two dead stores, `strcpy`/`strcat` in `rc_tcc_delete_clients`). No leak, no uninitialized value.
- Swift: `swiftc -parse` 0 errors; verbatim-slice restore harness rebuilt from this file (66 lines compared), 26/26 checks pass.

**Other TCC functions re-read — no remote call follows a timed-out one anywhere in `rc.m`.**

- `rc_tcc_read_probe`: cleanup per call, rc.m:570, 585, 590; unretired state reported at rc.m:562-567.
- `rc_tcc_exec_sql`: every failure after the first call goes to `cleanup` with the transport state updated; `sqlite3_close_v2` (rc.m:783) is reached only after a completed exec; frees per call, rc.m:794, 798, 802.
- `rc_tcc_db_snapshot`: the main read fails → `break` (rc.m:905-921); after each later read `if (!transportHealthy) break` — rc.m:950, 964, 988, 1019.
- `rc_tcc_session_begin`: unchanged since R43.
- `ProfileEngine.swift`: byte-identical to R43, where it was fully re-read; the 26 checks above were re-run on this tree.

**One consequence of the fix, by design:** after a timed-out close or free, the 64 KiB scratch buffer, the path string and possibly the fd stay allocated inside tccd. That is what "reported as unretired" means (comment rc.m:368-370). It is bounded at one set per failed call and disappears when tccd restarts, which the capture/reset flow does anyway.

## Q2 — Findings

**0 findings.** The R43 NIT is fixed.

INFO only, none of them in the changed lines:

- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`.
- **INFO-2** `-Wsign-conversion`, only with that warning enabled — rc.m:317, 374, 514, 573 in the TCC functions; nine more elsewhere (rc.m:836, 1142 twice, 1225, 1244, 1369, 1900, 1902).
- **INFO-3** rc.m:812-816 — the `@catch` path of `rc_tcc_exec_sql` does not trace the dealloc-driven `destroyRemoteCall`.
- **INFO-4** rc.m:434, rc.m:878 — `remote` locals in `rc_tcc_read_probe` / `rc_tcc_db_snapshot` have no `objc_precise_lifetime`.
- **INFO-5** `project.pbxproj:231, 296` — `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` is not set in the project.
- **INFO-6** `rc_tcc_delete_clients` rc.m:832-862 — no caller anywhere; dead code with a latent overflow (`sqlCap = 64 + count * 80`, rc.m:836).
- **INFO-7** rc.m:393, rc.m:401 — dead stores at the end of the done block. Harmless.
- **INFO-8** `tccSQLLiteral` prints `-0.0` for a negative zero, but SQLite cannot store `-0.0`. Unreachable from a real capture.
- **INFO-9** ProfileEngine.swift:4559, 4633 — capture and reset use `LIKE` with no `ESCAPE`, so `%` or `_` in a keyword matches as a wildcard. Same convention as the HEAD sweep, and capture and reset agree.
- **INFO-10 (new this round)** `rc_tcc_exec_sql` rc.m:740-744 — if reading the handle back fails after `sqlite3_open_v2` succeeded (`FAIL read_handle`), the buffers are freed but the handle is never closed, so one open connection stays in tccd. Pre-existing (HEAD rc.m:723), needs an 8-byte read to fail right after a successful open, and no lock is held.
- **INFO-11 (new this round)** `rc_tcc_read_remote_file` does not look at `*transportHealthy` on entry; the first trap call (rc.m:267) runs regardless. Both callers check the flag before calling (rc.m:570 and the snapshot loop), so it is unreachable today. A one-line `if (!*transportHealthy) goto done;` at the top would make the function self-contained.

## Q3 — Verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT. Clear to build, commit and device-test.**

- The change is exactly the two guards the notes describe, and they close the R43 NIT completely: zero remote calls after a timed-out one at every position tested, at every optimisation level.
- Nothing else moved: the leak fix, the rowid-independent restore and the exact verification all still hold on this tree.
- The INFO items are optional cleanups for a later change.
