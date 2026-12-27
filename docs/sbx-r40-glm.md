# sbx row 40 — GLM review (read-only)

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT (+ 5 INFO).**
Q2: 0 findings. R39 NIT-1 is fixed: the unreachable `@try` / `@catch` is gone and `remote = nil;` is a plain release before the unlock. The optional hardening works: with `__attribute__((objc_precise_lifetime))` on the `remote` local (rc.m:650), the final release is a precise release in the same IR block as, and immediately before, `pthread_mutex_unlock` at -O0, -O1, -O2, -Os, -O3 and -Oz (Q1). Nothing else changed. Clear to build, commit and device-test (Q3).

## Identity

- Frozen set matches the notes: `r40.diff` sha256 `8385df49…e63b`, `ProfileEngine.swift` `72e9f241…845c`, `pe/rc.m` `05d59fc6…c886`, HEAD `0a804d6`.
- `r40.diff` equals the live `git diff HEAD` for the two files (compared with CR removed).
- R39 → R40 delta is exactly two hunks in `rc_tcc_exec_sql`:
  - rc.m:650: `RemoteCall *remote = nil;` becomes `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil;`
  - rc.m:820-825 (the `@try` / `@catch` with the `"EXCEPTION dealloc"` trace) is replaced by a 2-line comment and a plain `remote = nil;` (rc.m:820-822). The file is 3 lines shorter.
- Everything after `rc_tcc_exec_sql` moved up 3 lines. `rc_tcc_read_probe`, `rc_tcc_session_begin` and the body of `rc_tcc_db_snapshot` are byte-identical to R39. `RemoteCall.m` is byte-identical to R39.
- `ProfileEngine.swift` is byte-identical to R39, R38 and R37 (same sha256 in all four rounds).
- Line numbers are from a CR-stripped copy of the tree (`/tmp/sbxr40glm/rc_r40.m`, 2189 lines). CRCRLF endings are preserved (2189 CRs). Nothing in the repository was edited.

## Q1 — fix and release ordering verified

`rc_tcc_exec_sql` (rc.m:643-827), verbatim, compiled as Objective-C with ARC for the iOS runtime (host clang 17; the project compiles `rc.m` with `CLANG_ENABLE_OBJC_ARC = YES`, pbxproj:231 and 296, no per-file flags; Debug at -O0, Release has no explicit level, so Xcode's default -Os).

| Build | Final release of `remote` (rc.m:822) | Unlock (rc.m:824) | Order |
|---|---|---|---|
| -O0 | block 350: `call void @llvm.objc.storeStrong(ptr %4, ptr null)` | block 350, next call | release, then unlock |
| -O1 | block 325: `call void @llvm.objc.release(ptr %327)`, no metadata | block 325, next call | release, then unlock |
| -O2, -Os | block 291, same shape | block 291 | release, then unlock |
| -O3 | block 292, same shape | block 292 | release, then unlock |
| -Oz | block 177, same shape | block 177 | release, then unlock |

- **NIT-1 fix.** `"EXCEPTION dealloc"` is gone from the IR. The function has exactly one catch handler, the outer `@catch` at rc.m:812-816. No ARC operation is an `invoke`. Same with `-fobjc-arc-exceptions` at -O0 and -Os.
- **Precise release.** In R39 the release at -O1 / -O2 carried `!clang.imprecise_release`, which allows clang to move it later. It carries no metadata now at any optimisation level, so it stays at rc.m:822, ahead of the unlock, as the comment at rc.m:820-821 states.
- **Every path.** The unlock block's predecessors are the normal / `cleanup` exit and the end of the outer `@catch` handler (at -O0: blocks 349 and 374; at -O2: 279, 286, 288, 316). The only `ret` that does not pass through the unlock block is the pre-lock return at rc.m:644, reached before any session exists.
- **No extra retains or releases.** The ARC operations are unchanged apart from the removed handler: the two takes (rc.m:665-666, 669-670: strong store into `remote`, then clear of `session.remote`) and the one release at rc.m:822. The scope-exit store after the unlock (rc.m:827) stores nil and does nothing.
- **No new diagnostics.** `-Wall -Wextra` on the verbatim TU: only the three known lines (INFO-1, plus two TU artefacts: an unused stub global and the prototype of a function defined elsewhere in the real file). Static analyzer: no warnings.

Re-check of the other functions:

- `rc_tcc_read_probe` (unchanged): releases `remote` at rc.m:606, inside `if (remote)` (rc.m:597-607), before the unlock at rc.m:616. The release block precedes the unlock block at every level and is not reachable after it. No defect.
- `rc_tcc_db_snapshot` (body unchanged, shifted -3): releases at rc.m:1053 before the unlock at rc.m:1065. Same result. No defect.
- `rc_tcc_session_begin` (unchanged from R39): no defect; the carried INFO on unwind is unreachable.
- `ProfileEngine.swift` (unchanged since R36): the earlier conclusion stands, 0 findings.

## Q2 — findings

**0 findings: 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT.**

### INFO

- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`. Harmless. Carried.
- **INFO-2** rc.m:333, 392 — `-Wsign-conversion` in `rc_tcc_read_remote_file`, only when that warning is enabled. Carried.
- **INFO-3** rc.m:812-816 — on the catch path the result of the `dealloc`-driven `destroyRemoteCall` is not traced. `rc_tcc_read_probe` and `rc_tcc_db_snapshot` record `cleanup_rc = -1` on exception (rc.m:599-605, 1046-1052). Pre-existing since R37.
- **INFO-4** rc.m:434 and rc.m:878 — the `remote` locals in `rc_tcc_read_probe` and `rc_tcc_db_snapshot` do not have `objc_precise_lifetime`, so their releases (rc.m:606, 1053) still carry `!clang.imprecise_release` at -O1 and above. clang 17 keeps them before the unlock. That is the state `rc_tcc_exec_sql` had in R39, before this round's hardening. Optional: add the same attribute there for consistency.
- **INFO-5** Project build — no `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` (pbxproj:231, 296 set only `CLANG_ENABLE_OBJC_ARC`). Strong locals are not released when an exception unwinds out of a function (e.g. the local `remote` in `rc_tcc_session_begin`, rc.m:207). Unreachable while every `NSException` is caught in-function. Carried.

## Q3 — verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT, 5 INFO.**

- Clear to build, commit and device-test.
- The delta does only what the notes say: it removes dead code and pins the release ahead of the unlock by ARC contract instead of by optimizer behaviour.
- Runtime behaviour is unchanged from R39: the release, and any `dealloc`-driven destroy, happen under `g_tcc_remote_lock`.

## Evidence (scratch, `/tmp/sbxr40glm/`)

- `rc_r40.m` (tree, CR-stripped), `RemoteCall_lf.m` (tree, CR-stripped, identical to the R39 copy).
- `objc/r40_arc.m` = R39 TU with `rc_tcc_exec_sql` replaced by the verbatim R40 function; `objc/r40_O{0,1,2,s,3,z}.ll`, `objc/r40_exc_O{0,s}.ll` (`-fobjc-arc-exceptions`); `objc/cfg40.py` (blocks, successors including multi-line `invoke`, reachability), `objc/cfg40b.py` (unlock-block order, bypassing returns, ARC op list with source lines).
