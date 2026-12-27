# sbx row 39 — GLM review (read-only)

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT (+ 5 INFO).**
R38 NIT-1 is fixed: the `RemoteCall`'s final release now runs before `pthread_mutex_unlock` on every reachable path, verified in the IR at -O0, -O1 and -O2 (Q1). The new NIT is in the added code: the `@catch` around `remote = nil;` (rc.m:820-825) is unreachable, because clang emits ARC releases as non-throwing calls, so it does not give the "unlock still runs if the release throws" protection the notes describe. That path has no known trigger. Nothing else changed. Clear to build, commit and device-test (Q3).

## Identity

- Frozen set matches the notes: `r39.diff` sha256 `cd8e2002…e47`, `ProfileEngine.swift` `72e9f241…845c`, `pe/rc.m` `0731ed8a…6235`, HEAD `0a804d6`.
- `r39.diff` equals the live `git diff HEAD` for the two files (compared with CR removed).
- R38 → R39 delta: exactly 9 lines inserted in `rc.m` (rc.m:818-826: comment, `@try { remote = nil; } @catch`, blank line). `rc_tcc_read_probe`, `rc_tcc_db_snapshot`, `rc_tcc_session_begin` and `RemoteCall.m` are byte-identical to R38.
- `ProfileEngine.swift` is byte-identical to R38 and R37 (same sha256 in all three rounds).
- Line numbers are from a CR-stripped copy of the tree (`/tmp/sbxr39glm/rc_r39.m`, 2192 lines). CRCRLF endings are preserved (4384 CRs) and are also in HEAD. Nothing in the repository was edited.

## Q1 — R38 NIT fix verified

`rc_tcc_exec_sql` (rc.m:643-830), verbatim, compiled as Objective-C with ARC for the iOS runtime (host clang 17; the project compiles `rc.m` with `CLANG_ENABLE_OBJC_ARC = YES`, pbxproj:231 and 296, no per-file flags, Debug at -O0):

| Build | Final release of `remote` (rc.m:821) | Unlock (rc.m:827) | Order |
|---|---|---|---|
| -O0 | block 351: `call void @llvm.objc.storeStrong(ptr, null)` | block 352, next block | release, then unlock |
| -O1 | block 325: `call void @llvm.objc.release`, right after the phis | block 325, next call | release, then unlock |
| -O2 | block 291, same shape | block 291 | release, then unlock |

- **Every path releases under the mutex.** The release block has two predecessors: the normal / `goto cleanup` exit (block 350, scope-exit destructor of `session`, whose member is already nil) and the end of the outer `@catch` handler (block 376 → 351). The function's only other `ret` is the pre-lock return at rc.m:644 (block 42), which runs before any session exists.
- **What changed for the catch path.** An exception caught at rc.m:812 skips the explicit `[remote destroyRemoteCall]` (rc.m:806-811). Before R39 the only destroy was `dealloc` → `destroyRemoteCall` (RemoteCall.m:1311-1313), run by the release at the `return`, after the unlock. Now that release is at rc.m:821, before the unlock. R38 NIT-1 is closed.
- **Normal path unchanged in effect.** The explicit destroy runs under the mutex (rc.m:807); the release at rc.m:821 triggers a second `destroyRemoteCall`, which is a no-op after a first pass that reset the state (RemoteCall.m:1299-1304) and returns 0 (RemoteCall.m:1308).
- **No use after release.** `remote` is not read after rc.m:811. The scope-exit release after the unlock is a store of nil.
- **Unlock always runs on reachable paths.** The unlock block dominates the return (see the NIT for the one case where it would not).
- `rc_tcc_read_probe` and `rc_tcc_db_snapshot`: unchanged; they already release under the mutex (rc.m:606 before 616; rc.m:1056 before 1068).
- `ProfileEngine.swift`: unchanged since R36; the earlier conclusion (R36 items fixed, 0 findings) stands.
- Static analyzer on the four verbatim functions: no warnings. `-Wall -Wextra`: only INFO-1.

## Q2 — findings

### NIT-1 — the new `@catch` at rc.m:822-825 is unreachable (new, in the diff)

- **Evidence.** ARC operations are emitted as non-throwing calls. At -O0 the release is `call void @llvm.objc.storeStrong(ptr %4, ptr null)` in block 351, and the intrinsic is declared `attributes #6 = { nounwind }`. No ARC operation is an `invoke` in any of the IRs. The handler's entry block (381) has no predecessors; at -O1 and -O2 the optimizer deletes the handler and its `"EXCEPTION dealloc"` string.
- **Control.** In a scratch TU, `@try { *p = nil; } @catch` gets no catch clause for the body. `@try { [o doSomething]; }` and `@try { may_throw(); }` both get an `invoke` plus `catch ptr @"OBJC_EHTYPE_$_NSException"`. The result is the same with `-fobjc-arc-exceptions`. A `@catch` only sees exceptions raised at `invoke` sites (message sends, C and C++ calls), never inside an ARC release.
- **Consequence.** "The unlock still always runs" is true on every reachable path, but not because of the `@catch`. If `dealloc` threw, the exception would unwind past `rc_tcc_exec_sql` with `g_tcc_remote_lock` still held. Before R39 that release was after the unlock.
- **Why NIT.** There is no known way to reach it: `destroyRemoteCall` wraps its two message-sending regions in its own `@try` (RemoteCall.m:1215-1247, 1251-1269), the rest is C, and `RemoteCall.m` has no `@throw` or `raise:`.
- **Fix, either one:**
  - (a) Delete the `@try` / `@catch`, keep `remote = nil;`, and state in the comment that the release must not throw. Simplest.
  - (b) If the guard is wanted, call a helper from the `@try` that the compiler cannot see through, e.g. `void rc_release(id __strong *slot) { *slot = nil; }` with `noinline`, defined in another TU. The call is then an `invoke` with a catch clause (verified in the scratch TU; the helper itself was not built here).

### INFO

- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`. Harmless. Carried from R38.
- **INFO-2** rc.m:333, 392 — `-Wsign-conversion` in `rc_tcc_read_remote_file`, only when that warning is enabled. Carried from R38.
- **INFO-3** rc.m:812-816 — on the catch path the result of the `dealloc`-driven `destroyRemoteCall` is not traced; `WARN cleanup rc=` is printed only for rc.m:807-810. `rc_tcc_read_probe` and `rc_tcc_db_snapshot` record `cleanup_rc = -1` on exception (rc.m:600-604, 1050-1055). Pre-existing since R37.
- **INFO-4** rc.m:650 — the ordering at -O1 / -O2 relies on the optimizer: the release carries `!clang.imprecise_release`, which allows clang to move it later, and `pthread_mutex_unlock` is marked as safe to move it past. clang 17 keeps it before the unlock. For a hard guarantee, declare the local `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil;`. Verified in a scratch copy: the release becomes precise (no metadata) and still precedes the unlock at -O1 and -O2. Optional.
- **INFO-5** Project build — no `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` (pbxproj:231, 296 set only `CLANG_ENABLE_OBJC_ARC`). Strong locals are not released when an exception unwinds out of a function (e.g. the local `remote` in `rc_tcc_session_begin`, rc.m:207). Unreachable while every `NSException` is caught in-function. Enabling it does not change NIT-1. Carried from R38.

No BLOCKER, MAJOR or MINOR finding. R38 NIT-1 is the only item the round set out to fix, and it is fixed.

## Q3 — verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT, 5 INFO.**

- Clear to build, commit and device-test.
- The change is small and behaviour-neutral apart from the intended one: the release, and any `dealloc`-driven destroy, now happen under `g_tcc_remote_lock`.
- NIT-1 can go in the same or a later change; option (a) is a 6-line deletion.

## Evidence (scratch, `/tmp/sbxr39glm/`)

- `rc_r39.m` (tree, CR-stripped), `RemoteCall_lf.m` (tree, CR-stripped, identical to the R38 copy).
- `objc/r39_arc.m` = R38 TU with `rc_tcc_exec_sql` replaced by the verbatim R39 function (lines 643-830); `objc/r39_O{0,1,2}.ll`, `objc/r39_exc_O0.ll` (`-fobjc-arc-exceptions`), `objc/r39_precise_O{1,2}.ll` (INFO-4 variant); `objc/cfg.py` (predecessors, reachability, op order in the unlock block).
- `ctl/ctl.m`, `ctl/ctl2.m` — control TUs for NIT-1 (release-only body vs message send vs C call vs external helper).
