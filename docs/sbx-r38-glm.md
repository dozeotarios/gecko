# sbx row 38 — GLM review (read-only)

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT (+ 4 INFO).**
The six `session.remote = nil;` transfers and the contract comment are correct, and the change is safe to keep (Q1). It does not fix a leak: my R36 MINOR / R37 MINOR-1 was a false positive — under ARC clang already released `session.remote` at scope exit and in the exception landing pad before this change (see Retraction). One NIT remains in `rc_tcc_exec_sql`, older than the diff: the `RemoteCall` is released after `pthread_mutex_unlock`, so on the `@catch` path the real `destroyRemoteCall` runs outside `g_tcc_remote_lock`. Clear to build, commit and device-test (Q3).

## Identity

- Frozen set matches the notes: `r38.diff` sha256 `9266f6d6…e516`, `ProfileEngine.swift` `72e9f241…845c`, `pe/rc.m` `73b7e422…3615`, HEAD `0a804d6`.
- `ProfileEngine.swift` is byte-identical to R37. The R37→R38 delta in `rc.m` is exactly the contract comment (rc.m:106-110 — the notes say 106-112) and six `session.remote = nil;` lines. CRCRLF endings are preserved and are also in HEAD (2074 CRs), so they are not part of the diff.
- Line numbers are from a CR-stripped copy (`/tmp/sbxr38glm/rc_r38.m`, 2183 lines, identical to the tree once `CR` is removed). Nothing in the repository was edited.

## Retraction — R36 MINOR / R37 MINOR-1 was a false positive

Both rounds said: "`session.remote` is an owning reference that is never released; one `RemoteCall` leaks per session and `dealloc`'s fallback `destroyRemoteCall` can never run." That is wrong.

- **Rule.** `rc_tcc_session_t.remote` is declared without a qualifier (rc.m:112), so under ARC it is `__strong`. A C struct with a `__strong`/`__weak` field is a non-trivial type: clang synthesises a default constructor and a destructor for it and calls the destructor at scope exit and in the exception landing pad (clang ARC specification, "Ownership-qualified fields of structs and unions" / "Formal rules for non-trivial types in C"; LLVM r326307, 2018, which allowed `__strong` fields in Objective-C structs).
- **Proof on the verbatim code.** Compiling the R37 `rc.m` with `-fobjc-arc` gives, for `rc_tcc_exec_sql` at -O0: `__default_constructor_8_s0(&session)` at entry, `__destructor_8_s0(&session)` in the landing pad (block 59) and at scope exit (block 347). The destructor is `objc_storeStrong(&session->remote, null)`. So the member's +1 (rc.m:207) was always balanced; the callers' take (+1) was balanced by their local's release at scope exit. Net refcount 0 on every path, before and after R38.
- **Why my R37 check missed it.** `/tmp/sbxr37glm/objc/exec_arc.ll` contains zero ARC runtime calls (`grep -c 'objc_retain\|objc_release\|objc_storeStrong'` → 0): it was not an ARC compile, and I read it as one. Rule for the next round: list the ARC runtime calls per block of an IR that was produced with `-fobjc-arc` before making any balance claim.

## Q1 — the R38 change verified

### The six transfers

| Caller | Take | Clear | Note |
|---|---|---|---|
| `rc_tcc_read_probe` | rc.m:454 | rc.m:455 | late `session_begin` failure, then `break` |
| `rc_tcc_read_probe` | rc.m:458 | rc.m:459 | normal path |
| `rc_tcc_exec_sql` | rc.m:665 | rc.m:666 | late failure, then `goto cleanup` (rc.m:667) |
| `rc_tcc_exec_sql` | rc.m:669 | rc.m:670 | normal path |
| `rc_tcc_db_snapshot` | rc.m:888 | rc.m:889 | late failure |
| `rc_tcc_db_snapshot` | rc.m:892 | rc.m:893 | normal path |

All six take/clear pairs are in this form; there is no other read of `session.remote` in the three callers.

### Contract comment

Accurate. `rc_tcc_session_begin` zeroes the struct (rc.m:129) and stores the member only at rc.m:207. The two failures after that point — getpid transport (rc.m:212-218) and identity mismatch (rc.m:220-229) — leave the member set and return `false`; every earlier failure returns with the member nil.

### ARC balance after R38

| Function | Entry | Take + clear | Final release of the object |
|---|---|---|---|
| `rc_tcc_exec_sql` | lock + constructor (block 42) | blocks 50 and 68: `storeStrong %x`, `storeStrong null` | scope exit rc.m:820 (block 350), after the unlock at rc.m:818 |
| `rc_tcc_read_probe` | constructor (block 34) | blocks 72 and 76 | `remote = nil;` rc.m:606 (block 440), before the unlock at rc.m:616 |
| `rc_tcc_db_snapshot` | constructor (block 23) | blocks 58 and 62 | `remote = nil;` rc.m:1047 (block 321), before the unlock at rc.m:1059 |

- Block numbers are from the verbatim R38 functions compiled with host clang 17, `-fobjc-arc -fobjc-runtime=ios-16.0`, at -O0. The same functions at -O1 and -O2 give the same net count (`exec_sql`: retain at block 108 for rc.m:207, release 121 + retain 122 and release 146 for the two pairs, final release in the unlock block 325 / 291).
- After the take, exactly one reference is held, by the caller's local. The struct destructor at scope exit (blocks 349 / 301 / 277) and in the landing pads (60 / 64 / 50) is now a store of nil.
- Nothing reads `remote` after its last use: the only returns in the three functions are rc.m:617, 820 and 1060 (plus the pre-lock returns at rc.m:621 and 644, which run before any session exists).

### Exit and exception paths

- **Normal and `goto cleanup` paths.** The explicit `[remote destroyRemoteCall]` runs under the mutex (rc.m:600, 807, 1041); the later release makes `dealloc` call `destroyRemoteCall` a second time, which is a no-op after a clean first pass. Unchanged from R37.
- **`@catch` path in `rc_tcc_read_probe` and `rc_tcc_db_snapshot`.** The handler (rc.m:555-560, 1026-1031) falls through to `if (remote)` (rc.m:597, 1038), so the explicit destroy and `remote = nil;` still run, under the mutex.
- **`@catch` path in `rc_tcc_exec_sql`.** The handler (rc.m:812-816) skips the explicit destroy at rc.m:806-811. The object is released at scope exit rc.m:820, so `dealloc` → `destroyRemoteCall` (RemoteCall.m:1311-1313, 1213-1309) is the only destroy on this path, and it runs after the unlock at rc.m:818. This is NIT-1 below; it existed before R38.
- **Exception that leaves the function.** The landing pad destroys the struct (member released / nil) and resumes; the caller's local `remote` is not released, because the project does not set `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS`. Unreachable while every `NSException` is caught in-function, which is the case (`RemoteCall.m` has no `@throw` / `raise:`). Same before and after R38 — see INFO-3.
- The notes' sentence "the caller's local strong reference is released on every exit path, so the fallback now works even on exception paths" is true, but it was already true before R38: the landing-pad struct destructor provided the same guarantee.

### Effect of R38 in one line

Same net reference count and the same single release on every path as R37. The final release moves earlier, under the mutex, on the normal paths of `rc_tcc_read_probe` (rc.m:617 → 606) and `rc_tcc_db_snapshot` (rc.m:1060 → 1047); `rc_tcc_exec_sql` is unchanged. Worth keeping: ownership is now explicit at the take instead of relying on the implicit struct destructor.

## Q2 — findings

### NIT-1 — `rc_tcc_exec_sql` releases the `RemoteCall` outside the mutex (pre-existing)

- rc.m:818 unlocks `g_tcc_remote_lock`, rc.m:820 returns, and the local `remote` is released at that return (IR block 350: `pthread_mutex_unlock`, then `objc.storeStrong null`). The comment at rc.m:39-41 says the mutex allows one tccd session at a time.
- On normal paths the release only triggers the no-op second destroy, so it is harmless. On the `@catch` path it is the real destroy: trojan-thread restore, disarm and the task EXC_GUARD write (RemoteCall.m:1213-1309) run without the mutex.
- Not graded higher: every caller is gated by the app-action lease (ContentView.swift:816, 826), so concurrent sessions do not occur in practice.
- Fix, if wanted: release before the unlock, keeping the unlock unconditional, e.g. `@try { remote = nil; } @catch (NSException *e) { rc_tcc_remote_trace(false, "EXCEPTION dealloc name=%s", e.name.UTF8String); }` between rc.m:816 and rc.m:818. Nothing uses `remote` after rc.m:811. The other two callers already release under the mutex.

### INFO

- **INFO-1** rc.m:129 — `memset(session, 0, sizeof(*session))` now triggers `-Wnontrivial-memaccess` (the struct has a strong field). Harmless: it runs before any store.
- **INFO-2** rc.m:333, 392 — `-Wsign-conversion` (`int` → `uint64_t`) in `rc_tcc_read_remote_file`. Only fires when that warning is enabled; `-Wall -Wextra` are clean apart from INFO-1. Outside the diff, unchanged from R37.
- **INFO-3** Project build — no `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` (`Gecko.xcodeproj/project.pbxproj` has `CLANG_ENABLE_OBJC_ARC = YES` at lines 231 and 296 only). Strong locals are not released when an exception unwinds out of a function; after R38 such an unwind would leave the `RemoteCall` alive with its thread armed and no destroy. Unreachable with the current in-function catches; pre-existing.
- **INFO-4** rc.m:207 — an `NSException` thrown inside `rc_tcc_session_begin` after the member store would leave `session_begin`'s own local `remote` (+1) unreleased (same rule as INFO-3), while the caller's struct destructor clears the member: object leaked, no destroy. No such throw exists in `RemoteCall.m`; pre-existing and unchanged.

No BLOCKER, MAJOR or MINOR finding. No new finding introduced by R38.

## Q3 — verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT, 4 INFO.**

- Clear to build, commit and device-test.
- R38 is correct and behaviour-neutral; it may be kept. When committing, the R36/R37 GLM MINOR should be recorded as withdrawn (false positive of my reviews), not as "fixed".
- NIT-1 is optional and can go in the same or a later change.

## Evidence (scratch, `/tmp/sbxr38glm/`)

- `rc_r38.m` (R38 tree copy, CR-stripped), `RemoteCall_lf.m`; `objc/r38_arc.m` = verbatim R38 `rc_tcc_session_begin`, `rc_tcc_read_probe`, `rc_tcc_exec_sql`, `rc_tcc_db_snapshot`; `objc/pre_r37.m` = the same functions from the R37 tree.
- IR: `objc/r38_O0.ll`, `r38_O1.ll`, `r38_O2.ll`, `pre_r37_O0.ll`, `pre_r37_O1.ll`, `pre_r37_O2.ll` — `clang-17 -x objective-c -std=gnu11 -fobjc-arc -O<N> -S -emit-llvm -fobjc-runtime=ios-16.0`.
- `objc/fnblocks.py FILE FUNC RESUME|<block>` prints blocks and resume paths; `objc/arcops.py FILE FUNC` lists ARC and mutex calls per block.
- Control TU `objc/fieldtest_full.m` → `fieldtest_O0.ll`: a struct with a default-qualified `id` field gets a constructor at entry and a destructor at exit and in the landing pad.
- Spec: https://clang.llvm.org/docs/AutomaticReferenceCounting.html#ownership-qualified-fields-of-structs-and-unions
