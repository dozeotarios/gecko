# sbx row 37 — GLM review (read-only)

**VERDICT: FAIL — 0 BLOCKER, 0 MAJOR, 1 MINOR, 1 NIT (+ 6 INFO, unchanged from R36).**
All three R36 GLM items are fixed and verified (Q1). The MINOR is older than the diff and is in the session type itself: every `rc_tcc_session_t` keeps its `RemoteCall` object alive forever, so `dealloc`'s fallback `destroyRemoteCall` can never run and one object leaks per session.

## Identity

- Frozen set matches the notes: `r37.diff` sha256 `26654108…b3bb`, `ProfileEngine.swift` `72e9f241…0845c`, `pe/rc.m` `d8027de3…2df4` (CR-stripped copy used for line numbers; CRCRLF endings preserved), HEAD `0a804d6`. `git status` shows only those two files modified.
- `ProfileEngine.swift` is byte-identical to R36. The R36→R37 delta in `rc.m` is exactly the three fixes: declarations moved to rc.m:648-650, the session-failure branch rc.m:657-663, the last free without a trailing `transportHealthy` store (rc.m:797-799). rc.m:1-646 and rc.m:801-end are byte-identical to R36, so `rc_tcc_db_snapshot` (rc.m:858-1054) and the stability block are unchanged.
- Nothing in the repository was edited. Harnesses live in `/tmp/sbxr37glm/`.

## Q1 — R36 items verified

| R36 item | Status | Where | Evidence |
|---|---|---|---|
| MINOR-1: `session_begin` failure left a created session un-destroyed | FIXED | rc.m:656-664: trace, `transportHealthy = session.transportHealthy;`, `result = session.status;`, `remote = session.remote;`, `goto cleanup;` → shared teardown rc.m:786-806 | S21 (session created, `getpid` timed out): `destroys` 0 → 1, no remote free is issued, result −5. S22 (session created, identity mismatch, transport healthy): `destroys` 1, 0 frees (the three pointers are 0 at rc.m:648-650). S23 / S24 (no session): no destroy, result −2 / −1. Unlock (rc.m:813) and `END exec_sql` (rc.m:814) run once on every path. |
| NIT-2: constant `RC_TCC_PROBE_SESSION_INIT_FAILED` hid the reason | FIXED | rc.m:659 | S21–S24 return −5, −5, −2, −1 (`session.status`). |
| NIT-1: dead `transportHealthy` store after the last free | FIXED | last store is now rc.m:795 | clang static analyzer: no report. |

### The new `goto cleanup`

- Statement rc.m:663 and label rc.m:786 are in the same `@try` compound statement, as the five older `goto cleanup` jumps are. The jump bypasses only C scalar declarations — rc.m:667-669 (`dbPath`, `pathLen`, `sqlLen`), 706 (`zero`), 717 (`openRC`), 734 (`dbHandle`), 750 (`busyRC`), 764 (`execRC`) — none of them read at or after the label. No Objective-C object is declared inside the `@try` block, so there is no ARC cleanup to skip.
- The target compiles with ARC (`CLANG_ENABLE_OBJC_ARC = YES` at project level, `Gecko.xcodeproj/project.pbxproj:231` and `:296`; no per-file `-fno-objc-arc`). Both functions compile clean as Objective-C under ARC with an iOS runtime (`-fobjc-arc -fobjc-runtime=ios-16.0 -fsyntax-only -Wall -Wextra -Wconversion -Wshadow`): zero diagnostics in rc.m:640-816 and 858-1054. Same in MRC/gcc-runtime mode. The only three warnings are my stub's (undefined `rc_tcc_tracev`, `rc_tcc_read_remote_file`; unused mutex).
- ARC IR of the verbatim function (`-O1 -emit-llvm`): one `llvm.objc.retain` for rc.m:662 and one for rc.m:665, exactly one `llvm.objc.release` per exit path — the new branch neither over-releases nor double-releases.

### Whole-function re-check (`rc_tcc_exec_sql` rc.m:640-816, `rc_tcc_db_snapshot` rc.m:858-1054)

- **UB / uninitialised:** 24-scenario harness (rc.m:640-816 verbatim, ObjC call expressions mechanically rewritten), identical at -O0 and -O2, no ASan/UBSan output, 0 MemorySanitizer reports.
- **Leaks / double frees:** every remote pointer freed at most once; a timed-out free is not retried (S16–S18: 0/1/2 frees, 5 s stall each). The only leak is the RemoteCall object — MINOR-1 below.
- **Unhealthy-transport calls:** in every transport-death scenario the dead call is the last remote-call primitive; only `destroyRemoteCall` follows (S2, S7, S11, S13, S15–S18; S21 is the same shape through the new branch).
- **WAL gate / stability block:** rc.m:959-1017 is byte-identical to the R36 block; harness 16 scenarios, 0 mismatches.
- **Trace accuracy:** `PASS close` conditional (rc.m:780-784); `END exec_sql result=` now also logged for session failures (rc.m:814).

## Q2 — Findings

### MINOR-1 — pre-existing: the session's `RemoteCall` object is never released; `dealloc`'s fallback destroy is dead

- `rc_tcc_session_t.remote` is `RemoteCall *remote;` (rc.m:111), i.e. a strong owning reference. `session->remote = remote;` (rc.m:206) retains it, and `rc_tcc_session_begin`'s own reference ends on return. From then on the struct member is the only owner.
- Each caller takes it with `remote = session.remote;` (rc.m:453, 456, 662, 665, 883, 886) — ARC retains again — and never clears the member. When the caller returns ARC releases only its local, so the object's count stays at 1 for the life of the process.
- Host proof: clang 17, ARC, iOS runtime, IR emission. The member store is a retain (`llvm.objc.storeStrong`), the caller's return releases only the local, and a struct going out of scope releases nothing. A 25-line model (`session_begin` + caller) and the verbatim rc.m:640-816 both show it. Under MRC the code has no `release` at all, so the outcome is the same.
- Consequences: (a) `RemoteCall -dealloc { [self destroyRemoteCall]; }` (RemoteCall.m:1311-1313) can never run for an `rc_tcc_*` session — the "exactly one destroyRemoteCall" contract (rc.m:106-109) had no fallback, which is why the R36 miss was a real leak; (b) one object leaks per session: ivars plus `_shmemCache[100]` (3200 bytes, RemoteCall.h:97) and the shared-memory pages `remote_write` / `remoteRead` mapped (three or four per `exec_sql`), for the life of the app.
- Fix, six one-liners: after each take add `session.remote = nil;` (ARC then releases the member's reference; the caller's local is the only owner). Keep the explicit destroy. When the caller returns, `dealloc` calls `destroyRemoteCall` a second time, which is a no-op after a clean first pass (thread list emptied at RemoteCall.m:1134, flags reset at RemoteCall.m:1299-1304, ports already `MACH_PORT_NULL` at RemoteCall.m:1277 and 1292).

### NIT-1 — contract comment still says `remote` is nil on failure

- rc.m:106-109: "On failure `status` carries the RC_TCC_PROBE_* reason and `remote` is nil". That is false for the two late failures at rc.m:211-217 and 219-228, where `remote` is set and must be destroyed (the next sentence says so). This is the sentence the original `rc_tcc_exec_sql` was written against. Suggest: "…and `remote` is nil, unless the failure came after the session was created (getpid transport timeout, identity mismatch) — then the caller owns exactly one destroyRemoteCall."

No BLOCKER, no MAJOR.

### INFO (unchanged from R36, line numbers moved by +2 past rc.m:646)

- `remote_write` failures (rc.m:694-710) keep `transportHealthy` true so cleanup still frees; correct, since `remote_write:from:size:` is a local shared-memory copy.
- A transport death on an allocation call is reported as `RC_TCC_PROBE_REMOTE_ALLOC_FAILED` (−6), later ones as `READ_TRANSPORT_FAILED` (−9).
- The sqlite handle stays open in tccd when its value cannot be read (rc.m:733-743) or the transport dies after the open.
- `sqlite3_close_v2`'s return value is discarded (rc.m:778).
- The `@catch` path (rc.m:807-811) issues no remote cleanup and overwrites `result` with `CLEANUP_FAILED` — now also for a session failure whose teardown throws; `rc_tcc_db_snapshot` does the same (rc.m:1035-1044).
- In `rc_tcc_db_snapshot` an exception is classified `READ_TRANSPORT_FAILED` and then overwritten by `CLEANUP_FAILED`.

## Q3 — Verdict

**FAIL — 0 BLOCKER, 0 MAJOR, 1 MINOR, 1 NIT.**

- Clear to build and device-test: yes. The three R36 items are closed; happy path, transport-death paths, WAL gate and stability block behave as specified.
- Clear to commit as "R36 findings fixed": yes, in substance. MINOR-1 predates the diff and does not depend on it; fix it in the same or the next change (six `session.remote = nil;` lines) or accept it explicitly.

## Evidence index

- `/tmp/sbxr37glm/gen_exec.py` → `h/exec_body.c` (rc.m:640-816 verbatim; harness line k = rc.m line 639+k), `h/harness.c` (24 scenarios; `die_at`, `malloc_null_at`, `write_fail_at`, `read_fail`, `open_rc`, `busy_rc`, `exec_rc`, `sb_fail_mode` 1–4), binaries `h/exec_O0`, `h/exec_O2`, `h/exec_msan`.
- `/tmp/sbxr37glm/objc/exec.m` (MRC, gcc runtime) and `/tmp/sbxr37glm/objc/exec_arc.m` + `exec_arc.ll` (ARC, `-fobjc-runtime=ios-16.0`): rc.m:640-816 and 858-1054 whole as Objective-C with the real macro text (RemoteCall.h:174).
- `/tmp/sbxr37glm/arctest/t.m` + `t.ll`: minimal ARC model of session_begin + caller showing the member retain and the missing release.
- `/tmp/sbxr37glm/c2/stab.c` with `stab_block.c` (rc.m:959-1017, text identical to the R36 block).
