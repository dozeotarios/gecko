# sbx row 36 — GLM review (read-only)

**VERDICT: FAIL — 0 BLOCKER, 0 MAJOR, 1 MINOR, 2 NIT (+ 6 INFO).**
Both R35 fixes are in the tree and verified (Q1). The remaining MINOR is pre-existing and outside the R35 delta: `rc_tcc_exec_sql` returns from a failed `rc_tcc_session_begin` without destroying a session that was already created, which the other two callers in the file do.

## Identity

- Frozen set matches the notes: `r36.diff` sha256 `eb872a73…ae4f`, `ProfileEngine.swift` `72e9f241…0845c`, `pe/rc.m` `320561c4…9a3a` (CR-stripped copy used for line numbers; CRCRLF endings preserved), HEAD `0a804d6fa072`. `git status` shows only those two files modified.
- `ProfileEngine.swift` is byte-identical to the R35 state. The R35→R36 delta in `rc.m` is exactly the two fixes: rc.m:664-670, 677, 684 (declarations moved in front of the first `goto cleanup`, plain assignments) and rc.m:776-781, 784-797 (close check, chained frees). `rc_tcc_db_snapshot` is unchanged.
- Nothing in the repository was edited. Harnesses live in `/tmp/sbxr36glm/`.

## Q1 — R35 fixes verified

| R35 finding | Status | Where | Evidence |
|---|---|---|---|
| MAJOR-1 (Neon) / MINOR-2 (GLM): `remoteSql` / `remoteDbHandle` read uninitialised on the remote-`malloc`-NULL path | FIXED | rc.m:667-669 `uint64_t remotePath = 0; remoteSql = 0; remoteDbHandle = 0;` before the first remote call (rc.m:670); assignments at rc.m:677, 684 | Harness S3 (first malloc NULL): `bad_frees` 2 → 0. S4 (second malloc NULL): 1 → 0, the one valid pointer is freed. MemorySanitizer: 0 reports over 21 scenarios (R35: 2 at rc.m:777/778). clang static analyzer: no uninitialised-value report. |
| MINOR-1 (Neon, GLM): `transportHealthy` not checked after the happy-path `close`, nor between the cleanup frees | FIXED | rc.m:776-781 (`transportHealthy = remote.lastCallCompleted;`, `"PASS close"` only when true, else `"FAIL close_transport"`), rc.m:786-797 (each free gated on `transportHealthy && ptr`, updated after each call) | S15 (close times out): `"FAIL close_transport"` traced, 0 frees, 5 s stall (R35: 20 s, 3 frees). S16/S17 (a free times out): no further free, 5 s stall (R35: 15 s and 10 s); S18 was already the last free. In every transport-death scenario the dead call is now the last remote-call-primitive call; only `destroyRemoteCall` follows. |

Re-check of the whole of `rc_tcc_exec_sql` (rc.m:640-814) and `rc_tcc_db_snapshot` (rc.m:856-1052):

- **Compile:** both functions compiled whole as Objective-C with the real `RemoteArbCallWithTimeout` macro text (RemoteCall.h:174) on a stub `RemoteCall` interface, `-Wall -Wextra -Wconversion -Wshadow -fobjc-runtime=gcc` → no diagnostic inside rc.m:640-814 or 856-1052 (the three warnings are my stub's undefined `rc_tcc_tracev` / `rc_tcc_read_remote_file` and an unused mutex).
- **UB / uninitialised:** 21-scenario harness (`rc.m:640-814` verbatim, ObjC call expressions mechanically rewritten), identical at -O0 and -O2, no ASan/UBSan output, 0 MemorySanitizer reports.
- **Leaks / double frees:** every remote pointer is freed at most once; a timed-out free is not retried. One leak remains on a failure path — MINOR-1 below.
- **Unhealthy-transport calls:** none after a `!remote.lastCallCompleted` branch or after the close (see table). After a `remote_write` failure the frees are still attempted, which is right — see INFO-1.
- **WAL gate:** unchanged, rc.m:983-1013; stability block rc.m:957-1015 re-run in the R34 harness: 16 scenarios, 0 mismatches, S4/S16 (`OK`, 3 reads).
- **Trace accuracy:** `"PASS close"` is now conditional. Two small points remain (NIT-2, INFO-2).

## Q2 — Findings

### MINOR-1 — pre-existing: `rc_tcc_exec_sql` leaks the RemoteCall session when `rc_tcc_session_begin` fails after creating it

- `rc_tcc_session_begin` sets `session->remote` at rc.m:206 and can still return false: transport timeout on the identity `getpid` (rc.m:211-217) or identity mismatch (rc.m:219-228). Its contract (rc.m:106-109) is "when `remote` is set the caller owns exactly one destroyRemoteCall".
- The other two callers honour it: rc.m:451-454 and rc.m:879-882 transfer `session.remote` to their teardown, which calls `destroyRemoteCall` (rc.m:594-604, 1029-1039).
- `rc_tcc_exec_sql` does not: rc.m:653-657 traces, unlocks and returns, leaving `session.remote` un-destroyed. `destroyRemoteCall` (RemoteCall.m:1213-1239) is what unmaps the trojan page, restores the trojan thread's saved state and disarms armed target threads ("Armed target threads that never fired (first-exception timeout) … still carry our handler/AST", RemoteCall.m:1230-1235). Skipping it leaves that residue inside tccd.
- Harness S21 (session created, then `session_begin` fails): `sessions_created=1 destroys=0`.
- Trigger is rare (late `session_begin` failure), and a tccd relaunch clears the residue, hence MINOR; but it is the failure path the disarm code was written for.
- Fix: on failure, take `remote = session.remote` and fall through to the existing `if (remote) { [remote destroyRemoteCall] }` teardown (or destroy it right there inside `@try`), and return `session.status` instead of the constant — see NIT-2.

### NIT-1 — dead store

- rc.m:796: the `transportHealthy = remote.lastCallCompleted;` after the last free has no reader. clang static analyzer: `deadcode.DeadStores` "Value stored to 'transportHealthy' is never read" (Xcode Analyze will report the same). Drop the line or keep it for symmetry with rc.m:788/792.

### NIT-2 — return code masks the `session_begin` failure reason

- rc.m:656 returns `RC_TCC_PROBE_SESSION_INIT_FAILED` (-4) for every `session_begin` failure, including target not found (-2), ambiguous (-3) and identity failed (-5). `rc_tcc_db_snapshot` propagates `session.status` (rc.m:873). The Swift callers log only the code ("failed rc=-4", ProfileEngine.swift:4621, 4727); the real reason is in the rc trace only (rc.m:654).

No BLOCKER, no MAJOR.

### INFO

- INFO-1: `remote_write` failures (rc.m:692-708) leave `transportHealthy` true, so cleanup still issues the frees (S6/S19/S20: 3 frees, all complete). Correct: `remote_write:from:size:` (RemoteCall.m:1426-1451) is a local shared-memory copy and fails only when the page cannot be mapped; if the transport is also dead, the rc.m:786-797 chaining stops after one call.
- INFO-2: a transport death on an allocation call is reported as `RC_TCC_PROBE_REMOTE_ALLOC_FAILED` (-6) with `"transport=0"` (rc.m:671-676), while every later transport death yields `RC_TCC_PROBE_READ_TRANSPORT_FAILED` (-9). Classification only; callers test `rc == 0`.
- INFO-3: the sqlite handle stays open in tccd when the handle read fails or yields NULL (rc.m:732-741) or when the transport dies after the open (S7, S11, S13, S15). Unavoidable: its value is unknown or the transport is gone.
- INFO-4: the `@catch` path (rc.m:805-809) issues no remote cleanup at all. Safe side of the same rule; pre-existing.
- INFO-5: `sqlite3_close_v2`'s return value is discarded (rc.m:775), so `"PASS close"` (rc.m:778) means "the call completed", not "sqlite reported OK".
- INFO-6: in `rc_tcc_db_snapshot` an exception is first classified `READ_TRANSPORT_FAILED` (rc.m:1017-1019) and then overwritten by `CLEANUP_FAILED` (rc.m:1040-1042). Unchanged; callers test `status == OK`.

## Q3 — Verdict

**FAIL — 0 BLOCKER, 0 MAJOR, 1 MINOR, 2 NIT.**

- Clear to build and device-test: yes. The happy path, both R35 fixes and the WAL gate behave as specified.
- Clear to commit as "R35 findings closed": yes, in substance — both R35 findings are fixed. The MINOR is older than R35 and unrelated to the delta; it should be fixed in the next change (about 5 lines, mirroring rc.m:879-882) or accepted explicitly.

## Evidence index

- `/tmp/sbxr36glm/gen_exec.py` → `h/exec_body.c` (rc.m:640-814 verbatim; harness line k = rc.m line 639+k), `h/harness.c` (21 scenarios; `die_at`, `malloc_null_at`, `write_fail_at`, `read_fail`, `open_rc`, `busy_rc`, `exec_rc`, `sb_fail_with_remote`), binaries `h/exec_O0`, `h/exec_O2`, `h/exec_msan`.
- `/tmp/sbxr36glm/objc/exec.m`: both functions whole as Objective-C with the real macro (exec.m line = rc.m line − 494 for rc.m:640-814).
- `/tmp/sbxr36glm/c2/stab.c` with `stab_block_r36.c` (rc.m:957-1015; text identical to the R35 block).
