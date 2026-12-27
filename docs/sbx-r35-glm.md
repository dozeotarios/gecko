# sbx row 35 — GLM review (read-only)

**VERDICT: FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT (+ 5 INFO).**
Both Neon MINOR fixes and the GLM NIT comment fix are in the tree and do what the notes say (Q1). Two MINOR findings remain inside `rc_tcc_exec_sql`, both on failure paths only: the dead-transport fix does not cover the `close` call and the cleanup `free` sequence (residual of Neon MINOR-2), and a pre-existing read of uninitialised variables on the remote-`malloc`-NULL path.

## Identity

- Frozen set matches the notes: `ProfileEngine.swift` sha256 `72e9f241…0845c`, `pe/rc.m` sha256 `299a62ae…2f57e` (CR-stripped copy used for line numbers; the file keeps its CRCRLF endings), HEAD `0a804d6fa072aff79f9ae7077901cd9f53e1931b`, `git status` shows only those two files modified.
- `ProfileEngine.swift` is byte-identical to the R34 state; `rc.m` is the only file that changed since R34. The R34→R35 delta in `rc.m` is exactly the three changes described in the notes: `transportHealthy` in `rc_tcc_exec_sql` (rc.m:648, 668, 675, 682, 714, 746, 760, 775-779), removal of the two close-on-timeout calls (previously after the busy-timeout and exec transport checks; the only `sqlite3_close_v2` left is the happy-path one at rc.m:769-770), and the gated WAL stability block (rc.m:965-995). Comment rc.m:836-837 reworded.
- Nothing in the repository was edited. All harnesses live in `/tmp/sbxr35glm/`.

## Q1 — R34 findings

| R34 finding | Status | Where | Evidence |
|---|---|---|---|
| Neon MINOR-1: redundant WAL re-read after an initially FAILED WAL could fail the snapshot on a transport timeout | FIXED | rc.m:965 `if (snap.wal_file_status != RC_TCC_FILE_FAILED) {` … rc.m:995 `}`; comment rc.m:836-837 | Stability block rc.m:939-997 compiled verbatim into the R34 harness (`/tmp/sbxr35glm/c2/stab.c`, ASan+UBSan): 16 scenarios, 0 mismatches. New S16 (WAL ELOOP + transport would time out on the re-read): R35 block → `OK`, 3 reads; R34 block → `READ_TRANSPORT_FAILED (-9)`, 4 reads. S4 (WAL ELOOP): `OK` with 3 reads instead of 4. |
| Neon MINOR-2: after `!remote.lastCallCompleted` the code issued `sqlite3_close_v2` and cleanup `free`s on a dead transport | FIXED for the four named branches; residual in `close`/cleanup, see MINOR-1 | rc.m:666-671, 673-678, 680-685 (`transportHealthy = remote.lastCallCompleted`), 712-717, 744-749, 758-763 (`transportHealthy = false`), frees gated at rc.m:775-779 | `rc_tcc_exec_sql` (rc.m:640-796) compiled verbatim (ObjC→C rewrite of 15 call expressions) into a scripted-transport harness, 18 scenarios, -O0 and -O2 identical. Transport death on alloc / open / busy-timeout / exec (S2, S7, S11, S13): no close, no free, exactly one further remote call (`destroyRemoteCall`). |
| GLM NIT-2: stale snapshot comment | FIXED | rc.m:833-837 | New text: "a failed sidecar read makes the snapshot unusable and callers refuse it rather than risk a torn view". Accurate: ProfileEngine.swift:4402-4404 returns `.unavailable("snapshot TCC.db-wal read failed errno=…")` when `wal_file_status == RC_TCC_FILE_FAILED`. |
| GLM NIT-1: bounded retry for an unstable snapshot | NOT implemented (by decision in the notes) | rc.m:939-997 | Single-shot fail-closed retained; unstable snapshots still return `RC_TCC_PROBE_READ_FAILED` (harness S5-S8, S12, S15). No objection. |

No new compile or semantic issue from the delta itself:
- Whole `rc_tcc_exec_sql` checked as Objective-C with the real `RemoteArbCallWithTimeout` macro text (RemoteCall.h:174) on a stub `RemoteCall` interface: `clang-17 -x objective-c -fsyntax-only -Wall -Wextra -Wconversion -Wshadow -fobjc-runtime=gcc` → zero diagnostics inside rc.m:640-796 (the one reported warning is my stub's undefined `rc_tcc_tracev`). The removed `extern int sqlite3_close_v2(void*);` lines leave the declaration at rc.m:769 in front of its only use, so nothing depends on them.
- The `break` statements inside the new `if` (rc.m:988, 993) still bind to the enclosing `do { … } while (0)`, and `snap.status = RC_TCC_PROBE_OK` (rc.m:997) is outside the gate — the pass scenarios end `OK`.
- An ABSENT WAL is still re-read (S1: 4 reads), so a WAL that appears between the two reads is still reported unstable.
- Happy path (S1): 3 remote allocations, 3 frees, 1 close, 1 destroy, result 0. No ASan/UBSan runtime error in any of the 18 scenarios.

## Q2 — Remaining and new findings

### MINOR-1 — dead-transport fix incomplete: `close` and the cleanup `free`s are not chained (residual of Neon MINOR-2, not a regression)

- rc.m:770-771: `RemoteArbCallWithTimeout(5, remote, sqlite3_close_v2, dbHandle);` is not followed by a `remote.lastCallCompleted` check, and `"PASS close"` is traced unconditionally.
- rc.m:775-779: `transportHealthy` is tested once on entry; the three `free`s are issued unconditionally after that.
- The rest of the file already uses the chained idiom: rc.m:582-590 (`if (transportHealthy && remoteBuffer) { free…; transportHealthy = remote.lastCallCompleted; }`) and rc.m:388-400.
- Harness (call numbering: 7 = close, 8-10 = frees): S15 death on the close → result 0, `"PASS close"` traced, then all 3 frees still issued: 4 remote calls after death, 20 s stall, sqlite handle never confirmed closed. S16 death on the first free → 2 more frees, 15 s stall. S17 → 1 more free, 10 s stall.
- Impact: same class as Neon MINOR-2 (extra remote calls into a transport that already timed out, 5-15 s extra stall, misleading trace). It needs the transport to die late in the sequence, so it is less likely than the cases already fixed.
- Fix: after the close, `transportHealthy = remote.lastCallCompleted;` and trace `"FAIL close_transport"` when it is false; in cleanup update `transportHealthy` after each free and gate the next one on it (as rc.m:582-590).

### MINOR-2 — pre-existing: `remoteSql` / `remoteDbHandle` read uninitialised on the remote-`malloc`-NULL path

- Declarations with their initialising calls: rc.m:665 (`remotePath`), 672 (`remoteSql`), 679 (`remoteDbHandle`). Cleanup reads all three at rc.m:776-778.
- When a remote `malloc` returns 0 while the transport is healthy (`!ptr` true, `lastCallCompleted` true), rc.m:668/675 sets `transportHealthy = true` and the `goto cleanup` jumps over the later declarations. S3 (first malloc NULL): `remoteSql` and `remoteDbHandle` are garbage → 2 `free(garbage)` remote calls. S4 (second malloc NULL): 1.
- Three independent confirmations: clang static analyzer, `core.uninitialized.Branch` "Branch condition evaluates to a garbage value" at rc.m:777 and 778 (both in the C harness and in the Objective-C build with the real macro); MemorySanitizer `use-of-uninitialized-value` at rc.m:777 (S3) and 778 (S4); runtime with a 0x5A-poisoned stack: `bad_frees=2` / `1` at -O0 and -O2.
- Impact: `free()` of an arbitrary pointer inside tccd (abort of an already-failing tccd, relaunched by launchd); the app gets `RC_TCC_PROBE_REMOTE_ALLOC_FAILED` either way. Likelihood is low (a remote `malloc` of a few dozen bytes failing with a healthy transport), but it is undefined behaviour on a path the notes put in scope ("all goto cleanup paths").
- Fix: declare the three at rc.m:664 as `uint64_t remotePath = 0, remoteSql = 0, remoteDbHandle = 0;` and assign in the existing branches (two-line change).

No BLOCKER, MAJOR or NIT findings.

### INFO

- INFO-1: when `sqlite3_open_v2` succeeds but the handle read fails or yields NULL (rc.m:727-736), the handle cannot be closed because its value is unknown (S9, S10: 1 handle left open in tccd). Unavoidable with this design; pre-existing.
- INFO-2: when the transport dies after the open (S7, S11, S13) the sqlite handle and the 3 remote buffers stay in tccd. Unavoidable; this is the behaviour Neon MINOR-2 asked for.
- INFO-3: the `@catch` path (rc.m:787-790) issues no remote cleanup at all (no frees, no `destroyRemoteCall`). Safe side of the same rule; remote buffers leak; pre-existing.
- INFO-4: the rc layer still returns `RC_TCC_PROBE_OK` for a snapshot with a FAILED WAL; the Swift caller refuses it (ProfileEngine.swift:4402-4404). With the gate, the old WAL re-read could never make such a snapshot usable, only fail it — so dropping it loses nothing.
- INFO-5: `destroyRemoteCall` (rc.m:781-786) stays unconditional, as the notes state; in every death scenario it is the only call issued after the failure.

## Q3 — Verdict

**FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT.**

Clear to build and to device-test: yes — the happy path and the four fixed transport-failure branches behave as specified, and both MINORs are confined to failure paths. Not clear to commit as "R34 findings closed" until MINOR-1 is either fixed (about 6 lines, mirroring rc.m:582-590) or explicitly accepted as the remainder of Neon MINOR-2; MINOR-2 is a two-line fix and should go in the same change.

## Evidence index

- `/tmp/sbxr35glm/gen_exec.py`, `h/exec_body.c` (rc.m:640-796 verbatim; harness line k = rc.m line 639+k), `h/harness.c` (18 scenarios; knobs `die_at`, `malloc_null_at`, `write_fail_at`, `read_fail`, `open_rc`, `busy_rc`, `exec_rc`), binaries `h/exec_O0`, `h/exec_O2`, `h/exec_msan`.
- `/tmp/sbxr35glm/objc/exec.m` (whole function as Objective-C, real macro at RemoteCall.h:174; exec.m line = rc.m line − 551).
- `/tmp/sbxr35glm/c2/stab.c` with `stab_block_r35.c` (rc.m:939-997) and `stab_block_r34.c` (R34 equivalent).
