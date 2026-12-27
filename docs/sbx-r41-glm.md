# sbx row 41 — GLM review (read-only, verification round 2 of 3)

**VERDICT: FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT (+ 5 INFO).**
Q2: MINOR-1 is new this round and is in the diff: `rc_tcc_read_remote_file` leaks its local file buffer on every failure after the first allocation (rc.m:307, tail rc.m:406-411). MINOR-2 is older than the diff: `restoreTCC` pins the archived rowid, so the restore fails once another app's row has taken that rowid (ProfileEngine.swift:4707-4711; HEAD:4648-4654). The five INFO items are unchanged from R40.

## Identity

- Frozen set matches the notes: `r40.diff` sha256 `8385df49…e63b`, `ProfileEngine.swift` `72e9f241…845c`, `pe/rc.m` `05d59fc6…c886`, HEAD `0a804d6`.
- The live `git diff HEAD` for the two files equals `r40.diff` with CR ignored.
- `rc.m` and `ProfileEngine.swift` are byte-identical to the R40 state. The diff is unchanged since R36.

## Q1 — identity and verification summary

**`rc_tcc_session_begin` (rc.m:126-232)** — no defect.
- On-demand scan: up to 12 attempts with a 250 ms sleep and one nudge per empty scan.
- Identity proof: remote `getpid` against the kernel process list.
- A session that fails after creation hands its `RemoteCall` to the caller (rc.m:892-895), matching the contract at rc.m:106-110.

**`rc_tcc_read_probe` (rc.m:415-618)** — no defect.
- Takes at rc.m:455 and rc.m:459, release at rc.m:606, unlock at rc.m:616.
- `transportHealthy` stays true on local copy failures, which is correct: `remote_write:` and `remoteRead:` are local memcpy loops (RemoteCall.m:1352-1375, RemoteCall.m:1426-1451) that never touch `lastCallCompleted`.

**`rc_tcc_exec_sql` (rc.m:643-827)** — no defect; unchanged since R40.
- Take-and-clear pairs at rc.m:665-666 and rc.m:669-670; `cleanup:` at rc.m:791.
- Exactly one `destroyRemoteCall` at rc.m:806-811; the final release `remote = nil;` at rc.m:822 runs before the unlock at rc.m:824.

**`rc_tcc_db_snapshot` (rc.m:869-1066)** — no defect in this function.
- A missing database is a valid snapshot and the WAL and SHM are not read (rc.m:910-914, rc.m:920).
- The main image must start with the SQLite header (rc.m:926-939).
- The walk stops at the first transport failure (rc.m:916-920, rc.m:964-967, rc.m:988-991, rc.m:1019-1022), so a dead tccd costs at most one timed-out remote call here (20 s at most, two 10 s waits).
- The stability re-reads free their buffers (rc.m:987, rc.m:1018); destroy plus `remote = nil;` at rc.m:1046-1053.
- It is affected by MINOR-1 through its five calls to `rc_tcc_read_remote_file` (rc.m:905, rc.m:942, rc.m:956, rc.m:976, rc.m:1003).

**`ProfileEngine.swift` TCC paths** — no new defect in the transaction and ordering logic.
- `tccSnapshotCopy` (4385-4428): frees the snapshot in a `defer`; absent, failed and empty images are refused.
- `captureAndResetTCC` (4579-4637): capture, archive, then reset; a failed capture refuses the destructive reset (4593-4596); a non-zero `rc_tcc_exec_sql` fails the operation (4619-4623); the post-write snapshot decides the result (4628-4636).
- `restoreTCC` (4640-4752): all-or-nothing — one unreadable literal refuses the whole restore; one `BEGIN IMMEDIATE … COMMIT` script (4690-4724).
- Prototypes in rc.h:83-84 and rc.h:89 match the definitions at rc.m:620 and rc.m:643 and the Swift call sites at ProfileEngine.swift:4386-4387, 4618 and 4724.

**Compile.** The whole `rc.m` compiled as Objective-C under ARC for `arm64-apple-ios15.0` (`-fobjc-arc -fobjc-arc-exceptions -fobjc-runtime=ios-16.0`, `-Wall -Wextra`, SDK iPhoneOS15.6, UIKit and AVFoundation headers from the SDK, an `xpc/xpc.h` stub because this box's SDK ships none) at `-O0` and at `-O2`: object built, exactly one diagnostic, rc.m:129 `-Wnontrivial-memaccess` (INFO-1, present at HEAD rc.m:128).

**Leak harness for MINOR-1.** `rc_tcc_read_remote_file` (rc.m:245-413) compiled as C on the host under ASan with leak detection. The harness text is the verbatim function with whitespace ignored, checked by script: only the 11 `remote.lastCallCompleted` property reads and the 2 keyword-argument messages (rc.m:269, rc.m:351-353) were rewritten to C calls. Objective-C cannot be executed on this box, so this is the closest runnable form.

## Q2 — findings

### MINOR-1 — in the diff, new this round: `rc_tcc_read_remote_file` leaks its local buffer on every failure after the first allocation

- rc.m:307 `data = malloc(128 * 1024);`, grown by rc.m:342 `realloc(data, grown)`.
- Ownership moves to the caller only on success: rc.m:360 `*outData = data;` and rc.m:361 `data = NULL;`.
- The failure tail frees only `*outData`: rc.m:406-411 `if (!ok) { free(*outData); *outData = NULL; … }`. On every failure before rc.m:360, `*outData` is still NULL and `data` is never freed.

Leaking paths: read error after a good open; read transport timeout; size cap exceeded; `realloc` failure; `remoteRead:` copy failure. Each leaks at least 128 KiB, up to the 16 MiB cap, in the Gecko app process. The callers reach this helper five times per snapshot (rc.m:905, rc.m:942, rc.m:956, rc.m:976, rc.m:1003). The paths are abnormal only, so this is MINOR, not MAJOR.

| Scenario | Result | Sanitizer |
|---|---|---|
| 0 read returns EIO | ok=0, status=2, errno=5 | leak 131072 B at rc.m:307 |
| 1 read returns 0 (empty file) | ok=1, data non-NULL | clean |
| 2 read transport timeout | ok=0, transport=0 | leak 131072 B at rc.m:307 |
| 3 size cap exceeded | ok=0, status=2 | leak 16777216 B at rc.m:342 |
| 4 `remoteRead:` copy fails | ok=0, status=2 | leak 131072 B at rc.m:307 |
| 5 close fails after a good read | ok=0, data NULL | clean (ownership already moved) |
| 6 open returns EACCES | status=2, errno=13 | clean (before the malloc) |
| 7 open returns ENOENT | status=1, errno=2 | clean (before the malloc) |

Why R33–R40 did not report it: those rounds tested the stability block of `rc_tcc_db_snapshot` with a stub that had the helper's signature (R34: "15 scenarios … no leaks"). The helper's own failure paths were never executed. The earlier "no leaks" results were true for the code they ran and did not cover this function.

Fix (3 lines, verified): keep `data` the single owner until success.
- Delete rc.m:360-361.
- In the tail use `free(data); data = NULL; *outData = NULL;` in place of `free(*outData); *outData = NULL;`.
- Add `if (ok) *outData = data;` before `return ok;`.

Proof by mutation: with this fix all 8 scenarios are clean and their result lines are byte-identical to the original. Changing only `free(*outData)` to `free(data); data = NULL;` is wrong: it then leaks scenario 5.

### MINOR-2 — pre-existing (HEAD ProfileEngine.swift:4648-4654 issues the same statement): `restoreTCC` pins the archived rowid, so the restore fails once that rowid has been reused

- ProfileEngine.swift:4707-4711: every row is inserted as `INSERT INTO "access" ("rowid", …) VALUES (<archived rowid>, …)`.
- TCC tables are ordinary rowid tables without AUTOINCREMENT, so a new row gets `max(rowid)+1`.
- Capture deletes the app's rows (ProfileEngine.swift:4615-4618). When they were the newest rows, the next permission granted to any other app takes the first freed rowid.
- At restore the insert hits `UNIQUE constraint failed: access.rowid`; the whole script rolls back and `lastTCCOperationSucceeded` becomes false. The caller then reports "TCC restore incomplete" (ProfileEngine.swift:7540-7547).

Reproduced with SQLite 3.45.1: rows with rowid 6 and 7 captured and deleted; a new row got rowid 6; the pinned insert failed with exactly that error.

Consequence: fail-safe (nothing corrupted), but the profile's permissions are not restored, and it will happen on a device in normal use. R33 saw this and dismissed it as pre-existing without listing it; it is listed now because this round asked for any defect.

Fix options:
- Insert without `rowid` and compare rows without `_rowid` (`canonicalKeychainRow`, ProfileEngine.swift:2679-2690, currently keeps `_rowid`).
- Or, per row, drop the `rowid` column when the live database already has it.

### INFO (carried from R40, unchanged)

- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`. Present at HEAD rc.m:128.
- **INFO-2** rc.m:333, rc.m:392 — `-Wsign-conversion` in `rc_tcc_read_remote_file`; only with that warning enabled.
- **INFO-3** rc.m:812-816 — on the catch path the result of the dealloc-driven `destroyRemoteCall` is not traced.
- **INFO-4** rc.m:434, rc.m:878 — the `remote` locals in `rc_tcc_read_probe` and `rc_tcc_db_snapshot` have no `objc_precise_lifetime`.
- **INFO-5** Project build — `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` is not set (pbxproj:231, 296).

## Q3 — verdict

**FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT, + 5 INFO.**

- **Clear to build:** yes. The file compiles as before.
- **Clear to device-test:** yes. MINOR-1 leaks only on abnormal paths. MINOR-2 is worth provoking on the device: create a profile, grant one new permission to another app, switch back to the profile.
- **Clear to commit:** not as "0 findings". Apply the MINOR-1 fix (verified, 3 lines) or accept it explicitly. MINOR-2 needs a decision: fix, or accept as a known limitation.

No repository file was modified.

## Evidence (scratch, `/tmp/sbxr41glm/`)

- `rc_r41.m` — `rc.m` with CR removed (identical otherwise); `rc_r41-O0.o`, `rc_r41-O2.o`; `compile_cmd.sh`.
- `rf/build.sh` — verbatim check, rebuild of the three harness binaries, and the 8-scenario run for the original and for the fix.
- `rf/rfc_harness.c` (original), `rf/rfc_fixed.c` (wrong one-line change), `rf/rfc_fixed2.c` (fix). Harness lines 101, 136 and 201 correspond to rc.m:307, rc.m:342 and rc.m:407.
- `ProfileEngine_HEAD.swift` — HEAD version, used for the MINOR-2 comparison.
