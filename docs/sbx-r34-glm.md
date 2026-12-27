# Row 34 review (GLM) — are the R33 findings fixed, and is the fix itself sound

Subject: working-tree diff `/tmp/sbxfix/r34.diff` (sha256 38a6e828…) = `git diff HEAD` for
`Gecko/classes/ProfileEngine.swift` (72e9f241…) and `Gecko/kexploit/pe/rc.m` (9fdf20a2…), HEAD 0a804d6f.
Read-only; both hashes unchanged at the end of the review. Tooling actually used despite the notes' "no swiftc":
`swiftc` 6.0.3 (Linux) and `clang-17`, both from `/opt/codetools/swift-6.0.3-RELEASE-ubuntu24.04`.

## Q1 — every R33 finding, re-verified in the tree

| R33 item | Status | Where | Evidence |
|---|---|---|---|
| BLOCKER-1 `guard fm.createDirectory(…) else` is not valid Swift | FIXED | ProfileEngine.swift:4407-4411 | Now `do { try fm.createDirectory(atPath:withIntermediateDirectories:) } catch { return .unavailable(...) }`. Typechecks with 0 errors. The catch is reachable: the only Swift-visible overload is the throwing one — iOS 15.6 SDK `NSFileManager.h:159` declares only the `…attributes:error:` variant, the Foundation overlay (`swift-corelibs-foundation` `Sources/Foundation/FileManager.swift` at swift-5.9/5.10/6.0.3) declares no Bool variant, and on this Linux Foundation the bare 2-argument call is `()` (the R33 form errors with "cannot convert value of type '()' to expected condition type 'Bool'"). Run: a path blocked by a file gives `caught: The operation could not be completed. (NSCocoaErrorDomain error 512.)` |
| MAJOR-1 no SQLite busy timeout (rc_tcc_exec_sql) | FIXED | rc.m:733-749 | `extern int sqlite3_busy_timeout(void*, int); RemoteArbCallWithTimeout(5, remote, sqlite3_busy_timeout, dbHandle, 5000)` before `sqlite3_exec`. Signature matches `SQLITE_API int sqlite3_busy_timeout(sqlite3*, int ms);` (SDK `usr/include/sqlite3.h:2753`) and `_sqlite3_busy_timeout` is exported (`libsqlite3.tbd:38`). Transport failure closes the handle and returns `RC_TCC_PROBE_READ_TRANSPORT_FAILED`; the `cleanup:` label (rc.m:771-782) only frees buffers, so no double close. |
| MINOR-1 empty keywords iterated | FIXED | ProfileEngine.swift:4501, 4586, 4647 | `keywords.filter { !$0.isEmpty }` in all three entry points; 4607 refuses the reset when `patterns` is empty. |
| MINOR-2 "0 residual row(s)" logged when the verification capture failed | FIXED | ProfileEngine.swift:4628-4634 | `verificationCaptured = lastTCCOperationSucceeded`; detail is "verification capture failed"; `clean = verificationCaptured && residual.rows.isEmpty`. |
| MINOR-3 optional `[Data]?` compare, nil == nil reported exact | FIXED | ProfileEngine.swift:4743-4751 | `var exact = false; if verificationCaptured, let expected = canonical(rows), let live = canonical(actual) { exact = expected == live }`; status "UNVERIFIED (capture failed)". |
| NIT-1 stale fallback comment | FIXED | ProfileEngine.swift:255-259 (also 4372-4378, 4588-4591, 4659-4661, 5824-5829) | "No direct live-database access remains in this file" is true: the only `TCC.db` path in the file is the staged copy `"\(dir)/TCC.db"` (4412), and `sqlite3_open_v2` at 4439 is `tccOpenSnapshot`, called only at 4518 and 4675. |
| NIT-2 double slash, local `fm` shadow, `raw.contains("\u{0}")` | FIXED | ProfileEngine.swift:4405-4406, 4480 | `(NSTemporaryDirectory() as NSString).appendingPathComponent(...)`; no `let fm` inside 4370-4752 (class `fm` at :196 is used); `raw.utf8.contains(0)`. |
| NIT-3 -0.0 note | no change needed | ProfileEngine.swift:4473-4476 | Untouched by the diff and already exact: the literal builder gives `-0.0` and `0.0` (distinct), `1E+300`, `5E-324`, `0.1`. |
| GLM R33 MINOR busy timeout | FIXED | rc.m:733-749 | same as MAJOR-1 |
| GLM R33 MINOR torn db/wal snapshot | FIXED | rc.m:932-990 | stability check, see below |

## Q1 — how the changed code was checked

**Swift syntax/typing.** `swiftc -parse` on the whole file: clean. `swiftc -typecheck -swift-version 5` on a
harness holding verbatim tree slices 1651-1805, 2620-2691, 4151-4165 and the whole TCC region 4370-4751
(byte-compared against the tree) with stubs for the C boundary (`rc_tcc_db_snapshot_t` copied verbatim from
rc.h:63-81): **0 errors**. The single warning is my slice boundary (source 4751 `let status`, whose use is 4752).

**rc.m busy-timeout block.** rc.m:733-749 compiled as Objective-C (`clang -fsyntax-only -Wall -Wextra -Wconversion`)
with the real `RemoteArbCallWithTimeout` macro (TaskRop/RemoteCall.h:174) and the real selector (RemoteCall.h:122-123):
**no diagnostics**. The macro packs `(uint64_t[]){dbHandle, 5000}` → two register arguments, exactly what
`sqlite3_busy_timeout(sqlite3*, int)` takes; `{dbHandle}` for `sqlite3_close_v2`.

**rc.m stability block (rc.m:932-991), verbatim, under ASan + UBSan with leak detection**, driven by a stub with the
real signature of `rc_tcc_read_remote_file` (rc.m:244-253). 15 scenarios, 0 mismatches, no leaks:

| Scenario | Result |
|---|---|
| stable, WAL absent / present (8320 B) / zero-length | OK |
| WAL read failed (ELOOP) | OK, WAL left unchecked (degraded) |
| checkpoint before the main re-read | READ_FAILED, `FAIL snapshot unstable name=main` |
| checkpoint (truncate) between the two re-reads | READ_FAILED, `name=wal` |
| db advanced, WAL bytes unchanged between re-reads | OK — correct: the snapshot keeps the first images, and (old db, old wal) is a consistent pair |
| writer appended a WAL frame after the main re-read | READ_FAILED, `name=wal` |
| WAL truncated to 0 / WAL removed between re-reads | READ_FAILED, `name=wal` |
| main file removed before the re-read | READ_FAILED, `name=main` |
| transport failure on the main re-read / on the WAL re-read | READ_TRANSPORT_FAILED |
| zero-length main (`snap.db_bytes == 0` clause, no memcmp of NULL) | OK |
| stable main + zero-length WAL | OK |

Every exit path frees `checkDbData` / `checkWalData`; `snap.*_data` stays owned by the snapshot and is released by
`rc_tcc_db_snapshot_free` from Swift's `defer` (ProfileEngine.swift:4387).

## Q2 — new findings in the R34 code

**FINDINGS (8) — 0 BLOCKER, 0 MAJOR, 0 MINOR, 2 NIT, 6 INFO.**

| # | Grade | Where | Finding |
|---|---|---|---|
| N1 | NIT | rc.m:932-990, ProfileEngine.swift:4388-4390, 4507-4509 | An unstable snapshot (status -10) is a single-shot failure: "tcc: snapshot failed (tccd RemoteCall status -10)" and the destructive reset is refused. Fail-closed, but one bounded retry on -10 would remove most false aborts. |
| N2 | NIT | rc.m:829-833 vs ProfileEngine.swift:4402-4404 | The C comment says a failed sidecar read "leaves the snapshot degraded but the main image still usable"; Swift refuses any FAILED WAL. Both are right at their own layer, the comment just no longer describes what the caller does. |
| I1 | INFO | ProfileEngine.swift:4407-4411 | Overload facts behind BLOCKER-1, see Q1. `attributes: nil` is not needed. |
| I2 | INFO | rc.m:932-990 | Soundness argument for the stability check: any change of either file between its own two reads is caught; a change of the db after its re-read with an unchanged WAL is a checkpoint of frames the snapshot already holds, so the kept pair is consistent. |
| I3 | INFO | rc.m:733-749 | `busyRC != 0` can only be `SQLITE_MISUSE` (negative ms), so the WARN branch is effectively dead; harmless. |
| I4 | INFO | ProfileEngine.swift:4626-4628 vs 4733 | Pre-existing (HEAD:4515-4518 is the same shape): the post-reset verification capture runs right after `killDaemon` with no settle delay, while `restoreTCC` sleeps 100 ms. A not-yet-relaunched tccd turns a successful reset into "FAIL (verification capture failed)" — false-negative direction only. |
| I5 | INFO | ProfileEngine.swift:4405-4406, 4626-4627, 4732 | Carried from R33, unchanged: a `gecko_tcc_snapshot_<UUID>` dir survives a process death; `killDaemon` results are ignored. |
| I6 | INFO | — | Limits of this review: Linux swiftc/clang, not an iOS SDK build; no device run. |

## Q3 — verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 2 NIT, 6 INFO.** All eleven R33 items are fixed in the tree (ten by code,
NIT-3 needed none), every changed Swift construct typechecks, the busy-timeout block compiles clean as Objective-C
with the real remote-call macro, and the stability block passes 15 fault-injection scenarios with no leaks.
Clear to build and commit. On the device watch the trace for `FAIL snapshot unstable name=…` (expected only while
tccd is writing) and `FAIL busy_timeout_transport`.
