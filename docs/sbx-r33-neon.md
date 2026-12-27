# ROW 33 Independent Review — TCC.db RemoteCall Rewrite (`r33.diff`)

**Verdict: FAIL — 1 BLOCKER, 1 MAJOR, 3 MINOR, 3 NIT (NOT clear to commit / ship)**

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` is modified; `git diff Gecko/classes/ProfileEngine.swift` matches `/tmp/sbxfix/r33.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r33.diff)` = `9209e19c05923948ca708daccb89e778c0124c707e9ef393db8fcb85644add99`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `a0912cab3c90df6993f4477e1735ec2aa8b2d47ff3bf902930ba76b3228e18cd`

---

## Findings

### [BLOCKER-1] Guaranteed Swift compile error in `tccSnapshotCopy()` (`ProfileEngine.swift:4406`)

```swift
let fm = FileManager.default
guard fm.createDirectory(atPath: dir, withIntermediateDirectories: true) else {
    return .unavailable("snapshot staging directory could not be created")
}
```

- `FileManager.createDirectory(atPath:withIntermediateDirectories:attributes:)` is a **`throws` method returning `Void` (`()`)**, not a non-throwing method returning `Bool`.
- Every other call in the codebase (`ProfileEngine.swift:732, 849, 1097, 1151, 3625, 3648, 3955, 4152, 6352, 7448`, `TCCDumpStore.swift:89`) uses `try` or `try?`.
- Xcode / macOS CI will fail compilation with two errors:
  1. `call can throw, but it is not marked with 'try' and the error is not handled`
  2. `cannot convert value of type '()' to expected condition type 'Bool'`
- **Fix:** Replace with `do { try fm.createDirectory(atPath: dir, withIntermediateDirectories: true) } catch { return .unavailable("snapshot staging directory could not be created: \(error.localizedDescription)") }` (or `guard (try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)) != nil else { ... }`).

---

### [MAJOR-1] Missing SQLite `busy_timeout` on `rc_tcc_exec_sql` writes (`ProfileEngine.swift:4611, 4681`; premise mismatch with `rc.m:709-737`)

- `r33_notes_neon.txt` states *"exec_sql runs one sqlite3_exec with 15s busy timeout in tccd"*. That premise is **incorrect**:
  - `rc_tcc_exec_sql` (`rc.m:709-737`) opens `TCC.db` with `sqlite3_open_v2(..., SQLITE_OPEN_READWRITE, 0)` and **never calls `sqlite3_busy_timeout`**.
  - The `15` in `RemoteArbCallWithTimeout(15, remote, sqlite3_exec, dbHandle, remoteSql, 0, 0, 0)` (`rc.m:734-735`) is the RemoteCall RPC watchdog timeout (15 seconds), **not** a SQLite busy timeout. SQLite's default busy timeout is **0 ms**.
- Unlike the removed direct-access code — which called `killDaemon("tccd")` beforehand and explicitly set `sqlite3_busy_timeout(db, 8000)` — `rc_tcc_exec_sql` runs inside a **live `tccd` process** whose other threads remain active (`RemoteCall.m:2107` spawns a new suspended thread rather than suspending the task). If any other `tccd` thread holds a write lock when `BEGIN IMMEDIATE` executes, `sqlite3_exec` fails immediately with `SQLITE_BUSY (5)` (empirically confirmed against `libsqlite3.so.0`).
- **Fix (in `ProfileEngine.swift`, no C change needed):** Prepend `"PRAGMA busy_timeout = 8000"` before `"BEGIN IMMEDIATE"` in `statements` at `ProfileEngine.swift:4611` (`captureAndResetTCC`) and `ProfileEngine.swift:4681` (`restoreTCC`), keeping the wait well under `rc_tcc_exec_sql`'s 15s RemoteCall timeout. (Verified empirically with `libsqlite3.so.0` that `PRAGMA busy_timeout = 8000; BEGIN IMMEDIATE; ...; COMMIT;` works in one `sqlite3_exec` call.)

---

### [MINOR-1] Empty-keyword filtering mismatch between capture (`ProfileEngine.swift:4528`) and reset (`ProfileEngine.swift:4602`)

- `tccCaptureRowsFromCopy` (`4528`) iterates `for keyword in keywords` without filtering out empty strings, whereas `captureAndResetTCC` (`4602`) filters `let patterns = keywords.filter { !$0.isEmpty }`.
- If `keywords` ever contained `""`, `tccCaptureRowsFromCopy` would execute `LIKE '%%'` (capturing every row in `TCC.db`), while `captureAndResetTCC` would ignore `""` (either failing reset verification on unrelated rows, or hitting `guard !patterns.isEmpty` and returning `0` with `lastTCCOperationSucceeded = true` without deleting anything).
- **Fix:** Filter `for keyword in keywords where !keyword.isEmpty` in `tccCaptureRowsFromCopy` (`4528`) so capture, delete, and verification always evaluate the exact same keyword set. (Also note: `captureAndResetTCC:4608` interpolates patterns into a C string without guarding against embedded `"\u{0}"`, unlike `tccSQLLiteral`, though bundle-ID/name keywords will not practically contain NUL.)

---

### [MINOR-2] Misleading verification log when reset verification snapshot fails (`ProfileEngine.swift:4622-4624`)

```swift
let residual = tccCaptureRowsAndTables(keywords)
let clean = lastTCCOperationSucceeded && residual.rows.isEmpty
log("verify tcc reset: \(clean ? "PASS" : "FAIL") (\(residual.rows.count) residual row(s))")
```

- When the verification `tccCaptureRowsAndTables` call fails (`lastTCCOperationSucceeded == false`), `residual.rows` is `[]`, so this logs `verify tcc reset: FAIL (0 residual row(s))`. `lastTCCOperationSucceeded` is set accurately to `false`, and `tcc: snapshot failed (...)` is logged on the line above, but distinguishing snapshot failure from residual rows (e.g., `!lastTCCOperationSucceeded ? "verification snapshot failed" : "\(residual.rows.count) residual row(s)"`) avoids confusing on-device triage logs.

---

### [MINOR-3] Optional-`nil` equality in `restoreTCC` exact verification (`ProfileEngine.swift:4731`)

```swift
let exact = lastTCCOperationSucceeded && canonical(rows) == canonical(actual)
```

- `canonical(_:)` returns `[Data]?`. In Swift, `nil == nil` evaluates to **`true`**. Although `rows` just passed `tccSQLLiteral` and `actual` comes from `archiveSQLiteValue` (so `canonical` is unlikely to return `nil` on normal rows), a verification predicate should fail closed on `nil` (same pre-existing pattern in `archivedTCCMatchesCurrentState:6224`):
  ```swift
  let exact: Bool
  if lastTCCOperationSucceeded, let expected = canonical(rows), let live = canonical(actual) {
      exact = expected == live
  } else {
      exact = false
  }
  ```

---

### [NIT-1] Stale fallback comment above `tccHandlingDisabled` (`ProfileEngine.swift:257-258`)

- `ProfileEngine.swift:257-258` still says `"The legacy direct-access path remains as a fallback."`, which is no longer true in `ProfileEngine.swift` (only `ContentView.swift:5264` retains a legacy fallback).

### [NIT-2] Minor staging & NUL-check polish (`ProfileEngine.swift:4404-4405, 4478`)

- `NSTemporaryDirectory()` returns a trailing slash on iOS, so `"\(NSTemporaryDirectory())/gecko_tcc_snapshot_..."` (`4404`) has a double slash `//` (harmless on Darwin POSIX and normalized by `deletingLastPathComponent`, but `(NSTemporaryDirectory() as NSString).appendingPathComponent(...)` is cleaner).
- `let fm = FileManager.default` (`4405`) shadows the existing instance property `private let fm = FileManager.default` (`ProfileEngine.swift:196`).
- In `tccSQLLiteral` (`4478`), `raw.utf8.contains(0)` is O(n) byte-exact and avoids any Unicode/Foundation `String.contains` overload subtleties (even though `U+0000` is a `Control` grapheme breaker under UAX #29 GB4/GB5).

### [NIT-3] Minor premise note on SQLite `-0.0` storage

- `r33_notes_neon.txt` notes `"-0.0" stores exact negative-zero REAL bits`. Empirically in SQLite 3.45.1 (`libsqlite3.so.0`), `SELECT -0.0` evaluates to `-0.0` (`0x8000000000000000`), whereas `INSERT INTO t VALUES (-0.0)` stores `+0.0` (`0x0000000000000000`) in table columns — identical to `sqlite3_bind_double(stmt, idx, -0.0)`, so there is no regression (`archiveSQLiteValue` can never read `-0.0` from a table column).

---

## Direct Answers to Questions

### Q1. Correctness & safety of the RemoteCall rewrite
- **Swift type / definite initialization:** Fails compilation on `ProfileEngine.swift:4406` (**BLOCKER-1**). All other Swift constructs in the diff type-check cleanly: `let liveColumns: [String: Set<String>]` (`4651-4679`) is definitely initialized on every non-returning path of `switch tccSnapshotCopy()`; `RC_TCC_*` `Int32` casts and `Data(bytes:count:)` match `TCCDumpStore.swift:47-115`; `String(format: "%.17g", locale: Locale(identifier: "en_US_POSIX"), number)` and `String(format: "%02x", $0)` match Foundation signatures; `rc_tcc_exec_sql` bridges `String` to `UnsafePointer<CChar>!`.
- **Snapshot / `quick_check` / WAL handling:** Staging `TCC.db` + optional `TCC.db-wal` without `-shm`, opening `SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX`, checkpointing with `PRAGMA wal_checkpoint(TRUNCATE)`, and verifying with `sqliteQuickCheck` is sound (empirically verified in SQLite 3.45.1 for both WAL and DELETE journal modes). Rejecting `wal_file_status == RC_TCC_FILE_FAILED` prevents silently reading stale pre-WAL rows. Inherent `rc_tcc_db_snapshot` caveat: `TCC.db` and `TCC.db-wal` are read sequentially without suspending `tccd`'s other threads (`RemoteCall.m:2107`), so a concurrent checkpoint between the two reads could yield a salt-mismatched `-wal` that SQLite ignores while `quick_check` still returns `"ok"`.
- **Temp-dir cleanup:** Verified leak-free on every path. `tccSnapshotCopy()` removes `dir` on `TCC.db` or `TCC.db-wal` write failure. Both `tccCaptureRowsFromCopy` (`4513-4515`) and `restoreTCC` (`4663-4668`) register `defer { tccRemoveSnapshotDir(dir) }` before `defer { sqlite3_close(db) }`, so LIFO order always closes the SQLite handle before deleting `dir` (and any SQLite-created `-shm`/`-wal`), and in `restoreTCC` both `defer`s are scoped to `case .copy:` so the staging dir is cleaned up before `rc_tcc_exec_sql` runs.
- **`lastTCCOperationSucceeded` state machine:** Every path in `tccCaptureRowsAndTables`, `captureAndResetTCC`, and `restoreTCC` sets `lastTCCOperationSucceeded` consistently (aside from `MINOR-1` on empty keywords and `MINOR-3` on `nil == nil`), and returning `0` on verification failure in `captureAndResetTCC:4626` and `restoreTCC:4733` is cleaner than the prior code.
- **SQL literal round-trips (`tccSQLLiteral`):** Empirically verified against `libsqlite3.so.0` (SQLite 3.45.1): `NULL`, `Int64.min` (`(-9223372036854775807-1)` -> `SQLITE_INTEGER`), finite doubles via `%.17g` + `en_US_POSIX` + `.0` suffix forcing `REAL`, `±Inf` (`9e999`/`-9e999`), `NaN` (`NULL`), single-quote doubling, `CAST(x'<utf8hex>' AS TEXT)` preserving embedded NULs (`sqlite3_column_bytes == 4`, `b'aB\x00c'`), and `x'<hex>'` including empty `x''`.
- **Rollback / atomicity:** `BEGIN IMMEDIATE; ...; COMMIT;` in one `sqlite3_exec` call rolls back automatically when `rc_tcc_exec_sql` calls `sqlite3_close_v2` (`rc.m:749`) after any statement failure (empirically verified: 0 rows remain after a mid-script constraint error). However, `rc_tcc_exec_sql` has **0 ms SQLite busy timeout** (**MAJOR-1**), which can fail transactions immediately under concurrent `tccd` locks.

### Q2. Remaining findings, staleness, verification gaps, and unpatched direct TCC access
- **Findings:** 1 BLOCKER (`BLOCKER-1`), 1 MAJOR (`MAJOR-1`), 3 MINOR (`MINOR-1..3`), 3 NIT (`NIT-1..3`).
- **Snapshot staleness between read and delete:** `captureAndResetTCC` deletes by `WHERE CAST("client" AS TEXT) LIKE ...` across all existing `tables` even when `rows.isEmpty`, and re-verifies with a fresh snapshot, so rows inserted after capture are still deleted. Narrow remaining windows: (a) `TCC.db` created after `.absent` (`tables == []`), and (b) un-locked two-file snapshot tearing during a concurrent `tccd` checkpoint.
- **Restore verification & daemon flush:** Besides `MINOR-3` (`nil == nil`), note `killDaemon("tccd")` (`4620, 4723`) is typically `EPERM`-denied on iOS 18 (per `ProfileEngine.swift:249-251`), so `tccd` remains alive until the later `protectedCacheDaemons` launchd batch (`6818, 7580`); verification readback still sees the newly committed writes because `tccSnapshotCopy` replays `TCC.db-wal`.
- **Unpatched direct TCC access in `ProfileEngine.swift`:** None. `tccPath` and all direct `stat()`/`vfs_make_accessible()`/`sqlite3_open_v2()` calls on `TCC.db` are removed from `ProfileEngine.swift`. Dropping `"tcc"` from `archiveDatabaseInputs()` (`5797`) is backward-compatible with older archives (`ProfileArchiveManifest.swift:713-726` emits only `.warning` for missing optional `required: false` inputs, filtered out by `manifestErrors:5819`). Only `ContentView.swift:5264-5309` retains its separate UI nuke fallback.

### Q3. Clear to commit -> CI IPA -> device test?
- **NO.** Fix `BLOCKER-1` (`ProfileEngine.swift:4406` compile error) and `MAJOR-1` (`PRAGMA busy_timeout = 8000` before `BEGIN IMMEDIATE` at `ProfileEngine.swift:4611, 4681`), plus the `MINOR` cleanups (`MINOR-1..3`), before committing and building the CI IPA.
