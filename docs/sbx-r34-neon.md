# ROW 34 Independent Review — R33 Fixes (`ProfileEngine.swift` + `rc.m`, `r34.diff`)

**Verdict: FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT (`ProfileEngine.swift` is clean at 0 findings; 2 new MINORs in `rc.m`)**

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r34.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r34.diff)` = `38a6e828882c36fdbb464031e07c0bce456ce6c8a155fc2648c37ac67cd1a7e7`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `9fdf20a2b9d74ca66480bebd8fbd6db08efa5c8ff8de56456c73d4e9d0a6821a`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R33 Fixes, Swift Type-Check & `rc.m` Audit

### 1. R33 Findings Resolution Check

| R33 Finding | Status | Evidence |
|---|---|---|
| **Neon BLOCKER-1** (`createDirectory` invalid `guard`) | **FIXED** | `ProfileEngine.swift:4407-4411` uses `do { try fm.createDirectory(atPath: dir, withIntermediateDirectories: true) } catch { return .unavailable(...) }` with class property `self.fm` (`ProfileEngine.swift:196`). |
| **Neon MAJOR-1 / GLM MINOR-1** (no SQLite busy timeout in `rc_tcc_exec_sql`) | **FIXED** | `rc.m:736-748` calls `sqlite3_busy_timeout(dbHandle, 5000)` via `RemoteArbCallWithTimeout` after reading `dbHandle` and before `sqlite3_exec`; `rc.m:634-636` comment corrected to state scripts carry `BEGIN IMMEDIATE`/`COMMIT`. `5000` ms fits well within `RemoteCall.m:897`'s 10,000 ms (`Exception.m:46` `mach_msg` ms) timeout floor. |
| **Neon MINOR-1** (empty-keyword filter mismatch) | **FIXED** | `tccCaptureRowsAndTables` (`ProfileEngine.swift:4499`) filters `let keywords = keywords.filter { !$0.isEmpty }`; `captureAndResetTCC` (`4586`) and `restoreTCC` (`4647`) filter once into `patterns` and pass `patterns` consistently to capture, delete, residual, and post-restore verification. |
| **Neon MINOR-2** (misleading reset verification log on capture failure) | **FIXED** | `ProfileEngine.swift:4624-4628` snapshots `let verificationCaptured = lastTCCOperationSucceeded` and logs `"verification capture failed"` vs `"\(residual.rows.count) residual row(s)"`. |
| **Neon MINOR-3** (`nil == nil` fail-open in restore exact check) | **FIXED** | `ProfileEngine.swift:4743-4751` requires `verificationCaptured`, `let expected = canonical(rows)`, and `let live = canonical(actual)` before comparing `expected == live`, and logs `UNVERIFIED (capture failed)` when `!verificationCaptured`. Also fixed in `archivedTCCMatchesCurrentState` (`ProfileEngine.swift:6248-6252`). |
| **Neon NIT-1** (stale fallback comment) | **FIXED** | `ProfileEngine.swift:255-260` rewritten to state no direct live-database access remains in `ProfileEngine.swift`; `killDaemon` notes added at `4619-4620` and `4731-4732`. |
| **Neon NIT-2** (temp-dir `//`, local `fm` shadow, NUL check) | **FIXED** | `ProfileEngine.swift:4405-4406` uses `(NSTemporaryDirectory() as NSString).appendingPathComponent(...)`, drops local `let fm`, and `tccSQLLiteral` (`4480`) uses `raw.utf8.contains(0)`. |
| **Neon NIT-3** (`-0.0` premise note) | N/A | Informational only; no code change required. |
| **GLM MINOR-2** (no stability check across `TCC.db` / `TCC.db-wal` reads) | **FIXED (with MINOR-1 below)** | `rc.m:932-990` re-reads `TCC.db` and `TCC.db-wal` and requires byte-identical size and content before returning `RC_TCC_PROBE_OK`. |

### 2. Swift Syntax & Type Verification (`ProfileEngine.swift`)

Every changed construct in `ProfileEngine.swift` (`255-260`, `4370-4755`, `5827-5830`, `6248-6252`) was manually type-checked:
- `do { try fm.createDirectory(atPath: dir, withIntermediateDirectories: true) } catch { ... error.localizedDescription ... }`: valid (`fm: FileManager` from `196`, `dir: String`, `error` implicitly bound in `catch`).
- `(NSTemporaryDirectory() as NSString).appendingPathComponent("gecko_tcc_snapshot_\(UUID().uuidString)")`: returns `String`, valid.
- `raw.utf8.contains(0)`: `String.UTF8View` has `Element == UInt8`, `0` resolves to `UInt8`, valid.
- `let keywords = keywords.filter { !$0.isEmpty }` (`4499`): shadowing a function parameter at top level of the function body is valid Swift.
- `let verificationCaptured = lastTCCOperationSucceeded`, `let detail = ...`, `var exact = false` + multi-clause `if` (`4624-4628`, `4743-4751`, `6248-6252`): valid types and scoping, no shadowing conflicts.
- `let liveColumns: [String: Set<String>]` (`4662-4689`): definitely initialized on every non-returning path of `switch tccSnapshotCopy()`.
- **0 Swift compile/type issues remaining.**

### 3. `rc.m` C/ObjC, Memory, `transportHealthy` & Stability Audit

- **`sqlite3_busy_timeout` symbol & signature (`rc.m:736-738`):**
  - `rc.m` does not `#include <sqlite3.h>`; block-scope `extern int sqlite3_busy_timeout(void*, int);` matches `<sqlite3.h>` ABI (`sqlite3*` in `x0`, `int` in `w1`) and matches the existing `sqlite3_open_v2` / `sqlite3_exec` / `sqlite3_close_v2` declarations (`703, 751, 767`). `libsqlite3` is in the dyld shared cache and already linked.
  - `RemoteArbCallWithTimeout(5, remote, sqlite3_busy_timeout, dbHandle, 5000)` passes 2 `uint64_t` args (`dbHandle`, `5000`); `%lld` format matches `(long long)busyRC`.
  - `goto cleanup` at `744` occurs after `remotePath`, `remoteSql`, `remoteDbHandle` are initialized and crosses no ARC-strong object initializations.
  - However, calling `sqlite3_close_v2` (and `cleanup:` remote `free`s) after `!remote.lastCallCompleted` violates the unhealthy-transport invariant — see **MINOR-2**.
- **Memory safety / leaks / double frees (`rc.m:935-990`):**
  - `checkDbData` (`938`) and `checkWalData` (`963`) are initialized to `NULL` and unconditionally `free()`d (`950`, `979`) before any `break`. `snap.db_data`, `snap.wal_data`, `snap.shm_data` remain owned by the returned `snap` and are freed by callers' `defer { rc_tcc_db_snapshot_free(&snapshot) }` (`ProfileEngine.swift:4386`, `TCCDumpStore.swift:48`). Zero double-frees and zero leaks on all non-exception paths.
- **`transportHealthy` interactions (`rc.m:939-990`):**
  - Both `checkDb` and `checkWal` pass `&transportHealthy` into `rc_tcc_read_remote_file` and check `if (!transportHealthy)` *before* `if (!*Stable)`, setting `RC_TCC_PROBE_READ_TRANSPORT_FAILED` and letting teardown (`997-1015`) escalate to `RC_TCC_PROBE_CLEANUP_FAILED` without further remote calls.
- **Stability check edge cases (`M1 -> W1 -> S1 -> M2 -> W2`):**
  - **WAL absent (`RC_TCC_FILE_ABSENT`):** `else if (snap.wal_file_status == RC_TCC_FILE_ABSENT)` requires `checkWalStatus == RC_TCC_FILE_ABSENT`; if `-wal` appears or fails during re-read, fails with `RC_TCC_PROBE_READ_FAILED` (`FAIL snapshot unstable name=wal`). `free(NULL)` is safe.
  - **WAL read failed (`RC_TCC_FILE_FAILED`):** `walStable` stays `true`, preserving degraded diagnostic dumps for `TCCDumpStore.swift:136` while `ProfileEngine.swift:4401` still rejects `RC_TCC_FILE_FAILED` — **but `rc.m:965-969` still performs a redundant remote read of `TCC.db-wal`** (see **MINOR-1**).
  - **WAL present (`RC_TCC_FILE_OK`) & pointer checks:** checks `checkWalStatus == RC_TCC_FILE_OK`, `checkWalBytes == snap.wal_bytes`, `checkWalData && snap.wal_data`, and `memcmp(..., (size_t)snap.wal_bytes) == 0`.
  - **Zero-length files:** `snap.db_bytes == 0` (`946`) and `snap.wal_bytes == 0` (`972`) short-circuit before `memcmp` (zero NULL-pointer `memcmp` UB; `snap.db_bytes >= 16` was already enforced at `873`).
  - **Checkpoint between reads:** catches torn `M1` (`M2 != M1`), torn `W1` (`W2 != W1`), checkpoint between `M1`/`W1` (`M2 != M1`), checkpoint between `W1`/`M2` (`M2 != M1` and/or `W2 != W1`), and truncating/resetting checkpoint between `M2`/`W2` (`W2 != W1`). A passive checkpoint starting after `M2` that leaves `W2 == W1` still leaves `(M1, W1)` a consistent pre-checkpoint snapshot.

---

## Q2. New Findings Introduced in Round 34

### [MINOR-1] Redundant `TCC.db-wal` RemoteCall re-read when initial `wal_file_status == RC_TCC_FILE_FAILED` (`Gecko/kexploit/pe/rc.m:960-988`)

- **Code:** `rc.m:960-978` unconditionally executes `rc_tcc_read_remote_file(remote, ..., "/private/var/mobile/Library/TCC/TCC.db-wal", ...)` even when `snap.wal_file_status == RC_TCC_FILE_FAILED`, then enters neither `if (snap.wal_file_status == RC_TCC_FILE_OK)` nor `else if (snap.wal_file_status == RC_TCC_FILE_ABSENT)`, discards `checkWalData`, and leaves `walStable = true`.
- **Failure scenario:** Contradicts the stated intent (*"if initial wal failed, only main is checked"*), wastes a full round of RemoteCalls (`malloc` × 2, `open`, `read` loop, `close`, `free` × 2) in `tccd`, and if that redundant read suffers a transport timeout (`!transportHealthy`), converts an otherwise valid degraded diagnostic snapshot (`TCCDumpStore.swift:136`) into `RC_TCC_PROBE_CLEANUP_FAILED`.
- **Fix:** Gate lines `960-988` on `if (snap.wal_file_status != RC_TCC_FILE_FAILED) { ... }`.

### [MINOR-2] `rc_tcc_exec_sql` issues follow-up RemoteCalls after `!remote.lastCallCompleted` (`Gecko/kexploit/pe/rc.m:739-744`, matching pre-existing `755-760, 772-774`)

- **Code:** In the newly added `sqlite3_busy_timeout` error branch (`rc.m:739-744`), when `!remote.lastCallCompleted`, the code calls `RemoteArbCallWithTimeout(5, remote, sqlite3_close_v2, dbHandle)` (`742`) and then `goto cleanup` executes 3 more `RemoteArbCallWithTimeout(5, remote, free, ...)` calls (`772-774`).
- **Failure scenario:** `RemoteCall.m:897` clamps every timeout `< 10000` ms up to `10000` ms (`Exception.m:46` `mach_msg` timeout in ms). When `!remote.lastCallCompleted` occurs because the remote thread timed out mid-call or hit an unexpected trap and was re-parked (`RemoteCall.m:937-952`), these 4 follow-up RemoteCalls stall for up to 40s (4 × 10s), can desynchronize the exception handshake if the timed-out call completes mid-cleanup, and violate the explicit rule enforced in `rc_tcc_read_remote_file` (`rc.m:369-372`) and `rc_tcc_db_snapshot` (`rc.m:997-1000`): *"Only a healthy transport may retire the remote resources; a timed-out trap cannot safely be followed by more remote calls."*
- **Fix:** Track `bool transportHealthy = true` in `rc_tcc_exec_sql`, set `transportHealthy = false` whenever `!remote.lastCallCompleted`, skip `sqlite3_close_v2` and the `cleanup:` remote `free`s when `!transportHealthy`, and go straight to `[remote destroyRemoteCall]`.

---

## Q3. Verdict & Readiness

- **Verdict:** **FAIL — 0 BLOCKER, 0 MAJOR, 2 MINOR, 0 NIT**.
- `ProfileEngine.swift` is clean (**0 findings**, all R33 findings verified fixed).
- **Not yet clear to freeze/commit at 0 findings:** apply the two small `rc.m` fixes (`MINOR-1` gate on `snap.wal_file_status != RC_TCC_FILE_FAILED`, `MINOR-2` `transportHealthy` gate in `rc_tcc_exec_sql`), then re-verify for a 0-finding PASS before committing -> CI IPA -> device test.
