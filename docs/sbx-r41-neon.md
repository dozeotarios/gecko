# ROW 41 Independent Re-Review — Frozen `r40.diff` (Verification Round 2 of 3)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Q1. Identity & Fresh Verification Summary

- **Repository & frozen diff identity:**
  - `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
  - Only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r40.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r40.diff)` = `8385df499da437b3aa62eb5201a5eb219f5680777fcf5d9dc8f4e7fe4ccce63b`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `05d59fc611014841c01606ea5cc648d7313d424036baaa5438f25e945b62c886`
  - `rc.m` CRCRLF endings preserved cleanly (`0` non-CRCRLF lines).
  - Zero direct `TCC.db` / `tccPath` accesses remain in `ProfileEngine.swift` (only the explanatory comment at `4375`).
- **`rc.m` fresh audit:**
  - `rc_tcc_session_begin` (`126-232`): zero-initializes fresh `session`, frees `proclist_exact_name` every loop iteration (`163`), returns `session->remote == nil` on early failures (`135-206`), and transfers non-nil `session->remote` with `transportHealthy` and `status` on late `getpid`/identity failures (`208-229`).
  - `rc_tcc_read_probe` (`415-618`): clears `session.remote = nil;` on both transfer paths (`454-455, 458-459`), gates remote cleanup on `transportHealthy`, and runs `[remote destroyRemoteCall]; remote = nil;` (`595-606`) before unlocking `g_tcc_remote_lock` (`615`).
  - `rc_tcc_exec_sql` (`643-826`): declares `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil;` (`650`) and zero-initializes `remotePath`, `remoteSql`, `remoteDbHandle` (`651-653`) before `@try`; `goto cleanup` crosses only plain C scalars/prototypes (no ARC objects or VLAs); clears `session.remote = nil;` on both transfer paths (`665-666, 669-670`); calls `sqlite3_busy_timeout(dbHandle, 5000)` (`749-759`, within `RemoteCall.m:897`'s 10,000 ms `mach_msg` floor); propagates `transportHealthy = remote.lastCallCompleted` across every remote call including `sqlite3_close_v2` (`779-785`) and chained `cleanup:` `free`s (`790-800`); destroys `remote` (`803`) and executes `remote = nil;` (`822`) strictly before `pthread_mutex_unlock(&g_tcc_remote_lock)` (`824`).
  - `rc_tcc_db_snapshot` (`864-1064`): clears `session.remote = nil;` on both transfer paths (`892-893, 896-897`), re-reads `TCC.db` (`971-995`) and `TCC.db-wal` gated on `snap.wal_file_status != RC_TCC_FILE_FAILED` (`997-1027`) with zero-length/pointer guards and unconditional `free(checkDbData)` / `free(checkWalData)`, checks `!transportHealthy` before `!dbStable`/`!walStable`, and destroys/`nil`s `remote` before unlocking (`1037-1062`).
- **`ProfileEngine.swift` fresh audit:**
  - `tccSnapshotCopy` (`4385-4429`): frees snapshot via `defer`, enforces `RC_TCC_PROBE_OK`, rejects `db_file_status == FAILED` and `wal_file_status == FAILED`, uses `(NSTemporaryDirectory() as NSString).appendingPathComponent(...)` + `do { try fm.createDirectory(...) } catch`, cleans up staging dir on any write error.
  - `tccOpenSnapshot` (`4438-4453`): opens staged copy `SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX`, runs `PRAGMA wal_checkpoint(TRUNCATE)` and `sqliteQuickCheck`, closes on failure.
  - `tccSQLLiteral` (`4459-4494`): preserves `NULL`, `Int64.min` (`(-9223372036854775807-1)`), finite floats (`%.17g` + `en_US_POSIX` + `.0` suffix), `±Inf` (`±9e999`), `NaN` (`NULL`), embedded-NUL text (`raw.utf8.contains(0)` -> `CAST(x'...' AS TEXT)`), single-quote escaping, and `x'<hex>'` blobs.
  - `tccCaptureRowsAndTables` / `tccCaptureRowsFromCopy` (`4496-4575`), `captureAndResetTCC` (`4578-4633`), `restoreTCC` (`4636-4752`), `archiveDatabaseInputs` (`5824-5831`), `archivedTCCMatchesCurrentState` (`6248-6252`): consistent non-empty `patterns` filtering, LIFO `defer` close-before-rmdir, transactional `BEGIN IMMEDIATE` / `COMMIT` via `rc_tcc_exec_sql`, explicit non-nil canonical comparison (`expected == live`), accurate `lastTCCOperationSucceeded` transitions and verification logging.

---

## Q2. Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT; verification round 2 of 3 complete on frozen `r40.diff`).
- **Clear to build, commit, and device-test.**
