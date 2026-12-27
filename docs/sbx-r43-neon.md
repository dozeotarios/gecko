# Round 43 Independent Read-Only Review — Neon

## Q1. Identity + Verification Summary

- **Repository HEAD:** `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- **Live diff vs frozen diff:** `diff -q <(git -C /root/gecko diff) /tmp/sbxfix/r42.diff` -> `DIFF_EXACT=YES` (byte-for-byte identical)
- **Tracked modified files (`git status --short`):** only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m`
- **SHA-256 verification (all exact matches):**
  - `/tmp/sbxfix/r42.diff`: `896aae011d35c47506f37df4df9c938a8d34fb574e8a08df409ce72a3e48b07d`
  - `Gecko/classes/ProfileEngine.swift`: `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f`
  - `Gecko/kexploit/pe/rc.m`: `9035cac0139d76011222854d1acb7529726855dacff890867268dc30bce6386d`
- **Line endings:** `Gecko/kexploit/pe/rc.m` has `2189` lines, `0` non-CRCRLF (`\r\r\n`) lines, `trailing_bytes=b''`.

### Full Scratch Re-Check Coverage
- `Gecko/kexploit/pe/rc.m`:
  - `rc_tcc_session_begin` (`rc.m:125-236`): `ds_is_ready()` gate, 12-attempt uid-501 exact `"tccd"` scan with `rc_tcc_nudge_daemon()`, identity fields populated prior to `[[RemoteCall alloc] initWithPID:...]`, `getpid` + `procbypid` check, ownership contract comment (`rc.m:106-110`) matched by all three callers clearing `session.remote = nil`. Clean.
  - `rc_tcc_read_remote_file` (`rc.m:244-413`): local `data` single-ownership and failure teardown (`rc.m:404-411`) leak-free and double-free-free; **1 MINOR defect found at `rc.m:387, 395`** (details in Q2).
  - `rc_tcc_read_probe` (`rc.m:415-619`): `session.remote = nil` on both branches (`455`, `459`), `transportHealthy` re-checked before each cleanup call (`570`, `584`, `589`), `destroyRemoteCall` inside `@try/@catch` and `remote = nil` before mutex unlock (`597-616`). Clean.
  - `rc_tcc_exec_sql` (`rc.m:644-828`): hoisted zero-initialized remote buffer handles + `transportHealthy` (`651-654`), `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil` (`650`) verified via `clang-18 -target arm64-apple-ios18.0 -fobjc-arc -fobjc-exceptions -fobjc-runtime=ios-18.0 -O2` to emit `@llvm.objc.release` ahead of mutex unlock on both normal and `@catch` paths, `sqlite3_busy_timeout(..., 5000)` (`751-764`) under the 10 s minimum transport timeout (`RemoteCall.m:899`), `transportHealthy` checked and updated across `sqlite3_close_v2` and all three cleanup `free`s (`783-804`), `remote = nil` before `pthread_mutex_unlock` (`822-824`). Clean.
  - `rc_tcc_db_snapshot` (`rc.m:869-1065`): `session.remote = nil` on both branches (`895`, `899`), main SQLite header check (`925-939`), WAL/SHM reads, byte-identical stability re-reads for main (`969-996`) and WAL (`998-1026`, skipping WAL re-read when `wal_file_status == RC_TCC_FILE_FAILED`), `remoteResourceCleanupOK` tracking and teardown before unlock (`1039-1062`). Clean.
- `Gecko/classes/ProfileEngine.swift`:
  - `tccHandlingDisabled = false` (`260`), no remaining direct `stat`/`open`/`vfs_make_accessible` on live `TCC.db`, `archiveDatabaseInputs()` omits TCC (`5842-5855`; compatible with `ProfileArchiveManifest.swift:694-715`).
  - `tccSnapshotCopy` / `tccRemoveSnapshotDir` / `tccOpenSnapshot` (`4405-4472`): unconditional `defer { rc_tcc_db_snapshot_free(&snapshot) }`, refuses non-OK status and `RC_TCC_FILE_FAILED` main/WAL, handles `RC_TCC_FILE_ABSENT`, stages `TCC.db` + optional `TCC.db-wal` (omitting `-shm`), opens `SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX`, sets `sqlite3_busy_timeout(db, 8000)`, runs `PRAGMA wal_checkpoint(TRUNCATE)` (verified `SQLITE_OK` on both WAL and DELETE journal modes) and `sqliteQuickCheck`.
  - `tccSQLLiteral` (`4478-4513`): empirically verified against SQLite for `NULL`, `Int64.min` (`(-9223372036854775807-1)`), `Int64.max`, `1.0`, `-0.0`, `+/-Infinity`, subnormals, `DBL_MAX`, embedded-NUL text (`CAST(x'...' AS TEXT)` preserves full raw bytes with `typeof == 'text'`), and empty/non-empty blobs (`x'...'`).
  - `tccCaptureRows` / `tccCaptureRowsAndTables` / `tccCaptureRowsFromCopy` (`4515-4596`), `captureAndResetTCC` (`4598-4657`), `restoreTCC` (`4659-4780`), `canonicalTCCRow` (`2696-2710`), `archivedTCCMatchesCurrentState` (`6251-6279`): empty-keyword filtering consistent across capture/reset/restore, single atomic `BEGIN IMMEDIATE; ...; COMMIT;` SQL scripts via `rc_tcc_exec_sql`, fresh-rowid inserts with rowid-agnostic `canonicalTCCRow` exact verification, `nil != nil` guard on verification comparisons, accurate `UNVERIFIED (capture failed)` / `verification capture failed` diagnostics. Clean.

---

## Q2. Findings

**1 finding total: 0 BLOCKER, 0 MAJOR, 1 MINOR, 0 NIT.**

### MINOR-1: `rc_tcc_read_remote_file` continues issuing remote `free()` calls after `close()` or `free()` breaks transport health (`Gecko/kexploit/pe/rc.m:387, 395`)

In `rc_tcc_read_remote_file` (`rc.m:368-403`):
```objc
done:
    // Only a healthy transport may retire the remote resources; a timed-out
    // trap cannot safely be followed by more remote calls, so those are
    // reported as unretired through *transportHealthy by the caller.
    if (*transportHealthy) {
        if (remoteFD >= 0) {
            uint64_t rawClose = RemoteArbCallWithTimeout(
                10, remote, close, remoteFD);
            if (remote.lastCallCompleted) {
                ...
            } else {
                *transportHealthy = false;
                trace(false, "FAIL file close_transport path=%s", path);
                ok = false;
            }
        }
        if (remoteBuffer) {
            (void)RemoteArbCallWithTimeout(10, remote, free, remoteBuffer);
            if (!remote.lastCallCompleted) {
                *transportHealthy = false;
                ok = false;
            }
            remoteBuffer = 0;
        }
        if (remotePath) {
            (void)RemoteArbCallWithTimeout(10, remote, free, remotePath);
            if (!remote.lastCallCompleted) {
                *transportHealthy = false;
                ok = false;
            }
            remotePath = 0;
        }
    }
```

- **Defect:** `*transportHealthy` is checked only once on entry to `done:` (`rc.m:371`), not re-checked before `if (remoteBuffer)` (`rc.m:387`) or `if (remotePath)` (`rc.m:395`).
  - If `close(remoteFD)` fails with `!remote.lastCallCompleted` (`rc.m:380-384`), `*transportHealthy` becomes `false`, yet lines `388` and `396` still invoke `RemoteArbCallWithTimeout(10, remote, free, remoteBuffer)` and `RemoteArbCallWithTimeout(10, remote, free, remotePath)`.
  - If `free(remoteBuffer)` fails with `!remote.lastCallCompleted` (`rc.m:389-392`), `*transportHealthy` becomes `false`, yet line `396` still invokes `RemoteArbCallWithTimeout(10, remote, free, remotePath)`.
- **Impact:** Violates the invariant stated directly above at `rc.m:368-370` and enforced in both sibling teardown blocks (`rc_tcc_read_probe` at `rc.m:584, 589` and `rc_tcc_exec_sql` at `rc.m:794-804`). On a timeout, each extra call stalls up to 10 s (`RemoteCall.m:899` clamps timeout up to `10000` ms); on an unexpected trap (`RemoteCall.m:945-951`, which re-parks the faulted thread with `_lastCallCompleted = false` expecting immediate teardown), the follow-up `free()` calls consume the re-parked exception and run on the faulted `tccd` thread. While pre-existing in `HEAD 0a804d6`, `r42.diff` edits `rc_tcc_read_remote_file` immediately adjacent (`rc.m:357-359, 404-412`) and increases its invocation count to up to 5 calls per `rc_tcc_db_snapshot()` across every TCC read/verify path in `ProfileEngine.swift`.
- **Fix:** Guard both follow-up frees on `*transportHealthy` to match `rc_tcc_read_probe` and `rc_tcc_exec_sql`:
  - `rc.m:387`: `if (*transportHealthy && remoteBuffer) {`
  - `rc.m:395`: `if (*transportHealthy && remotePath) {`

---

## Q3. Verdict

- **Verdict:** **FAIL** — **0 BLOCKER, 0 MAJOR, 1 MINOR, 0 NIT**.
- **Clear to build/commit/device-test?** **No** — apply the 2-line `*transportHealthy` guard at `Gecko/kexploit/pe/rc.m:387, 395` (preserving CRCRLF `\r\r\n` endings), then re-verify.
