# Round 46 Independent Read-Only Review — Neon

## Q1. Identity + Verification Summary

- **Review type:** Verification round 3 of 3 on unchanged frozen diff `/tmp/sbxfix/r44.diff` (R44 round 1, R45 round 2, R46 round 3).
- **Repository HEAD:** `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- **Live diff vs frozen diff:** `diff -q <(git -C /root/gecko diff) /tmp/sbxfix/r44.diff` -> `DIFF_EXACT=YES` (byte-for-byte identical)
- **Tracked modified files (`git status --short`):** only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m`
- **SHA-256 verification (all exact matches):**
  - `/tmp/sbxfix/r44.diff`: `f6247db0fdc9c0cfe138a2f9ea35eb79db4afa0acf2f81b311f93206f7bbe07a`
  - `Gecko/classes/ProfileEngine.swift`: `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f`
  - `Gecko/kexploit/pe/rc.m`: `85d5830450078164f82f86139959b57dd4d2cd083878d45fe5f9ff9aeb52bf47`
- **Line endings:** `Gecko/kexploit/pe/rc.m` has `2189` lines, `0` non-CRCRLF (`\r\r\n`) lines, `trailing_bytes=b''`.
- **Bridging / declarations:** `Gecko/Gecko-Bridging-Header.h:19` imports `rc.h`; `rc.h:18-89` declares `RC_TCC_PROBE_*`, `RC_TCC_FILE_*`, `rc_tcc_db_snapshot_t`, `rc_tcc_db_snapshot`, `rc_tcc_db_snapshot_free`, and `rc_tcc_exec_sql` matching `rc.m` exactly.

### Full Independent Scratch Re-Check (`file:line` Evidence)
- **`Gecko/kexploit/pe/rc.m`:**
  - `rc_tcc_session_begin` (`rc.m:125-236`): `ds_is_ready()` gate (`135`), 12-attempt uid-501 `"tccd"` scan with `free_proclist` each attempt and `rc_tcc_nudge_daemon()` (`143-166`), identity fields written before `[[RemoteCall alloc] initWithPID:...]` (`187-195`), `getpid` + `procbypid` verification (`210-232`), ownership comment (`106-110`) honored by all three callers clearing `session.remote = nil` (`455/459`, `666/670`, `895/899`).
  - `rc_tcc_read_remote_file` (`rc.m:244-413`): all remote calls (`malloc` at `267, 276`, `open` at `285`, `remote_errno` at `294, 326`, `read` at `318`, `close` at `373`, `free` at `388, 396`) propagate `remote.lastCallCompleted` into `*transportHealthy`; both `done:` frees (`387`, `395`) check `*transportHealthy &&`, preventing any remote call after a timed-out/failed transport call; `data` stays locally owned until `if (ok) *outData = data;` (`411`) and on `!ok` (`404-410`) frees `data`, zeroes `*outData`/`*outBytes`, and coerces `*fileStatus` from `RC_TCC_FILE_OK` to `RC_TCC_FILE_FAILED` with no leaks or double frees.
  - `rc_tcc_read_probe` (`rc.m:415-619`): `g_tcc_remote_lock` held across session (`430-616`), `session.remote = nil` on both branches (`455/459`), `transportHealthy` guards `close`/`free(remoteBuffer)`/`free(remotePath)` (`570`, `584`, `589`), `destroyRemoteCall` in `@try/@catch` with `remote = nil` before unlock (`597-616`).
  - `rc_tcc_exec_sql` (`rc.m:644-828`): `g_tcc_remote_lock` held across session (`649-824`), `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil` (`650`), zero-initialized `remotePath`/`remoteSql`/`remoteDbHandle` + `transportHealthy` (`651-654`), `session.remote = nil` on both branches (`666/670`), `sqlite3_busy_timeout(..., 5000)` (`751-764`), unconditional `sqlite3_close_v2` after completed `sqlite3_exec` (`782`), `transportHealthy` checked and updated across `close` and all three `free`s (`783`, `794-804`), `remote = nil` before `pthread_mutex_unlock` (`822-824`).
  - `rc_tcc_db_snapshot` (`rc.m:869-1065`): `g_tcc_remote_lock` held across session (`874-1063`), `session.remote = nil` on both branches (`895/899`), 16-byte SQLite header validation (`925-939`), WAL/SHM reads with immediate `!transportHealthy` break (`941-967`), byte-identical main (`969-996`) and WAL (`998-1026`, skipped when `wal_file_status == RC_TCC_FILE_FAILED`) stability checks with unconditional `free(checkDbData)`/`free(checkWalData)` (`987`, `1017`), `remoteResourceCleanupOK` tracking and teardown before unlock (`1039-1063`).
- **`Gecko/classes/ProfileEngine.swift`:**
  - `tccHandlingDisabled = false` (`260`); zero direct `TCC.db` path accesses or `vfs_make_accessible` grants remain in `ProfileEngine.swift`; `archiveDatabaseInputs()` (`5842-5855`) omits TCC cleanly.
  - `tccSnapshotCopy` / `tccRemoveSnapshotDir` / `tccOpenSnapshot` (`4405-4472`): unconditional `defer { rc_tcc_db_snapshot_free(&snapshot) }`, refuses non-OK status and `RC_TCC_FILE_FAILED` main/WAL, maps `RC_TCC_FILE_ABSENT` to `.absent`, stages `TCC.db` + optional non-empty `TCC.db-wal` (omitting `-shm`), cleans up staging dir on partial write failure, opens `SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX`, sets `sqlite3_busy_timeout(db, 8000)`, runs `PRAGMA wal_checkpoint(TRUNCATE)` and `sqliteQuickCheck`.
  - `tccSQLLiteral` (`4478-4513`): exact SQLite literal rendering for `null`, `integer` (`Int64.min` via `(-9223372036854775807-1)`), `float` (`NaN`, `+/-Infinity`, POSIX `%.17g` with `.0` for integer-valued doubles), `text` (quote escaping and embedded NULs via `CAST(x'...' AS TEXT)`), and `blob` (`x'...'`).
  - `tccCaptureRows` / `tccCaptureRowsAndTables` / `tccCaptureRowsFromCopy` (`4515-4596`), `captureAndResetTCC` (`4598-4657`), `restoreTCC` (`4659-4780`), `canonicalTCCRow` (`2696-2710`), and `archivedTCCMatchesCurrentState` (`6251-6279`): consistent empty-keyword filtering, LIFO `defer` closing SQLite before deleting the snapshot dir, atomic `BEGIN IMMEDIATE; ...; COMMIT;` SQL via `rc_tcc_exec_sql`, fresh-rowid inserts avoiding `UNIQUE` rowid collisions, rowid-agnostic `canonicalTCCRow` comparison (with `canonicalKeychainRow` used solely by `keychainRowsMatchExactly` at `2723`), non-nil verification guards, and clear failure/unverified diagnostics.

---

## Q2. Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT) — 3rd consecutive 0-finding verification round on frozen `/tmp/sbxfix/r44.diff` (R44, R45, R46).
- **Clear to build/commit/device-test?** **Yes** — clear to build, commit, and device-test.
