# Round 45 Independent Read-Only Review — Neon

## Q1. Identity + Verification Summary

- **Review type:** Verification round 2 of 3 on unchanged frozen diff `/tmp/sbxfix/r44.diff` (R44 was round 1).
- **Repository HEAD:** `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- **Live diff vs frozen diff:** `diff -q <(git -C /root/gecko diff) /tmp/sbxfix/r44.diff` -> `DIFF_EXACT=YES` (byte-for-byte identical)
- **Tracked modified files (`git status --short`):** only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m`
- **SHA-256 verification (all exact matches):**
  - `/tmp/sbxfix/r44.diff`: `f6247db0fdc9c0cfe138a2f9ea35eb79db4afa0acf2f81b311f93206f7bbe07a`
  - `Gecko/classes/ProfileEngine.swift`: `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f`
  - `Gecko/kexploit/pe/rc.m`: `85d5830450078164f82f86139959b57dd4d2cd083878d45fe5f9ff9aeb52bf47`
- **Line endings:** `Gecko/kexploit/pe/rc.m` has `2189` lines, `0` non-CRCRLF (`\r\r\n`) lines, `trailing_bytes=b''`.

### Full Independent Scratch Re-Check (`file:line` Evidence)
- **`Gecko/kexploit/pe/rc.m`:**
  - `rc_tcc_session_begin` (`rc.m:125-236`): `ds_is_ready()` gate (`135`), 12-attempt uid-501 exact `"tccd"` process scan with `free_proclist` each attempt and `rc_tcc_nudge_daemon()` on empty scan (`143-166`), target identity stored before `[[RemoteCall alloc] initWithPID:...]` (`187-195`), `getpid` + `procbypid` verification (`210-232`), ownership contract comment (`106-110`) satisfied by all three callers clearing `session.remote = nil` (`455/459`, `666/670`, `895/899`).
  - `rc_tcc_read_remote_file` (`rc.m:244-413`): every remote call (`malloc` at `267, 276`, `open` at `285`, `remote_errno` at `294, 326`, `read` at `318`, `close` at `373`, `free` at `388, 396`) tracks `remote.lastCallCompleted` into `*transportHealthy`; both `done:` frees (`387`, `395`) are gated on `*transportHealthy &&`, ensuring no remote call follows a timed-out/broken transport call; `data` remains sole local owner through `malloc`/`realloc` (`307-357`), is freed and cleared with `*fileStatus` coerced from `RC_TCC_FILE_OK` to `RC_TCC_FILE_FAILED` on `!ok` (`404-410`), and transfers to `*outData` only on `ok` (`411`).
  - `rc_tcc_read_probe` (`rc.m:415-619`): mutex held across session (`430-616`), `session.remote = nil` on both paths (`455/459`), `transportHealthy` gates `close`/`free(remoteBuffer)`/`free(remotePath)` (`570`, `584`, `589`), `destroyRemoteCall` in `@try/@catch` with `remote = nil` ahead of unlock (`597-616`).
  - `rc_tcc_exec_sql` (`rc.m:644-828`): mutex held across session (`649-824`), `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil` (`650`) and hoisted zero-initialized remote buffer handles + `transportHealthy` (`651-654`), `session.remote = nil` on both paths (`666/670`), `sqlite3_busy_timeout(..., 5000)` (`751-764`), `sqlite3_close_v2` always runs after `sqlite3_exec` completes (`782`), `transportHealthy` updated across `close` and every `free` (`783`, `794-804`), `remote = nil` ahead of `pthread_mutex_unlock` (`822-824`).
  - `rc_tcc_db_snapshot` (`rc.m:869-1065`): mutex held across session (`874-1063`), `session.remote = nil` on both paths (`895/899`), main SQLite 16-byte header verification (`925-939`), WAL/SHM reads with immediate `!transportHealthy` exit (`941-967`), byte-identical stability re-reads for main (`969-996`) and WAL (`998-1026`, skipping WAL re-read when `wal_file_status == RC_TCC_FILE_FAILED`) with unconditional `free(checkDbData)`/`free(checkWalData)` (`987`, `1017`), `remoteResourceCleanupOK` propagation and teardown before unlock (`1039-1063`).
- **`Gecko/classes/ProfileEngine.swift`:**
  - `tccHandlingDisabled = false` (`260`), no direct `stat`/`open`/`vfs_make_accessible` calls on live `TCC.db` anywhere in the file, and `archiveDatabaseInputs()` (`5842-5855`) cleanly omits TCC.
  - `tccSnapshotCopy` / `tccRemoveSnapshotDir` / `tccOpenSnapshot` (`4405-4472`): unconditional `defer { rc_tcc_db_snapshot_free(&snapshot) }`, refuses non-OK status and `RC_TCC_FILE_FAILED` main/WAL, maps `RC_TCC_FILE_ABSENT` to `.absent`, stages `TCC.db` + optional non-empty `TCC.db-wal` (omitting `-shm`), cleans up temp dir on partial write failure, opens read-write with `sqlite3_busy_timeout(db, 8000)`, checkpoints via `PRAGMA wal_checkpoint(TRUNCATE)`, and validates with `sqliteQuickCheck`.
  - `tccSQLLiteral` (`4478-4513`): faithful SQLite literal formatting for `null`, `integer` (`Int64.min` via expression), `float` (`NaN`, `+/-Infinity`, POSIX `%.17g` with `.0` suffix for integer-valued doubles), `text` (quote doubling and embedded NULs via `CAST(x'...' AS TEXT)`), and `blob` (`x'...'`).
  - `tccCaptureRows` / `tccCaptureRowsAndTables` / `tccCaptureRowsFromCopy` (`4515-4596`), `captureAndResetTCC` (`4598-4657`), `restoreTCC` (`4659-4780`), `canonicalTCCRow` (`2696-2710`), and `archivedTCCMatchesCurrentState` (`6251-6279`): consistent empty-keyword filtering, LIFO `defer` closing SQLite before temp-dir removal, atomic `BEGIN IMMEDIATE; ...; COMMIT;` SQL scripts via `rc_tcc_exec_sql`, fresh-rowid inserts with rowid-agnostic `canonicalTCCRow` exact verification, non-nil guards on both verification sides, and accurate `UNVERIFIED (capture failed)` / `verification capture failed` diagnostics.

---

## Q2. Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to build/commit/device-test?** **Yes** — clear to build, commit, and device-test.
