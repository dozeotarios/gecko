# Round 44 Independent Read-Only Review — Neon

## Q1. Verification Summary (`file:line` Evidence)

### Identity, Hashes, and Line Endings
- **Repository HEAD:** `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- **Live diff vs frozen diff:** `diff -q <(git -C /root/gecko diff) /tmp/sbxfix/r44.diff` -> `DIFF_EXACT=YES` (byte-for-byte identical)
- **Tracked modified files (`git status --short`):** only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m`
- **SHA-256 verification (all exact matches):**
  - `/tmp/sbxfix/r44.diff`: `f6247db0fdc9c0cfe138a2f9ea35eb79db4afa0acf2f81b311f93206f7bbe07a`
  - `Gecko/classes/ProfileEngine.swift`: `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f` (unchanged since R42)
  - `Gecko/kexploit/pe/rc.m`: `85d5830450078164f82f86139959b57dd4d2cd083878d45fe5f9ff9aeb52bf47`
- **Delta from R42 (`diff -u /tmp/sbxfix/r42.diff /tmp/sbxfix/r44.diff`):** strictly the two `rc_tcc_read_remote_file` guard lines in `Gecko/kexploit/pe/rc.m`:
  - `rc.m:387`: `if (remoteBuffer)` -> `if (*transportHealthy && remoteBuffer)`
  - `rc.m:395`: `if (remotePath)` -> `if (*transportHealthy && remotePath)`
- **Line endings:** `Gecko/kexploit/pe/rc.m` has `2189` lines, `0` non-CRCRLF (`\r\r\n`) lines, `trailing_bytes=b''`.

### 1. `rc_tcc_read_remote_file` Transport-Health Guards (`Gecko/kexploit/pe/rc.m:244-413`)
Exhaustive trace of every remote call confirms **no remote call can follow a timed-out / `!remote.lastCallCompleted` call**:
- `malloc(pathLength)` (`rc.m:267-274`): updates `*transportHealthy = remote.lastCallCompleted` (`270`) and jumps to `done:`; on timeout `*transportHealthy == false`, so `if (*transportHealthy)` (`371`) skips all cleanup remote calls.
- `malloc(RC_TCC_READ_CHUNK)` (`rc.m:276-282`): updates `*transportHealthy = remote.lastCallCompleted` (`278`) and jumps to `done:`; skips `371` on timeout.
- `open(remotePath, O_RDONLY | O_CLOEXEC, 0)` (`rc.m:285-291`): on `!remote.lastCallCompleted`, sets `*transportHealthy = false` (`288`) and jumps to `done:`; skips `371`.
- `remote_errno(remote)` on `remoteFD < 0` (`rc.m:293-303`): immediately updates `*transportHealthy = remote.lastCallCompleted` (`295`) and jumps to `done:`; skips `371` if `__error` timed out.
- `read(remoteFD, remoteBuffer, RC_TCC_READ_CHUNK)` (`rc.m:317-323`): on `!remote.lastCallCompleted`, sets `*transportHealthy = false` (`320`) and jumps to `done:`; skips `371`.
- `remote_errno(remote)` on `chunk < 0` (`rc.m:325-330`): immediately updates `*transportHealthy = remote.lastCallCompleted` (`327`) and jumps to `done:`; skips `371`.
- `done:` cleanup (`rc.m:371-403`):
  - `close(remoteFD)` (`372-386`): runs only when `*transportHealthy && remoteFD >= 0`; on `!remote.lastCallCompleted`, sets `*transportHealthy = false` (`381`) and `ok = false` (`383`).
  - `free(remoteBuffer)` (`387-394`): now guarded by `if (*transportHealthy && remoteBuffer)` (`387`), so a `close()` transport failure skips it; on `!remote.lastCallCompleted`, sets `*transportHealthy = false` (`390`) and `ok = false` (`391`).
  - `free(remotePath)` (`395-402`): now guarded by `if (*transportHealthy && remotePath)` (`395`), so either a `close()` or `free(remoteBuffer)` transport failure skips it; on `!remote.lastCallCompleted`, sets `*transportHealthy = false` (`398`) and `ok = false` (`399`).
- Caller propagation (`rc_tcc_db_snapshot`, `rc.m:905-1056`): every call site breaks immediately on `!transportHealthy` (`905-920`, `950-953`, `964-967`, `988-991`, `1018-1021`), sets `remoteResourceCleanupOK = false` (`1039-1043`), tears down via `[remote destroyRemoteCall]` (`1047`), and overrides `snap.status = RC_TCC_PROBE_CLEANUP_FAILED` (`1054-1056`).

### 2. `ok` / `free(data)` / Ownership Path (`Gecko/kexploit/pe/rc.m:263-264, 307-365, 404-412`)
- `data` (`263`) remains the sole local owner throughout allocation and `realloc` growth (`307-357`) and is never assigned to `*outData` before `done:`.
- On any failure (`!ok` at `404-410`, including cleanup `close`/`free` failures that flip `ok = false`): `free(data)` runs once (safe for both `NULL` and allocated buffers), `data = NULL`, `*outData = NULL`, `*outBytes = 0`, and `*fileStatus` is coerced from `RC_TCC_FILE_OK` to `RC_TCC_FILE_FAILED` (preserving `RC_TCC_FILE_ABSENT` on `ENOENT`/`ENOTDIR`).
- On full success (`ok == true` at `411-412`): `*outData = data` transfers single ownership to the caller, `*outBytes` holds the exact byte count, `*fileStatus == RC_TCC_FILE_OK`, and returns `true`. No leaks and no double frees.

### 3. Re-Check of Remaining TCC Functions and `ProfileEngine.swift`
- `rc_tcc_session_begin` (`rc.m:125-236`), `rc_tcc_read_probe` (`rc.m:415-619`), `rc_tcc_exec_sql` (`rc.m:644-828`), and `rc_tcc_db_snapshot` (`rc.m:869-1065`): all three teardown blocks (`rc_tcc_read_remote_file:371-403`, `rc_tcc_read_probe:570-594`, `rc_tcc_exec_sql:794-804`) now consistently gate every remote cleanup call on transport health; all three session callers clear `session.remote = nil` on transfer (`455/459`, `666/670`, `895/899`); all three release `remote` before `pthread_mutex_unlock(&g_tcc_remote_lock)` (`606/616`, `822/824` with `objc_precise_lifetime` at `650`, `1052/1063`).
- `Gecko/classes/ProfileEngine.swift` (byte-identical to R42/R43): `tccHandlingDisabled = false` (`260`), `canonicalTCCRow` (`2696-2710`), `tccSnapshotCopy`/`tccRemoveSnapshotDir`/`tccOpenSnapshot` (`4405-4472`), `tccSQLLiteral` (`4478-4513`), `tccCaptureRows`/`tccCaptureRowsAndTables`/`tccCaptureRowsFromCopy` (`4515-4596`), `captureAndResetTCC` (`4598-4657`), `restoreTCC` (`4659-4780`), `archiveDatabaseInputs` (`5842-5855`), and `archivedTCCMatchesCurrentState` (`6251-6279`) remain clean.

---

## Q2. Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to build/commit/device-test?** **Yes** — clear to build, commit, and device-test.
