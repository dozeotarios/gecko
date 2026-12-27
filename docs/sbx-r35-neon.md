# ROW 35 Independent Review — R34 `rc.m` Fixes (`r35.diff`)

**Verdict: FAIL — 0 BLOCKER, 1 MAJOR, 1 MINOR, 0 NIT (`ProfileEngine.swift` and `rc_tcc_db_snapshot` are clean at 0 findings; 2 small cleanup defects in `rc_tcc_exec_sql`)**

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r35.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r35.diff)` = `4fc9c7df097b9d8321f61988f1bd4a94f5dc42e10bdba2f79aed08d54a3a9956`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c` (identical to R34)
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `299a62ae79f0247a1e5886bb0917184d37f567693b81af2ee312af208632f57e`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R34 Fixes & `rc_tcc_exec_sql` / `rc_tcc_db_snapshot` Audit

### 1. R34 Findings Resolution Check

| R34 Item | Status | Evidence |
|---|---|---|
| **Neon R34 MINOR-1** (redundant WAL re-read when `wal_file_status == RC_TCC_FILE_FAILED`) | **FIXED** | `rc.m:965-995` wraps the entire `checkWal` remote read, comparison, `free(checkWalData)`, and `break` checks inside `if (snap.wal_file_status != RC_TCC_FILE_FAILED)`. `break` inside the `if` breaks cleanly out of the enclosing `do { ... } while (0)`. No wasted RemoteCalls and no spurious `CLEANUP_FAILED` on degraded snapshots. |
| **Neon R34 MINOR-2** (remote `close`/`free` after `!remote.lastCallCompleted` in `rc_tcc_exec_sql`) | **MOSTLY FIXED (see MINOR-1 below)** | `rc.m:648` adds `bool transportHealthy = true;`; `668, 675, 682, 714, 742, 759` update `transportHealthy` on `!remote.lastCallCompleted`; both `sqlite3_close_v2`-on-timeout calls were removed (`742`, `759`); `cleanup:` (`775-779`) gates buffer `free`s on `if (transportHealthy)` while keeping `[remote destroyRemoteCall]` unconditional (`781-786`). However, `sqlite3_close_v2` at `769` and the 3 sequential `free` calls at `776-778` still do not update/recheck `transportHealthy` (see **MINOR-1**). |
| **GLM R34 NIT-2** (stale `rc_tcc_db_snapshot` comment) | **FIXED** | `rc.m:832-833` updated to state a failed sidecar read makes the snapshot unusable and callers refuse it rather than risk a torn view. |

### 2. Audit of `rc_tcc_exec_sql` `goto cleanup` Paths & `rc_tcc_db_snapshot` WAL Gating

- **`rc_tcc_db_snapshot` (`rc.m:834-1035`):** Clean — **0 findings**. Zero compile issues, zero memory leaks or double frees (`checkDbData` freed at `954`, `checkWalData` freed at `985`, `snap.*_data` freed by caller's `rc_tcc_db_snapshot_free`), `transportHealthy` propagated accurately on every branch, WAL gating handles `OK` / `ABSENT` / `FAILED` / zero-length files cleanly.
- **`rc_tcc_exec_sql` (`rc.m:640-795`):** Checking every `goto cleanup` path exposed **MAJOR-1** (uninitialized `remoteSql` / `remoteDbHandle` passed to remote `free()` inside `tccd` when `malloc` returns `0` with `transportHealthy == true`) and **MINOR-1** (`sqlite3_close_v2` at `769` and `cleanup:` `free`s at `776-778` do not update/check `transportHealthy`).
  *(Pre-existing out-of-diff note: `rc.m:654-658` returns early without calling `[session.remote destroyRemoteCall]` if `rc_tcc_session_begin` fails after creating `session.remote`, unlike `rc_tcc_db_snapshot:844-853`; untouched by R33–R35.)*

---

## Q2. Findings

### [MAJOR-1] `goto cleanup` skips `remoteSql` / `remoteDbHandle` initialization and passes uninitialized stack garbage to remote `free()` in `tccd` (`Gecko/kexploit/pe/rc.m:665-685, 775-779`)

- **Code:** `rc_tcc_exec_sql` declares `remotePath` (`665`), `remoteSql` (`672`), and `remoteDbHandle` (`679`) inline between `goto cleanup;` jumps, while R35 modified lines `668, 675, 682` (`transportHealthy = remote.lastCallCompleted`) and `775-779`:
  ```objc
  uint64_t remotePath = RemoteArbCallWithTimeout(10, remote, malloc, pathLen);
  if (!remotePath || !remote.lastCallCompleted) {
      rc_tcc_remote_trace(false, "FAIL alloc_path transport=%d", remote.lastCallCompleted);
      transportHealthy = remote.lastCallCompleted;
      result = RC_TCC_PROBE_REMOTE_ALLOC_FAILED;
      goto cleanup;
  }
  uint64_t remoteSql = RemoteArbCallWithTimeout(10, remote, malloc, sqlLen);
  if (!remoteSql || !remote.lastCallCompleted) {
      ...
      goto cleanup;
  }
  uint64_t remoteDbHandle = RemoteArbCallWithTimeout(10, remote, malloc, 8);
  ...
  cleanup:
      if (transportHealthy) {
          if (remotePath) RemoteArbCallWithTimeout(5, remote, free, remotePath);
          if (remoteSql) RemoteArbCallWithTimeout(5, remote, free, remoteSql);
          if (remoteDbHandle) RemoteArbCallWithTimeout(5, remote, free, remoteDbHandle);
      }
  ```
- **Concrete failure scenario:** If `malloc(pathLen)` returns `0` (`NULL` in `tccd`) with `remote.lastCallCompleted == YES` (`transportHealthy == true`), `goto cleanup` (`670`) jumps past the initializations of both `remoteSql` and `remoteDbHandle`. At `cleanup:` (`777-778`), `if (remoteSql)` and `if (remoteDbHandle)` evaluate uninitialized stack values (undefined behavior; also triggers Clang `-Wsometimes-uninitialized`) and, when non-zero, call `free(<stack garbage>)` inside `tccd`, crashing `tccd` with heap corruption / `SIGABRT`. The same happens to `remoteDbHandle` if `malloc(sqlLen)` returns `0` with `remote.lastCallCompleted == YES` (`677`).
- **Fix:** Declare `uint64_t remotePath = 0, remoteSql = 0, remoteDbHandle = 0;` before line `665` and assign them on lines `665`, `672`, and `679`.

### [MINOR-1] `transportHealthy` is not updated after `sqlite3_close_v2` or between `cleanup:` `free` calls (`Gecko/kexploit/pe/rc.m:769-779`)

- **Code:**
  ```objc
        RemoteArbCallWithTimeout(5, remote, sqlite3_close_v2, dbHandle);
        rc_tcc_remote_trace(false, "PASS close");

    cleanup:
        // Free remote buffers only if the call transport is still healthy.
        if (transportHealthy) {
            if (remotePath) RemoteArbCallWithTimeout(5, remote, free, remotePath);
            if (remoteSql) RemoteArbCallWithTimeout(5, remote, free, remoteSql);
            if (remoteDbHandle) RemoteArbCallWithTimeout(5, remote, free, remoteDbHandle);
        }
  ```
- **Concrete failure scenario:** If `sqlite3_close_v2` (`769`) times out or hits an unexpected trap (`!remote.lastCallCompleted`), line `770` still traces `"PASS close"`, `transportHealthy` stays `true`, and `cleanup:` issues 3 more `RemoteArbCallWithTimeout(5, remote, free, ...)` calls (up to 30s stall under `RemoteCall.m:897`'s 10,000 ms floor). Likewise, if `free(remotePath)` (`776`) times out, `free(remoteSql)` and `free(remoteDbHandle)` still run on the broken transport (contrast `rc_tcc_read_remote_file:393-405` and `rc_tcc_read_probe:584-592`, which update `transportHealthy = remote.lastCallCompleted` after every remote `close`/`free`).
- **Fix:** Set `transportHealthy = remote.lastCallCompleted;` after `sqlite3_close_v2` (tracing `"FAIL close_transport"` when false) and after each remote `free` in `cleanup:`, gating each subsequent `free` on `transportHealthy`.

---

## Q3. Verdict & Readiness

- **Verdict:** **FAIL — 0 BLOCKER, 1 MAJOR, 1 MINOR, 0 NIT**.
- `ProfileEngine.swift` and `rc_tcc_db_snapshot` are both at **0 findings**.
- **Not clear to commit/build yet:** apply the two small `rc_tcc_exec_sql` fixes (`MAJOR-1` zero-initialize `remotePath`/`remoteSql`/`remoteDbHandle` before the first `goto cleanup`; `MINOR-1` propagate `transportHealthy = remote.lastCallCompleted` across `sqlite3_close_v2` and the 3 `cleanup:` `free` calls), then re-verify for a 0-finding PASS.
