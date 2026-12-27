# ROW 37 Independent Review — R36 GLM Fixes (`r37.diff`)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34–R36) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r37.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r37.diff)` = `266541084cd821b5783361efc1d786e7c965fd65c37e76c0d6a3fd5508b6b3bb`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `d8027de3ba99dc7510161ce13b0227b2571da9db5c7749774663f19d4b252df4`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R36 GLM Fixes & Full `rc_tcc_exec_sql` / `rc_tcc_db_snapshot` Re-Check

### 1. All Three R36 GLM Items Verified Fixed

1. **GLM MINOR-1 (session leak on `rc_tcc_session_begin` failure):** **FIXED.**
   - `rc.m:648-650` hoists `uint64_t remotePath = 0; uint64_t remoteSql = 0; uint64_t remoteDbHandle = 0;` to function scope before `@try` (alongside `remote = nil`, `transportHealthy = true`, `result = -1`).
   - `rc.m:656-663` handles `!rc_tcc_session_begin(...)` by setting `transportHealthy = session.transportHealthy;`, `result = session.status;`, `remote = session.remote;`, and jumping `goto cleanup;`.
   - At `cleanup:` (`786-806`), all three buffer pointers are `0` (so no remote `free` runs), `[remote destroyRemoteCall]` runs if `session.remote != nil` (e.g., `identity_getpid` failure after `initWithPID:`), and execution flows through the single `pthread_mutex_unlock(&g_tcc_remote_lock)` + `END exec_sql` trace + `return result` tail (`813-815`).
2. **GLM NIT-2 (`session_begin` failure return code):** **FIXED.**
   - `rc.m:659` sets `result = session.status;` (propagating the exact `RC_TCC_PROBE_*` reason rather than hardcoding `RC_TCC_PROBE_SESSION_INIT_FAILED`).
3. **GLM NIT-1 (dead assignment after final cleanup `free`):** **FIXED.**
   - `rc.m:795-797` removes the unused `transportHealthy = remote.lastCallCompleted;` after freeing `remoteDbHandle`.

### 2. Careful Check of `goto cleanup` Over Declarations & Function-Wide Safety

- **C/ObjC ARC jump safety (`rc.m:662 -> 786`):**
  - Both `goto cleanup;` (`662` and all subsequent error branches) and `cleanup:` (`786`) reside inside the same `@try { ... }` block (`654-807`).
  - Every variable declared between line `662` and `786` (`dbPath`, `pathLen`, `sqlLen`, `zero`, `SQLITE_OPEN_READWRITE`, `openRC`, `dbHandle`, `busyRC`, `execRC`, plus block-scope `extern` function prototypes) is a plain C scalar/pointer — **zero ARC-managed ObjC object variables and zero VLAs** are crossed, and none of those locals are read after `cleanup:`.
  - Every variable read at or after `cleanup:` (`transportHealthy`, `remotePath`, `remoteSql`, `remoteDbHandle`, `remote`, `result`) is initialized at lines `647-652` before `@try`.
- **Unhealthy-transport & memory safety (`rc_tcc_exec_sql` `640-816`):**
  - Every `RemoteArbCallWithTimeout` updates `transportHealthy` (`674, 681, 688, 720, 753, 767, 778, 790, 794`); no remote call runs once `transportHealthy` is `false`; `sqlite3_close_v2` (`777-783`) traces `PASS close` vs `FAIL close_transport`; all allocated remote buffers are freed on every healthy exit; `[remote destroyRemoteCall]` runs unconditionally whenever `remote != nil`.
- **`rc_tcc_db_snapshot` (`rc.m:852-1047`) & `ProfileEngine.swift`:** Unchanged since R36 (`rc_tcc_db_snapshot`) / R34 (`ProfileEngine.swift`), both verified clean at **0 findings**.

---

## Q2. Remaining / New Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to commit -> CI IPA build -> device test.**
