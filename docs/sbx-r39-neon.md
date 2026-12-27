# ROW 39 Independent Review — R38 NIT Fix (`r39.diff`)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34–R38) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r39.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r39.diff)` = `cd8e20023440c8971599ee2a0c9401d9b80e34dcec69d9ba15aaf29eb49e2e47`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `0731ed8a842dbb1b67a9581059d35cd52cdf2722febff4ea23ef678962d66235`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R38 NIT Fix & Full Re-Check

- **R38 NIT-1 (`rc_tcc_exec_sql` release ordering before `pthread_mutex_unlock`):** **FIXED.**
  - `rc.m:815-822` runs `@try { remote = nil; } @catch (NSException *exception) { rc_tcc_remote_trace(false, "EXCEPTION dealloc name=%s reason=%s", exception.name.UTF8String, exception.reason.UTF8String); }` immediately after the main `@try/@catch` and before `pthread_mutex_unlock(&g_tcc_remote_lock)` (`824`).
  - On normal/`goto cleanup` paths, `[remote destroyRemoteCall]` already ran at `802` and `remote = nil;` triggers an idempotent no-op `-dealloc` (`RemoteCall.m:1299-1313`).
  - On an `@catch` exception path, `remote = nil;` releases the sole strong reference while `g_tcc_remote_lock` is still held, synchronously running `-dealloc` -> `[self destroyRemoteCall]` serialized under the mutex, and the inner `@try/@catch` guarantees `pthread_mutex_unlock(&g_tcc_remote_lock)` (`824`) always executes.
- **Full re-check across all modified files:**
  - `rc_tcc_exec_sql` (`rc.m:643-827`): zero-initialized remote buffer handles before `@try`, safe `goto cleanup` across plain C scalars only, `sqlite3_busy_timeout(dbHandle, 5000)` with healthy-transport propagation on every `RemoteArbCallWithTimeout`, serialized release and mutex unlock on every exit path.
  - `rc_tcc_read_probe` (`rc.m:415-618`) and `rc_tcc_db_snapshot` (`rc.m:867-1062`): all 6 `session.remote = nil;` transfers intact; WAL stability check gated on `snap.wal_file_status != RC_TCC_FILE_FAILED`; zero leaks, zero double-frees, teardown before mutex unlock.
  - `ProfileEngine.swift` (unchanged since R34, `sha256 72e9f241...`): all TCC paths route exclusively through `rc_tcc_db_snapshot` / `rc_tcc_exec_sql` with zero direct `TCC.db` access, clean Swift typing, strict WAL/verification checks, and LIFO temp-dir cleanup.

---

## Q2. Remaining / New Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to build, commit, and device-test.**
