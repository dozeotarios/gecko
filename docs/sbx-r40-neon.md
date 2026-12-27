# ROW 40 Independent Review — R39 GLM NIT-1 + `objc_precise_lifetime` (`r40.diff`)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34–R39) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r40.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r40.diff)` = `8385df499da437b3aa62eb5201a5eb219f5680777fcf5d9dc8f4e7fe4ccce63b`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `05d59fc611014841c01606ea5cc648d7313d424036baaa5438f25e945b62c886`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of NIT-1 Fix, LLVM IR Release Ordering (`-O0/-O1/-O2`), and Full Re-Check

### 1. R39 GLM NIT-1 & `objc_precise_lifetime` IR Verification

- **Code (`rc.m:650, 818-823`):**
  - `rc.m:650`: `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil;`
  - `rc.m:818-823`: dead `@try/@catch` wrapper around `remote = nil;` removed; plain `remote = nil;` remains immediately before `pthread_mutex_unlock(&g_tcc_remote_lock);` (`824`) with an accurate comment noting non-throwing release and `objc_precise_lifetime`.
- **Empirical LLVM IR check (`clang-18 -x objective-c -target arm64-apple-ios18.0 -fobjc-arc -fobjc-exceptions -fobjc-runtime=ios-18.0 -Wall -Wextra`):**
  - **0 warnings / 0 errors** on `__attribute__((objc_precise_lifetime)) RemoteCall *remote = nil;` placement.
  - **`-O0`:** Post-`@try`/`@catch` merge block emits `call void @llvm.objc.storeStrong(ptr %remote, ptr null) #2` (`nounwind`) strictly **before** `call i32 @pthread_mutex_unlock(ptr noundef @g_lock)`.
  - **`-O1` and `-O2`:** Post-`@try`/`@catch` merge block emits `tail call void @llvm.objc.release(ptr %20) #2` (`nounwind`, with **no** `!clang.imprecise_release` metadata) strictly **before** `tail call i32 @pthread_mutex_unlock(ptr noundef nonnull @g_lock)`, with `@llvm.objc.clang.arc.noop.use` keeping `remote` anchored across the `@try` body.
  - Confirms both: (a) the ARC release is `nounwind` (non-throwing), so removing the unreachable `@try/@catch` around `remote = nil;` is strictly cleaner, and (b) `RemoteCall -dealloc` -> `[self destroyRemoteCall]` is guaranteed to execute while `g_tcc_remote_lock` is still held at `-O0`, `-O1`, and `-O2` on both normal and `@catch` paths.

### 2. Full Re-Check of All TCC Functions & `ProfileEngine.swift`

- **`rc_tcc_session_begin` (`rc.m:126-232`):** Zero-initializes fresh `session`, frees `proclist_exact_name` every iteration (`163`), returns `session->remote == nil` on early failures (`135-206`), and transfers non-nil `session->remote` with `transportHealthy`/`status` on late `getpid`/identity failures (`208-229`).
- **`rc_tcc_read_probe` (`rc.m:415-618`):** Clears `session.remote = nil;` at both transfer sites (`454-455, 458-459`), gates remote cleanup on `transportHealthy`, destroys and `nil`s `remote` (`595-606`) before unlocking `g_tcc_remote_lock` (`615`).
- **`rc_tcc_exec_sql` (`rc.m:643-826`):** Hoisted zero-initialized `remotePath`/`remoteSql`/`remoteDbHandle` before `@try` (`651-653`), safe `goto cleanup` crossing plain C scalars only, clears `session.remote = nil;` at both transfer sites (`665-666, 669-670`), calls `sqlite3_busy_timeout(dbHandle, 5000)` (`749-759`, fits inside `RemoteCall.m:897`'s 10,000 ms `mach_msg` floor), updates/checks `transportHealthy` on every remote call including `sqlite3_close_v2` (`779-785`) and chained cleanup `free`s (`790-800`), explicitly calls `[remote destroyRemoteCall]` (`803`) and releases `remote = nil;` (`822`) under `g_tcc_remote_lock` before unlocking (`824`).
- **`rc_tcc_db_snapshot` (`rc.m:864-1059`):** Clears `session.remote = nil;` at both transfer sites (`892-893, 896-897`), performs byte-exact stability re-read on `TCC.db` (`971-995`) and on `TCC.db-wal` gated by `snap.wal_file_status != RC_TCC_FILE_FAILED` (`997-1027`), zero-length and NULL pointer guards before `memcmp`, unconditional `free(checkDbData)` / `free(checkWalData)`, teardown and `remote = nil;` before unlocking (`1037-1057`).
- **`ProfileEngine.swift` (unchanged since R34, `sha256 72e9f241...`):** Clean — 0 direct `TCC.db` accesses, valid Swift syntax/types, strict WAL/exact-verification handling, LIFO temp-dir cleanup.

---

## Q2. Remaining / New Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to build, commit, and device-test.**
