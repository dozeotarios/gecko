# ROW 36 Independent Review — R35 `rc.m` Fixes (`r36.diff`)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34/R35) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r36.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r36.diff)` = `eb872a7378a0bfef6b7b378ff57e4b3d7d74239f1c78f30519a44506bb29ae4f`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `320561c496940278058ba5896cc7e2457af66e0309461fd0b0fb30c6a8a59a3a`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R35 Fixes & Full `rc_tcc_exec_sql` / `rc_tcc_db_snapshot` Audit

### 1. R35 Findings Verified Fixed

- **MAJOR-1 (Neon) / MINOR-2 (GLM) — uninitialized `remoteSql` / `remoteDbHandle` on `goto cleanup`:** **FIXED.**
  - `rc.m:667-670` declares and zero-initializes `uint64_t remotePath = 0; uint64_t remoteSql = 0; uint64_t remoteDbHandle = 0;` before the first `RemoteArbCallWithTimeout` and before every `goto cleanup`, with plain assignments at `670`, `677`, and `684`.
  - Every alloc failure path (`671-676`, `678-683`, `685-690`) now reaches `cleanup:` with all three pointers well-defined (`0` for unallocated slots, valid address for already-allocated slots) — zero undefined behavior, zero Clang `-Wsometimes-uninitialized` warnings, and zero remote leaks when `transportHealthy == true`.
- **MINOR-1 (Neon & GLM) — `transportHealthy` after `sqlite3_close_v2` and between `cleanup:` `free`s:** **FIXED.**
  - `rc.m:775-781` updates `transportHealthy = remote.lastCallCompleted;` immediately after `sqlite3_close_v2` and traces `"PASS close"` only when `transportHealthy` is true, or `"FAIL close_transport"` when false.
  - `rc.m:786-797` gates each of `remotePath`, `remoteSql`, and `remoteDbHandle` on `transportHealthy && <ptr>` and updates `transportHealthy = remote.lastCallCompleted;` after each `free`, stopping immediately on the first transport timeout while keeping `[remote destroyRemoteCall]` unconditional (`800-805`).

### 2. Whole-Function Audit (`rc_tcc_exec_sql` & `rc_tcc_db_snapshot`)

- **`rc_tcc_exec_sql` (`rc.m:640-815`):**
  - **Compile / ABI:** `extern int sqlite3_busy_timeout(void*, int);` (`746`) matches `<sqlite3.h>` and existing `sqlite3_*` externs (`710, 761, 774`); `5000` ms busy timeout fits cleanly under `RemoteCall.m:897`'s 10,000 ms `mach_msg` floor (`Exception.m:46`); no format-specifier mismatches; no `goto cleanup` skips any initialization or ARC object.
  - **Unhealthy-transport discipline:** Every `RemoteArbCallWithTimeout` (`670, 677, 684, 712, 747, 762, 775, 787, 791, 795`) updates `transportHealthy`, and no subsequent remote call executes once `transportHealthy` becomes `false`.
  - **Memory / handle safety:** All 3 remote buffers are freed on every healthy exit (including `openRC != 0`, `remote_write`/`remoteRead` failure, and `execRC != 0`); `sqlite3_close_v2` runs on both `execRC == 0` and `execRC != 0` (rolling back any open transaction on error).
- **`rc_tcc_db_snapshot` (`rc.m:850-1045`):**
  - **Stability check & WAL gate (`951-1015`):** Re-reads `TCC.db` unconditionally (`958`) and `TCC.db-wal` only when `snap.wal_file_status != RC_TCC_FILE_FAILED` (`981-1011`). Zero-length guards (`snap.db_bytes == 0`, `snap.wal_bytes == 0`) and pointer guards prevent `memcmp` UB; `checkDbData` (`971`) and `checkWalData` (`1001`) are unconditionally `free()`d before any `break`; `!transportHealthy` is checked before `!dbStable`/`!walStable`; `break` inside `if (snap.wal_file_status != RC_TCC_FILE_FAILED)` breaks cleanly out of the enclosing `do { ... } while (0)`.
  - **Teardown (`1021-1045`):** Escalates `!transportHealthy` and non-zero `cleanup_rc` to `RC_TCC_PROBE_CLEANUP_FAILED`; callers free `snap.*_data` via `rc_tcc_db_snapshot_free`.
- **`ProfileEngine.swift`:** Unchanged since R34 (`sha256 72e9f241...`), already verified at **0 findings**.

---

## Q2. Remaining / New Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to commit -> CI IPA build -> device test.**
