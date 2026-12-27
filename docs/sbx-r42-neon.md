# ROW 42 Independent Review — R41 GLM Fixes (`r42.diff`)

**PASS - 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r42.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r42.diff)` = `896aae011d35c47506f37df4df9c938a8d34fb574e8a08df409ce72a3e48b07d`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `9035cac0139d76011222854d1acb7529726855dacff890867268dc30bce6386d`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of Both R41 GLM Fixes & Full Re-Check

### 1. R41 GLM MINOR-1 (`rc_tcc_read_remote_file` buffer ownership/free, `rc.m:244-413`) — **FIXED**

- `data` (`263`) remains the sole owner from `malloc(128 * 1024)` (`306`) through every `realloc` (`343-348`) until `done:` completes (`404-411`); the premature `*outData = data; data = NULL;` move was removed (`359`).
- **Every exit path verified:**
  - Any failure before `malloc` (`273, 281, 291, 302`) or on `malloc` failure (`307`): `data == NULL`, `ok == false` -> `free(NULL)` no-op, `*outData = NULL`, `*outBytes = 0`.
  - Any failure during the read loop (`read_transport` `321`, `chunk < 0` `329`, `RC_TCC_MAX_FILE_BYTES` cap `336`, `realloc` failure `343` leaving original `data` intact, `remoteRead` failure `355`): `ok == false` -> `done:` runs `free(data); data = NULL; *outData = NULL; *outBytes = 0;` — zero leaks, zero double frees.
  - Read loop succeeds (`ok = true`, `365`) but remote `close` fails (`379`) or remote `close`/`free` times out (`384, 391, 399`): `ok` flips to `false` -> `done:` frees `data`, clears `*outData = NULL` and `*outBytes = 0`, flips `*fileStatus` from `RC_TCC_FILE_OK` to `RC_TCC_FILE_FAILED`, and returns `false`.
  - Full success (`ok == true`): `if (ok) *outData = data;` (`411`) transfers ownership to the caller once and returns `true`.

### 2. R41 GLM MINOR-2 (fresh-rowid TCC restore & `canonicalTCCRow`, `ProfileEngine.swift:2696-2710, 4712-4777, 6264-6276`) — **FIXED**

- **`canonicalTCCRow(_:)` (`2696-2710`):** Drops `_rowid`/`rowid`, preserves `_table`, normalizes every data column via `normalizedArchivedSQLiteValue(_:)`, and emits sorted-key JSON `Data?`. Clean Swift typing.
- **`restoreTCC` (`4712-4777`):**
  - Still validates `_table`, `archivedInt64(row["_rowid"])`, and `seen.insert("\(table):\(rowid)").inserted` for archive deduplication (no unused variable).
  - Omits `"rowid"` from `quotedCols` (`4732-4734`) and `values` (`4735-4742`); `cols` is non-empty and verified a subset of `liveColumns[table]`, so column/value arity is exact 1:1 and SQLite assigns a fresh unused `rowid` without colliding on reused rowids (`UNIQUE constraint failed: access.rowid`).
  - Exact verification (`4760-4773`) compares sorted `canonicalTCCRow` arrays with explicit non-nil unwrapping (`verificationCaptured`, `expected`, `live`).
- **`archivedTCCMatchesCurrentState` (`6264-6276`):** Switched to `canonicalTCCRow` so final post-identity TCC verification uses the exact same rowid-independent canonical form. Repo-wide grep confirms no other TCC comparison site still uses `canonicalKeychainRow` (now used exclusively by `keychainRowsMatchExactly` at `2723`) and archive validation (`6018-6031`) remains compatible because capture still writes `_rowid`.

### 3. Full Re-Check of Unchanged R40 Sections

- `rc_tcc_session_begin` (`rc.m:126-232`), `rc_tcc_read_probe` (`415-618`), `rc_tcc_exec_sql` (`643-826`, including `objc_precise_lifetime` + `remote = nil;` before `pthread_mutex_unlock`, `sqlite3_busy_timeout(dbHandle, 5000)`, zero-init before `@try`, and chained `transportHealthy` checks), `rc_tcc_db_snapshot` (`864-1064`, including `main`/`wal` stability check and `wal_file_status != RC_TCC_FILE_FAILED` gate), and the rest of `ProfileEngine.swift`'s TCC lane (`255-260`, `4370-4660`, `5848-5854`): all intact and verified at **0 findings**.

---

## Q2. Findings

**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).
- **Clear to build, commit, and device-test.**
