# ROW 38 Independent Review — R37 GLM Fixes (`r38.diff`)

**Verdict: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT** (clear to commit -> CI IPA build -> device test; 1 optional NIT below)

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` (unchanged from R34–R37) and `Gecko/kexploit/pe/rc.m` are modified; `git diff` matches `/tmp/sbxfix/r38.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r38.diff)` = `9266f6d6f6514edbd7983f6aee3732f49a864bf4315b5afeb5da663653d4e516`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `72e9f241a85ab83ecbb6896ceac503a2164ddfff86db4837b3a52828f6f0845c`
  - `sha256(/root/gecko/Gecko/kexploit/pe/rc.m)` = `73b7e4226c3ef7321627f160cb3030afd1a69775c36a79a14076aae4ad503615`
- Line endings in `Gecko/kexploit/pe/rc.m`: all lines uniformly end in `\r\r\n` (`0` mismatches).

---

## Q1. Verification of R37 GLM Fixes, ARC Balance & Full Three-Caller Audit

### 1. Both R37 GLM Items Verified Fixed

1. **GLM MINOR-1 (`session.remote = nil;` across all 6 transfer sites):** **FIXED.**
   - Repo-wide grep confirms `rc_tcc_session_begin` has exactly 3 callers (`rc_tcc_read_probe`, `rc_tcc_exec_sql`, `rc_tcc_db_snapshot`) and 6 transfer sites, all now clearing `session.remote`:
     - `rc_tcc_read_probe`: failure branch `rc.m:454-455`, success branch `rc.m:458-459`.
     - `rc_tcc_exec_sql`: failure branch `rc.m:665-666`, success branch `rc.m:669-670`.
     - `rc_tcc_db_snapshot`: failure branch `rc.m:888-889`, success branch `rc.m:892-893`.
2. **GLM NIT-1 (`rc_tcc_session_t` contract comment):** **FIXED.**
   - `rc.m:106-110` now accurately states that `remote` can be non-nil on late `session_begin` failures (`getpid` timeout / identity mismatch) and that callers must clear `session.remote` when taking ownership.

### 2. ARC Retain/Release Balance & `-dealloc` Fallback Audit

- `Gecko.xcodeproj/project.pbxproj:231, 296` confirms `CLANG_ENABLE_OBJC_ARC = YES` (no per-file `-fno-objc-arc` override on `rc.m`).
- `RemoteCall -destroyRemoteCall` (`RemoteCall.m:1213-1313`) clears `_success`, `_trojanMem`, `_originalThreadNeedsRestore`, `self.threadList`, `_firstExceptionPort`, `_secondExceptionPort`, and `_dummyThread` (`1299-1305`), making `-dealloc`'s `[self destroyRemoteCall]` (`1311-1313`) completely idempotent after an explicit teardown.
- **Lifecycle trace across all 3 callers:**
  - `rc_tcc_session_begin` (`rc.m:208`) stores the newly allocated `RemoteCall *` into `session->remote` (refcount 1 on return).
  - Each caller immediately executes `remote = session.remote; session.remote = nil;` (outer `remote` declared before `@try` at `rc.m:435, 649, 873` retains -> refcount 2; clearing `session.remote` releases -> refcount 1, owned exclusively by outer `remote`).
  - **Normal / error / `break` / `goto cleanup` exits:**
    - `rc_tcc_read_probe` (`595-615`) and `rc_tcc_db_snapshot` (`1028-1051`) run `[remote destroyRemoteCall]; remote = nil;` (refcount 0 -> idempotent `-dealloc`) before `pthread_mutex_unlock(&g_tcc_remote_lock)`.
    - `rc_tcc_exec_sql` (`801-817`) runs `[remote destroyRemoteCall]` at `802` under `g_tcc_remote_lock`, unlocks at `815`, and returns at `817` (ARC releases `remote` -> refcount 0 -> idempotent no-op `-dealloc`).
  - **`@catch` exception exits (standard iOS ARC without `-fobjc-arc-exceptions`):**
    - Because `session.remote` is already `nil` before any throwable call, skipping `session`'s ARC destructor during `@try` unwind leaks **0** retains.
    - Outer `remote` stays in scope past `@catch`: `read_probe` and `db_snapshot` explicitly call `[remote destroyRemoteCall]; remote = nil;` before unlocking `g_tcc_remote_lock`; `rc_tcc_exec_sql` releases `remote` at function return (`817`), firing `RemoteCall -dealloc` -> `[self destroyRemoteCall]` (see **NIT-1** regarding lock ordering on that exception path).
- **Full re-check of `rc_tcc_read_probe` (`415-618`), `rc_tcc_exec_sql` (`643-818`), `rc_tcc_db_snapshot` (`858-1053`), and `ProfileEngine.swift`:** No BLOCKER, MAJOR, or MINOR defects remain.

---

## Q2. Findings

### [NIT-1] `rc_tcc_exec_sql` exception-path `-dealloc` fallback runs after `pthread_mutex_unlock(&g_tcc_remote_lock)` (`Gecko/kexploit/pe/rc.m:809-817`)

- **Code:** In `rc_tcc_exec_sql`, explicit teardown sits inside `@try` (`801-806`) and `remote` is not set to `nil` before `pthread_mutex_unlock(&g_tcc_remote_lock)` (`815`).
- **Scenario:** On normal/`goto cleanup` paths, `[remote destroyRemoteCall]` already ran at `802`, so `-dealloc` at `817` is a pure no-op. However, if an `NSException` were thrown inside `@try` before `cleanup:`, `@catch` (`809-812`) does not clear `remote`, so `g_tcc_remote_lock` is unlocked at `815` two lines before ARC releases `remote` at `817` and invokes `RemoteCall -dealloc` -> `[self destroyRemoteCall]`. A concurrent caller waiting on `g_tcc_remote_lock` could enter `rc_tcc_session_begin` while `-dealloc` is still tearing down `tccd`'s trojan thread (contrast `rc_tcc_read_probe:595-615` and `rc_tcc_db_snapshot:1028-1051`, which both tear down and `nil` `remote` before unlocking).
- **Optional 1-line fix:** Add `remote = nil;` immediately before `pthread_mutex_unlock(&g_tcc_remote_lock);` (line `815`), ensuring `-dealloc` runs while `g_tcc_remote_lock` is still held even on an exception unwind.

*(0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT.)*

---

## Q3. Verdict & Readiness

- **Verdict:** **PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT**.
- **Clear to build, commit, and device-test** (applying `NIT-1`'s 1-line `remote = nil;` before `pthread_mutex_unlock` is optional if you want lock-ordering parity with `read_probe`/`db_snapshot`).
