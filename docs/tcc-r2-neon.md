# TCCD Multi-Fire Attribution Fix Review (r2 — Neon)

## Verdict: FAIL — 0 BLOCKER, 3 MAJOR, 1 MINOR, 1 NIT

**HEAD:** `18aa668bc9cfd8a17acb2eb34faf6a428c6c8709`. Core per-thread `guardCode` attribution resolves the r1 BLOCKER cleanly, but teardown and fail-closed isolation paths have three MAJOR invariant defects and one MINOR re-entry bug.

---

## Verification of Questions 1–4

1. **Q1 (`exc.codeFirst` / iOS 18.1.1 <18.4):** Sound. `inject_guard_exception` (`Thread.m:41`) writes `threadGuardCode` to `off_thread_guard_exc_info_code`; XNU `guard_ast` -> `mach_port_guard_ast` -> `task_exception_notify(EXC_GUARD, code, subcode)` -> `mach_exception_raise_state` (`EXCEPTION_STATE | MACH_EXCEPTION_CODES`, `RemoteCall.m:629`) delivers that exact 64-bit `code` in `exc.codeFirst` (`Exception.h:20`). Map lookup resolves the exact firing thread on iOS 18.1.1.
2. **Q2 (Teardown & invariants):** `thread_get_task` (`utils.m:810-817`) already checks `!thread_get_t_tro` before dereferencing `tro`, so `thread_get_task(...) != _taskAddr || !thread_get_t_tro(...)` ordering is safe. `_threadList` and `_armedThreadsByGuardCode` are cleared without leaks. However, see **MAJOR-1**, **MAJOR-3**, and **MINOR-1** below.
3. **Q3 (`forgetArmedThread`, renames, callers, regressions):** `forgetArmedThread:` (`RemoteCall.m:549-560`) collects keys before `removeObjectsForKeys:` and the isolation loop iterates `[_threadList copy]` (`2103`) — safe. All callers of `repairLaunchdResidue` (`1722`), `thread_has_pending_remote_guard_exception` (`1218, 1250`), and `setExceptionPortOnThread:` (10 sites, all targeting `_taskAddr`) are consistent. `Thread.m:106-135` matches both `0xf503` and `0xf500xxxx` with exact 32-bit type/flavor prefix; no regression to launchd repair or single-fire init.
4. **Q4 (Drain & fail-closed branches):** Duplicate-code drain rejection (`RemoteCall.m:2139-2147`) and `!firedThread` / `!parked` (`2063-2077`) correctly reply each message (`exc2` with `exc2.threadState`, `exc` with `exc.threadState`) once on its own send-once port before `destroyRemoteCall`. However, `!isolationOK` omits the `exc` reply (**MAJOR-2**).

---

## Findings

### MAJOR-1: `destroyRemoteCall` calls `targetProcessStillAlive` outside `@try/@catch`, breaking non-throwing `-dealloc` (`RemoteCall.m:1303-1307, 543-547`)
- `targetProcessStillAlive` calls `procbypid((pid_t)_targetCorePid)` (`546`), which walks the live proc list via `ds_kread32`/`ds_kread64` (`utils.m:345-359`) and can throw `NSException` (`dsexception`).
- Line `1303` calls it **outside** `@try/@catch`, violating `destroyRemoteCall`/`-dealloc`'s non-throwing contract (relied on by `rc.m:820-822`, where `remote = nil` runs outside `@try` while holding `g_tcc_remote_lock`).
- **Fix:** Move the `targetProcessStillAlive` check inside the `@try` at `1310`, and wrap `procbypid` in `@try/@catch` inside `targetProcessStillAlive` (returning `YES` conservatively on read exception so a transient walk error cannot falsely treat a live target as exited).

### MAJOR-2: `!isolationOK` aborts without replying to `exc`, permanently parking `firedThread` (`RemoteCall.m:2123-2128`)
- When `!isolationOK`, `exc` was already dequeued (`2040`) and `_originalThreadNeedsRestore` is still `false` (`2162`). Calling `[self destroyRemoteCall]` without `reply_with_state(&exc, &exc.threadState)` leaves `firedThread` permanently parked in `TH_IN_MACH_EXCEPTION` (leaking its reply send-once right, failing `targetThreadParkedInMachException` at `1179`, and permanently quarantining `launchd` until reboot).
- **Fix:** Add `reply_with_state(&exc, &exc.threadState);` before `[self destroyRemoteCall];` at `2124`.

### MAJOR-3: `disarmArmedTargetThreads` clobbers `_firstExceptionHandlerStateUnknown` (`RemoteCall.m:1188`)
- Unlike `1055` and `1858` (`_threadList.count == 0 && !_firstExceptionHandlerStateUnknown`), line `1188` unconditionally sets `_firstExceptionPortSafeToDestroy = YES`.
- If an earlier `setExceptionPortOnThread` failed during arming (`1835`, thread not added to `_threadList`) and the remaining tracked threads disarm or exit (`1148-1152`), `destroyRemoteCall` (`1330`) destroys `_firstExceptionPort` while an untracked live thread may still point at it.
- **Fix:** Set `_firstExceptionPortSafeToDestroy = !_firstExceptionHandlerStateUnknown;` and return `!_firstExceptionHandlerStateUnknown` at `1188-1190`.

### MINOR-1: Re-entering `destroyRemoteCall` via `-dealloc` falsely logs target exit (`RemoteCall.m:1303-1307, 1360-1361`)
- When the first `destroyRemoteCall` cannot restore `_taskExcGuardModified` on a live process, `1360-1361` zeroes `_procAddr`/`_targetCorePid`. On `-dealloc` (`1372`), `targetProcessStillAlive` returns `NO` (`544`), falsely logging `Target process exited; skipping...` and clearing `_taskExcGuardModified`.
- **Fix:** Guard `1303` with `_procAddr != 0 && _targetCorePid != 0 && ![self targetProcessStillAlive]`, or only clear `_procAddr`/`_targetCorePid` once `_taskExcGuardModified` is false.

### NIT-1: `NSNumber` key signedness and `EXC_GUARD` check (`RemoteCall.m:1874, 2051-2052`)
- `1874` boxes signed `mach_exception_code_t` (`int64_t`) while `2052` looks up `uint64_t`. Safe for `GUARD_TYPE_MACH_PORT = 1` (bit 63 = 0), but boxing `@((uint64_t)threadGuardCode)` at `1874` and checking `exc.exception == EXC_GUARD && exc.codeCnt >= 1` at `2051` removes latent edge cases.
