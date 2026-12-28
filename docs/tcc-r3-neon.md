# TCCD Multi-Fire Attribution Fix Re-Review (r3 — Neon)

## Verdict: PASS — no findings

**HEAD:** `18aa668bc9cfd8a17acb2eb34faf6a428c6c8709`. Diff between r2 and r3 touches only `RemoteCall.m` (`RemoteCall.h`, `Thread.h`, `Thread.m` unchanged). All five r2 findings are cleanly resolved with no regressions; clear for device testing.

---

## Verification Summary

1. **All r2 findings verified fixed (`RemoteCall.m`):**
   - **MAJOR-1 (`RemoteCall.m:543-554, 1315-1320`):** `targetProcessStillAlive` wraps `procbypid((pid_t)_targetCorePid)` in `@try/@catch`, safely handling `nil` `exception.reason` and returning `YES` conservatively on kernel read failure so a transient proc-list walk error never drops live armed-thread tracking or skips `task_exc_guard` restore.
   - **MAJOR-2 (`RemoteCall.m:2144-2150`):** `if (!isolationOK)` now invokes `reply_with_state(&exc, &exc.threadState)` before `[self destroyRemoteCall]`, preventing `firedThread` from remaining permanently parked in `TH_IN_MACH_EXCEPTION`.
   - **MAJOR-3 (`RemoteCall.m:1193-1201`):** `disarmArmedTargetThreads` sets `_firstExceptionPortSafeToDestroy = !_firstExceptionHandlerStateUnknown;` and returns `NO` when unknown, preserving port quarantine whenever an earlier arming (`1847`) or isolation (`2145`) failure left handler state unproven.
   - **MINOR-1 (`RemoteCall.m:1315-1320`):** The exited-target shortcut now requires `_procAddr != 0 && _targetCorePid != 0`, so `-dealloc` re-entry (`1384`) after `_procAddr`/`_targetCorePid` are zeroed (`1372-1373`) no longer falsely logs target exit or clears `_taskExcGuardModified`.
   - **NIT-1 (`RemoteCall.m:1886, 2058-2065`):** `_armedThreadsByGuardCode` now boxes `@((uint64_t)threadGuardCode)` matching `@(firstExceptionCode)` (`2072`), and non-`EXC_GUARD` / zero-code messages are rejected before lookup.

2. **Reply ownership & leak check (`RemoteCall.m:2058-2065, 2144-2150`):**
   - On both the new `exc.exception != EXC_GUARD || exc.codeCnt < 1` exit (`2058-2065`) and `!isolationOK` (`2144-2150`), `exc` was received once (`2040`), `_originalThreadNeedsRestore` is still `false` (`2184`), `reply_with_state(&exc, &exc.threadState)` consumes `exc`'s send-once reply right exactly once with its own unchanged state, `[self destroyRemoteCall]` runs `disarmArmedTargetThreads` cleanly, and `initRemoteCallForProcess` returns `-1` immediately. No double-reply or port/thread leak is possible.

3. **ARC & `-dealloc` exception safety (`RemoteCall.m:543-554, 1315-1384`):**
   - `targetProcessStillAlive` declares no strong locals inside `@try`, catches `NSException` internally, and returns `BOOL`, preserving `destroyRemoteCall`/`-dealloc`'s non-throwing contract (required by `rc.m:820-822` while `g_tcc_remote_lock` is held).

4. **Remaining issues:** None (**0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT**). Clear to build and device-test.
