# TCC RemoteCall Init Failure Review (r1 — Neon)

## Verdict: FAIL — 1 BLOCKER, 2 MAJOR, 1 MINOR, 0 NIT

The `tcc_run3_scrubbed.txt` failure is a deterministic multi-fire race in `RemoteCall.m:1975-2078`, not a post-reboot `tccd` incompatibility. When two armed `tccd` threads fired concurrently, `initRemoteCallForProcess` picked the wrong parked thread as `_trojanThreadAddr`, isolated the real sender of `exc`, resumed the chosen trojan via the drain loop, and sent the `pc=0x101` park trap to the already-isolated thread.

---

## Findings

### BLOCKER-1: Multi-fire exception-to-thread misattribution corrupts isolation, drain, and park reply (`RemoteCall.m:1975-2078`)
- **Log proof (correcting notes' TRO mapping):** `tcc_run3_scrubbed.txt:L386-L403` armed three threads in `_threadList` order:
  - `T1 = 0xffffffe1c36ed780` (`tro = 0xffffffdfaa56a9a8`, `L386`)
  - `T2 = 0xffffffe1c2b4b940` (`tro = 0xffffffdfaa55ab60`, `L393`)
  - `T3 = 0xffffffe1c25f5780` (`tro = 0xffffffdfaa5cd1f0`, `L400`)
- After `First exception received after 1 ms` (`L408`), `RemoteCall.m:1975-1993` scanned `_threadList`, found `firedCount = 2` (`L411`), and picked the **first** parked thread in list order without matching it to `exc`.
- Isolation (`RemoteCall.m:2005-2019`) cleared `tro = 0xffffffdfaa56a9a8` (`T1`, `L415`) and `tro = 0xffffffdfaa5cd1f0` (`T3`, `L421` — **T3, not T2**), leaving only `T2` (`0xffffffe1c2b4b940`) armed as `_trojanThreadAddr`. Thus `T2` and `T3` both fired.
- **Causal chain (Q1 Rank 1, Q2, Q4):** Because `firstExceptionPort` is FIFO and `RemoteCall.m:1977-1985` ignores message provenance, when `T3`'s exception arrived first (`exc`) and `T2`'s arrived second (`exc2`):
  1. Isolation (`L421`) stripped `T3`'s exception port to `MACH_PORT_NULL` while keeping `T2` armed.
  2. The 1500 ms drain loop (`RemoteCall.m:2026-2030`) consumed `exc2` (**`T2`'s** parked exception) and resumed `T2` with its unchanged normal state.
  3. The park trap (`RemoteCall.m:2068-2075`) signed `pc=0x101 / lr=0x201` with `T2`'s PAC keys (`L427-L432`) and replied to `exc` (**`T3`'s** reply port). `T3` jumped to `0x101` with **no thread exception handler**, causing an unhandled `EXC_BAD_ACCESS` that crashed `tccd` (or killed `T3` while `T2` later exited its idle dispatch workqueue).
  4. `getpid` timed out after 10 s (`L435`, `RemoteCall.m:2077`) and `restoreTrojanThreadWithState` timed out after 5 s (`L436`, `RemoteCall.m:1009`) because neither thread could trap to `firstExceptionPort`.
- *(Rank 2 hypothesis: `exc` belonged to `T2` and `T2` vanished before `0x101` — disfavored because `reply_with_state` logged no error (`Exception.m:76`), a parked thread cannot exit before reply, and `L411` explicitly proves `firedCount == 2`.)*

### MAJOR-1: `clear_guard_exception` writes kernel AST/guard fields into a dead thread (`Thread.m:52-67`)
- At teardown (`L437`), `disarmArmedTargetThreads` (`RemoteCall.m:1080`) ran on `_threadList = [T2]` and hit `(th) invalid tro, still clearing to avoid crash` (`Thread.m:52-53`) because `thread_get_t_tro(T2) == 0` (`T2` had exited or `tccd` had crashed from `T3`'s unhandled fault at `0x101`).
- Despite `t_tro == 0`, `Thread.m:55-67` still writes `off_thread_ast` and `off_thread_guard_exc_info_code` into a terminating/reclaimed `thread_t` — a kernel UAF/stale-write invariant violation.

### MAJOR-2: Dead armed thread spins 10 failed TRO swaps and unnecessarily quarantines teardown (`RemoteCall.m:712-730, 1100-1113`)
- Answering Q3: isolation succeeded on `T1` and `T3` (`L415, L421`) because both were still alive in `_taskAddr` before the park reply; `T2` was untouched during isolation because it was `_trojanThreadAddr`.
- By teardown (15 s later), `T2`'s `t_tro` was `0`, so `thread_get_task(T2)` returned `0 != _taskAddr` (`utils.m:810-817`). `setExceptionPortOnThread` (`RemoteCall.m:712, 728`) skipped the TRO swap on all 10 iterations (`L438-L478`, where `kstack=0xffffffe805c33f30` / `checkVal2=0xffffffdfaa57ae00` belong to Gecko's local `dummyThread`), returned `NO`, failed to retire `T2` (`L479`), left `_taskExcGuardModified` unrestored (`L480`, repeated in `-dealloc` at `L483`), and quarantined `firstExceptionPort` (`L481`).

### MINOR-1: Broadcast arming (`armTarget=6`) + immediate XPC wake amplifies multi-fire on busy post-boot `tccd` (`RemoteCall.m:1713-1715, 1895-1906`)
- Answering Q5: `useMultiThreadWake = _targetIsLaunchd || _targetIsTCCD` (`armTarget=6`, `validLimit=24`) armed all 3 `tccd` threads, and `First exception received after 1 ms` (`L408`) arrived before `tccd XPC wake attempt 1 submitted` even logged (`L409`). Multi-thread arming is valid for idle daemons **only** with exact per-thread exception attribution; delaying the XPC wake helper by ~150-200 ms avoids waking extra workers when `tccd` is already active.

---

## Recommended Minimal Safe Fixes (Q2 & Q6)

1. **Per-thread unique `guardCode` matching (fixes BLOCKER-1, zero Mach message layout change):**
   - `ExceptionMessage` (`Exception.h:20`) already carries `exc.codeFirst`, the exact 64-bit `guardCode` injected by `inject_guard_exception`.
   - Instead of one shared `0xf503ULL` (`RemoteCall.m:1595`), encode a unique target per armed thread (`0xf5000000U | (uint32_t)slotIndex` or thread `ctid` via `off_thread_ctid`) and map `guardCode -> threadAddr`.
   - At `RemoteCall.m:1975-1993`, resolve `firedThread` directly from `exc.codeFirst`, cross-checking `thread_is_parked_in_mach_exception(firedThread)` (and optionally `upcb` saved `__sp` via `off_thread_machine_upcb`). Fail closed (reply unchanged state and disarm) if `exc.codeFirst` matches no armed thread.
   - In the drain loop (`RemoteCall.m:2026-2030`), assert `exc2.codeFirst != exc.codeFirst` before resuming. Update `thread_has_pending_guard_exception` / `repairLaunchdResidueWithGuardCode` (`RemoteCall.m:1165`) to match the type/flavor + `0xf5000000` target prefix.
2. **Dead-thread guards in teardown (fixes MAJOR-1 & MAJOR-2):**
   - In `Thread.m:52-53` (`clear_guard_exception`), return immediately when `!thread_get_t_tro(thread)` instead of writing to a dead thread.
   - In `RemoteCall.m:1100-1113` (`disarmArmedTargetThreads`), if `thread_get_task(armedThread) != _taskAddr`, treat the exited thread as already retired rather than retrying `setExceptionPortOnThread`; still skip `task_exc_guard` writeback if `procbypid(coreProcPid) != procAddr`.
3. **Instrumentation & verification:**
   - Log `exc.codeFirst`, resolved `firedThread`, drained `exc2.codeFirst`, and live `procbypid` on `getpid` timeout.
   - Verify on-device by triggering concurrent `tccd` activity (forcing `firedCount >= 2`): confirm `exc.codeFirst` picks the exact sender, `exc2` resumes only non-trojan threads, `getpid` + `rc_tcc_db_snapshot` pass, and `tccd` PID remains unchanged.
