# Keychain Zero-Row Patch Review — Neon (Review 2)

## Identity & Verification Summary
- **HEAD:** `e10194d7f30a7b25fd71e7c0853bf3d07f150a97`
- **Live diff vs frozen diff:** `diff -q <(git -C /root/gecko diff) /tmp/sbxfix/kc_fix.diff` -> `DIFF_EXACT=YES`
- **Tracked modified files (`git status --short`):** only `Gecko/classes/ProfileEngine.swift` and `Gecko/views/ProfilesView.swift`
- **SHA-256:**
  - `/tmp/sbxfix/kc_fix.diff`: `64030c66011c86507d716f829e1e0cf517633317e194d81eef02daa6ba653938`
  - `Gecko/classes/ProfileEngine.swift`: `e78c80e9eccd4df7d4ba9b202301e9c5c793e40e5d547fc177bc3980a9a66f7e`
  - `Gecko/views/ProfilesView.swift`: `0c1d341f9eff9853b8f25533d91a45fa0328479343eda027d53bb8d3e5f3663c`

## Review Checks

1. **Early return in `captureState` (`Gecko/classes/ProfileEngine.swift:6559-6563`) — safe across all `defer`s and callers:**
   - **Deferred cleanup inside `captureState` (LIFO):**
     - `stopCaptureChurnSentinel()` (`6463-6465`) runs (`captureChurnSentinelStopped == false`).
     - `stopCaptureTargetSentinel()` (`6454-6456`) runs (`captureTargetSentinelStopped == false`).
     - `RLIMIT_NOFILE` is restored to `prevNofile` (`6414-6417`).
     - Error + timing `defer` (`6394-6400`) logs `capture error: ...` and `timing: capture ...s`.
     - Matches the existing early returns in `captureState` at `6449` (`quiesceTarget`) and `6502` (`earlyIdentityErrors`).
   - **Outcome & caller cleanup:** `ProfileSaveOutcome` defaults `archiveVerified = false`, `verified = false`, `liveStateModified = false` (`147-153`).
     - `saveProfile` (`6730-6743`) hits `guard out.archiveVerified else`, logs `=== save aborted: archive did not verify; live state left intact ===`, runs its `defer`s (stops outer sentinels at `6726-6729`, calls `clearPreparedKeychainAccess()` + `vfs_restore_permissions()` at `6708-6711`, calls `mgr.endIDFVTransaction()` at `6707`), and all three callers remove `dir` (`ProfilesView.swift:622`, `GeckoContainersView.swift:738`, `GeckoLocalServer.swift:911`).
     - `checkpointProfile` (`7082-7088`) hits `guard out.archiveVerified else`, removes `stagedDir`, leaves the existing profile `dir` untouched, and runs its `defer`s (`clearPreparedKeychainAccess()`, `vfs_restore_permissions()`, `endIDFVTransaction()` at `7071-7075`).
   - **Error-order check:** If `captureKeychainSnapshot` itself failed (`!lastKeychainCaptureSucceeded`, `6552-6554`), `"keychain capture failed"` is appended first and remains `errors.first`; if the query succeeded cleanly with 0 rows, `"no keychain credentials were captured; ..."` is `errors.first`.

2. **No unintended impact on checkpoint or recovery capture:**
   - `checkpointProfile` (`7082`) defaults `requireAuthenticatedSession = true` and already rejected zero-row captures before this patch; it now skips only the wasted post-rejection APN/system/TCC/manifest work while still deleting `stagedDir` and preserving the prior snapshot.
   - `switchToProfile` recovery capture (`7871-7876`) explicitly passes `requireAuthenticatedSession: false`, so `if requireAuthenticatedSession && rows.isEmpty` (`6559`) is `false` and logged-out/post-reset recovery capture runs unchanged.

3. **`failureStatus(errors:)` in `Gecko/views/ProfilesView.swift:203-206, 644, 716, 810, 851`:**
   - Valid Swift (`struct` method called inside `DispatchQueue.main.async` with `[String]` -> `String`, matching `outcome.errors` on `ProfileSaveOutcome`/`ProfileSwitchOutcome` and `[error.localizedDescription]`, assigned to `statusMsg: String?` rendered in `.alert("Status", ...)` at `407-421`).
   - Preserves exact fallback (`failedStatusMessage = "FAILED - ERRORS IN LOG"`, `201`) whenever `errors` is empty or its first element is empty (`204`).
   - `logFailure` and all `[profile]` log lines remain unchanged.

## Findings
**0 findings** (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT).

## Verdict
**PASS — 0 findings.** Clear to commit.
