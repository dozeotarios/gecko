# Keychain Capture Zero-Row Investigation — Neon (Review 1)

HEAD verified: `e10194d7f30a7b25fd71e7c0853bf3d07f150a97`. Strictly read-only analysis.

---

## 1. Classification & Most Likely Cause

**Classification: (a) Expected consequence of Run 1 executing the destructive reset half of `saveProfile` (`ProfileEngine.swift:6795-6830`) — NOT a defect in `prepareKeychainAccess` or `captureKeychainSnapshot`.**

The logs prove that Run 1 wiped the live device state (keychain, APN tokens, and system directories) and Instagram was not logged back in before Run 2, **with an important secondary finding**: Run 1 terminated before its final protected-daemon reload and `vfs_restore_permissions()` teardown ran.

### Log & Code Evidence

1. **Keychain access and query code succeeded cleanly in Run 2:**
   - `prepareKeychainAccess(writable: true)` (`ProfileEngine.swift:1607-1646`, called from `captureState` at `6421`) consumed sandbox tokens for `/private/var/Keychains`, `keychain-2.db`, `-wal`, and `-shm` (`kc_run2_scrubbed.txt:L132-L158`), logged `kc: reserved read/write database/WAL access` (`L140`), and resolved the exact same scope (`bundles=9 keychain-groups=15`, identical 15 access groups: `runlog_scrubbed.txt:L144-L164` vs `kc_run2_scrubbed.txt:L142-L157`).
   - `captureKeychainSnapshot` (`ProfileEngine.swift:2081-2320`) opened `keychain-2.db` read-only, passed `sqliteQuickCheck` and `BEGIN DEFERRED`, executed every `keychainTables` × (`keywords` + `groups`) query, and committed with `verified=true`, returning `main=0 [genp=0 inet=0 cert=0 keys=0] auxiliary=0` (`kc_run2_scrubbed.txt:L211`).
   - The zero-row guard at `ProfileEngine.swift:6559-6562` then correctly rejected the capture (`kc_run2_scrubbed.txt:L212`) so live state would not be reset or replaced with an unauthenticated archive.

2. **Cross-surface proof that Run 1's destructive reset ran (`ProfileEngine.swift:6795-6826`):**
   - **Instagram keychain rows (`sweepKeychain`, `ProfileEngine.swift:6795`):** `6 -> 0` (`runlog_scrubbed.txt:L223` vs `kc_run2_scrubbed.txt:L211`).
   - **APN token rows (`sweepAPNRows`, `ProfileEngine.swift:6806`):** `17 -> 0` (`runlog_scrubbed.txt:L226` vs `kc_run2_scrubbed.txt:L215`). `captureAPNRows()` (`ProfileEngine.swift:3270-3325`) queries the same `keychain-2.db` for `agrp = 'com.apple.apsd'` — completely independent of Instagram keywords/groups — ruling out a scope or query-matching defect in `captureKeychainSnapshot`.
   - **Wiped system directories (`captureAndWipeSystemDirs`, `ProfileEngine.swift:6822`):** every shared root dropped cleanly between Run 1 and Run 2:
     - `splashboard`: `7 -> 2` (`runlog_scrubbed.txt:L232-L238` vs `kc_run2_scrubbed.txt:L221-L222`)
     - `usernotifications`: `90 -> 4` (`runlog_scrubbed.txt:L240-L329` vs `kc_run2_scrubbed.txt:L224-L227`)
     - `safari-cookies`: `4 -> 0` (`runlog_scrubbed.txt:L332-L335` vs none)
     - `safari-webkit`: `4 -> 0` (`runlog_scrubbed.txt:L337-L340` vs none)
     - `safari-http-storages`: `51 -> 0` (`runlog_scrubbed.txt:L355-L407` vs none)
     - `safari-safe-browsing`: `1 -> 0` (`runlog_scrubbed.txt:L409` vs none)

3. **Secondary finding — Run 1 did not finish teardown cleanly:**
   - All six VFS-mutated files/directories from Run 1 (`keychain-2.db`, `-wal`, `-shm`, `Shared/SystemGroup`, `mobilegestaltcache/Library/Caches`, `71E06810-.../Library/Caches`) are **still** `uid=501` / `mode=0100666` (`040755`) in Run 2 (`kc_run2_scrubbed.txt:L135, L138, L158, L172, L176, L194`), meaning `saveProfile`'s `defer { vfs_restore_permissions() }` (`ProfileEngine.swift:6708-6711`) did not restore them.
   - Every protected daemon still has the **exact same PID** 74 minutes later (`securityd(131)`, `apsd(145)`, `splashboardd(1613)`, `cfprefsd(106)`, `tccd(45)` — `runlog_scrubbed.txt:L170, L222, L224, L229, L426` vs `kc_run2_scrubbed.txt:L164, L210, L213, L216, L264`), proving `applyIdentifiers(..., additionalDaemons: protectedCacheDaemons)` (`ProfileEngine.swift:6863`, `5193`) did not bounce them. Meanwhile `com.apple.lsdidentifiers.plist` has a new inode (`fsnode=0xffffffdf097c14f0 -> 0xffffffdf08ce1840`, `mode=0100644`, `runlog_scrubbed.txt:L210` vs `kc_run2_scrubbed.txt:L198`), consistent with Run 1 dying/aborting around or after `captureAndWipeSystemDirs` / `applyIdentifiers` plist write before the `launchd` daemon bounce and `vfs_restore_permissions()`.
   - Because Run 2 saw `already accessible; metadata unchanged`, those original `uid=64 mode=0100600` records are no longer in `g_perm_ctx` (`vfs.m:1353-1453`); a reboot (or manual restore) is needed to restore original APFS ownership on `keychain-2.db*` and the SystemGroup cache dirs.

---

## 2. UI/Log Behavior & Warranted Changes

- **No fix is needed in `prepareKeychainAccess` (`ProfileEngine.swift:1607`) or `captureKeychainSnapshot` (`ProfileEngine.swift:2081`).** Their read, WAL/SHM reservation, SQL queries, and zero-row guard functioned as designed.
- **Two narrow UX/efficiency improvements are warranted:**
  1. **Surface the actionable rejection reason in `ProfilesView` (`Gecko/views/ProfilesView.swift:201, 639`):** `captureState` already records `"no keychain credentials were captured; open the app online and confirm the account is logged in before saving"` (`ProfileEngine.swift:6560`), but `ProfilesView.swift:639` discards `outcome.errors` and displays only `"FAILED - ERRORS IN LOG"` (`201`). Showing `outcome.errors.first` (matching `GeckoContainersView.swift:743-744`) — or explicitly noting that the device may already be in a post-save reset state — tells the operator immediately to sign in before saving again.
  2. **Fail fast in `captureState` after zero-row rejection (`ProfileEngine.swift:6559-6562`):** Once `requireAuthenticatedSession && rows.isEmpty` fires at `kc_run2_scrubbed.txt:L212`, `out.archiveVerified` is guaranteed `false` (`6680`), yet `captureState` still executes APN/system/cookie capture, a full `tccd` RemoteCall `rc_tcc_db_snapshot()` (`kc_run2_scrubbed.txt:L264-L858`), install-fingerprint capture, and manifest hashing before `ProfilesView.swift:617` deletes `dir`. Returning early (after stopping the capture sentinels) avoids unnecessary `tccd` RemoteCall injection and wasted I/O on a logged-out/reset target.

---

## 3. Distinguishing Device Checks

1. **Inspect Run 1's archive directory (`Documents/gecko_profiles/B5093736-020C-4A97-9DCC-274202EAAA98`) and full Run 1 tail / crash logs:**
   - Confirm `keychain.json` (6 rows), `apn.json` (17 rows), and `manifest.json` exist in `B5093736-...` and check where Run 1 stopped after `L737` (whether it crashed/hung before `applyIdentifiers` daemon bounce and `vfs_restore_permissions()`, or failed in `launchd` reload).
2. **Open Instagram (or query `keychain-2.db` directly):**
   - If Instagram opens to a logged-out sign-in screen (and `SELECT COUNT(*) FROM genp WHERE agrp LIKE '%burbn%' OR agrp LIKE '%KAT88A5TCF%' OR agrp = 'com.apple.apsd'` returns `0`), hypothesis (a) is confirmed 100%; signing back into Instagram and re-running save should immediately capture `main > 0` again.
