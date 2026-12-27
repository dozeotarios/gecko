# ROW 32 Independent Review — TCC.db `stat()` / `vfs_make_accessible()` Fix (`r32.diff`)

**Verdict: FAIL — 1 BLOCKER, 1 MAJOR, 1 MINOR, 1 NIT (NOT clear to commit / ship)**

---

## Verification of Frozen Diff & Workspace State

- `git -C /root/gecko rev-parse HEAD` = `0a804d6fa072aff79f9ae7077901cd9f53e1931b`
- Only `Gecko/classes/ProfileEngine.swift` is modified; `git diff Gecko/classes/ProfileEngine.swift` matches `/tmp/sbxfix/r32.diff` byte-for-byte (`DIFF_EXACT=YES`).
  - `sha256(/tmp/sbxfix/r32.diff)` = `b0dcdd024a3d97cf9e3be1661b0114af622c83345beb681cb0f3ccbb2fdfeecc`
  - `sha256(/root/gecko/Gecko/classes/ProfileEngine.swift)` = `52b4f66a8a5df1d8d0a47896197389b45f8170f806e5686bc8c3691e900e77f2`

---

## Findings

### [BLOCKER-1] Root-cause misdiagnosis: `platform` storage-class `"TCC"` denies `stat()`, `open()`, and `sandbox_extension_issue_file()` — `r32.diff` will NOT fix `errno=1` on device

The diff's core premise — that `stat("/private/var/mobile/Library/TCC/TCC.db")` failed with `EPERM` (`errno=1`) because it ran before `vfs_make_accessible` issued `"com.apple.app-sandbox.read-write"` under `container.sb` / `baseline.sb:2366` — is refuted by both Gecko's startup order and the compiled iOS 18.1.1 `Sandbox.kext` policy:

1. **`container`/`baseline` was already satisfied before `ProfileEngine` ran.**
   - `GeckoManager.swift:1322, 1349` (and `Logger.swift:889-890`) run `sbx_escape()` before `vfs_init()` and before any profile capture.
   - With R29–R31 lane P landed (`c4424e2`, `sbx.m:738-747`), `sbx_escape()` already issued and consumed `"com.apple.app-sandbox.read-write"` on `<container>/Documents/.sbx_rw` and `rewrite_table()` (`sbx.m:324-436`) rewrote its path to `"/"` with `EXT_FLAG_EXACT` cleared.
   - Evaluating the iOS 18.1.1 kernelcache (`kernelcache.release.iphone12b.decompressed`) with `ipsw_parser` `Sandbox.check` confirms `builtin` (`container` -> `baseline.sb:2366, 2931, 4037`) **already returns `allow`** for `file-read-metadata`, `file-read-data`, and `file-write-data` on `/private/var/mobile/Library/TCC/TCC.db` once `"com.apple.app-sandbox.read-write"` is held.

2. **`platform` evaluates FIRST and denies all four operations on storage class `"TCC"`.**
   - In `Sandbox.kext`, `FUN_fffffff009fbfe04` (`sandbox_decomp.c:31640-31660`) evaluates the `platform` profile (`&DAT_fffffff007e0ea30`) **before** the process profile (`container`/`baseline` at `LAB_fffffff009fbffd4`) and immediately denies when `platform` denies (`if ((int)uVar15 == 0) goto LAB_fffffff009fbffd4`).
   - `platform`'s `storage-class-map` (op `0xbe`, evaluated in `FUN_fffffff009fc4be0` at `D:35133`; `sbdec/platform.sb:136285-136288`; compiled graph `node[26] -> ... -> node[60] (subpath "${FRONT_USER_HOME}/Library/TCC") -> node[165] (allow (with assign-storage-class "TCC"))`) assigns storage class `"TCC"` to `/private/var/mobile/Library/TCC` and every descendant, including `TCC.db`, `-wal`, and `-shm`.
   - Direct DAG walks and `ipsw_parser` `Sandbox.check` on the compiled `platform` graph confirm that a third-party app without TCC storage entitlements (`com.apple.private.security.storage.TCC`, `com.apple.rootless.storage.TCC`, `com.apple.rootless.datavault.metadata`, or ancestor `com.apple.private.security.storage-exempt.heritable`) and without a matching `"TCC"` `storage-class-extension` hits **`TERMINAL node[10122]: deny (with sip-override)`** on **all four operations**:
     - **`file-read-metadata` (`stat`/`lstat`, op `0x17`)**: `node[5002] -> node[5006] (storage-class-extension: F) -> ... -> node[5769] (storage-class "TCC": T) -> node[5770..5801] -> node[10122] deny` (holds for both `REGULAR-FILE` `TCC.db` and `DIRECTORY` `Library/TCC`).
     - **`file-read-data` (`sqlite3_open_v2(..., SQLITE_OPEN_READONLY)`, op `0x16`)**: `node[5069] -> node[5080] -> ... -> node[5233] (storage-class "TCC": T) -> node[5234..5265] -> node[10122] deny`.
     - **`file-write-data` (`sqlite3_open_v2(..., SQLITE_OPEN_READWRITE)`, op `0x20`)**: `node[2026] -> node[2027] -> ... -> node[2194] (storage-class "TCC": T) -> node[2195..2226] -> node[10122] deny`.
     - **`file-issue-extension` (`sandbox_extension_issue_file`, op `0x0e`)**: `node[7976] -> node[7980] -> ... -> node[8133] (storage-class "TCC": T) -> node[8134..8165] -> node[10122] deny`.

3. **`vfs_make_accessible(tccPath, writable)` cannot grant access to `TCC.db`.**
   - `patchone_locked` (`vfs.m:1086-1087`) calls `vfs_sandbox_grant("/private/var/mobile/Library/TCC")` and `vfs_sandbox_grant("/private/var/mobile/Library/TCC/TCC.db")`, which call `sbx_issue_token("com.apple.app-sandbox.read-write", path)` -> `sandbox_extension_issue_file` (`sbx.m:973`, kernel `case 5` `D:23285` -> `FUN_fffffff009fd04a8` `D:44405` -> `FUN_fffffff009fbfe04(..., 0xe, ...)`). `platform` denies `file-issue-extension` (`node[10122]`) with `EPERM`, so `sbx_issue_token` returns `NULL` and **no extension is issued or consumed**.
   - Lane P's already-consumed `"/"` extension cannot satisfy `(storage-class-extension)` either: `case 0x3b` (`D:32806-32825`) calls `FUN_fffffff009fcfcd0` (`D:43873-43905`), which looks up `ctx+0x1a7` (`"TCC"`) in the **storage-class buckets** (`ext_set + 0x48`, buckets 9..17) and compares `*(byte *)(node + 0x10) == sc_id` (`D:43887`). Lane P's extension was issued on `<container>/Documents/.sbx_rw` (`AppDataContainers`), and `rewrite_file_ext` (`sbx.m:324-360`) preserves `+0x50..+0x57` intact, so no entry exists in the `"TCC"` storage-class bucket.
   - Therefore, the re-`stat(tccPath, &st)` at `ProfileEngine.swift:4383` will **still return `-1` with `errno = EPERM (1)`** on device, reproducing the exact capture abort (`tcc: TCC.db lookup failed errno=1; not treated as absence` -> `TCC capture failed` -> `profile tcc.json is missing or corrupt`). Even if `stat()` somehow passed, every downstream direct `sqlite3_open_v2(tccPath, ...)` (`ProfileEngine.swift:4402, 4532, 4629` and `ProfileArchiveManifest.swift:1192`) is likewise denied by `platform` (`node[10122]`).

4. **Gecko's own codebase already documents this and already has the `tccd` RemoteCall read primitive.**
   - `ContentView.swift:5264-5266`: `// Legacy fallback: direct database access through vfs_make_accessible (works when the sandbox allows it, which it currently does not — this path is kept for the day the sandbox escape covers TCC paths)`.
   - `ProfileEngine.swift:255-259`, `rc.h:61-89`, and `TCCDumpStore.swift:44-150`: Gecko already implements `rc_tcc_db_snapshot()` (reading `TCC.db` + `-wal` + `-shm` from `tccd`'s own process context, which holds `com.apple.private.security.storage.TCC`) and `rc_tcc_exec_sql()`.
   - Profile Save (`ProfileEngine.swift:6546`) calls `captureAndResetTCC(target.keywords, archive: dir, resetAfterCapture: false)`, which skips `if resetAfterCapture && !keywords.isEmpty` (`4474`) and falls straight into the legacy direct-access path (`4497` -> `tccCaptureRows`), while `tccCaptureRows`, `restoreTCC`, and `archiveDatabaseInputs` have no `rc_tcc_*` path at all. Fixing TCC capture requires either routing TCC read/manifest/restore through `tccd` RemoteCall (`rc_tcc_db_snapshot()` / `rc_tcc_exec_sql()`) or extending the sandbox escape to cover the `"TCC"` storage-class check.

---

### [MAJOR-1] New regression / teardown hazard: `statTCCDatabase` mutates `TCC.db`'s APFS inode on every failed `EPERM` lookup and can block `vfs_deinit()`

- Before `r32.diff`, the initial `stat(tccPath, &st)` returned `EPERM` before `vfs_make_accessible(tccPath, ...)` was called, leaving `TCC.db`'s APFS inode untouched.
- With `r32.diff`, `statTCCDatabase` (`ProfileEngine.swift:4382`) unconditionally calls `_ = vfs_make_accessible(tccPath, writable)` on `EPERM` (ignoring its return code).
- Inside `patchone_locked` (`vfs.m:1086-1146`):
  - Both `vfs_sandbox_grant` calls fail `EPERM` and their return values are ignored (`vfs.m:1086-1087`).
  - `findvnode_retry(tccPath)` -> `resolvepath` (`vfs.m:375-417`) walks `g_rootvnode` via **pure KRW** (`nclookupchild`), which succeeds whenever `TCC.db` is warm in the kernel namecache (e.g., held active by `tccd`).
  - `patchone_locked` (`vfs.m:1132-1143`) then captures a restoration record in `g_perm_ctx` and **mutates `TCC.db`'s APFS `uid`/`mode` (`0644`/`0666`)**, even though `stat(tccPath, &st)` immediately fails with `EPERM` again on line `4383` (and `-wal`/`-shm` sidecars are skipped because `stat(extra, &st)` at `vfs.m:1166, 1170` also returns `EPERM`).
- If `TCC.db` is later evicted from the kernel namecache before teardown (for instance after `tccd` restarts), `vfs_restore_permissions_checked()` (`vfs.m:1363-1406`) falls back to `lstat(g_perm_ctx[i].path)` for `st_ino` verification, which **also fails with `EPERM` under `platform`**, incrementing `failed++` and causing **`vfs_deinit()` to refuse teardown** (`vfs.m:1471-1474`), leaving KRW armed and `TCC.db`'s inode widened.

---

### [MINOR-1] Helper comment (`ProfileEngine.swift:4373-4375`) misstates the mechanism

- `ProfileEngine.swift:4373-4375` claims VFS `"issues and consumes a read extension for the path"` to lift the `EPERM` on `TCC.db`.
- In reality: (a) `vfs_sandbox_grant` (`vfs.m:891`) attempts to issue `"com.apple.app-sandbox.read-write"` (not read-only), (b) `platform` denies `file-issue-extension` on storage class `"TCC"`, and (c) `vfs_make_accessible` also performs APFS inode `uid`/`mode` widening (`vfs.m:1140-1141`), not just sandbox extension consumption.

---

### [NIT-1] `inout stat` parameter is dead at all 4 call sites (and brief misnames `restoreTCC`)

- All four callers (`tccCaptureRows:4389`, `captureAndResetTCC:4498`, `restoreTCC:4620`, `archiveDatabaseInputs:5793`) allocate `var st = stat()` / `var tccStatus = stat()`, pass it to `statTCCDatabase`, and never read any field of it. If a helper like this is ever kept after a real TCC sandbox/RemoteCall fix, a local `var st = stat()` inside the helper removes 4 dead variables.
- Minor note on `r32_notes_neon.txt`: the method at `ProfileEngine.swift:4602` is `restoreTCC(archive:keywords:)`, not `tccRestoreRows`.

---

## Direct Answers to Questions

### Q1. Does the helper + 4 sites fix the EPERM ordering safely?
- **No — not on device (BLOCKER-1, MAJOR-1).** It does not resolve `EPERM` because `platform`'s `"TCC"` storage-class policy denies `stat()`, `open()`, and `file-issue-extension` regardless of call ordering, and it introduces an unguarded APFS inode mutation / `vfs_deinit()` teardown risk on `TCC.db`.
- **Mechanically (evaluating the Swift control flow on its own terms, independent of BLOCKER-1 / MAJOR-1):**
  - **`errno` discipline:** Sound. `let firstCode = errno` is captured immediately after the first failed `stat()`. On the retry path, `return errno` runs only when the second `stat()` returns non-zero (`-1`), so `errno` is freshly populated by that second `stat()` rather than clobbered by `vfs_make_accessible`.
  - **Genuine absence:** Preserved. First-call `ENOENT`/`ENOTDIR` returns untouched without calling `vfs_make_accessible`; a post-grant `ENOENT`/`ENOTDIR` would still be classified as absence by `tccCaptureRows:4392` and `captureAndResetTCC:4501`.
  - **Access-mode semantics & double-call behavior:** Keeping `vfs_make_accessible(tccPath, false/true) == 0` after `statTCCDatabase` preserves existing `writable` polarity (`false` on read/manifest paths, `true` on `restoreTCC` and `captureAndResetTCC:4525`) and ensures a read->write upgrade still happens when the first `stat()` succeeds. When `statTCCDatabase` *does* call `vfs_make_accessible`, the trailing `guard vfs_make_accessible(...) == 0` runs a redundant second `vfs_make_accessible` call (which dedupes succeeded grants via `vfs_has_sandbox_grant` at `vfs.m:887` and short-circuits unchanged inode metadata at `vfs.m:1124`, preserving originals in `capture_perm_ctx_locked` at `vfs.m:1010-1017`, at the cost of an extra `findvnode_retry` + lock cycle).

### Q2. Remaining findings, unpatched TCC.db `stat` sites, and Swift correctness risk?
- **Findings:** 1 BLOCKER (`BLOCKER-1`), 1 MAJOR (`MAJOR-1`), 1 MINOR (`MINOR-1`), 1 NIT (`NIT-1`) — detailed above.
- **Unpatched `TCC.db` `stat()` sites:** None in `ProfileEngine.swift` (all 4 `tccPath` `stat` sites are covered). `ContentView.swift:5268-5291` already has the inline `stat` -> grant -> re-`stat` loop (with comment `5264-5266` noting it does not work until the sandbox escape covers TCC paths). `rc.m:463, 659, 853, 890, 904` execute inside `tccd` via RemoteCall; `TCCDumpStore.swift` operates only on local container copies from `rc_tcc_db_snapshot()`.
- **Swift compilation / type risk:** None. `ProfileEngine.swift` imports `Foundation` (re-exporting `Darwin`). `errno`, `ENOENT`, `ENOTDIR`, and `stat(_:_:)` return type are all `Int32`; `vfs_make_accessible` (`vfs.h:42` via `Gecko-Bridging-Header.h:17`) takes `(UnsafePointer<CChar>!, Bool) -> Int32`. `stat` in `_ st: inout stat` resolves unambiguously to `Darwin.stat` (already used as a type at `ProfileEngine.swift:1270, 4168, 4182, 4309`), `stat(tccPath, &st)` resolves to `Darwin.stat(_:_:)` (already used at `1589, 1609, 3558, 4212`), and no `stat`/`errno` symbols shadow them in `ProfileEngine`.

### Q3. Clear to commit -> CI IPA -> device test?
- **NO.** Do not commit or ship `r32.diff`. On device it will still fail with `tcc: TCC.db lookup failed errno=1` (`BLOCKER-1`) while adding an APFS inode mutation / `vfs_deinit()` failure mode on `TCC.db` (`MAJOR-1`). Route TCC capture/manifest/restore through `tccd` RemoteCall (`rc_tcc_db_snapshot()` / `rc_tcc_exec_sql()`) or address `platform`'s `"TCC"` storage-class restriction first.
