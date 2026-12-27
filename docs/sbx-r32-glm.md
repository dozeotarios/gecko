# sbx R32 — independent review of the TCC.db capture fix (GLM)

Scope: `/tmp/sbxfix/r32_notes_glm.txt` (ROW 32). Read-only; nothing modified but this file.
Files read: the ones the notes list, plus (read-only, to check the premise) `Gecko/kexploit/pe/sbx.m`,
`Gecko/kexploit/pe/rc.m`, `Gecko/classes/GeckoManager.swift`, `Gecko/classes/Logger.swift`,
`Config/Gecko.entitlements`, and the compiled profile inside
`/tmp/sbxfix/kexts2/com.apple.security.sandbox` (walker `/tmp/sbxr32glm/walk32.py`).

## Verdict

**FINDINGS (2): 1 MAJOR, 1 MINOR, 2 NIT.** The reordering is correct in isolation (Q1: yes), but the
grant it relies on is denied by the same sandbox profile that denies the stat (MAJOR-1), so the diff
cannot change the logged failure. Not clear to commit as the fix (Q3).

## 1. Diff identity

- `/tmp/sbxfix/r32.diff` == `git diff -- Gecko/classes/ProfileEngine.swift`; the only modified tracked
  file (md5 `65a16089…`, HEAD `0a804d6`). Unchanged: `sbx.m` `9bff65b9…` (R29 state), `vfs.m`
  `c1888b4e…`, `ContentView.swift` `105d86b3…`.
- Helper `statTCCDatabase(_ st: inout stat, writable: Bool) -> Int32` at
  `Gecko/classes/ProfileEngine.swift:4378-4385`; call sites `:4390` (tccCaptureRows), `:4499`
  (captureAndResetTCC legacy fallback), `:4621` (tccRestoreRows), `:5794` (archiveDatabaseInputs).
  All other `tccPath` uses (`:4400, 4402, 4525, 4532, 4622, 4629, 5795, 5798`) are unchanged
  grant-then-open pairs.

## 2. MAJOR-1 — the extension issue the fix depends on is denied in exactly the failing state

Chain: helper → `vfs_make_accessible` (`Gecko/kexploit/pe/vfs.m:1157-1175`) → `patchone_locked`
(`vfs.m:1073-1150`) → `vfs_sandbox_grant(parent)` + `vfs_sandbox_grant(path)` (`vfs.m:1086-1087`)
→ `sbx_issue_token` (`Gecko/kexploit/pe/sbx.m:961-980`) → `sandbox_extension_issue_file(class,
path, 0)` → `__mac_syscall` case 5. The kernel evaluates **file-issue-extension (op 0x0e)** against
the process's profile chain before it hands out a token.

Compiled-profile walk (container record → baseline), P = `/private/var/mobile/Library/TCC/TCC.db`:

| process extension set | stat(P) (file-read-metadata) | issue read-write for `/private/var/mobile/Library/TCC` |
|---|---|---|
| own `container` + `executable` extensions only (no escape) | DENY | DENY |
| + read-write for P | allow | DENY |
| + read-write `/` (lane P + `rewrite_table`, i.e. `sbx_escape` applied) | allow | allow |

Why the issue is denied without an escape (trail nodes):
- Container record: `class read-write` True (23956, 24074, 24111, 24135, 24156, 24186, 24287); every
  allow arm then needs an **already-held** extension covering the path — `ext com.apple.app-sandbox.read-write`
  False (23963, 24315), `ext com.apple.sandbox.container` False (23971), `is-apple-signed-executable`
  False (24038), application-group False (24224). Text form: `container.sb:602-614`
  (`(allow file-issue-extension (require-any (require-all (extension "com.apple.app-sandbox.read-write") (require-any (extension-class …read) (extension-class …read-write) …)) …)`).
  TCC paths are outside the container → delegate (0x400).
- Baseline: `profile-flag generic-sandbox-extension-support` True (30113) but `ext read-write`,
  `ext absolute-path.read-write`, `ext home-relative-path.read-write` all False (30114-30116);
  exception-entitlement arm False (30135-30138); `disable-enforcement` False (30154) → deny 0x5.
  Same rule shape that produced the device-confirmed EPERM of R19/R20 for `<container>/Documents`.

Consequences:
1. In the state that logs `stat → errno 1` (no read-write extension covering TCC.db),
   `vfs_sandbox_grant` logs `vfs_sandbox_grant: token issue failed for /private/var/mobile/Library/TCC`
   and `…/TCC/TCC.db` (`vfs.m:891-895`) and returns -1; the retry stat is EPERM again; the helper
   returns 1; the sites take the same branches as before (`lookup failed … not treated as absence`,
   `destructive reset refused`, empty rows).
2. In the state where the issue succeeds (read-write `/` present), the **first** stat already succeeds
   and the helper returns 0 without granting anything.

So the diff is a no-op for both states. The premise in the notes and the new comment at
`ProfileEngine.swift:4373-4375` ("denies a raw stat … until VFS issues and consumes an extension for
the path") does not hold for system paths: the profile only lets a process *re-issue* what it already
holds (or issue for paths inside its own container). `ContentView.swift:5263-5265` already says the
direct path "currently does not" work.

What this means for the device log: "engine reports ready and the VFS works" (`isready` = `dsready &&
sbxready && vfsready`, `GeckoManager.swift:188`) and `stat(P) → EPERM` cannot both hold for the
credential that ran the capture — under `sbx_escape` (probe `file-write-create` is allowed only with
read-write `/`) stat(P) is allowed. At capture time the active sandbox had no read-write `/`
extension: escape not applied, or a different slot/profile (token switch). Lines to look for in that
log: `sandbox escape ready!/failed`, `lane P (own read-write extension): issued+consumed / NOT applied`,
`rewrote N file extensions in place`, `escaped!`; with this diff, the `token issue failed` lines above.
If they are present, this finding is confirmed on device.

Direction (author's call): gate the four TCC sites on `mgr.sbxready` (`ProfileEngine.swift:4868`
already consults it; set at `GeckoManager.swift:1349-1360`) and fail fast with "direct TCC access
needs the sandbox escape" instead of "lookup failed errno=1"; or obtain the grant the way lane P does
(the only issue allowed without a held extension is for a path inside the container —
`<container>/Documents/.sbx_rw` is allowed in every state walked) followed by the rewrite; or make
the tccd RemoteCall the primary path and surface its failure reason.

## 3. MINOR-1 — new side effect in the failure path

Before: a lookup failure returned before `vfs_make_accessible`, so the inode was untouched. Now, on
any errno other than ENOENT/ENOTDIR, the helper calls `vfs_make_accessible(tccPath, writable)`; the
grants fail but `patchone_locked` ignores their results (`vfs.m:1086-1087`) and continues to
`findvnode_retry` + `apfs_setuid`/`apfs_setmode` (`vfs.m:1138-1139`): TCC.db becomes uid mobile,
mode 0644 (`accessible_mode`, `vfs.m:999-1005`; 0666 from `tccRestoreRows`), with a teardown
restoration record. In the failing state this is the only observable effect of the diff, and it now
also happens inside `archiveDatabaseInputs` (`ProfileEngine.swift:5793-5803`), a validation pass.
(The `-wal`/`-shm` patch at `vfs.m:1166-1171` is skipped there: their stat is denied too.) Bounded by
the restoration record, but a system database's mode is widened while Gecko lives for no benefit.
Suggest: skip the helper's grant when `mgr.sbxready` is false, or make `patchone_locked` stop before
the inode patch when both grants failed.

## 4. Q1 — is the reordering itself safe? Yes

- errno: read once into `firstCode`; ENOENT/ENOTDIR returned before any grant; second errno returned
  fresh from the retry stat. Types `Int32` throughout (`ENOENT`/`ENOTDIR` are `Int32`).
- `inout stat`: forwarded to both `stat` calls; sites pass `&st` / `&tccStatus`.
- Function resolution: `stat(tccPath, &st)` is the same type/function collision the old sites already
  compiled with. `_ = vfs_make_accessible(tccPath, writable)` matches the bridged `(String, Bool)`.
- No grant on genuine absence. No double grant: `vfs_has_sandbox_grant` dedupes by path
  (`vfs.m:886-889`) and `patchone_locked` logs `already accessible … metadata unchanged` (`vfs.m:1123-1127`).
- Access-mode semantics unchanged: `writable` only selects the mode widening, and the later
  `vfs_make_accessible(tccPath, true)` re-derives from `orig_mode`.

NIT-1: the name and doc of `statTCCDatabase` hide a grant + inode patch, and the comment states the
false premise (`ProfileEngine.swift:4373-4377`). NIT-2: one open now runs `vfs_make_accessible` up to
three times (`:4390` helper, `:4400` guard, and again via `tccCaptureRows` from `:4512`); deduped,
log noise only.

## 5. Q2 — other TCC.db stat sites

- `Gecko/views/ContentView.swift:5268-5309`: stat → non-ENOENT → `vfs_make_accessible(candidate, true)`
  → re-stat. Same pattern, same dependence on an issuable grant (outside this diff).
- `Gecko/kexploit/pe/rc.m:463, 659, 853, 890, 904`: tccd RemoteCall path (runs inside tccd, not under
  the app profile). No stat-before-grant issue.
- No other raw stat/open of `tccPath` in `ProfileEngine.swift`.

## 6. Method notes

- Walker correction: an extension path of exactly `/` matches every absolute path in prefix mode
  (`sbx.m:324-327`). Without it the walker reported DENY under read-write `/`; R31 results are
  unaffected (no `/` extension there; controls reproduced: `Documents` deny, `Documents/.sbx_rw`
  allow).
- Profile-flag names decoded from the collection header (71 string indices): the container record's
  17 enabled flags are exactly `container.sb:3-19`; the baseline record enables 31.
- `file-search` (0x1a) evaluates DENY for every path and state in the walker, including the probe's
  directory under read-write `/`; it is therefore not a discriminator here and was not relied on.
- Entitlements (`Config/Gecko.entitlements`): only `com.apple.security.exception.iokit-user-client-class`;
  no file exception entitlement that could open the issue arm at baseline 30135-30138.
