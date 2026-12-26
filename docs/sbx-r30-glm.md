# sbx R30 — independent re-review of the frozen lane-P fix (GLM)

Scope: `/tmp/sbxfix/r30_notes_glm.txt` (ROW 30). Read-only; nothing modified but this file.

## Verdict

**PASS — 0 findings.** The diff is identical to R29, every premise of the fix holds under
re-derivation, and I found nothing to report at any grade.

## 1. Diff identity

- `/tmp/sbxfix/r29.diff` == `git diff -- Gecko/kexploit/pe/sbx.m` (md5 `cf8e0b90…`, +68/−15,
  4 hunks). The notes name `r29.diff`; no `r30.diff` exists.
- `sbx.m` md5 `9bff65b9…`, mtime 05:46:48 — unchanged since R29. It is the only modified tracked file.
- Reference files unchanged: `container_ipsw.sb` `e3e1fa32…`, `sandbox_decomp.c` `6e578091…`.

## 2. Premises, re-derived with different tools than R29

**The child path is required.** Compiled-profile walk (R20 tooling, container record, op
file-issue-extension, class `com.apple.app-sandbox.read-write`):

| path (H = data container) | decision |
|---|---|
| `H/Documents`, `H/Documents/Inbox`, `H/Library`, `H/Library/Caches`, `H/Library/Preferences` | deny `0xa07e` |
| `H/Documents/.sbx_rw`, `H/Documents/x`, `H/Library/Caches/x`, `H/Library/SyncedPreferences/x`, `H/tmp`, `H/Library/x` | allow `0xa07f` |

The container record returns a real decision for all of these, so baseline is never consulted.
The allow rule is `extension "com.apple.sandbox.container"` ∧ `prefix "/private/var/"` ∧
`extension-class "com.apple.app-sandbox.read-write"` ∧ `_filter79` (C:9406-9426, C:2000-2014).

**Raw-string "allow" is not what the device evaluates.** The walker also reports allow for
`H/Documents/` and `H/Documents/.`, which could suggest that a bare directory works after all.
It does not: the kernel evaluates the path of the resolved node.
- `FUN_9faf05c` (D:3258) resolves the node; on success the residual is NULL (D:3290) and the
  evaluated path is `FUN_9faeedc(vnode, NULL, …)` (D:3294).
- `FUN_9faeedc` (D:3171-3236) = `vn_getpath`-style call at D:3201, plus `"/"` + residual only
  when residual ≠ 0 (D:3210-3213). Trailing separators and `/.` never reach the regexes.
- On ENOENT the walk-back (D:3259-3288) yields canonical(parent) + `/` + residual.
- `FUN_9fbfa44` D:31243-31256 uses the same builder with `ctx+0xf8` as residual.

So the deny regexes (C:310, C:312, C:331, anchored on `…/Documents$` / `…/Library/…$`) match the
bare directory and cannot match `…/Documents/.sbx_rw`. Header comment sbx.m:499-501 is accurate.

**Unlinking the child after consume is safe.** `FUN_9fd04a8` is only the policy check
(D:44372-44434). What the issue syscall hands back is a serialised token string
(`;%0*llx;…;%s` fields at D:23514-23539, obfuscated D:23544, copyout D:23545) that carries the
canonical path. No vnode reference survives the call. `rewrite_file_ext` (sbx.m:333-362) selects
on type and the smalloc header `size == pathlen + 0x11`, not on path content; the device child
path is 102 chars, well over the 31-char floor.

## 3. Diff items

All re-read in the tree (sbx.m:597-701, 961-980): `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, 0600;
fd closed before issue; `created` flag; issue → consume → `unlink` on success-or-created; ENOENT
suppressed (sbx.m:680-683); errno read once (sbx.m:572-574, 668-671, 679-685); `errno = 0` in
`sbx_issue_token` (sbx.m:972); dedupe; `issued` flag. No defect found.

## 4. PATH_MAX — a gap in my earlier harness, now closed

Previous rounds compiled the harness on Linux, where `PATH_MAX` is 4096, so the boundary logic
was never exercised at the iOS value. Rebuilt with `-include ios_limits.h` (`#include <limits.h>`,
`#undef PATH_MAX`, `#define PATH_MAX 1024`), confirmed 1024 inside the TU:

| HOME length | result |
|---|---|
| 1005 | child (1023) issued first, then directory (1015), then candidate 2 |
| 1006 | child skipped, directory (1016) issued |
| 1013 | child skipped, directory (1023) issued |
| 1014, 1015 | candidate 1 dropped (truncation detected), candidate 2 only |

No path longer than 1023 is ever passed to `open`/`issue`. Every truncation drops the candidate
instead of using a partial string. Scenarios A/P/L/X/Y give the same results as R29; G still
fails closed (rc −1). 0 ASan/LSan errors.

Dedupe: identical candidates → 4 issue calls across two calls, not 8. `issued`: second call is a no-op.

## 5. Build

iOS compile of the tree as it stands: `-Wall -Wextra` 0 diagnostics, `-O2` object builds.

## 6. Answers

- Diff identical to R29 and premises sound: **yes.**
- BLOCKER / MAJOR / MINOR / NIT: **none.**
- Clear to commit → CI IPA → device test: **yes.**

Residual risk is unchanged from R29 and only observable on hardware: the issue must be allowed
for the child path on the real device. A failure there is logged and fails closed (rc −1), as
before the change.
