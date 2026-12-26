# sbx.m row 24 re-review (GLM)

Input: `/tmp/sbxfix/r24.diff` (md5 2c1543ae…, identical to `git diff -- Gecko/kexploit/pe/sbx.m`
when cut at 05:08:04, 3 hunks: comment block, issue loop, `errno = 0`) against the tree
`/root/gecko/Gecko/kexploit/pe/sbx.m` as it was at 05:08:04 (md5 0a8b1a70…). Read-only review;
nothing outside this file was modified. Line numbers below are that tree's.

The tree was edited again at 05:14:10 (md5 c25d5f47…, not in `r24.diff`): comment-only changes
at sbx.m:496, 499-500, 656-659 plus `&& errno != ENOENT` at sbx.m:674. Those edits resolve
NIT-1, NIT-2 and NIT-3 below exactly as described; the verdict applies to both states.

## Verdict

PASS — 0 findings at BLOCKER / MAJOR / MINOR; 3 NIT + 3 INFO. All R21 and Neon R21/R23 items
are addressed in the tree. Nothing blocks commit → CI IPA → device test. The 3 NITs are
comment/log polish and are already fixed in the 05:14 tree (see above); re-cut the diff so it
matches what gets committed.

## Q1 — Why the child path is required (compiled rules)

- Walk of the compiled container profile for op `file-issue-extension` (R20, collection in
  `com.apple.security.sandbox`): bare `<Data container>/Documents` ends in terminal 0xa07e
  (deny + report). The route is class `read-write` → `(extension "com.apple.sandbox.container")`
  → `subpath HOME` → regex[43] `…(/Documents|/Documents/Inbox)$` → deny.
- Every `file-issue-extension` deny in the container profile is the one rule at
  `container_ipsw.sb` C:9520-9555 (plus the non-container rules C:9215, C:9225, C:9375, C:9381,
  which need apticket / factorydata / kernelcache literals (C:9219-9221, C:9229-9230) or an
  AppGroup container (C:143-149, C:9384-9385) and cannot match a Data-container child). Inside a container it reduces to
  `(extension container) ∧ (prefix "/private/var/") ∧ _filter20`, and for the `read-write`
  class `_filter20` needs one of these exact-directory regexes (all anchored with `$`):
  C:310 and PersonaVolumes C:303 `…(/Documents|/Documents/Inbox)$`,
  C:281 / C:291 / C:312 `…/Documents/Inbox(/|$)`, C:331 `…(/Library|/Library/Caches|/Library/Caches/Snapshots|/Library/Preferences|/Library/SyncedPreferences)$`.
  No deny rule can match a path *below* those directories.
- The allow rule (C:9406-9519) needs the `read-write` class + `_filter79`, whose regex C:2011
  `…(/tmp|/Library|/Documents)(/|$)` does match `…/Documents/.sbx_rw`. Walk controls:
  `…/Documents/.sbx_rw` → 0xa07f allow; `…/Documents/x` → allow; `…/Documents` → 0xa07e.
- So: deny and allow both match the bare directory and deny wins; any child path is allowed.
  The comment at sbx.m:494-511 states this correctly.

## Q2 — Evaluated path, and whether unlinking after consume is safe

Evaluated path = the resolved vnode's canonical path:
- `__mac_syscall` issue case calls `FUN_9faf05c(user_path, &built_path, &residual, &vnode, follow)`
  (D:23409-23411). Lookup at D:3258; on ENOENT it walks back to the last `/`, re-looks-up the
  parent and keeps the tail as residual (D:3259-3286); on success it builds the path from the
  vnode with `FUN_9faeedc`, stores it (`*param_2`, D:3292-3301) and stores the residual
  (`*param_3`, D:3303-3304, NULL when the whole path resolved).
- The evaluator resolves the path lazily from the ctx vnode (D:31254, `FUN_9faeedc` on ctx+0xf0).
- Consequence: a trailing slash, `..` or a symlink cannot change what the regex sees — the
  bare directory is always its exact canonical path (deny), a child is always
  `<…>/Documents/.sbx_rw` (allow). Matches sbx.m:505-511.

Unlink after consume is safe:
- The extension entry is built at issue time from the vnode (fsid/fileid into ctx D:23433-23447,
  entry creation `FUN_9fd04a8` D:23465-23467); the consume side keeps an interned copy of the
  path string (sbx.m:568-586). Nothing in the entry holds an open vnode or fd.
- Every reader of the id fields (ext+0x50..+0x58) in the kext: creation `FUN_9fcf900`
  D:43711-43716 (writes); `FUN_9fcfbb8` D:43821/43827 (name match for non-file kinds, different
  layout); notify hook `FUN_9fceadc` D:42960-42963 → `FUN_9fcec04` D:43012-43056 (sets ext+0x51,
  links a bookkeeping node); rename/update callback `FUN_9fd19f0` D:45444-45475 (registered at
  issue time D:23988-23992): rewrites ext+0x40/+0x48 to the *new* path of the same fsid/fileid.
  No path removes or invalidates an extension because its file disappeared.
- Kind-1 `(extension …)` matching (D:32318-32330) checks only ext+0x36 and the path via
  `FUN_9fcfaf4` (D:43771-43812) — after the rewrite to "/" the entry matches everything and the
  file's existence is never consulted.
- INFO: the id-keyed path-update callback above is the one thing that could overwrite a
  rewritten path. The current order is the safe one: unlink (sbx.m:674) happens inside
  `sbx_issue_own_readwrite` (sbx.m:725), before `rewrite_table` (sbx.m:730). Keep it that way;
  once the file is unlinked no later rename can retarget that entry either.

## Q3 — The diff, line by line

| Lines | Change | Result |
|---|---|---|
| sbx.m:494-511 | header explains child path + deny regexes | OK, anchors off (NIT-1) |
| sbx.m:512-522 | class node / rewrite / flags notes | OK, unchanged in substance, matches D:23460, D:23366-23381, D:23555-23558 |
| sbx.m:647-659 | comment for create/unlink | one stale sentence (NIT-2) |
| sbx.m:660-664 | `created` flag; `open(O_WRONLY\|O_CREAT\|O_EXCL\|O_CLOEXEC\|O_NOFOLLOW, 0600)`; close | OK: creates only when absent, fd closed before issue, never leaked |
| sbx.m:665-668 | EEXIST silent, other errors logged | OK (INFO-3) |
| sbx.m:669-682 | consume → unlink on success or when created → log failure → return 0 | OK; spurious ENOENT log on one success path (NIT-3) |
| sbx.m:684-687 | bare-directory fallback | OK, unchanged, known dead for a real container (INFO-2) |
| sbx.m:964 | `errno = 0` before issue | OK, same pattern as vfs.m:891 |

Checks behind the table:
- Ordering: consume first, then unlink, then `issued`. Unlink-before-consume would make the
  issue depend on the ENOENT parent fallback instead of a resolved vnode; the current order is
  the stronger one. Cleanup on failure (`created` && consume failed) is preserved.
- `unlink` result is now read and logged; `errno` is not consulted after a successful run.
- `PATH_MAX` is 1024 on iOS (`iPhoneOS15.6.sdk/usr/include/sys/syslimits.h:99`), and the kernel
  copies the syscall path into a 0x400 buffer (D:23330). A candidate is used only if it fits
  with NUL (≤ 1023 chars); the child fits iff the directory is ≤ 1014 chars (`/.sbx_rw`), else
  the candidate is skipped and only the bare-directory attempt is made — correct, no truncation,
  same bound the kernel enforces. (R21 quoted the Linux host's 4095/4086; the logic is
  size-relative and unchanged.)
- Dedupe (sbx.m:645) and the static `issued` guard are unchanged.
- No UB: `created` initialised, `child` written up to `cn`, no use after close.
- Build: `sbx.m` compiles with zero diagnostics for `arm64-apple-ios14.0` against the iPhoneOS
  15.6 SDK (`-Wall -Wextra` with the project's three `-Wno-unused-*`), object build OK. With
  those suppressions removed plus `-Wshadow -Wconversion -Wsign-conversion` there are 6
  implicit-conversion warnings, all pre-existing and outside the diff (sbx.m:253, 300, 376, 535,
  864, 922).
- Host harness (verbatim sbx.m:568-693, ASan + LeakSanitizer), 7 scenarios, all clean, fd
  delta 0: normal create → issue → unlink, rc 0, no debris; pre-existing regular file →
  removed on success; pre-existing symlink → open fails EEXIST, link removed on success;
  create fails + child issue succeeds → rc 0 **and a spurious "unlink failed … errno=2" log**;
  create fails + child denied + directory allowed → rc 0 via directory, no unlink, no log;
  everything denied → every created child removed, rc -1; create fails + everything denied →
  rc -1. Second call returns 0 each time (`issued`).

## Q4 — Remaining findings

NIT-1 (comment anchors, sbx.m:496, 501-502, 506-507): `C:310` is the deny regex inside
`_filter19`, not part of `_filter79` (which is C:2000-2012, regexes C:2004 and C:2011). Move
`C:310` to the deny line sbx.m:501 and add `C:331` to sbx.m:502. sbx.m:506 "returns the path
arg NULL" should read "stores a NULL residual", anchor D:3292-3304.

NIT-2 (stale sentence, sbx.m:655-656): "(a pre-existing one is left alone)" contradicts
sbx.m:670-673 — a pre-existing `.sbx_rw` *is* unlinked when the child issue succeeds (intended:
clears debris from an aborted run).

NIT-3 (spurious log, sbx.m:670-677, as submitted): when the create fails with a non-EEXIST
error (file absent) but the child issue succeeds through the kernel's parent fallback, the
success path logs "unlink failed … (errno=2: No such file or directory)". Cosmetic. Fix: ignore
ENOENT (as the 05:14 tree does) or unlink on success only when `created` or the open errno was
EEXIST. Note `errno != ENOENT` also silences that case when a pre-existing file was removed
by someone else between issue and unlink — harmless.

INFO-1 (order dependency): see Q2 — the unlink must stay before `rewrite_table`; it does.

INFO-2: the bare-directory fallback (sbx.m:684-687) cannot succeed on a current container
profile (exact-directory deny); harmless, keep as documented fallback.

INFO-3: sbx.m:675-676 reads `errno` twice in one call (`errno`, `strerror(errno)`); correct
here because nothing modifies errno between the two argument reads, but a local copy would be
strictly safe.

Carried over unchanged from R21 (no action for this row): `ev.py` is not evidence for regex
nodes; the static `issued` guard is not thread-safe (single-threaded caller); `O_NOFOLLOW`
guards only the create, not the issue (the issue follows symlinks by design, D:23410).
