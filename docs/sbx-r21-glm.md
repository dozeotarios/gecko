# R21 — review of the child-path fix in `sbx_issue_own_readwrite` (GLM)

Scope: read-only review of `/tmp/sbxfix/r21.diff` as applied to
`/root/gecko/Gecko/kexploit/pe/sbx.m` (working tree, md5 `5a6e9f3b…`, mtime
2026-12-26 04:49:15). Evidence: compiled profile text
`/tmp/sbxfix/r20/container_ipsw.sb` (cited `C:<line>`), Sandbox.kext decompile
`/tmp/sbxfix/sandbox_decomp.c` (cited `D:<line>`), the compiled blob walk from R20
(`/tmp/sbxr20glm`), `ipsw_parser` (`/tmp/sbxfix/r20/q3.py`), a compile check with
the iOS SDK and an ASan/UBSan host harness of the two changed functions.

## Verdict

**PASS — 0 findings at BLOCKER / MAJOR / MINOR. 4 NIT, 5 INFO.**

## Note on the artifacts

- The tree is `r21.diff` **plus a comment-only edit** made at 04:49:15: the two
  comment lines sbx.m:648-649 now read "(the app's own container is writable
  before the escape) / and fall back to the directory if the child issue fails."
  instead of the diff's "… writable before the escape); / if the create or the
  child issue fails, fall back to the directory." Every other `+` line of the
  diff is present verbatim and no `-` line survives. The review below is of the
  tree. (The tree wording is the better one: the directory fallback runs when
  the *issue* fails, not when the create fails — a failed create still issues.)
- `r21.diff` describes `open(O_WRONLY|O_CREAT,0600)`; the actual code uses
  `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW` and unlinks the file after the
  consume. Reviewed as coded.

## Q1 — compiled rules: child allowed, bare directory denied

`container` deny rules for `file-issue-extension` (all five, C:9215, C:9225,
C:9375, C:9381, C:9520), evaluated for class `com.apple.app-sandbox.read-write`
on `/private/var/mobile/Containers/Data/Application/<UUID>/…`:

| Rule | Path conditions | `…/Documents` | `…/Documents/.sbx_rw` |
|---|---|---|---|
| C:9215 | literal `/System/Library/Caches/apticket.der`, subpaths `…/com.apple.factorydata`, `…/com.apple.kernelcaches` (C:9219-9221) | no match | no match |
| C:9225 | subpath `/private/var/hardware/FactoryData`, literal `/usr/standalone/firmware/apticket.der` (C:9229-9230) | no match | no match |
| C:9375 | `_filter7` = AppGroup container path (C:143-149) | no match | no match |
| C:9381 | AppGroup extension + PersonaVolumes AppGroup regex (C:9384-9385) | no match | no match |
| C:9520 | (extension `com.apple.sandbox.container`) ∧ (prefix `/private/var/`) ∧ ¬PersonaVolumes ∧ `_filter20` (C:9522-9546) | **deny** | allow |

`_filter20` (C:322-341) = under `${HOME}`/`${FRONT_USER_HOME}` ∧ [ Library-list
regex (C:331) ∨ (¬Documents-regex ∧ `_filter19`) ]. The Documents regex
`^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$`
(C:310) is end-anchored: it matches the bare directory, so its `require-not`
fails and C:9520 denies. For `…/Documents/.sbx_rw` it does not match, and
`_filter19` (C:296-321: PersonaVolumes branch, Inbox regex C:312, `_filter17`
C:274-283, `_filter18` class tests) is false too — C:9520 does not deny.

The allow rule (C:9406-9426) matches both paths: class read-write ∧ `_filter79`
(C:2011: `…(/tmp|/Library|/Documents)(/|$)`) ∧ the container extension prefix.

Compiled-blob walk (R20, AppleMatch-capable walker; container record 123,
op 0x0e, class read-write, container extension held):

- bare `…/Documents`: 0x5d7f F → 0x5d80 F → 0x5d87/88/89 F → 0x5d94 T → 0x5d9b F
  → 0x5da3 T → 0x5da4 T → 0x5da5 F → 0x5da7 T → 0x5da8 F (regex 45) → 0x5da9 T →
  0x5daa F → 0x5dac T → 0x5dad **T (regex 43 = the C:310 regex)** →
  **0xa07e deny+report**. Neither allow 0xa07f nor delegate 0xa080 is reached.
- `…/Documents/.sbx_rw`: same prefix, 0x5dad **F** → 0x5db3 F → 0x5db4 T →
  0x5db5 T → 0x5db6 F (regex 42) → 0x5db7 T → 0x5db8 T → 0x5db9 F → 0x5dba T →
  **0xa07f allow**. No deny node is visited (the DAG is a decision tree, so
  reaching the allow node means no deny rule's conditions all held).

`ipsw_parser` (`q3.py`, `Sandbox.check('file-issue-extension', platform=True)`):
`/Documents/.sbx_rw` → `(allow, container)`, `/Documents` → `(deny, container)`;
also allow for `/Documents/sbxrw`, `/tmp/.sbx_rw`, `/Library/Caches/com.gecko.gecko/x`,
`/Library/Caches/.sbx`; deny for `/Library`, `/Library/Caches`,
`/Library/Preferences`, `/Library/SyncedPreferences`, `/Library/Caches/Snapshots`,
`/Documents/Inbox`, `/Documents/Inbox/x`. Three independent results agree, and
they match the device observation (EPERM for the bare directory).

Traps worth knowing (all from the same regex set): anything under
`…/Documents/Inbox` is denied as well (regex 42 `…/Documents/Inbox(/|$)`), and
the Library-list directories are denied exactly, children allowed.

## Q2 — the evaluated path is the resolved vnode path

Issue side (`__mac_syscall` case 5 handler):

- D:23409-23411 `FUN_9faf05c(user_path, &built_path, &residual, &vnode, …)` —
  namei lookup. On first-try success the residual is NULL (D:3290
  `pcVar5 = 0`, stored only if non-NULL at D:3303-3304) and the path is built
  from the vnode by `FUN_9faeedc(vnode, residual, …)` (D:3294), then
  normalised (`FUN_9fbf4dc`, D:3300). On ENOENT the last component is split off
  and the parent is looked up (D:3259-3283; a trailing `/` is stripped for that
  retry, D:3269-3273), so the evaluated path is still
  `<canonical parent>/<name>`.
- D:23465-23467 `FUN_9fd04a8(…, vnode, residual, …)` creates the entry from
  that vnode; D:23470 `FUN_9fce9c0(vnode, …, &op)` runs the profile with the
  vnode in the context.

Evaluation side: the path filter is lazy. `FUN_9fbfa44` (D:31227) returns early
if the context already has a resolved path (D:31243-31244); otherwise it builds
it with `FUN_9faeedc(ctx+0xf0 vnode, ctx+0xf8 residual, …)` into ctx+0x118
(D:31254-31257) and uses the string form only when the residual is itself
absolute (D:31265). Length at ctx+0x170 (D:31274), same pointer at ctx+0x110
(D:31279).

Consequences, confirming the comment at sbx.m:504-507:

- A trailing slash on the user string does not survive resolution:
  `…/Documents/` resolves to the directory vnode → path `…/Documents` → the
  end-anchored regex matches → deny. No spelling of the bare directory escapes.
- The child path evaluates literally: `<container>/Documents/.sbx_rw` is a
  regular file the code itself created (`O_EXCL|O_NOFOLLOW`, sbx.m:659), the
  kernel returns its canonical path, which is exactly the string that was
  issued. If the create failed and the file is absent, the ENOENT fallback
  yields `<canonical Documents path>/.sbx_rw` — still the literal child path.
- The string handed to the issue call is only a lookup key; what the profile
  sees is always the vnode-derived path.

## Q3 — line-by-line review of the change

Header comment sbx.m:491-520 — every new claim checks out:
`_filter79` (C:2000-2012), the two anchored deny regexes (C:310, C:331), "deny
wins" (compiled walk), the ipsw results (rerun), the resolved-path statement
(D:31243-31257, D:3290, D:3303-3304), class node djb2 % 9 == 0 (recomputed:
`com.apple.app-sandbox.read-write` → 0x58219971 → bucket 0; D:43348-43487),
consume → `FUN_9fcf244` links the record into the class bucket of the same
extension set the evaluator reads (D:32323-32326). NIT-4 applies.

Loop sbx.m:642-678:

- **PATH_MAX / snprintf** — `child[PATH_MAX]`, `snprintf` with the truncation
  check `cn > 0 && (size_t)cn < sizeof(child)` (sbx.m:650-652). A candidate is
  at most 4095 bytes, so the child is skipped exactly when the directory is
  longer than 4086 bytes; the directory issue is still attempted, and the
  candidate itself is dropped by the existing `n < PATH_MAX` test
  (sbx.m:623-624, 637-638) at 4096. Boundary exercised in the harness: HOME
  length 4083/4084 → child skipped, no open; 4076/4077 → child fits
  (4094/4095) and is attempted; 4086 → candidate dropped. No truncation, no
  off-by-one, no read past the terminator.
- **open / close / fd** — `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW`, 0600
  (sbx.m:659). `fd >= 0` → `close` before anything else can return
  (sbx.m:660-662); there is no other early return between the open and the
  close. Harness: fd count delta 0 in every scenario, including the
  everything-denied one (4 opens / 4 closes). `O_EXCL` also makes a pre-existing
  symlink or directory at that name fail with `EEXIST`, which is silenced
  (sbx.m:663) — correct, nothing of ours is there to clean.
- **candidate dedupe** — unchanged (sbx.m:643, adjacent compare); with
  `ncand ≤ 2` adjacent comparison is complete. Harness: HOME == kernel path →
  one candidate, one issue call.
- **`issued` flag** — set only after a successful consume (sbx.m:669-672,
  674-677), checked at entry (sbx.m:594-595). Harness: second call makes no
  syscalls at all after a success; after a failure the second call retries
  everything (correct: a failed run leaves no extension behind).
- **errno** — `sbx_issue_token` now clears `errno` before the issue call
  (sbx.m:954, hunk 3) so the failure log at sbx.m:569-570 cannot print a stale
  value; `__mac_syscall` sets `errno` on every -1 return, and the success path
  still saves/restores it across `free` (sbx.m:958-961). The other caller,
  `vfs_sandbox_grant` (vfs.m:891), returns -1 without reading `errno`
  (vfs.m:892-896), so it is unaffected. The create-failure branch logs `errno`
  only for non-`EEXIST` (sbx.m:663-666). See INFO-2.
- **logging** — one line per failed issue (pre-existing format), one line for a
  non-`EEXIST` create failure, one line on success with the handle. On the
  success path nothing new is logged beyond the success line, and the file
  name appears in it — useful for the device check.
- **leaving the child file behind** — the file is unlinked after the consume
  whenever this call created it (sbx.m:668), and the consume completes before
  the unlink (sbx.m:667-668). This is safe because the consume keeps no vnode:
  the consume handler parses the token into a 0x70-byte record of strings and
  scalars — flags D:44786-44789, class name D:44747-44749, `has-id`/fsid/fileid
  at ext+0x50/+0x54/+0x58 (D:44791-44796), path copy at ext+0x40 and length at
  ext+0x48 (`FUN_9fcef8c`, D:43186-43225), then `FUN_9fcf244` (D:43348-43487)
  links it. The `(extension …)` evaluation reads only ext+0x36, +0x40, +0x48
  and ext+0x38 bit 3 (D:32323-32326, `FUN_9fcfaf4` D:43771-43810). The fsid/
  fileid are consulted only by the vnode-notify bookkeeping hook
  (FUN_9fb1060 D:6068 → FUN_9fce424 → FUN_9fceadc D:42954-42973 →
  FUN_9fcec04), which writes ext+0x51 and a list link at ext+0x60/+0x68 and
  never removes or invalidates the record. So unlinking the file cannot
  weaken the extension; the later rewrite to "/" (prefix) works as before.
  A pre-existing `.sbx_rw` is left alone (harness G/H). See NIT-2, NIT-3.

Compile check: `clang-17 -fsyntax-only -x objective-c -std=gnu17 -fobjc-arc
-fmodules -target arm64-apple-ios15.0 -isysroot iPhoneOS15.6.sdk -Wall -Wextra`
on the current sbx.m → exit 0, zero diagnostics (matches the project settings:
ARC, gnu17, modules). `bool`, `O_CLOEXEC`, `O_NOFOLLOW`, `O_EXCL`, `unlink`
resolve through the headers already included.

Host harness (ASan+UBSan, the two functions extracted verbatim as sbx.m:566-683,
`open`/`close`/`unlink` wrapped): 9 scenario groups (normal; child denied +
directory allowed; HOME candidate fully denied → kernel-path candidate; HOME ==
kernel path; three PATH_MAX boundaries; pre-existing regular file; pre-existing
symlink; everything denied) — no sanitizer report, no leaked fd, no leftover
file in any scenario where the file was created.

## Q4 — blockers before commit → CI → device

**None.** Notes for the next two steps:

- Commit: re-export `r21.diff` if it is archived alongside the commit (NIT-1).
- CI (`build.yml`, xcodebuild): nothing new to exercise; the change is
  self-contained in sbx.m and uses only libc/`fcntl.h`.
- Device verification, in order: (1) log line `own read-write extension:
  issued+consumed …/Documents/.sbx_rw (handle=N)` with **no** `issue failed`
  line for the child; (2) `Documents/` contains no `.sbx_rw` afterwards;
  (3) the rewrite count is the old count + 1 and the probe file
  `/var/mobile/.rooootwashere` appears; (4) no `deny(1) file-issue-extension`
  for the child path in the kernel log. A regression would show as
  `issue failed for …/Documents/.sbx_rw (errno=1…)` followed by the same for
  `…/Documents`.

## Findings

**NIT-1 (process)** — `/tmp/sbxfix/r21.diff` is two comment lines behind the
tree (sbx.m:648-649); re-export before archiving it with the commit.

**NIT-2** — sbx.m:668: `unlink(child)` result is ignored. If the unlink were
denied the file would stay silently, contradicting the "no debris" comment at
sbx.m:656-657. `file-write-unlink` on that path is allowed (ipsw), so this is
log-on-failure only.

**NIT-3** — sbx.m:658-668: a `.sbx_rw` left by an aborted run (crash between the
create and the unlink) is never removed, because `EEXIST` leaves it alone. The
name is ours; an `lstat` + `S_ISREG` and unlink after a successful issue would
make the cleanup unconditional.

**NIT-4** — sbx.m:504-507: the new resolved-path sentence has no anchors. Add
D:23409-23411, D:3290, D:3303-3304, D:31254 and C:9520 / C:310 / C:2011.

**INFO-1** — `/tmp/sbxfix/r20/ev.py` is not a usable second evaluator: it runs
regex nodes (type 0x81) through `vm.vm_match`, the *path*-VM interpreter, so
they always evaluate False and the walk ends in `('UNK', 24038, 43, …)` at an
unhandled type 0x2b for every path tried. The Q1 conclusion stands on
`ipsw_parser` and the AppleMatch-capable blob walker.

**INFO-2** — `errno = 0;` (sbx.m:954) is shared with `vfs_sandbox_grant`
(vfs.m:891); harmless because that caller never reads `errno`.

**INFO-3** — the directory fallback (sbx.m:674) is known-dead for the real
container path (always EPERM, two log lines). It costs nothing on the success
path and still covers runtimes whose profile differs; keep it.

**INFO-4** — `static bool issued` (sbx.m:594) is not thread-safe (pre-existing;
lane P runs once from `sbx_escape`, sbx.m:715).

**INFO-5** — `O_NOFOLLOW` guards only the create. If something pre-plants a
symlink at `.sbx_rw`, the issue follows it and evaluates the target's canonical
path: either a deny (harmless) or an allow for that target, which the rewrite
turns into "/" exactly like the intended file. No new exposure.
