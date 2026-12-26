# sbx.m row 26 re-review (GLM)

Input: `/tmp/sbxfix/r26.diff` (md5 7758a4f6…, identical to `git -C /root/gecko diff -- Gecko/kexploit/pe/sbx.m`;
3 hunks, +63/−14) against the tree `/root/gecko/Gecko/kexploit/pe/sbx.m` as of 05:25:34 (md5 201eed4f…,
unchanged during this review). Read-only; nothing but this file was written.
`C:` = `/tmp/sbxfix/r20/container_ipsw.sb`, `D:` = `/tmp/sbxfix/sandbox_decomp.c`.

## Verdict

PASS — both deltas are correct and complete; 0 BLOCKER / MAJOR / MINOR, 2 NIT (optional) + 1 INFO.
No blocker before commit → CI IPA → device test.

## Q1 — deltas since r25.diff

The `+`/`-` lines of r25.diff and r26.diff differ in exactly three groups, all comment/log-only:

1. sbx.m:499-501 deny-rule anchors `(C:296, C:310-312, C:329-331, C:9520)` — correct.
   - C:296 `(define _filter19`: C:303 and C:310 `…(/Documents|/Documents/Inbox)$` (C:310 is the regex
     sbx.m:502 quotes), C:312 `…/Documents/Inbox(/|$)`, C:313 `_filter17` (Inbox regex at C:281).
   - C:329-331 (new): `(require-any` / `(require-all` / the Library-list regex inside `_filter20`
     (define at C:322) — the regex sbx.m:503 quotes; it had no anchor before.
   - C:9520 `(deny file-issue-extension` (C:9520-9555): `(extension "com.apple.sandbox.container")` ∧
     [prefix `/private/var/` ∧ (PersonaVolumes ∧ (Library-regex ∧ (rw-class ∨ _filter18) ∨
     ¬Library-regex ∧ _filter20) ∨ ¬PersonaVolumes ∧ _filter20) ∨ ¬`/private/var/` ∧ _filter18].
2. sbx.m:507-508 "FUN_9faf05c stores a NULL residual path on a first-try lookup success (D:3290,
   D:3303-3304)" — correct, and more accurate than the old wording. D:3243-3244 signature
   `(char *param_1, undefined8 *param_2, long *param_3, long *param_4, undefined8 param_5)`, param_3 = the
   residual out-pointer: D:3290 `pcVar5 = (char *)0x0;` on the non-ENOENT branch, D:3303-3304
   `if (param_3 != 0) *param_3 = (long)pcVar5;`. On ENOENT the walk-back (D:3259-3286) sets pcVar5 to
   the text after the last `/` (D:3268) or to the whole path (D:3284).
3. sbx.m:675-681: `int uerr = errno;` straight after the failed `unlink`; the ENOENT test and both log
   arguments use `uerr`. Correct. (The ENOENT suppression itself already landed in r25's
   `unlink(child) != 0 && errno != ENOENT`; r26 only makes the log read errno once.) Suppressing ENOENT
   is right: it can only occur when the child is already gone (create failed for another reason and the
   issue still succeeded, or the file vanished), which is the wanted end state.

## Q2 — line by line on the current tree

- sbx.m:494-523 header: C:2000 / C:2011 = `_filter79` and its `(/tmp|/Library|/Documents)(/|$)` regex;
  D:23460 `(flags & 0xfffc3fff) == 0`; D:23555-23558 `forbidden-issue-extension-with-flags` → errno 1;
  D:23366-23376 flag 0x4 → 0x2d (ENOTSUP); D:23380-23381 flag 0x8; D:31254 — all check out.
- Evaluated-path chain, confirmed end to end: D:23409-23411
  `FUN_9faf05c(user_path, &built, &residual, &vnode, follow)` → D:23465-23467
  `FUN_9fd04a8(…, x5 = vnode, x6 = residual, …)` → D:44380-44381 ctx+0xf0 = vnode, ctx+0xf8 = residual →
  D:44405 `FUN_9fbfe04(chain, op 0xe, ctx)` → path filter `FUN_9fbfa44` (D:31243-31256) →
  `FUN_9faeedc(vnode, residual, …)` at D:31254. First-try success ⇒ residual NULL ⇒ the evaluated path
  is exactly the vnode's canonical path: `…/Documents`, `…/Documents/` and `…/Documents/.` all resolve
  to the directory vnode and hit the anchored deny regex; `…/Documents/.sbx_rw` resolves to the file
  vnode, matches the allow regex and none of the deny regexes.
- sbx.m:645-691 loop: unchanged since R24 (reviewed there), re-read: dedupe 646; child fit 654-655;
  O_EXCL ⇒ `created` 661-665; EEXIST silent 666; create-failure log 667-668 (NIT-1); issue 670;
  unlink when consumed or created 671-682; success 683-686; bare-directory fallback 688-691.
  sbx.m:968 `errno = 0;` before `issue`.

## Findings

- NIT-1 (optional, consistency): the sbx.m:667-668 `create failed` log still reads `errno` twice
  (`errno, strerror(errno)`), the shape delta 3 just replaced at sbx.m:676-679; sbx.m:572-573
  (`issue failed`, outside this diff) is the same. Harmless on Darwin (`strerror` leaves errno alone for
  known values); a local copy would make the three logs identical. Not a commit blocker.
- NIT-2 (optional, comment): the deny rule reaches the Documents regexes through `_filter20`
  (C:9539, C:9545 → define C:322; `_filter19` at C:339 / C:348) and `_filter18` (C:9534, C:9551).
  Naming C:322 in the sbx.m:499-500 anchor list would make it followable without opening the rule.
  Not a blocker.
- INFO-1: D:23470 is a second, vnode-only check `FUN_9fce9c0(vnode, 0, 0, 0, 0, request_op)` (no
  residual), gated by `uVar17 == 0 && cStack_29a != 0` (a byte of the request descriptor). So the
  create-first step is what the fix stands on; the "issue is still attempted if the create failed"
  branch (parent vnode + residual, evaluated as the child path by FUN_9fd04a8) is best-effort, exactly
  as sbx.m:656-660 says. Expected device log for lane P:
  `own read-write extension: issued+consumed <container>/Documents/.sbx_rw (handle=N)`, no
  `unlink failed`, then `escaped!`.

## Checks

- iOS compile (iPhoneOS15.6 SDK, `-Wall -Wextra` + the project's three `-Wno-unused-*`): 0 diagnostics,
  `-O2` object OK; `-Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes
  -Wconditional-uninitialized`: nothing inside sbx.m:490-749 / 919-962.
- Host ASan harness on verbatim sbx.m:569-697 (`/tmp/sbxr21glm/h/`): A (create + issue OK), P
  (pre-existing file), L (pre-existing symlink) clean; X (create fails EIO, child issue OK): unlink →
  ENOENT, no log line; Y (child denied → directory allowed), G (all denied), F (create OK, all denied →
  child removed): `fd_delta=0`, no leftover child, 0 ASan/LSan errors.
