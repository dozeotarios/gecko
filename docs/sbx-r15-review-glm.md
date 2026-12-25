# sbx.m — review R15 (GLM)

Scope: working tree `/root/gecko/Gecko/kexploit/pe/sbx.m` (uncommitted R15 state) against
the R14 state copy `/tmp/sbxr14/sbx.m`. Plain diff = 39 changed lines in 9 hunks:
sbx.m:210, :217, :225-230 (new), :259, :506-508, :518, :567/:569/:573, :632-636, :907, :921/:923.
`sbx.h` identical; `vfs.m` identical (ignoring whitespace). Source files were not edited.

Method: line-by-line read of every hunk; `/tmp/sbxfix/sbdec/container.sb` structure parsed
(768 top-level forms); sandbox-kext decompile `/tmp/sbxfix/sandbox_decomp.c` D:23354-23558
traced flag by flag; XNU `mkdir1at` read in both trees (xnu-11215.41.3, xnu-10063.101.15);
sbx.m compiled with `-fsyntax-only -x objective-c -fobjc-arc -fblocks -target
arm64-apple-ios14.0 -Wall -Wextra -Werror=implicit-function-declaration` → zero diagnostics;
the touched functions were extracted verbatim into an ASan host harness
(`/tmp/sbxr15/h/harness.c`, `/tmp/sbxr15/h/token.c`, one adaptation: `homeStr.UTF8String`
→ `homeStr->UTF8String`), 16 + 9 scenarios, all rc=0, no ASan report.

## Result

| Sev | Where | What |
|-----|-------|------|
| NIT | sbx.m:635 | comment cites the Documents regex at container.sb:9422; it is at **9420** (9422 is the closing paren of that require-any) |
| INFO | sbx.m:636 | "Creating the dir would add an fs side effect and log a deny report" conflates the two candidates — on a regular container the mkdir can never create (details Q2) |
| INFO | sbx.m:567-569 | if `sandbox_extension_consume` fails without setting errno, the line reports the errno left behind by the issue path |
| INFO | sbx.m:506-508 | flags comment correct; two unstated precisions (class + 0x8 → ENOTSUP; 0x2000 reaches D:23460 only when nothing else is left) |
| INFO | sbx.m:920-924 | success path now explicitly restores the issue path's leftover errno (no caller reads it; unchanged behaviour) |

**Withdrawn:** the R14 GLM NIT ("the deny is Persona-only") was wrong — see Q2.

## Q1 — edits 1-7

1. **No-mkdir comment (sbx.m:632-636) — substance VERIFIED, one line cite wrong.**
   `(_g1 "")` at container.sb:10261 binds to the define at **9411-9423**; the Documents regex
   `^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$`
   is at **9420** (not 9422). "PersonaVolumes Documents regex is at 10267" ✓. The rule range
   10251-10276 ✓ (top-level form 10251-10276).
2. **key_bucket early -1 returns (sbx.m:210, :217) — VERIFIED.** Both now
   `{ if (out && outsz) out[0] = 0; return -1; }`. The third -1 return (:205) runs before any
   byte is stored, so `out` is still "" from :204. Harness `kbtests`: 1155 cases, **0 fails**
   (R14: 4 expected fails on the non-printable case); non-printable key → `b == -1`,
   `strlen(out) == 0`, terminator intact, for out sizes 1…64.
3. **score_ext_set (sbx.m:259) — VERIFIED.** `int hb2 = key_bucket(S(rd64(nb,
   OFF_NODE_KEY)), NULL, 0);` — every write in key_bucket is behind `out && outsz`
   (:204, :210, :214, :217, :219), so NULL/0 never stores. Harness `score` (ASan): good table
   score=4 nodes=1 fileexts=1; key with a non-printable byte → 0; key pointer outside mapped
   memory → 0; NULL key pointer → 0; empty class name in bucket 8 with no extensions →
   score=2; fails=0.
4. **djb2_str (sbx.m:225-230), used at :518 — VERIFIED.** Same loop as key_bucket's :218
   (`h * 0x21 + byte`, start 0x1505). Parity test over 7 names (empty, "a", both class names,
   the 58-char exception class, punctuation, digits): `key_bucket(out) == key_bucket(NULL, 0)
   == djb2_str % 9` for all; djb2("com.apple.sandbox.container") = 0x5624b9f2 → bucket 6.
5. **errno capture — VERIFIED**, details Q3.
6. **EINVAL (sbx.m:907) — VERIFIED.** `sbx_issue_token(NULL, "/x")` and `("cls", NULL)` →
   NULL, errno=22, no free() (harness `null_class`, `null_path`).
7. **Flags comment (sbx.m:505-508) — VERIFIED against the decompile.** User flags `F`
   (`uStack_2c8`, `uVar28 = F` at D:23355):
   - D:23356-23357 `uVar49 = F & 0x10; uVar43 = F & (uVar49 ^ 0xfffffffffffffffd);` → clears 0x2 and 0x10
   - D:23361-23365 bit 0x40 → `uVar43 & ~0x42`, flag stored in a field
   - D:23366-23377 bit 0x4: class (`uVar17 != 0`) → cleared, `uVar21 = 4` (D:23369); file → `uVar43 = 0x2d` ENOTSUP (D:23373-23376)
   - D:23380-23385 bit 0x8: class → `goto LAB_…ffe4` ENOTSUP (D:23381); file → cleared, `uVar21 |= 8` (D:23383)
   - D:23391 `uVar50 = uVar43 & (uVar43 & 0x4000 ^ 0xffffffffffffffdf);` → clears 0x20 and 0x4000; D:23392-23394 clears 0x8000; D:23395-23398 `uVar4 = uVar50 & 0x2000`, then clears 0x2000
   - D:23402-23404 `if ((uVar50 == 0) && (uVar17 == 3 || (ppppppsVar38 != 0))) { … uStack_310 = uVar4; …`
   - D:23459 `uVar21 = uVar21 | (uint)uStack_310;` D:23460
     `if ((ppppppsVar34 == (short ******)0x0) || ((uVar21 & 0xfffc3fff) == 0)) {`; else D:23555
     `FUN_fffffff009faedec(3,ppppppsVar34,0,"forbidden-issue-extension-with-flags",0);` D:23557-23558 `lVar36 = 0; uVar43 = 1;`

   So exactly 0x4 (class), 0x8 (file) and 0x2000 of the caller's flags can reach the check →
   the comment is correct. Precisions (INFO, optional to add): (i) for class extensions 0x8 is
   ENOTSUP at D:23380-23381, the mirror of the file + 0x4 case the comment cites; (ii) 0x2000
   enters `uVar21` only through `uStack_310 = uVar4` (D:23404), i.e. only when no other
   unconsumed bit remains (`uVar50 == 0`, D:23402).

## Q2 — the dispute: which `(_g1 "")` does the deny at 10251 bind to

**Answer: the define at 9411-9423 (group starting at 9398). The builder and Neon are right;
GLM's R14 NIT was wrong.**

How the decoded file's define order works (`/tmp/sbxfix/sbdec/container.sb`, 14820 lines,
768 top-level forms):
- It is a sequence of top-level Scheme forms. `(define (_gN _) …)` is a top-level function
  definition; the names restart in each of five groups — `_g0` is redefined at lines **30,
  8715, 9398, 10278, 10979** — and each group is immediately followed by the rules that use
  it. A `(_gN "")` reference binds to the latest definition **above** it.
- Group C defines `_g0`..`_g19` at **9398-9674**, then its rules: `(allow file-write-create`
  **9675-10238**, `(deny file-write-create` **10239-10250**, `(deny file-write-create`
  **10251-10276**. Group D defines `_g0`..`_g15` at **10278-10510** and serves the rules that
  follow (its `_g1`, the iTunes regex, is used at 10309, 10313, 10325, 10336 next to
  `signing-identifier "com.apple.itunesu"` / `"com.apple.iBooks"` and the iTunes_Control regex
  at 10321, 10331, 10340).
- `_g1` is defined at 35, 8717, 9411, 10280, 10990. For the form 10251-10276 the latest
  definition above it is **9411**; 10280 comes after the rule and cannot be its binding.
- Definitions precede uses in this file, nothing is hoisted: all 129 `(_gN "")` references
  have a definition above them (0 without), and the first group's rules (lines 653-757) use
  `_g37`, `_g41`, `_g42`, which no later group defines (later groups stop at `_g15`/`_g19`).
- The rule group 9675-10276 uses `_g16`, `_g18`, `_g19`; at that point only the block at
  9398-9674 provides them (the previous group tops out at `_g15`, 8947) → the whole group,
  including the deny at 10251, is scoped to group C.
- Semantic cross-check: 10257-10271 is `(require-all (subpath "/private/var") (require-any
  (_g0 "") (_g1 "") (require-all (subpath "/private/var/PersonaVolumes") (require-any (_g1 "")
  (regex …Library…$) (regex …(/Documents|/Documents/Inbox)$)))))`. The Persona alternatives at
  **10266-10267** are the PersonaVolumes twins of group C's regexes at **9419-9420** (those are
  anchored on `/private/var/(mobile|euser[0-9]+|UUID|Users/x)/Containers/…` and do not match
  `/private/var/PersonaVolumes/…`) — a construction that only makes sense if `_g1` is group
  C's. With the iTunes `_g1` the rule would deny nothing under Documents at all and the
  Persona Documents regex would have no non-Persona counterpart.

Is the deny real for `/private/var/mobile/Containers/Data/Application/<UUID>/Documents` with
the container extension held? **Yes.** `(extension "com.apple.sandbox.container")` 10255 ✓;
`(subpath "/private/var")` 10258 ✓; `(_g1 "")` 10261 → 9411-9423 =
`(require-all (require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}")) (require-any
(_g0 "") <Library regex 9419> <Documents regex 9420> <Snapshots regex 9421>))`: the path is
under `${HOME}` (the data container, 9645-9646 shows the same HOME convention) and matches
9420 exactly. The deny is placed after the allow at 9675-10238 like its sibling at 10239, so
it is the last matching rule.

What an `mkdir(<container>/Documents)` would therefore do (xnu-11215.41.3
bsd/vfs/vfs_syscalls.c; xnu-10063.101.15 has the same lines at 9708-9709 / 9724):
- directory present → `vp = nd.ni_vp; if (vp != NULL) { error = EEXIST; goto out; }`
  (**:9826-9829**) — before `vn_authorize_mkdir` (**:9842**), so no sandbox evaluation and no
  report. `NAMEI_COMPOUNDMKDIR` (:9816) changes nothing here: `namei_compound_available`
  honours only `NAMEI_COMPOUNDOPEN` (bsd/vfs/vfs_lookup.c:604-611).
- directory missing → `vn_authorize_mkdir` (:9842) → `mac_vnode_check_create`
  (bsd/vfs/vfs_subr.c:8575-8576) → the deny → EPERM, plus a sandbox deny report (the rule has
  no `(with no-report)`); the re-lookup at :9843-9864 gets ENOENT and keeps EPERM.
So on a regular container the old mkdir could never create anything. The "fs side effect"
part of the comment applies only to candidate 1 under a guest-container runtime: that path
(`<HOST>/Documents/Data/Application/<GUEST>/Documents`) does not match the anchored regex at
9420, and the allow regex at container.sb:9650 (`…/Data/[^/]+/[^/]+((/tmp|/Library)|/Documents)(/|$)`,
inside `_g17` 9642-9652) lets the directory be created under the host container. (INFO for
sbx.m:636 — one sentence would cover both cases.)

## Q3 — errno capture

`sbx_consume_own_readwrite`, sbx.m:567-573:
`int err = errno;` (:567) · `int64_t handle = consume(token);` (:568) ·
`if (handle < 0) err = errno;` (:569) · `free(token);` (:570) · failure log uses
`err, strerror(err)` (:572-573).
- handle < 0: the value is read before `free()`; the harness's `free()` sets errno=77 after
  every call and that value never reaches the log (harness `consume_fail_set`: log
  `errno=13: Permission denied`).
- handle >= 0: `err` is unused, nothing else changed, no warning (`-Wall -Wextra` clean; the
  extracted code also passes `-Werror`). Harness `consume_ok`: `issued+consumed /p (handle=7)`.
- Residual (INFO): if `sandbox_extension_consume` returns < 0 **without** setting errno, the
  log shows the errno left behind by the issue path — which sbx.m:920-923 now deliberately
  preserves. Harness `consume_fail_noset`: `errno=3: No such process` (the fake issue's
  leftover); main harness `consumefail`: `errno=2` (the fake realpath's ENOENT). Optional:
  `errno = 0;` immediately before :568 so that case reads 0 instead of a stale error.

`sbx_issue_token`, sbx.m:917-924:
- `strdup == NULL`: errno = ENOMEM as set by strdup, saved at :921, restored at :923 after
  `free(token)` → the caller sees ENOMEM; exactly one free (harness `strdupnull`: errno=12,
  poison 77 suppressed, free_calls=1). **Correct.**
- `issue == NULL`: returns at :918 before any free, errno untouched (harness `issuefail`: EPERM).
- success: `errno = err` re-installs whatever `sandbox_extension_issue_file` left behind
  (harness `success`: errno=3). Same value as before the edit (`free()` does not touch errno
  on Darwin); the only other caller, vfs.m:891-896, tests the pointer and never reads errno on
  a non-NULL token. Harmless (INFO only).

Not verifiable here: whether libsystem_sandbox's `sandbox_extension_consume` / `strdup`
failure paths set errno on iOS — the harness fakes define that behaviour.

## Q4 — new issues introduced by the edits

None found. The diff is confined to the 9 hunks; `sbx.h` and `vfs.m` are unchanged; sbx.m
compiles clean; every touched function runs clean under ASan in both harnesses
(`kbtests`, `score`, `normal`, `normal_rp`, `lc`, `consumefail`, `home_slash`, `home2slash`,
`home_trail`, `rewritten`, `twosl`, `slash`, `nontype`, `longkey`, `long6`, `wrongbucket`,
`garbage`; `null_class`, `null_path`, `nosym`, `issuefail`, `strdupnull`, `success`,
`consume_ok`, `consume_fail_set`, `consume_fail_noset`) with the same candidate outcomes as
R14 (LiveContainer fallback, rewritten-`/` skip, dedupe, corrupt-chain safety).

## Q5 — count

1 NIT + 4 INFO, 0 BLOCKER / 0 MAJOR / 0 MINOR. The R14 GLM NIT is withdrawn. Item 8
(accepted as-is) not re-remarked.

Not verified here: no device run; "last matching rule wins" is the standing assumption used
since R10 (consistent with Apple placing 10239 and 10251 after the allow at 9675).

VERDICT: FINDINGS (1) — 1 NIT + 4 INFO, 0 BLOCKER / 0 MAJOR / 0 MINOR; the R14 GLM NIT ("deny is Persona-only") is withdrawn: `(_g1 "")` at container.sb:10261 binds to the define at 9411-9423 (not 10280), so the deny is real for a normal container.
