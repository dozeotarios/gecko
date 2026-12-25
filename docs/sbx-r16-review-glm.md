# sbx.m — review R16 (GLM)

Scope: working tree `/root/gecko/Gecko/kexploit/pe/sbx.m` (md5 2bb9ec83…, 928 lines) against the
R15 state copy `/tmp/sbxr15/pe/sbx.m`. Diff = 13 changed lines in exactly 3 hunks — sbx.m:508-509,
:568-569, :636-639 — i.e. nothing but the three edits below. `sbx.h` and `vfs.m` are unchanged
(0 changed lines vs the R15 copies). Source files were not edited.

Method: line-by-line read of each hunk; every cited line re-read in the artifacts
(`/tmp/sbxfix/sbdec/container.sb`, `/tmp/sbxfix/sandbox_decomp.c`); sbx.m compiled
`-fsyntax-only -x objective-c -fobjc-arc -fblocks -target arm64-apple-ios14.0 -Wall -Wextra
-Werror=implicit-function-declaration -Werror=objc-method-access` → rc 0, 0 diagnostics
(also with `-Wunused-but-set-variable`); the touched functions re-extracted verbatim from the
R16 file (12 blocks, byte-compared against sbx.m; the one harness adaptation is
`homeStr.UTF8String` → `homeStr->UTF8String`) and run under ASan: 16 main scenarios
(`/tmp/sbxr16/h/harness.c`, all exit 0) + 9 token scenarios (`/tmp/sbxr16/h/token.c`, all rc=0),
no ASan report.

## Q1 — are edits 1-3 correct?

**Edit 1 — no-mkdir comment (sbx.m:634-639): CORRECT.**
- "container.sb:10251-10276" ✓ — `(deny file-write-create` opens at 10251, the form closes at 10276.
- "its (_g1 "") at 10261" ✓ — line 10261 is `(_g1 "")`.
- "is the define at container.sb:9411-9423" ✓ — 9411 `(define (_g1 _)`, 9423 `))`.
- "Documents regex at 9420" ✓ — 9420 is
  `^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$`
  (the R15 "9422" is gone; 9422 is the closing paren).
- "the PersonaVolumes Documents regex is at 10267" ✓ — 10267 is
  `^/private/var/PersonaVolumes/[^/]+/Containers/Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$`.
- "A missing dir would be denied (EPERM + deny report); an existing one stops at EEXIST." ✓ —
  xnu-11215.41.3 bsd/vfs/vfs_syscalls.c `mkdir1at`: `if (vp != NULL) { error = EEXIST; goto out; }`
  at :9826-9829 runs before `vn_authorize_mkdir` at :9842, so an existing dir never reaches the
  sandbox check and produces no report; a missing one is evaluated, hits the deny (extension at
  10255, subpath at 10258, `(_g1 "")` at 10261 → 9415 `${HOME}` subpath + regex 9420) and gets
  EPERM plus the report (no `(with no-report)` on the rule).
- "Only candidate 1 (guest-container path) could create one." ✓ — under a guest-container
  runtime candidate 1 is `<HOST>/Documents/Data/Application/<GUEST>/Documents`, which does not
  match the anchored regex at 9420 (after `Data/[^/]+/[^/]+` it demands `/Documents$`), while the
  allow regex at container.sb:9650 (`…/Data/[^/]+/[^/]+((/tmp|/Library)|/Documents)(/|$)`, inside
  `_g17` 9642-9652) permits creation under the host container. On a regular container candidate 1
  equals candidate 2 and is covered by the deny, so it could never create anything.

**Edit 2 — `int err = 0; errno = 0;` before consume (sbx.m:568-575): CORRECT.**
- Placement: after the `!consume` early return (:563-566, errno untouched there) and the
  issue-failure return (:557-561, errno from `sbx_issue_token`), directly before
  `int64_t handle = consume(token);` (:570). `if (handle < 0) err = errno;` (:571) reads errno
  before `free(token)` (:572); the log uses `err, strerror(err)` (:574-575). `err` is
  initialised, read on the failure path, unused on success — no warning.
- Only caller is sbx.m:640 (`if (sbx_consume_own_readwrite(path) == 0)`); nobody reads errno on
  a successful return, so zeroing it has no visible effect off the failure path.
- Harness (poisoning `free()` sets errno=77 after every call): `consume_fail_set` →
  `consume failed for /p (handle=-1, errno=13: Permission denied)`;
  `consume_fail_noset` → `errno=0: Success` (R15: the stale `errno=3` from the fake issue path);
  main-harness `consumefail` → `errno=0: Success` (R15: stale `errno=2` from the fake realpath);
  `consume_ok` → `issued+consumed /p (handle=7)`, free count 2 (sbx.m:922 + :572); value 77 never
  appears in any log. The R15 INFO (stale errno when consume sets none) is closed.

**Edit 3 — flags comment (sbx.m:508-509): CORRECT.**
- "for file extensions flag 0x4 is refused earlier with ENOTSUP (0x2d) — D:23366-23376": D:23366
  `if (((uint)uVar43 >> 2 & 1) != 0) {`, D:23367-23372 class branch (`uVar21 = 4` at D:23369),
  D:23373-23375 `LAB_fffffff009fcffe4: lVar36 = 0; uVar43 = 0x2d;` for files.
- "and for class extensions flag 0x8 — D:23380-23381": D:23380
  `if (((uint)uVar43 >> 3 & 1) != 0) {`, D:23381 `if (uVar17 != 0) goto LAB_fffffff009fcffe4;`
  → the same `uVar43 = 0x2d` (ENOTSUP) block; files continue at D:23382-23383 (`uVar21 |= 8`).
- Rest of the comment unchanged and still matches D:23391-23404 / D:23459-23460 / D:23555-23558
  (R15 trace).

## Q2 — anything NEW introduced by these edits?

Nothing found.
- Behaviour change is confined to the failure log of `sbx_consume_own_readwrite` (and the
  caller-visible errno after a failed consume, which now equals what the log prints). Issue path,
  `!consume` path, success path, candidate construction and order are untouched.
- Compile: zero diagnostics for the iOS target. ASan: 16 main scenarios
  (`kbtests` cases=1155 fails=0, `score` fails=0, `normal`, `normal_rp`, `lc`, `consumefail`,
  `home_slash`, `home2slash`, `home_trail`, `rewritten`, `twosl`, `slash`, `nontype`, `longkey`,
  `long6`, `wrongbucket`, `garbage`) and 9 token scenarios
  (`null_class`, `null_path`, `nosym`, `issuefail`, `strdupnull`, `success`, `consume_ok`,
  `consume_fail_set`, `consume_fail_noset`) all pass with the R15 outcomes unchanged
  (`lc` still falls back from the HOME-derived candidate to the container path; `normal_rp`
  still retries with the realpath; dedupe / rewritten-`/` skip / corrupt-chain safety intact).
- Comments only in edits 1 and 3; no code touched there.

## Q3 — count

0 BLOCKER / 0 MAJOR / 0 MINOR.

INFO (no change requested):
- sbx.m:574-575 — when consume fails without setting errno the line reads `errno=0: Success`,
  which is the stated intent; if a reader finds it odd, `errno=0 (unset)` would say the same.
- sbx.m:634-635 — ".../Documents$" abbreviates the regex at 9420, which also covers
  `/Documents/Inbox$`.

VERDICT: PASS (0 findings)
