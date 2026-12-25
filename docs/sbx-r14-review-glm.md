# R14 re-review (GLM) — Lane P after R13

Scope: working-tree changes in /root/gecko/Gecko/kexploit/pe/ (sbx.m, sbx.h, vfs.m,
all uncommitted) against BRIEF-R14-REVIEW.md, read-only; no source file edited.

Method
- R13 -> R14 delta obtained by diffing the current files against the R13 copies in
  /tmp/sbxr13/pe (sbx.m 22 lines removed / 22 added, all inside the 8 items; sbx.h unchanged; vfs.m: only
  `#include <dlfcn.h>` removed — `diff -w` shows exactly that one line).
- Decompile checks in /tmp/sbxfix/sandbox_decomp.c (`D:<line>`).
- Sandbox profile: /tmp/sbxfix/sbdec/container.sb, baseline.sb, platform.sb.
- XNU: /tmp/sbxfix/xnu/xnu-11215.41.3/bsd/vfs/vfs_syscalls.c (mkdir path).
- Compile check: sbx.m with clang-17 `-fsyntax-only -x objective-c -fobjc-arc
  -fblocks -target arm64-apple-ios14.0 -isysroot iPhoneOS15.6.sdk -Wall -Wextra
  -Werror=implicit-function-declaration -Werror=objc-method-access` → **exit 0,
  zero diagnostics**. vfs.m still cannot be translated on this box (missing
  third-party headers `choma/Fat.h`, `xpc/xpc.h`, unrelated), so its changed
  region (vfs.m:772-793) was compiled as a stand-alone TU against the real sbx.h
  with `-Wall -Wextra -Werror`: **exit 0 as C and as Objective-C**.
- Host harness /tmp/sbxr14/h/harness.c: `sbrd`, `sbrd_str`, `rd64`, `read_ext`,
  `key_bucket`, `container_path_from_ext_set`, `sbx_consume_own_readwrite`,
  `sbx_issue_own_readwrite` extracted verbatim from the current sbx.m (only
  `homeStr.UTF8String` -> `homeStr->UTF8String`), fake kernel memory, fake
  issue/consume/realpath/mkdir, ASan. 16 scenarios + a key_bucket unit test.

## Result

All 8 R13 items are implemented in the working tree; 7 are correct, and item 1 is
correct in code but its justifying comment attributes the mkdir removal to a
sandbox rule that does not say what the comment claims. Nothing blocking.

| Sev | Where | What |
|---|---|---|
| NIT | sbx.m:625-627 | **Wrong justification for "No mkdir".** The comment says container.sb:10251-10263 denies `file-write-create` on `.../Documents$` while the container extension holds. That deny rule is real but its `Documents$` regex (container.sb:10267) is one alternative of a `require-all (subpath "/private/var/PersonaVolumes")` group (10262-10266): it only applies to **Persona** volumes. The other alternatives of the rule (`_g0` 10278-10279, `_g1` 10280-10284) match only `…/iTunes_Control/…/MediaLibrary.sqlitedb`-style paths. No rule in container.sb / baseline.sb / platform.sb denies creating `<data container>/Documents`; it is **allowed** by container.sb:10022-10026 via `_g18` (9653-9672) -> container extension -> `_g17` (9642-9652) -> regex at 9650 (`…/Data/[^/]+/[^/]+…/Documents(/|$)`). So the old mkdir would have returned EEXIST (dir present) or created it (dir absent) — no EPERM, no deny report — on a regular container. The removal is still right, for the reasons below. This repeats the misreading in Neon's R13 FINDING 1, which the fix adopted. Suggested wording: "No mkdir: Documents normally exists, and when it does not, issue still succeeds — on ENOENT the kernel falls back to the parent vnode for the full path (D:3259-3280). Creating it would only add a filesystem side effect, and in a guest-container runtime a stray directory under the host app's Documents." |
| INFO | sbx.m:210, 217 | On the two mid-key `-1` returns of `key_bucket` (kernel read failure, non-printable byte) `out` holds the characters written so far followed by whatever was in the buffer, terminated at `out[outsz-1]` — bounded, never over-read, but not an empty string. No caller reads `out` after a `-1` (rewrite_table logs only for `kb >= 0`; container_path needs `kb == b`), so this is invisible today. If a future caller does, set `out[0] = 0` before those returns. |
| INFO | sbx.m:512-514 vs 218 | The bucket is computed with an inline djb2 loop that duplicates the hash inside `key_bucket`. Two copies of one constant-time formula must now change together; a small `djb2()` helper would remove the duplication. |
| INFO | sbx.m:563-566 | `errno` in the consume-failure line is read after `free(token)` and is meaningful only if `sandbox_extension_consume` sets errno on a negative return (not verified here; the dylib is not on this box). In the harness (fake consume sets no errno) the line prints the stale ENOENT from the earlier `realpath`. Saving `int e = errno;` right after `consume()` would make the line self-consistent. |
| INFO | sbx.m:500 | "refuses non-zero flags with EPERM" is broader than the code: `(flags & 0xfffc3fff) == 0` (D:23460) refuses bits 0x0000c000 and 0xffff0000; low bits (0x1-0x3fff, e.g. 0x4 for file extensions) pass this check and are handled per extension class afterwards. Substance of the comment (pass 0) is unaffected. |

## Q1 — item by item

1. **mkdir removal** — code correct, comment wrong (NIT above).
   - Dropping the call is right regardless of the profile reading: the issue
     path does not need the directory. `sandbox_extension_issue_file` ->
     FUN_fffffff009faf05c looks the path up with `func_0xfffffff00800292c`
     (D:3258); on error 2 (ENOENT, D:3259) it truncates at the last `/`,
     re-looks-up the parent, restores the `/` (D:3269-3273) and proceeds with
     the **full** path, so the token still names `<container>/Documents` and
     matches container.sb's anchored rule; rewrite_table then rewrites the new
     entry to "/" (unchanged, sbx.m:383-387). One level of fallback only
     (D:3283); the parent of `…/Documents` always exists for a live container.
   - What is actually removed: a filesystem write attempt from inside the
     sandbox on every call, a potential stray `<host>/Documents/Data/Application/
     <GUEST>/Documents` under LiveContainer (candidate 1), and a second
     evaluation of the `file-write-create` rules — none of which the feature
     needs.
   - Neon's compound-mkdir mechanism is real but not triggered here:
     xnu-11215.41.3/bsd/vfs/vfs_syscalls.c:9816 sets `NAMEI_COMPOUNDMKDIR`,
     :9842 `vn_authorize_mkdir` runs before the EEXIST check at :9843-9864, so
     an unauthorized mkdir on an existing directory reports EACCES/EPERM first.
     With the allow at container.sb:10022-10026 matching, that branch is not
     taken on a regular container. On a guest-container HOME path no allow
     matches, so the old mkdir *there* would have produced a deny report on an
     existing directory — which is one more reason the removal is right.
   - `#include <sys/stat.h>` dropped (sbx.m:17); compile clean, no remaining
     `mkdir`/`stat` use in sbx.m (`grep -c 'mkdir(' = 0`).
2. **key_bucket termination** (sbx.m:201-223) — verified at every exit:
   entry `out[0] = 0; out[outsz - 1] = 0;` guarded by `out && outsz` (204);
   writes only when `n + 1 < outsz` (219) so `out[outsz-1]` is never
   overwritten; NUL exit `out[n < outsz - 1 ? n : outsz - 1] = 0;` (214) —
   for keys shorter than `outsz - 1` this is exactly the string end, for longer
   keys it is the truncation point. `outsz == 1` yields `""` (n clamped to 0).
   `char name[40] = {0};` (522) is re-initialised for every node, so no
   previous key leaks into the next comparison (and a 40+-byte key truncated to
   39 characters cannot compare equal to the 27-byte class name because
   `name[27]` is not NUL). Unit test below: 1151 success cases exact.
3. **Flags comment** (sbx.m:500-502) — citations now match the decompile:
   caller check `(ppppppsVar34 == 0) || ((uVar21 & 0xfffc3fff) == 0)` at
   D:23460; EPERM return with log `"forbidden-issue-extension-with-flags"`,
   `lVar36 = 0; uVar43 = 1;` at D:23555-23558; flag 0x4 for a file extension
   (`uVar17 == 0`) returns 0x2d at D:23366-23376, before the caller check.
   Precision remark in the INFO above.
4. **Bucket-6-only walk** — see Q2.
5. **Separator** — see Q3.
6. **Logs and errno** — consume failure now prints `handle`, `errno`,
   `strerror(errno)` (sbx.m:565-566); no-candidate message is accurate for
   both causes (634); `sbx_issue_token` sets `errno = ENOSYS` when the issue
   symbol is missing (906), so the issue-failure line at 552-553 no longer
   prints a stale value in that case. Remark on errno after `free()` above.
7. **vfs.m `<dlfcn.h>`** — the only use was the removed `dlopen`/`dlsym`; the
   file now has no `dl*` call (the words appear only in the explanatory comment
   at vfs.m:789), and neither Gecko/kexploit/pe/*.h nor Gecko/headers/*.h use
   `dlsym`/`dlopen`/`dladdr` behind that include. Region compiles clean.
8. **R13 NIT-2 (guest-container candidate-1 EPERM line)** — left as is, as the
   brief directs; re-checked that it breaks nothing: in the `lc` scenario the
   expected rejection is logged and candidate 2 then succeeds (exit 0, no ASan
   report).

## Q2 — does walking only bucket djb2(class) % 9 keep the class findable?

Yes. The old loop tested `kb == b` for every bucket it visited, i.e. a node could
only match when its key hashed to the bucket it was stored in; a "class node
stored elsewhere" was already unreachable, and the kernel's insertion uses
`djb2(key) % 9` for the bucket (R10 device dump: the container class node sits in
bucket 6; `djb2("com.apple.sandbox.container") = 0x5624b9f2 % 9 = 6`). So the
match set is identical and the walk is 9x shorter. `kb == b` (524) is now
redundant but harmless. If the kernel's hash ever differed, the fallback would
be unavailable exactly as before — no regression. Harness: `long6` (four keys of
39/40/41/58 bytes in bucket 6 chained ahead of the node) finds the class;
`wrongbucket` (node in bucket 7) does not find it, same as R13.

## Q3 — single separator with "/" or trailing slashes

Safe by construction and by test. Both sites strip trailing slashes first
(`while (clen > 1 && container[clen - 1] == '/') container[--clen] = 0;`,
sbx.m:601 / 615) and then choose `sep` only from the last remaining character
(602 / 616): for `"/"` `clen == 1`, `container[0] == '/'` → `sep = ""` →
`"/Documents"`; any other path ends in a non-slash → `sep = "/"`. `clen == 0`
cannot occur: candidate 1 is only added when `container[0]` is non-empty (599)
and candidate 2 requires `container_path_from_ext_set` to return 1, which needs
`n2 > 1` (a rewritten "/" entry is rejected). Harness: `home_slash`
(HOME = "/") → `issue("/Documents")`, `home2slash` ("//") → `"/Documents"`,
`home_trail` ("<HOME>///") → `"<CANON>/Documents"`, `slash` (container
extension path ending in "//") and `twosl` → `"<CANON>/Documents"`; no `//`
in any issued path.

## Q4 — anything new broken

No. Full compile of sbx.m is clean; the R14 delta touches only the eight items.
Checked specifically: `strerror` is declared (already used elsewhere in sbx.m);
`errno.h` is included; `free(token)` still runs on every path of
`sbx_consume_own_readwrite`; the early `return NULL` for NULL arguments in
`sbx_issue_token` (898) still leaves errno stale — pre-existing, callers never
log errno for that case.

## Q5 — count

One NIT and four INFOs; no BLOCKER, MAJOR or MINOR. Not a zero-finding pass
because the Q1 question "is the deny at container.sb:10251-10263 real?" is
answered *no* for the path the comment names, and the comment asserts *yes*.

## Harness results (verbatim sbx.m code, ASan, no report in any scenario)

| Scenario | Setup | Result |
|---|---|---|
| kbtests | key lengths 0..80 x buffer sizes 1,2,4,8,16,40,64 (heap, pre-filled 0xAA), two kmem offsets incl. end of kmem, non-printable key, NULL/out-of-range key, NULL out, outsz 0 | 1151 success cases: bucket == djb2%9, content and length exact, `buf[sz-1] == 0`; 4 expected `-1` (non-printable key) |
| normal | HOME = container | issue(`<CANON>/Documents`) ok, consumed |
| normal_rp | realpath fails | issue("/var/mobile/…/Documents") EPERM, then `<CANON>/Documents` ok |
| lc | HOME = guest path | candidate 1 EPERM, candidate 2 ok |
| consumefail | consume returns -1 | `consume failed … (handle=-1, errno=2: …)` on both calls, ret -1 |
| home_slash / home2slash / home_trail | HOME = "/" , "//" , "<HOME>///" | see Q3 |
| rewritten | container entry rewritten to "/" | no candidate, ret -1 |
| twosl / slash / nontype | container path with trailing slashes / non-type node | issue(`<CANON>/Documents`) ok |
| longkey | long key in its own bucket, no class node | no candidate (correct) |
| long6 | long keys in bucket 6 ahead of the class node | class found, issue ok |
| wrongbucket | class node in bucket 7 | no candidate (as R13) |
| garbage | cycle, bad key pointer, bucket head outside kmem | ret -1, no crash |

`mkdir` was called in **no** scenario (`mkdircalls=0` everywhere); all 16 runs
exit 0 with no AddressSanitizer report.

## Not verified here

- On-device run (no device in this review): the real
  `sandbox_extension_issue_file`/`_consume` behaviour and errno on failure, and
  the real djb2 bucket placement, rest on the R10 dump and the decompile.
- vfs.m was not translated in full on this box (third-party headers missing);
  only its changed region was compiled.
- The sandbox-profile reading uses /tmp/sbxfix/sbdec (the iOS 16.7.x set used
  in R10-R13); Persona-volume rules were read, not exercised.

VERDICT: FINDINGS (1) — 1 NIT + 4 INFO, 0 BLOCKER / 0 MAJOR / 0 MINOR; all 8 R13 items verified implemented, item 1 correct in code but justified by a comment that cites a deny rule which only applies to Persona volumes (container.sb:10262-10267); no regression found.
