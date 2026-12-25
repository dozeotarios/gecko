# R13 re-review (GLM) — Lane P fixes after R12

Scope: working-tree diff `git -C /root/gecko diff` (Gecko/kexploit/pe/sbx.m, sbx.h,
vfs.m) against BRIEF-R13-REVIEW.md. Read-only; no source file edited.

Method
- Diff read in full (`git diff --stat`: sbx.h +5, vfs.m 23 (+8/-15), sbx.m 213 (+193/-20)).
- Decompile checks in /tmp/sbxfix/sandbox_decomp.c (`D:<line>` below).
- Compile check, scratch copy /tmp/sbxr13/pe, clang-17, `-fsyntax-only -x objective-c
  -fobjc-arc -fblocks -Wall -Wextra -target arm64-apple-ios14.0 -isysroot
  /opt/theos/sdks/iPhoneOS15.6.sdk`: **sbx.m exit 0, zero diagnostics**. vfs.m
  cannot be translated on this box (missing third-party headers `choma/Fat.h`,
  `xpc/xpc.h`, unrelated to the change), so its changed region (vfs.m:773-794) was
  compiled as a stand-alone TU against the real sbx.h with `-Wall -Wextra -Werror`:
  **exit 0 as C and as Objective-C**.
- Host harness /tmp/sbxr13/h/harness.c: the real `sbrd`, `sbrd_str`, `rd64`,
  `read_ext`, `key_bucket`, `container_path_from_ext_set`,
  `sbx_consume_own_readwrite`, `sbx_issue_own_readwrite` copied verbatim from
  sbx.m (only `homeStr.UTF8String` -> `homeStr->UTF8String` so it is plain C),
  the real sbx.h included, fake kernel memory + ASan, 10 scenarios (table below).

## Result

All 8 R12 items are fixed in the working tree and the fixes are correct. Nothing
blocking was introduced. 3 NITs and 3 INFOs, none of which changes behaviour.

| Sev | Where | What |
|---|---|---|
| NIT | sbx.m:500-502 | Comment citations off: the caller-flag check is at **D:23460**, not D:23455; the EPERM return (log `"forbidden-issue-extension-with-flags"`, `uVar43 = 1`) is at **D:23555-23558**, not D:23460. The check is `(caller unsandboxed) \|\| (flags & 0xfffc3fff) == 0`; the unsandboxed-caller bypass is not mentioned (irrelevant here, Gecko is sandboxed). Substance correct. |
| NIT | sbx.m:549-552, 619-631 | In the LiveContainer case the expected rejection of candidate 1 is logged as an error (`issue failed for <guest HOME>/Documents (errno=1: Operation not permitted)`) right before the success line. Cosmetic: an operator reading the log sees a failure for the path that was never going to work. Optional: drop candidate 1 when it does not end in `/Containers/Data/Application/<UUID>/Documents`, or log that attempt at info level. |
| NIT | sbx.m:512-544, vfs.m:16 | `container_path_from_ext_set` walks all 9 class buckets although the wanted class always hashes to one bucket (hash the local literal once, walk that bucket only). Hygiene only, same walk cost as `rewrite_table`. vfs.m:16 `<dlfcn.h>` is now unused (its only users, the `dlopen`/`dlsym` calls, moved to sbx.m). |
| INFO | sbx.m:202-224, 520-522, 383/394 | `key_bucket` never NUL-terminates `out` for a class name of 40+ bytes. Safe at the new call site: `strcmp` against the 27-byte literal stops at the first mismatch (index 27), so the read cannot leave `name[40]` (ASan scenario `longkey`, 58-byte class name: clean). `rewrite_table` prints `key` with `%s` (sbx.m:394) and has the same latent exposure for 40+ byte class names — pre-existing, log-only. |
| INFO | sbx.m:621-623 | The comment is accurate and corrects my own R12 MINOR-3: the kernel's issue path falls back to the parent vnode on ENOENT (D:3259-3280: truncates at the last `/`, re-looks-up the parent, keeps the leaf as suffix), so the issue did not *require* `Documents` to exist. The mkdir is harmless (EEXIST in every real container) and makes `has_id` 1. |
| INFO | sbx.m:526-535 | The first type-0 extension of the container class wins. A container-class extension for a sub-path (Gecko issues none; the R10 device dump holds exactly one) would give a non-matching candidate: mkdir of a stray `Documents` there, then EPERM, then "NOT applied". Fails closed. |

## Q1 — are the 8 items fixed, and correctly

1. **Log ordering — fixed.** `int64_t handle = consume(token);` (sbx.m:560),
   `free(token);` (561), `if (handle < 0) { sbx_log("consume failed …"); return -1; }`
   (562-566), and only then `sbx_log("issued+consumed …")` (567) and `return 0` (568).
   Harness `consumefail`: only "consume failed" is logged, return -1, and the next
   call retries (no `issued`).
2. **realpath failure — fixed.** `if (!realpath(home, container))` (sbx.m:592) now
   builds `"/private" + home` when `home` starts with `/var/` (593-595), else the raw
   value; `cn` is bounds-checked (595) and an empty `container` skips the candidate
   (597). Trailing slashes stripped (599). The kernel canonicalises the path itself
   (`FUN_fffffff009faf05c` -> `FUN_fffffff009faeedc`, D:3256, D:3293), so the prefix
   is belt-and-braces. Harness `normal` (realpath fails): candidate is
   `/private/var/mobile/Containers/Data/Application/<UUID>/Documents`.
3. **mkdir before issue — fixed.** `mkdir(path, 0755)` (sbx.m:624), `EEXIST` ignored,
   other errors logged and execution continues (624-627); it runs inside the
   candidate loop before `sbx_consume_own_readwrite(path)` (628). errno is read
   directly after the failing call. Side effects are confined to the app's own
   `Documents`.
4. **Dead define — fixed.** `grep -rn MAC_SYS_SANDBOX_EXTENSION_ISSUE Gecko` = 0;
   replaced by an explanatory comment (sbx.m:25-27).
5. **Typedefs — fixed.** `sbx_consume_fn` / `sbx_release_fn` defined once
   (sbx.h:14-15, byte-identical to the removed `sandbox_consume_t` /
   `sandbox_release_t`), used at sbx.m:554 and vfs.m:779-780, 792-793. No other
   definition of either old or new name remains (grep over Gecko).
6. **Flags comment — fixed in substance** (see the NIT for the line numbers):
   `0xfffc3fff` has zero bits only at 14 and 15, so `flags & 0xfffc3fff == 0` is
   false for 0x4, 0x8 and 0x2000: a sandboxed caller gets EPERM, flags = 0 passes
   (D:23460, D:23555-23558).
7. **LiveContainer / overridden HOME — fixed.** `sbx_issue_own_readwrite(ext_set)`
   (sbx.m:669) builds up to two candidates: HOME-derived (578-603), then
   `container_path_from_ext_set` (608-615). Harness `lc`: HOME =
   `<host>/Documents/Data/Application/<guest>` -> issue fails -> candidate 2
   `<host>/Documents` issued and consumed, return 0. This is the right source: the
   rule is `(subpath "${HOME}")` AND the anchored regex (container.sb:296-305, via
   `_g15` :307-321), and the kernel's `${HOME}` is the container the
   `com.apple.sandbox.container` extension names, not the guest value.
8. **Probe file — unchanged, as accepted.** sbx.m:677 still opens
   `/var/mobile/.rooootwashere` with 0644 as the app user.

## Q2 — `container_path_from_ext_set` (sbx.m:509-544)

- **Class key**: exact `strcmp(name, "com.apple.sandbox.container")` (522); the
  executable class and every other class are excluded by name, not by position.
- **Bucket walk / key_bucket**: all 9 buckets (512), head read with `sbrd(…, 8)`
  (514), pointer unslid with `S()` (515), chain bounded by `MAX_NODES` (128) and
  `K(node)` (516), node header read with `sbrd(node, nb, 0x18)` (518, failure ->
  break), `kb == b` required (522) exactly as `rewrite_table` (sbx.m:385-387).
- **Type-0 path read**: `read_ext` reads 0x20 bytes at `ext+0x30` (sbx.m:185-187),
  so `f[0x06]` = type (0x36), `f[0x10]` = path pointer (0x40), `f[0x18]` = pathlen
  (0x48). `EXT_TYPE_FILE` (0) required (528), `K(p)`, `l > 0`, `l < outsz` (531,
  outsz = PATH_MAX), string read with `sbrd_str` (532, chunk-shrunk by
  `ds_isvalid`), accepted only if length > 1 and absolute (533).
- **Wrong path**: a rewritten `/` has length 1 and is skipped (533); the loop then
  takes the next type-0 extension. Harness `twosl` (first ext `/`, second real):
  second used. `nontype` (first ext type 3): skipped. `rewritten` (only `/`):
  no candidate, "no candidate path", -1.
- **Trailing slash**: stripped in the caller (612) before `/Documents` is appended.
  Harness `slash` (`…<UUID>//`): candidate ends in `<UUID>/Documents`.
- **Short / corrupt chain**: harness `garbage` (bucket head outside mapped memory,
  key pointer outside mapped memory, self-referencing node chained from a second
  node): no ASan report, returns false. Every dereference is behind
  `K()` + `ds_isvalid` + `sbrd`; both loops are count-bounded, so a cycle ends
  after 128 / 32 iterations.

## Q3 — candidate loop (sbx.m:618-636)

- **Ordering**: mkdir (624) precedes the issue attempt (628) for each candidate.
- **Duplicate skip**: `strcmp(cands[i], cands[i-1]) == 0` (619); with two slots an
  adjacent compare is complete. Harness `normal`: candidate 2 equals candidate 1
  and is skipped — exactly one `mkdir` and one `issue`, on the HOME path, i.e. the
  R11 behaviour when HOME is normal. It also means a failed candidate 1 is not
  retried through an identical candidate 2.
- **`issued`**: `static bool issued` (572), set only inside the success branch
  (629) and returned immediately (630). Harness `normal` call 2: no further call.
- **Retry after a rewrite**: lane P runs before `rewrite_table` (sbx.m:669 vs 672),
  so on a first call the container extension still carries its real path. On a
  later call it is `/` (length 1) and is skipped, so candidate 2 can never become
  `/Documents`.
- **No regression**: HOME-derived candidate is built first (578-603) and tried
  first; candidate 2 is only read from kernel memory, never attempted first.

## Q4 — typedef move and vfs.m

- No ABI change: the two function-pointer types are byte-identical to the ones
  removed from vfs.m; storage-class `static` and initialisers unchanged
  (vfs.m:779-780); casts unchanged (792-793).
- `sbx_sandbox_sym` is declared in sbx.h:23 and defined at sbx.m:468 with C
  linkage. vfs.m already linked against sbx.m (`sbx_issue_token`, vfs.m:892), so
  this is not a new cross-file dependency.
- Compiles clean (see Method). sbx.m needs no new declaration beyond
  `#include <sys/stat.h>` (sbx.m:17) for `mkdir`.

## Q5 — anything new

- **Memory**: 2 KiB `cands` + two PATH_MAX locals (sbx.m:575, 591, 609) in one
  frame; fine on the 512 KiB GCD thread GeckoManager.swift:1340-1352 uses. All
  string writes go through `snprintf` with checked results (601-602, 613-614).
- **Ordering**: lane P still runs after `find_sandbox` and before `rewrite_table`
  and the probe (sbx.m:669-677); the failure line now carries the lane state
  (sbx.m:686-687).
- **Logs**: bounded, at most one mkdir line and one failure line per candidate.
- **Bounds**: see Q2. Kernel reads are the same primitives and the same gating as
  `rewrite_table`.
- `homeStr` (strong ARC local) outlives every use of `home` (578-603).

## Harness results (verbatim sbx.m code, ASan, no report in any scenario)

| Scenario | Setup | Result |
|---|---|---|
| normal | HOME `/var/mobile/…/<UUID>`, realpath fails | realpath, mkdir(c1), issue(c1); ret 0; second call: no new call |
| lc | HOME `<host>/Documents/Data/Application/<guest>` | mkdir(c1), issue(c1) EPERM, mkdir(c2), issue(c2); ret 0 |
| consumefail | consume returns -1 | ret -1, "consume failed" only, second call retries |
| rewritten | container ext `/` | no candidate, ret -1 |
| twosl | container exts `/` then real | second used, ret 0 |
| slash | container path with `//` suffix | stripped, ret 0 |
| nontype | first ext type 3 | skipped, second used, ret 0 |
| garbage | bad bucket head, bad key pointer, cycle | no candidate, ret -1, no crash |
| longkey | 58-byte class name in another bucket | no over-read, ret -1 |

Not reproducible in the harness (real `realpath` is replaced): the iOS
`realpath(3)` implementation and the Xcode build flags.

## Not verified here

- Device behaviour (no device run in this round): the LiveContainer candidate is
  verified against the decompile, the profile text and the harness only.
- `project.pbxproj` compiler flags (file not in scope); the compile check used
  `-Wall -Wextra` with the flags listed above.

VERDICT: FINDINGS (3) — 3 NIT + 3 INFO, 0 BLOCKER / 0 MAJOR / 0 MINOR; all 8 R12 items verified fixed and correct, no regression found.
