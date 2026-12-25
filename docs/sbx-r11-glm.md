# R11 — Lane P verification (issue + consume a `com.apple.app-sandbox.read-write` extension for our own `Documents`)

**VERDICT: Lane P VIABLE**

Lane: `sandbox_extension_issue_file("com.apple.app-sandbox.read-write", "<container>/Documents", 0)` →
`sandbox_extension_consume(token)` from inside Gecko, before `rewrite_table()`, so the new file entry is
rewritten to path `"/"` (prefix) and `baseline.sb:4037` allows `file-write*` on any path.

Evidence base: `/tmp/sbxfix/sandbox_decomp.c` (Sandbox.kext, iOS 18.1.1 iphone12b; `D:n` = line n),
`/tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed` (capstone disassembly via
`/tmp/sbxfix/kdis2.py`), SBPL text `/tmp/sbxfix/sbdec/{container,baseline,platform}.sb`,
`/tmp/sbxfix/r9/all/MobileBackup.sb`, the symbolic evaluator `/tmp/sbxfix/sbeval.py` (+ `run_eval.py`,
`run_eval_plat2.py`), the device log (`docs/sbx-diagnosis-glm.md` artefacts) and the current
`Gecko/kexploit/pe/sbx.m` (828 lines).

## 0. Summary of what was checked, and how

| # | Question | Method | Result |
|---|---|---|---|
| Q1 | Which `container.sb` rule admits the issue; macro scope; Documents vs Documents/Inbox | SBPL text (nearest-preceding-`define` scope) + evaluator | **allow** at `container.sb:602`, alternative `:708–:764` (sub-branch `:729–:746`) |
| Q2 | Issue/consume handlers, struct, bucket, lookup, memory | decompile + disassembly | same `ext_set` (`sandbox+0x10`); new node in bucket 0; matcher accepts it |
| Q3 | API surface, flags, return, syscall op, entitlement | decompile of the mac_syscall dispatcher `case 5/6/7` | flags **0**, handle ≥ 1, no entitlement check |
| Q4 | Does the evaluator accept the probe path with the new node; earlier denies | evaluator, chain container → platform → baseline | **allow** `[baseline:4037]` create/data/unlink/mode/times |
| Q5 | Ordering vs `rewrite_table` | decompile of `extension_add` + `sbx.m` walk | issue+consume **before** the walk (current code); no mis-scoring |
| Q6 | Entitlement lane realism | `MobileBackup.sb`, exec hook `FUN_9fca574` | allow-default profile exists; AMFI-gated, device-dependent |

## 1. Q1 — the container rule that admits the issue

`file-issue-extension` rules in the chain: `container.sb:602` `(allow …)` (`:602–:1727`),
`container.sb:1728` `(deny …)`, `platform.sb:8314` allow, `platform.sb:10855` deny (the latter only for
classes `com.apple.sandbox.oopjit` / `com.apple.swift-playgrounds.executable` and `(subpath
"/private/var/OOPJit")` — no decision for our request).

Macro scope: `container.sb` is one profile block (`(version 1)` `:1`, `(%extends-builtin "baseline")` `:2`,
`(delegate default)` `:22`). `define` sets start at `:30`, `:8715`, `:9398`, `:10278`, `:10979`; nothing is
defined between `:596` and `:8715`, so at `:602–:764` the active macros are the first set:
`_g13` `:294–:295` = `(subpath "/private/var/PersonaVolumes/[^/]+/Containers/Data/[^/]+/[^/]+/Documents/Inbox")`,
`_g14` `:296–:306` = `(require-all (require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}"))
(require-any (_g13 "") (regex #"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$")))`,
`_g15` `:307–:321` = `(require-all (extension-class "com.apple.app-sandbox.read-write") (require-any (_g13 "") (_g14 "") (require-all (subpath "/private/var/PersonaVolumes") (require-any (_g14 "") (regex …PersonaVolumes…)))))`.

Matching alternative for class `com.apple.app-sandbox.read-write` and path
`/private/var/mobile/Containers/Data/Application/<UUID>/Documents` (H = container root):

```
container.sb:708  (require-all
container.sb:709    (extension "com.apple.sandbox.container")          ; Gecko holds it (prefix, pathlen 84 on device)
container.sb:729    (require-all
container.sb:730      (subpath "/private/var")                          ; canonical path from the vnode
container.sb:731      (require-any
container.sb:732        (_g12 "")                                       ; quicklook — no
container.sb:733        (_g15 "")                                       ; extension-class rw ∧ _g14: subpath ${HOME} ∧ anchored regex  → YES
container.sb:734        (_g16 "") …
```

Kernel side: the policy check is `FUN_9fd04a8` (`D:44242–44436`), called at `D:23465–23467`; for kind 0 it
builds the request with op `0xe` (file-issue-extension), kind 1, `req+0xf0 = vnode`, `req+0xf8 = pathlen`
(`D:44270–44285`) and walks the chain via `FUN_9fbfe04` (`D:31512`). The `(extension …)` filter resolves the
canonical path from the vnode (`FUN_9fbfa44`, `D:31229–`; filter `0x17` at `D:32291`), so the `/var` →
`/private/var` symlink is irrelevant as long as the *token path* is canonical (`sbx.m` already `realpath()`s
HOME). The evaluator agrees: S1 `<H>/Documents` → **allow** `[container:602]`; S1c `<H>/Documents/Inbox` →
**allow** `[container:602]`; S1d `/private/var/mobile` → deny (baseline default); S1e `/private` → deny;
S1f issue class `com.apple.app-sandbox.read` for `<H>/Documents` → allow `[baseline:1215]`.

**Answer:** the issue is admitted by `container.sb:602`, alternative `:708–:764`, sub-branch `:729–:746`
through `_g15` (`:307`) → `_g14` (`:296`). It does **not** need to be `/Documents/Inbox`: the anchored regex in
`_g14` (`:304`) accepts a path ending exactly in `/Documents` or `/Documents/Inbox`; `/Documents/Inbox` is
additionally admitted by `_g13` (`:294`). `Documents` always exists in an app data container, so `<H>/Documents`
is the simplest target (and what `sbx.m` uses). No other branch matches, and `container.sb:1728` (deny) does
not fire (deny has precedence in the model, result is still allow).

## 2. Q2 — issue / consume handlers

**(a) same extension set.** Consume (dispatcher `case 6:`, `D:23612–23909`) takes the caller's sandbox via
`lVar36 = FUN_9faf8c4(*(cred + 0x78))` (`D:23629`) — the same `sandbox` object `find_sandbox` locates — and
`extension_add` (`FUN_9fcf244`, `D:43352–43555`) uses `lVar11 = sandbox[2]` = `*(sandbox + 0x10)` (`D:43373`,
created lazily `D:43385–43396`), i.e. the `ext_set` at `OFF_SANDBOX_EXT_SET 0x10` that `rewrite_table` walks.
The device log confirms this `ext_set` is the live one (bucket 4 `com.apple.sandbox.executable`, bucket 6
`com.apple.sandbox.container`).

**(b) what is added.** Token parsing then `FUN_9fcef8c(&ext, sandbox, path, strlen(path), token_flags & 0xfffc7fff)`
(`D:23782–23783`; "extension_create_file failed" on error). `FUN_9fcef8c` (`D:43186–43229`) allocates a 0x58-byte
entry and sets:

| offset | field | value |
|---|---|---|
| `+0x00` | next | set by `extension_add` (`D:43485`) |
| `+0x08` | handle (`D:23843–23860`) | counter from `ext_set+0x90`, ≥ 1 |
| `+0x34` | refcount (u16) | 1 (`D:43487`) |
| `+0x36` | type | 0 = file (`D:43204`) |
| `+0x38` | flags (u32) | `token_flags & 0xfffc7fff` (`D:43205`) — 0 or `0x2000` (see §3) |
| `+0x40` | path ptr | `smalloc(sandbox, pathlen+1)` copy (`D:43206`) |
| `+0x48` | pathlen | 94 (`D:43221`) — `"/private/var/mobile/Containers/Data/Application/"` (48) + UUID (36) + `"/Documents"` (10) |
| `+0x50` | has_ids | 0 (`D:43222`), then token value (`D:23785`) |
| `+0x51` | storage class | `DAT_fffffff00a6a30f0` (`D:43223`), then token value (`D:23789`) |
| `+0x54` | fsid (u32), `+0x58` | fileid (u64) | token values (`D:23786–23789`) |
| `+0x60` | id | 0 (`D:43224`) |

**Class node:** `extension_add` computes `h = 0x1505; h = h*0x21 + c` over the class string (`D:43404–43414`),
takes bucket `h % 9` (`D:43415`), walks the chain with `strcmp(node->key /*+0x10*/, class)` (`D:43437`) and, if
absent, prepends a 0x18-byte node `{next, exhead /*+0x08*/, key /*+0x10*/}` (`D:43420–43435`). For
`com.apple.app-sandbox.read-write` djb2 = `0x58219971`, **bucket 0** (no node there today: device shows buckets 4
and 6 only; `com.apple.sandbox.read-write` would be bucket 7). The entry is linked at the node head
(`*ext = node->exhead; node->exhead = ext`, `D:43485–43486`). The dedupe path (`D:43439–43483`) does not apply (no
identical entry exists).

**(c) found by the evaluator.** `(extension "com.apple.app-sandbox.read-write")` → `FUN_9fcf7b0(ext_set, class)`
uses the same hash/bucket and the same `strcmp` on `node->key`, then `FUN_9fcfaf4(ext, path, pathlen)` (`D:43771–
43809`, confirmed by disassembly): prefix mode (flag bit 3 clear) → `elen ≤ pathlen && strncmp(path, ext->path,
elen) == 0`, then true if `path[elen]` is `'\0'` or `'/'`, or `strncmp(path+elen, ".sb-XXXXXXXX", 12) == 0`,
**else `strcmp(ext->path, "/") == 0`** (constant `0xfffffff0078fcb07` = `"/"`; `0xfffffff007f93798` is `strcmp`,
byte-loop verified, not `strchr`). So the rewritten entry (`"/"`, pathlen 1, prefix mode) matches every absolute
path, e.g. `/private/var/mobile/.rooootwashere`. The filter's default branch (`D:32319–32335`) accepts the last
path-matching kind-0 entry and only uses flag bits 13/14 to set result bits `0x20000`/`0x10000` — a `0x2000` flag
does not block the match.

**(d) memory.** `smalloc` (`FUN_9fbf298`, `D:30793–30809`) → `FUN_9fbf1f4` (`D:30759–30787`): `kalloc(size +
0x10)`, header `magic 0x73626f78`, `size = size+0x10`, returns `header+0x10`; the wrapper ORs `0x80000000` into the
magic. For pathlen 94: allocation 111 bytes, header size field = 94 + 0x11 = **0x6f**, exactly what
`rewrite_file_ext` (`sbx.m:325–360`) checks (`(hdr[0] & 0x7fffffff) == 0x73626f78`, `hdr[4] == pathlen + 0x11`); the
32-byte RMW at `path` is in bounds (95 usable bytes ≥ `KRW_LEN` 32). The rewrite's 0x20-byte window `ext+0x38..+0x57`
(flags, path ptr, pathlen, has_ids, storage class, fsid) preserves every other field.

## 3. Q3 — API surface

| item | value | evidence |
|---|---|---|
| issue | `char *sandbox_extension_issue_file(const char *extension_class, const char *path, int flags)` — returns a NUL-terminated token (caller frees), `NULL` + errno on failure | kernel `case 5:` `D:23285`; token built at `D:23509–23522` (`type;flags;pid;pidversion;class;has_ids;fsid;fileid;storage_class;path`) and copied out. Signature from Apple's private `libsandbox.h` (memory), **not** checked against an iOS 18 binary (no dyld shared cache in the artefacts). |
| consume | `int64_t sandbox_extension_consume(const char *token)` — returns the extension handle **≥ 1**; `-1` + errno on failure | `case 6:` `D:23612`; handle = `++ext_set->counter` (`ext_set+0x90`, `D:23840–23849`), `copyout` 8 bytes (`D:23858`); `sbx.m:542` checks `handle < 0`. |
| release | `int sandbox_extension_release(int64_t handle)` — optional; Gecko never releases, the entry lives until the label is torn down | `case 7:` `D:23910` copies a 0x18-byte handle struct and calls `FUN_9fd133c` (not read in detail). |
| flags | **0** | `D:23359–23384`: flag `0x4` or `0x8` with a sandboxed caller → `EPERM` "forbidden-issue-extension-with-flags"; `0x2000`/`0x4000`/`0x8000`/`0x20` are masked off (`D:23399–23400`), so `0x2000` is *stripped*, not an EPERM (the `sbx.m:497–499` comment overstates this). |
| token flags | `user_flags | 0x4000 (target process) | 0x2000 (iff the policy-check out-param is 0)` → entry flags 0 or `0x2000` | `D:23509–23522`; `FUN_9fd04a8` `D:44410–44412`; bit 59 comes from `request+0xa0` (32-bit per-profile bitmask set at `0xfffffff009fc4044`) — which SBPL modifier sets it is **not** identified; irrelevant for matching (§2c). |
| raw syscall | `__mac_syscall("Sandbox", 5, args)` issue, `6` consume, `7` release; `args` = 0x38-byte struct `{class ptr (≤0x100), path ptr (≤0x400, optional), kind ≤ 6 (0 = file), aux ptr, aux len, flags …}` | dispatcher `FUN_9fb880c` `switch(op)`, `copyin(…, 0x38)` at `D:23318`, class copy `D:23346`, path copy `D:23348`, kind check `D:23325–23328`, flags `uStack_2c8` `D:23353`. The userland op numbers are the kernel case labels; the exact byte offsets of the struct are not pinned — do **not** use the raw path; `sbx.m:24` `MAC_SYS_SANDBOX_EXTENSION_ISSUE 461` is wrong and unused. |
| entitlement | **none** | no entitlement lookup anywhere in `case 5`; the only gate is the policy check `FUN_9fd04a8` (`D:23465`), denied → "forbidden-issue-extension" (`D:23469`). `application-identifier`/team lookups exist only in the exec hook (`FUN_9fca574`), not here. |
| Gecko preconditions | sandboxed app process (has a label → `sandbox != 0`, `D:23399`), holds `com.apple.sandbox.container` for its own container, `${HOME}` = the data container, `Documents` exists | all true for a Sideloadly-installed app; device log shows the container extension (pathlen 84) and `HOME`/`realpath` give `/private/var/mobile/Containers/Data/Application/<UUID>`. Self-issue+consume needs no pid check (consume is designed for cross-pid use). |

## 4. Q4 — evaluator: does the new node admit `/private/var/mobile/.rooootwashere`?

Model (`sbeval.py`: conditional deny wins, else first conditional allow, else delegate; unknown filters = false),
held classes = `com.apple.sandbox.container`, `com.apple.sandbox.executable`, `com.apple.app-sandbox.read-write`
(all treated as `"/"` prefix after the rewrite), probe path `/private/var/mobile/.rooootwashere`:

* chain container → baseline (`run_eval.py`): **S3** create / data / unlink / mode / times → **allow**
  `[baseline:4037]` (`(allow file-write* (require-all (profile-flag "generic-sandbox-extension-support") (require-any
  (extension "com.apple.app-sandbox.read-write") …)))`). Container rules considered and not matched: allow `:8949`,
  `:9675`, `:10512`; deny `:9383`, `:9390`, `:10239`, `:10251`, `:10950`, `:10957` (all `Library`-literal /
  PersonaVolumes / HOME-scoped rules).
* chain container → **platform** → baseline (`run_eval_plat2.py`, worst case, Gecko-realistic process attributes:
  sandboxed, not protoboxed / initproc / installer / datavault-controller / system-session-persona, no private
  entitlements, regular file): all five ops → **allow** `[baseline:4037]`. The only platform branch that can match this
  path is `platform.sb:46200` `(deny file-write* … (require-all (require-not (process-attribute is-protoboxed))
  (require-not (process-attribute is-sandboxed))))` — false for Gecko (it is sandboxed); the path-bearing branches
  (`_g0`, `_g10`, `_g13`, `_g2`, `_g6`, `_g8`, IOMedia, datavault, sip-protected, MobileSoftwareUpdate) do not
  match. The generic `file-write-data/create` denies (`platform.sb:64968`, `:58234`, `:46200`) are all gated on
  storage classes / Apple entitlements / system paths.
* control **S2** (same path, no rw extension) → deny (baseline default) — matches the device (`EPERM`), which
  calibrates the model against the real chain.

Kernel-level equivalence: the only thing the new node changes for the probe is that `(extension
"com.apple.app-sandbox.read-write")` in `baseline.sb:4037` now finds a kind-0 entry whose rewritten path is `"/"`
(§2c). Nothing in `container.sb` or `platform.sb` denies `file-write-create` / `file-write-data` for this path before
the baseline allow.

## 5. Q5 — ordering inside `sbx.m`

`sbx_escape()` (`sbx.m:553–605`) does `find_sandbox` (`:579`) → `sbx_issue_own_readwrite()` (`:585`) →
`rewrite_table(ext_set, …, 24)` (`:590`) → probe `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC)`
(`:593`). That is the right order:

* issue+consume **must** precede `rewrite_table`, otherwise the rw entry keeps path `<container>/Documents` (useful
  only inside Documents) and the probe fails. (The reverse order would still *issue*: the policy check's
  `(extension "com.apple.sandbox.container")` also matches a rewritten `"/"` entry via the `strcmp(path, "/")`
  special case — but the new entry would then be un-rewritten.)
* `find_sandbox` scoring (`sbx.m:581`) runs before the insert, so the ext_set choice is unaffected; `rewrite_table`
  only walks. The new node lands in bucket 0 with `djb2 % 9 == 0` = its bucket, key is 35 printable bytes (< `char
  key[40]`), the entry is type 0 with pathlen 94 (0 < 94 ≤ 0x1000, 94 + 1 ≥ 32) and a valid smalloc header — every
  `rewrite_file_ext` precondition holds. Node count 3 ≤ `MAX_NODES 128`, file exts ≤ `MAX_FILEEXTS 256`,
  `max_log_nodes 24`. No mis-scoring path exists.

## 6. Q6 — entitlement lane (fallback, one paragraph)

`com.apple.private.sandbox.profile` is honoured by Sandbox.kext itself: the exec hook `FUN_9fca574` (`D:39887–40614`)
reads the task's entitlement dictionary (`application-identifier` at `D:40059`) and, at `D:40103–40107`, looks up
`"com.apple.private.sandbox.profile"` then `"com.apple.private.sandbox.profile:embedded"` (strings at
`0xfffffff0078f81b5` / `0xfffffff0078f81d7`); if present, that profile is applied instead of the container profile.
An allow-default builtin does exist — `/tmp/sbxfix/r9/all/MobileBackup.sb:1–4` is `(version 1) (allow default) (deny
file-mknod) …` (69 lines; `r10/scan_summary.txt:34` "MobileBackup 1 0 0 0"), so `sbx-r10-glm.md`'s "no allow-default
builtin" claim was wrong. Whether it is realistic for a Sideloadly-signed Gecko is an **AMFI question, not a sandbox
question**: `com.apple.private.*` entitlements are restricted, and on stock iOS `amfid` validates the entitlements
blob against the embedded provisioning profile at exec — a free/dev certificate profile never whitelists them, so the
binary is killed at launch (or the entitlement is dropped) before the exec hook ever sees it; Sideloadly's
`ldid`/`zsign` pipeline preserves whatever entitlements the binary carries, so the question reduces to the device's
amfid state. On this palera1n-rootless test phone the jailbreak patches `amfid`/trust-cache, so private entitlements
*may* pass — this is not verifiable from the artefacts. Verdict: not realistic as a shipped lane, worth a 5-minute
empirical check on the device (add the entitlement, launch, and look for the profile name `MobileBackup` in the
sandbox's exec log or a probe write succeeding before any `sbx_escape` rewrite). Lane P does not depend on it.

## 7. Exact code-level change to `Gecko/kexploit/pe/sbx.m`

Lane P is **already implemented** in the current tree: `sbx_issue_token()` `:811–827` (dlsym `sandbox_extension_issue_file`,
flags 0, `strdup` copy), `sbx_issue_own_readwrite()` `:500–551` (HOME → `realpath` → `/Documents`, issue, dlsym
`sandbox_extension_consume`, `handle < 0` check, `static bool issued`), called at `:585` before `rewrite_table` at
`:590`. The device log contains **no** "own read-write extension" line, so the on-device EPERM came from a build
without this function and says nothing about Lane P. Required change = none functionally; three hygiene edits so the
next device run is decisive:

```diff
@@ sbx.m:24 @@
-#define MAC_SYS_SANDBOX_EXTENSION_ISSUE 461
+/* raw __mac_syscall("Sandbox", 5, …) exists (Sandbox.kext dispatcher case 5) but the
+   0x38-byte arg layout is not pinned; use sandbox_extension_issue_file via dlsym. */
@@ sbx.m:496-499 @@
-// fires for any path.  No entitlement is checked on issue; flags = 0 (any of
-// 0x4/0x8/0x2000 would fail EPERM forbidden-issue-extension-with-flags for a
-// sandboxed caller).
+// fires for any path.  No entitlement is checked on issue; flags = 0 (0x4/0x8 fail
+// EPERM forbidden-issue-extension-with-flags for a sandboxed caller; 0x2000 is
+// just stripped and does not affect matching — Sandbox.kext D:23399, D:32319).
@@ sbx.m:585 @@
-    sbx_issue_own_readwrite();
+    int lane_p = sbx_issue_own_readwrite();
+    sbx_log("lane P (own read-write extension): %s", lane_p == 0 ? "issued+consumed" : "NOT applied");
@@ sbx.m:604 (failure branch) @@
-    sbx_log("sandbox escape verification failed (errno=%d: %s)", err, strerror(err));
+    sbx_log("sandbox escape verification failed (errno=%d: %s, lane P %s)",
+            err, strerror(err), lane_p == 0 ? "applied" : "not applied");
```

On-device acceptance criteria for the next run (all in the existing `sbx_log` stream):
1. `own read-write extension: issued+consumed /private/var/mobile/Containers/Data/Application/<UUID>/Documents (handle=N)` with **N ≥ 1**
   (a negative handle, or "issue failed … errno=1" = policy denied → report the line; `errno=22` = bad args).
2. `rewrote N file extensions in place` with N one higher than before (3 instead of 2), and the per-entry log showing a
   bucket-0 node `com.apple.app-sandbox.read-write`, pathlen 94 → 1, prefix mode.
3. `escaped!` from `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)`.

## 8. What is NOT verified (and does not change the verdict)

* The userland symbol names/signatures come from Apple's private `libsandbox.h` (memory); no iOS 18 `libsystem_sandbox`
  binary is in the artefacts. `sbx_sandbox_sym` already logs the dlopen fallbacks, so a missing symbol shows up as
  `issue failed`/`not found` rather than a silent no-op.
* Which SBPL modifier sets `request+0xa0` (→ token flag `0x2000`) is unidentified; the only effect is entry flag
  `0x2000`, which the `(extension …)` filter tolerates (`D:32319–32335`) and `rewrite_file_ext` leaves intact.
* `case 7` (release) and the `storage-class` registration tail of `extension_add` (`D:43491–43555`) were not read in
  detail; neither is on the write path (flag bit 14 clear → no storage-class registration, `D:43510`).
* Evaluator is a model (deny-wins, unknown = false) calibrated only by the S2/EPERM control; the platform profile is
  not in a third-party app's real chain (`container.sb` extends only `baseline`) — it was added as a worst case.
* No device run of a build containing Lane P exists yet.
