# Row 20 — R12 adversarial review of the R11 Lane P implementation (reviewer: glm)

VERDICT: PASS-WITH-FIXES — no BLOCKER, no MAJOR; 3 MINOR robustness fixes, 2 NITs, 2 INFO notes.

Scope: the uncommitted diff in /root/gecko (Gecko/kexploit/pe/sbx.h, sbx.m, vfs.m). Nothing was edited.
Evidence is quoted as file:line of the working tree, of the decompiled profiles /tmp/sbxfix/sbdec/*.sb,
or of the Sandbox.kext decompile D = /tmp/sbxfix/sandbox_decomp.c (54009 lines). Method: read-only —
diff + source reads, the three profile texts, the kernel decompile (issue / consume / release / eval
paths), the SDK tbds, a scratch `-fsyntax-only` compile on a /tmp copy of the repo, and recomputation of
the class hash.

## Findings

1. MINOR — sbx.m:551 logs `"issued+consumed %s (handle=%lld)"` BEFORE the `handle < 0` test at
   sbx.m:553. A failed consume (handle = -1) is logged with success wording and the next line says
   `lane P … NOT applied`. Fix: move the log after the check, e.g.
   `if (handle < 0) { sbx_log("own read-write extension: consume failed for %s (handle=%lld)", path, (long long)handle); free(token); return -1; }`
   then log the success line.
2. MINOR — sbx.m:523-526 drops lane P when `realpath(home)` fails, although the kernel does not need the
   canonical string: the issue path resolves the path to a vnode and takes the CANONICAL path from it
   (`FUN_fffffff009faf05c(path,&canon,&canonlen,&vnode,nofollow)`, inlined case 5 D:23436-23560 /
   standalone D:44119-44235). Only the `/var` vs `/private/var` spelling matters for the regex pre-check.
   Traversal is allowed for every app (baseline.sb:3688-3700 `(allow file-read-metadata (require-any … (subpath "/") …))`),
   so failure is unlikely, but when it happens lane P is lost silently. Fix: on realpath failure use
   `home` as-is, prepending `/private` when it starts with `/var/`, and log the fallback.
3. MINOR — sbx.m:528-540: issue needs the directory to exist (`FUN_9faf05c` must return a vnode; consume
   never looks a vnode up, D:23612-23909). `Documents` is created by containermanagerd, but the app owns
   its container and can delete it. Fix: `mkdir(path, 0755);` (ignore `EEXIST`) after the snprintf at
   sbx.m:529-533.
4. NIT — sbx.m:27 `#define MAC_SYS_SANDBOX_EXTENSION_ISSUE 461` is a pre-existing context line that is
   dead now that the raw `__mac_syscall` path is gone. Delete it.
5. NIT — the consume typedef exists twice: vfs.m:773 `sandbox_consume_t` and sbx.m:542 `sbx_consume_fn`.
   Put `typedef int64_t (*sbx_consume_fn)(const char *);` in sbx.h and reuse it.
6. INFO — sbx.m:507-518: when the process is NOT in an app container (HOME=/var/mobile, e.g. launched from
   a shell) the realpath'd `/private/var/mobile/Documents` fails the anchored regex at container.sb:304,
   issue returns EPERM and lane P is reported "NOT applied" (safe, no crash). Only the generic
   "issue failed … Operation not permitted" text is unhelpful.
7. INFO — the new extension carries the Documents directory's storage class (`ext->storage_class (0x51)`
   = token storage class, D:23895-23900). extension_add registers it in the second table only if the
   class is neither `DAT_fffffff00a6a30f0` nor `DAT_…30f4` (D:43437-43552, `FUN_9fcedbc`), in which case
   `(storage-class-extension N)` filters become path-unbounded for the process. This is exactly the
   exposure the two pre-existing rewritten entries (container, executable) already have, and every
   platform deny that uses the filter is conjunct-gated on entitlements / extension-classes Gecko does
   not hold (platform.sb:46200, :58234, :10855). No action.

## Q1 — symbol resolution

- `sbx_sandbox_sym` (sbx.m:468-481): `dlsym(RTLD_DEFAULT, name)` first, then dlopen of
  `/usr/lib/system/libsystem_sandbox.dylib`, `/usr/lib/libsystem_sandbox.dylib`,
  `/usr/lib/libSystem.B.dylib` (RTLD_NOW|RTLD_LOCAL, never dlclosed). The three functions live in
  libsystem_sandbox: /tmp/sbxfix/r12sdk/libsystem_sandbox.tbd (install-name
  /usr/lib/system/libsystem_sandbox.dylib) lines 75-96 export `_sandbox_extension_issue_file`,
  `_sandbox_extension_consume`, `_sandbox_extension_release` (plus `_issue_generic`, `_update_file`,
  `_reap`, …). libsandbox.1.tbd exports NONE of them (only `_sandbox_apply*`, `_sandbox_compile_*`,
  `_sandbox_container_paths_iterate_items`, …), so the old `dlopen("libsandbox.dylib")` could never
  work and dropping it is correct.
- "libSystem.B re-exports them" is verifiable on this box: /opt/theos/sdks/iPhoneOS15.6.sdk/usr/lib/libSystem.B.tbd
  lists `/usr/lib/system/libsystem_sandbox.dylib` under `reexported-libraries:` and contains
  `_sandbox_extension_consume`. No IPSW / dyld-cache artefact is available for an iOS 18.1.1-level check.
- Link-level corroboration: Gecko/kexploit/persistence.m:26-40 calls `sandbox_extension_release` as a
  plain external (no dlsym) and the project has no `-lsandbox`, no xcconfig, no
  `-Wl,-undefined,dynamic_lookup` — the upstream build already resolves these through the libSystem.B
  re-export chain, the same chain `dlsym(RTLD_DEFAULT)` walks.
- ABI matches the de-facto SPI (WebKit `Source/WTF/wtf/spi/darwin/SandboxSPI.h`): `char *sandbox_extension_issue_file(const char *extension_class, const char *path, uint32_t flags);`
  `int64_t sandbox_extension_consume(const char *extension_token);` `int sandbox_extension_release(int64_t extension_handle);`.
  The diff's issue typedef takes `int flags` (sbx.m:816) — w2 is zero-extended either way; harmless.
- PAC / arm64e: the call sites are `(sbx_consume_fn)sbx_sandbox_sym(…)`, a `void *` → function-pointer
  cast, the same shape as the pre-existing cast in this file (sbx.m:816-831) and other dlsym call sites
  compiled for arm64e in this project (Gecko/kexploit/offsets.m:1146, Gecko/kexploit/TaskRop/RemoteCall.m:123-141).
  No assembler, no hand-built `__mac_syscall` argument block, no syscall-number assumption remains.
- Compile check (scratch copy /tmp/sbxfix/r12build, repo untouched): clang 11.1.0
  `-fsyntax-only -x objective-c -fobjc-arc -fmodules -target arm64-apple-ios15.6` → sbx.m rc=0, ZERO
  diagnostics; vfs.m rc=0 with ONE pre-existing warning (`vfs.m:1932:27: comparison of integers of different signs: 'unsigned long long' and 'off_t' [-Wsign-compare]`,
  not in the diff; the 15.6 SDK lacks xpc/xpc.h, so a one-line stub header was added in the scratch
  tree). pbxproj: CLANG_ENABLE_OBJC_ARC = YES (pbxproj:231/:296), no `-Werror`.

## Q2 — the issue call

- Flags: `sbx_issue_token(..., 0)` (sbx.m:816-831). In the inlined case 5 the sandboxed-caller check is
  `(uVar21 & 0xfffc3fff) == 0` (D:23555-23560, "forbidden-issue-extension-with-flags"); 0 passes. Token
  flags are computed in `FUN_fffffff009fcfdc8` (disassembly /tmp/sbxfix/r11_issue_dis.txt): `w21 |
  0x4000` only for pid-bound + user-intent, `| 0x2000` only if `aux[4]==0`; `aux[4]` starts at 1 and is
  cleared only on evaluator result bit 43 (which only D:49438, an unrelated function, produces) ⇒ token
  flags = 0, no pid/pidversion binding.
- Admitting rule: the container profile's single `file-issue-extension` rule (container.sb:602-764),
  branch :724-743 `(require-all (subpath "/private/var") (require-any (_g12 "") (_g15 "") (_g16 "") …))`
  with `_g15` (:307-321) = `(extension-class "com.apple.app-sandbox.read-write") ∧ (require-any (_g13 "") (_g14 "") …)`
  and `_g14` (:296-305) = `(require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}")) ∧ (regex #"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$")`
  (:304). `${HOME}` is the app's data container (the containermanagerd-supplied parameter, the canonical
  `/private/var/mobile/Containers/Data/Application/<UUID>`, 84 chars — the same value the kernel puts into
  the `com.apple.sandbox.container` extension seen in the R10 device dump with pathlen 84).
  `FRONT_USER_HOME` has no definition in the decompiled profile (uses only), so the `${HOME}` leg carries
  the conjunct. `<container>/Documents` (94 chars) matches both the subpath leg and the regex.
- Order: the outer `(extension "com.apple.sandbox.container")` prefix test (container.sb:726) holds at
  issue time because lane P runs BEFORE `rewrite_table` (sbx.m:591-603) — the container entry still has
  the real 84-char path, a prefix of `<container>/Documents`. After a rewrite it would still match via
  the `strcmp(ext->path, "/") == 0` special case of `FUN_fffffff009fcfaf4` (D:43771-43809). The issue
  call never needs the rewritten form.
- Platform is walked first and yields no decision: platform.sb:8314 is `(allow … (require-all (require-not (storage-class-extension #o0000)) (require-any (file-attribute datavault) …)))`,
  platform.sb:10855 denies only the oopjit / swift-playgrounds / OOPJit classes.
- After the policy check the storage-class gate `FUN_fffffff009fce9c0` (D:42807-42949 → `FUN_9fc33ec` →
  `FUN_9fc4be0`: `func_0xfffffff008031904(vnode,&x)`; ==2 → platform-only op 0xbe "storage-class-map"
  ≤ 1; ==0 → `FUN_9fc4e60(x,&sc)` == 0) must pass. This is the stock path every app takes when issuing
  an extension for a file in its own container (exercised code); its outcome for the Documents vnode is
  one of the things only a device run can confirm (see the last section).
- The token path is the vnode's canonical path (`FUN_9faf05c`), so the `/var` vs `/private/var` spelling
  of `HOME` is irrelevant to the kernel; userland `realpath` only pre-empts the container regex.

## Q3 — consume / insert

- Case 6 (D:23612-23909): copyin of the 0x18-byte user struct; `sandbox = FUN_9faf8c4(*(ucred+0x78))`;
  HMAC verify `FUN_9fd1040`; then `if (((flags>>0xc & 1) && pid_of(caller) != token_pid) || ((flags>>0xd & 1) && pidversion != token_pidversion))`
  → "forbidden-extension-process-mismatch". With token flags 0 both legs are skipped: a same-process
  token is accepted (no same-process restriction exists). Class = `com.apple.app-sandbox.read-write`;
  `FUN_9fcef8c` (D:43186-43229) allocates the 0x70-byte ext (kind 0, flags 0, path via smalloc
  `FUN_9fbf298`, pathlen, has_vnode_id 0, storage_class = token class); `FUN_9fcf244` = extension_add
  (D:43348-43552).
- Bucket: djb2 variant h=0x1505, h=h*0x21+c (add, not xor) % 9. `com.apple.app-sandbox.read-write` →
  0x58219971 → bucket 0 (recomputed here). The variant is validated by the other two classes:
  `com.apple.sandbox.executable` → bucket 4 and `com.apple.sandbox.container` → bucket 6, matching the
  R10 device dump. Bucket 0 is empty in that dump ⇒ a fresh class node; the entry is linked at the head,
  `in_set_count = 1`, handle = `++ext_set->next_handle` ≥ 1 (D:23812-23840). No dedupe can hit (dedupe
  needs an existing entry with same kind, flags, pathlen and path).
- Entry form: type 0, flags 0 (prefix mode), hmac copied to 0x10..0x27, handle ≥ 1, has_vnode_id = 0
  (the token carries no vnode id because flags lack 0x120000; consume sets `ext->has_vnode_id = has_id != 0`),
  so the evaluator's matcher takes the path branch; fsid/fileid copied; storage_class linked into the
  second table only if ∉ {DAT_f0, DAT_f1} (D:43437-43552). The extension goes into the same `ext_set`
  the evaluator reads (sandbox[2] = S+0x10, the object `find_sandbox` returned).
- Nonexistent vnode: consume never looks one up; only issue needs the path to exist (finding 3).

## Q4 — the rewrite of the new entry

- Window: `sbrd(ext + 0x38, w, 32)` / `ds_kwrite(ext + 0x38, w, 32)` (sbx.m:336, :349) covers exactly
  0x38..0x57: flags 0x38, pad 0x3c, path ptr 0x40, pathlen 0x48, has_id 0x50, storage_class 0x51, pad
  0x52-0x53, fsid 0x54-0x57. fileid (0x58) and the sc links (0x60/0x68) are outside: 0x38 + 0x20 = 0x58
  (exclusive).
- Header: `FUN_9fbf1f4(size)` (D:30757-30784) kallocs size+0x10 and stores `0x73626f78` at path-0x10 and
  `(int)(size+0x10)` at path-0xc; with size = pathlen+1 the header size is pathlen+0x11 = 94+0x11 = 0x6f,
  exactly what `rewrite_file_ext` checks (sbx.m:330-332). The path RMW writes 32 bytes at the start of a
  95-byte buffer (pathlen 94 ⇒ len 95); the 16-byte header before it is untouched.
- Later readers of pathlen: the matcher uses it as prefix length (with 1 and path "/" every absolute path
  matches, Q5). Dedupe in extension_add compares pathlen+path of an existing entry — only relevant to a
  re-issue of the same path after a rewrite, where it simply does not dedupe (harmless). `score_ext_set`
  (sbx.m:238-272) scores class names only, never paths, so a retry after a partial failure still finds
  the set. Release/teardown never read pathlen (Q7). Order inside the rewrite is path first, then length
  (sbx.m:341-349), so a concurrent eval sees at worst a non-matching pair.

## Q5 — evaluation after the rewrite

- Query `/private/var/mobile/.rooootwashere`, `FUN_9fcfaf4` (D:43771-43809), prefix mode (bit 3 was
  cleared at sbx.m:344): `if (ext->pathlen <= qlen && memcmp(q, ext->path, ext->pathlen) == 0) { c = q[ext->pathlen]; if (c == 0 || c == '/') return true; if (strncmp(q+ext->pathlen, ".sb-XXXXXXXX", 12) == 0) …; return strcmp(ext->path, "/") == 0; }`.
  With path "/" and pathlen 1: the 1-byte memcmp passes, q[1] = 'p', so the strcmp special case decides
  ⇒ TRUE.
- Profiles are walked platform → container → baseline, first decision wins (D:31570-31592). Platform:
  its file-write denies are entitlement / datavault / storage-class gated (platform.sb:46200, :58234,
  :49383) and Gecko holds none of them ⇒ no decision. Container: the `file-write-create` rule at
  container.sb:9675 (and `file-write-data` :10512) has a container branch that requires the path to be
  under `${HOME}` / `${FRONT_USER_HOME}` (or PersonaVolumes / Inbox / SyncedPreferences) — not our path ⇒
  no decision; its denies are path-bound (:10239, :10251). Baseline: the earlier `(allow file-write*)`
  rules at baseline.sb:3862-4012 are extension/entitlement-bound and none matched on the device already
  with the two rewritten entries present (R11 run: probe → EPERM), so the only delta is the new
  read-write node ⇒ baseline.sb:4037-4046 `(allow file-write* (require-all (profile-flag "generic-sandbox-extension-support") (require-any (extension "com.apple.app-sandbox.read-write") …)))`
  fires; being `file-write*` it covers create, data and the unlink of the probe. `(deny file-write*)`
  follows at :4047.
- Profile-flag scope: baseline has 0 `(enable-profile-flag …)` lines but 33 rules testing
  `generic-sandbox-extension-support`; container.sb:10 enables it and baseline.sb:2 is
  `(accept-profile-extension)` — the flag is a property of the profile the process runs under, read
  from the extending (container) profile.
- Same-family sanity check: baseline.sb:2450 / :3696 / :3855 `(subpath "/")` grant file-read*,
  file-read-metadata and file-test-existence under every absolute path — the traversal that `realpath`
  and the issue-time lookup need is allowed for every app.

## Q6 — regression checklist

- HOME in a Sideloadly app: app processes get `HOME` = their data container; containers are created by
  containermanagerd regardless of how the IPA was signed or installed. If `HOME` is unset or relative the
  code falls back to `NSHomeDirectory()` (sbx.m:509-514); if both are missing it logs and returns -1
  (sbx.m:515-518) — lane P off, rewrite still runs, probe decides.
- `realpath` in the sandbox: allowed (Q5 last bullet); it returns no trailing slash; the result is the
  84-char `/private/var/mobile/Containers/Data/Application/<UUID>`, + `/Documents` = 94 chars, which is
  the 94→1 the brief quotes. If it fails, see finding 2.
- `issued` guard: set only after `handle >= 0` (sbx.m:553-555); a failed issue/consume is retried on the
  next `sbx_escape` call. `GeckoManager.sbxescape` serialises calls with `sbxrunning`
  (Gecko/classes/GeckoManager.swift:1340-1342), so the static is not raced.
- Removing the `rewritten == 0` guard: the sole caller is GeckoManager.swift:1349-1352, which only tests
  `r == 0` → `sbxready`; nothing reads `rewritten`. The behaviour change is limited to "nothing rewritten
  and probe succeeds" → now returns 0, which is a true escape; an unsandboxed process still exits earlier
  because `find_sandbox` fails first (sbx.m:570-573).
- `g_sandbox_library`: no reference remains in Gecko/ (grep over *.m/*.mm/*.h/*.swift); `vfs_init_sandbox_api`
  (vfs.m:786-797) now uses `sbx_sandbox_sym` for both consume and release.
- `vfs_sandbox_grant` (vfs.m:882-921): logic unchanged, only the symbol source changed. Lane P's handle is
  not stored in `g_sandbox_grants`, so `vfs_release_sandbox_grants` (vfs.m:846-878) never releases it; if a
  later vfs grant names the same path the kernel dedupes onto lane P's entry (shared handle,
  `in_set_count++`), so one release leaves the entry alive. No double-release path exists.
- `sbx_sandbox_sym` before the sandbox is active: dlsym/dlopen of system libraries is allowed everywhere;
  in an unsandboxed process the kernel refuses the issue (`FUN_9faf8c4(*(ucred+0x78))` NULL) and lane P
  reports "NOT applied" — but `find_sandbox` returns false first anyway.
- ARC / C99: compile check clean (Q1). ARC keeps `homeStr` (sbx.m:510-513) alive for the whole function
  and `UTF8String` is valid for that scope; the token copy is freed at sbx.m:552 on every path.

## Q7 — teardown / leaks

- Release (kernel case 7 → `FUN_9fd133c`, D:45095-45225): finds the ext by handle, decrements
  `in_set_count`, frees through `FUN_9fce34c`: `os_refcnt_release`, sfree of `ext->path` through its
  smalloc header (`FUN_9fbf300`, D:30816-30857, accounting `*(sandbox->+0x18)+0x10 -= header.size`),
  kfree of the 0x70 ext, `FUN_9fbf190(sandbox,0x70)` accounting, global counters. The rewrite changed 2
  bytes of the path buffer and 10 bytes of the 0x38 window, not the header ⇒ one free. The ext is linked
  exactly once in its class bucket (head insertion) and its storage-class link is stock (sc_next/sc_prev
  0x60/0x68, untouched by the window) ⇒ no double free at teardown.
- The dedupe branch of extension_add returns the existing entry's handle and never links the temporary
  ext (`ext->handle = e->handle`, D:43500-43520), so one release per obtained handle is correct.
- Lane P's handle is deliberately never released: the leak is bounded to one ext (0x70) + one path chunk
  (0x6f) + possibly one storage-class node, all freed by the label teardown at process exit. Userland:
  the original token is freed inside `sbx_issue_token` (sbx.m:825-826) and the copy at sbx.m:552.
  `free()` is the right disposal: no `_sandbox_extension_free` export exists in any of the four tbds
  checked (libsystem_sandbox.tbd, libsandbox.tbd, libsandbox.1.tbd, libSystem.B.tbd).

## Q8 — blind spots

- Op 5 / 6 ABI: owned by libsystem_sandbox's wrappers; the diff never builds an argument block or relies
  on a syscall number. The dead define is finding 4.
- Order vs the rewritten container extension: lane P runs before `rewrite_table` (sbx.m:591-603), so the
  issue sees the real container path (prefix match); either order works (Q2).
- Probe path denied by platform: no platform rule matches (Q5).
- `open()` before issue: impossible in this flow — the probe is the last step of `sbx_escape`
  (sbx.m:603-606) and the sole success arbiter.
- Side effects: extensions are inherited across exec, so children of Gecko also get the "/"-prefixed
  read-write node (intended). Finding 7 covers the storage-class angle.

## Unverifiable on this box (confirm on the first device run)

Expected log sequence for a pass: `own read-write extension: issued+consumed /private/var/mobile/Containers/Data/Application/<UUID>/Documents (handle=N, N ≥ 2)`
→ `lane P (own read-write extension): issued+consumed` → `rewrote 3 file extensions in place (3 recorded, cap 256)`
→ `escaped!`. Also only the device can show the issue-time storage-class gate outcome for the Documents
vnode and the actual bucket / handle.

- `rewrote 2` with lane P "issued+consumed" and probe EPERM ⇒ issue/consume worked but the new entry was
  not rewritten (read_ext / ext_sane / header checks failed on it) ⇒ send the full sbx log.
- `rewrote 3` + EPERM ⇒ the rewrite landed but evaluation did not allow ⇒ send the full sbx log plus the
  kernel's `Sandbox: Gecko(PID) deny(1) …` line; that would point at the profile-flag scope or a rule
  I could not see in the decompiled text.
- `issue failed … Operation not permitted` ⇒ HOME is not an app container (finding 6) or the
  storage-class gate refused ⇒ send the `find_sandbox` candidate line and the HOME value.
