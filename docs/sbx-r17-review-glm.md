# sbx.m / sbx.h / vfs.m — review R17 (GLM), verification pass 2 of 3

## State

No source changes since R16. `sbx.m` (928 lines, md5 2bb9ec831820), `sbx.h` (27 lines) and `vfs.m`
(1953 lines) in the working tree are byte-identical to the R16 state (`cmp` against
`/tmp/sbxr16/{sbx.m,sbx.h,vfs.m}`: no difference; `/tmp/sbxr17/` copies taken at the start of this
pass match the working tree). Source files were not edited in this pass.

## Method

- Full re-read of `sbx.m:1-928` and of the sandbox lane of `vfs.m` (`vfs.m:768-915`, `vfs.m:916-960`).
- Every structural claim the fix rests on was re-derived from the decompile and XNU — not taken from my
  earlier notes. Evidence is listed below with `D:<line>` = `/tmp/sbxfix/sandbox_decomp.c` and
  `X:<file:line>` = `/tmp/sbxfix/xnu/xnu-11215.41.3`.
- Profile citations from `/tmp/sbxfix/sbdec/container.sb` and `baseline.sb`.
- Compile: `clang-17 -fsyntax-only -x objective-c -fobjc-arc -fblocks -target arm64-apple-ios14.0
  -isysroot /opt/theos/sdks/iPhoneOS15.6.sdk -I Gecko/kexploit -I Gecko/kexploit/pe -Wall -Wextra
  -Werror=implicit-function-declaration -Werror=objc-method-access sbx.m` → rc 0, no diagnostic.
  `vfs.m` cannot be translated standalone on this box (`Gecko/headers/xpf.h:3:10: fatal error:
  'choma/Fat.h' file not found`) — same limit as in earlier rounds; it was reviewed by reading.
- Harness: the R16 binaries (`/tmp/sbxr16/h/harness`, `/tmp/sbxr16/h/token`, built from verbatim
  extracts of the byte-identical `sbx.m`) were re-run: 16 main scenarios (`kbtests` cases=1155
  fails=0 bucket(container)=6 djb2=0x5624b9f2, `score`, `normal`, `normal_rp`, `lc`, `consumefail`,
  `home_slash`, `home2slash`, `home_trail`, `rewritten`, `twosl`, `slash`, `nontype`, `longkey`,
  `long6`, `wrongbucket`, `garbage`) and 9 token scenarios (`null_class`, `null_path`, `nosym`,
  `issuefail`, `strdupnull`, `success`, `consume_ok`, `consume_fail_set`, `consume_fail_noset`) all
  rc 0, no AddressSanitizer report.

## Re-derived facts (claim → evidence)

| # | Claim used by the fix | Evidence |
|---|---|---|
| 1 | `proc + 0x18` = `p_proc_ro`; `proc + 0x10` = `p_pptr` (`OFF_PROC_PROC_RO`, sbx.m:48) | X:bsd/sys/proc_internal.h:271-277 — union `LIST_ENTRY(proc) p_list` / `struct smr_node p_smr_node` at 0, `struct proc * XNU_PTRAUTH_SIGNED_PTR("proc.p_pptr") p_pptr;` at 0x10, `proc_ro_t p_proc_ro;` at 0x18 |
| 2 | `p_ucred` at `proc_ro + 0x20`; the scan `proc_ro+0x10..+0x40` (sbx.m:288) stays inside `struct proc_ro` | X:bsd/sys/proc_ro.h:73-84 — `pr_proc` 0x0, `pr_task` 0x8, `uint64_t p_uniqueid` 0x10, `int p_idversion` 0x18, `uint32_t p_csflags` 0x1c, `SMR_POINTER(struct ucred *) p_ucred` 0x20, then more fields |
| 3 | `cr_label` at `ucred + 0x78` (`OFF_UCRED_CR_LABEL`, sbx.m:51) | X:bsd/sys/ucred.h:146-173 — `cr_rw` 0x0, `cr_unused` 0x8, `cr_ref` 0x10, `cr_posix` from 0x18 (`cr_uid` 0x18, `cr_ruid` 0x1c, `cr_svuid` 0x20, `cr_ngroups` 0x24, `cr_groups[NGROUPS]` 0x28-0x67, `cr_rgid` 0x68, `cr_svgid` 0x6c, `cr_gmuid` 0x70, `cr_flags` 0x74), then `struct label * OS_PTRAUTH_SIGNED_PTR_AUTH_NULL("ucred.cr_label") cr_label;` at 0x78 |
| 4 | slot = `label + 0x8 + slot * 8` (sbx.m:300); `MAX_MAC_SLOTS 4` (sbx.m:119) covers every iOS slot | X:security/_label.h:86-89 `struct label { struct label **l_owner; long l_perpolicy[MAC_MAX_SLOTS]; };`; X:security/_label.h:71-78 `MAC_MAX_SLOTS` = 7 for `XNU_TARGET_OS_OSX`, else 4 with `CONFIG_VNGUARD`, else 3; X:security/mac_base.c:690-696 `slot = ffs(mac_slot_offsets_free); … slot--;` (lowest free slot, as the comment at sbx.m:279-282 says) |
| 5 | `ext_set = *(sandbox + 0x10)` (`OFF_SANDBOX_EXT_SET`, sbx.m:53) | D:43373 / D:43376 `lVar11 = param_2[2];` in `undefined8 FUN_fffffff009fcf244(long *param_1,long *param_2,char *param_3)` (D:43352, extension_add) |
| 6 | class bucket = djb2(name) % 9 at `table + idx*8`; empty name → bucket 8 | D:43403-43415 — `uVar7 = 0x1505; … uVar7 = uVar7 * 0x21 + (int)cVar8; … plVar13 = (long *)(lVar11 + (ulong)(uVar7 % 9) * 8);` |
| 7 | 9 storage-class buckets at `table + 0x48`, keyed by a byte, not a string — correctly not walked | D:43880-43881 `param_2 + (ulong)(param_3 + (int)((ulong)param_3 * 0x1c71c71d >> 0x20) * -9) * 8 + 0x48`, D:43887 `*(byte *)(plVar2 + 2) != param_3` |
| 8 | node = {next @0, ex_head @8, key @0x10} (`OFF_NODE_EXHEAD`, `OFF_NODE_KEY`) | D:43424-43429 `plVar12[2] = lVar6; … plVar12[1] = 0; *plVar12 = *plVar13; *plVar13 = (long)plVar12;`; key compare D:43437 |
| 9 | ext = {type @0x36, flags @0x38, path @0x40, pathlen @0x48, chain next @0x00}; refcount @0x34; storage-class byte @0x51 | D:43440 `*(char *)((long)param_1 + 0x36) == *(char *)((long)plVar13 + 0x36)`; D:43441 `(int)param_1[7] == *(int *)(plVar13 + 7)`; D:43443-43446 `param_1[9] == plVar13[9]; uVar4 = plVar13[8]; lVar6 = param_1[8];`; D:43449-43451 name pointer @0x48 for non-file types; D:43439 `plVar13 = (long *)*plVar13`; D:43455-43460 refcount; D:43379-43380 `*(char *)((long)param_1 + 0x51)` |
| 10 | matcher: prefix on a component, "/" matches every absolute path, bit 3 = whole path (`EXT_FLAG_EXACT`, sbx.m:127; comment sbx.m:324-331) | D:43773-43809 `bool FUN_fffffff009fcfaf4(long param_1,long param_2,ulong param_3)` — bit 3 clear: `uVar4 <= param_3`, `strncmp(path, ext+0x40, pathlen) == 0`, then `path[pathlen]` is NUL, '/' or ".sb-XXXXXXXX", else `strcmp(ext->path, "/") == 0`; bit 3 set: `uVar4 == param_3` and full compare. Caller for file extensions D:43746-43762 |
| 11 | smalloc header before the path: magic 0x73626f78 at path-0x10, size = requested+0x10 at path-0xc (sbx.m:340-342) | D:30759-30778 `FUN_fffffff009fbf1f4(ulong param_1)`: `uVar1 = param_1 + 0x10; … puVar3 = puVar2 + 4; *puVar2 = 0x73626f78; puVar2[1] = (int)uVar1;`; sfree D:30817-30857 reads the header at `param_2 + -0x10` and subtracts `*(uint *)(param_2 + -0xc)` |
| 12 | teardown frees `node->key` and each node once, and is untouched by the in-place rewrite (comment sbx.m:364-370) | D:42457-42477 — 9 buckets, per node the ex_head chain (`puVar5[1]`) is released, `FUN_fffffff009fbf300(param_2,puVar5[2])`, node freed |
| 13 | table tail | D:42368 `*(undefined8 *)(lVar2 + 0x90) = 0;` at creation; mutex at `table + 0x98` (D:43401 `func_0xfffffff007e975f0(lVar11 + 0x98);`, D:43859 lock, D:43863 unlock) |
| 14 | issue flags (comment sbx.m:505-509) | D:23366-23376 (flag 0x4: class → `uVar21 = 4`, file → `uVar43 = 0x2d`), D:23380-23383 (flag 0x8: class → 0x2d, file → `uVar21 |= 8`), D:23460 `(ppppppsVar34 == (short ******)0x0) \|\| ((uVar21 & 0xfffc3fff) == 0)`, D:23555 `"forbidden-issue-extension-with-flags"` + D:23557-23558 `lVar36 = 0; uVar43 = 1;`; dispatcher `case 5:` D:23285 (sbx.m:24-26) |
| 15 | lane P's issue is admitted (comment sbx.m:494-505) | container.sb:602 `(allow file-issue-extension` … 1727; branch 708-764: `(extension "com.apple.sandbox.container")` 709, `(_g15 "")` 733; `_g15` 307-321 = `(extension-class "com.apple.app-sandbox.read-write")` 309 + any(`(_g13 "")` 311, `(_g14 "")` 312, PersonaVolumes + any(`(_g14 "")` 316, regex 317)); `_g14` 296-306 = any(`(subpath "${FRONT_USER_HOME}")` 299, `(subpath "${HOME}")` 300) + any(`(_g13 "")` 303, regex 304 `^/private/var/(((mobile\|euser[0-9]+)\|[-0-9A-F]+)\|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents\|/Documents/Inbox)$`). baseline.sb:4037 `(allow file-write*`, :4039 `(profile-flag "generic-sandbox-extension-support")` |
| 16 | buckets of the classes involved (computed with the D:43403-43415 loop) | `com.apple.app-sandbox.read-write` h=0x58219971 → 0; `com.apple.sandbox.container` h=0x5624b9f2 → 6; `""` h=0x1505 → 8 |

Row 15 confirms the sbx.m:494-499 comment: a `com.apple.app-sandbox.read-write` issue for
`<container>/Documents` enters the 708-764 branch through `(_g15 "")` at 733 (class filter at 309) and
`(_g14 "")` at 312, i.e. HOME subpath + the anchored regex at container.sb:304, with the held
container extension satisfying the prefix test at 709. `(_g14 "")` is referenced directly only at
312, 316 and in later rule groups (9256…, 9600…, 10819…, 11210…), never inside 708-764 itself — the
comment's wording ("regex in _g14, container.sb:304") stays accurate.

Reading conclusions on the fix lane (`find_sandbox`, `rewrite_file_ext`, `rewrite_table`,
`container_path_from_ext_set`, `sbx_consume_own_readwrite`, `sbx_issue_own_readwrite`, `sbx_escape`,
`sbx_issue_token`; `vfs_sandbox_grant` in vfs.m:880-915):

- Every kernel pointer followed is gated (`K()` + `ds_isvalid` inside `sbrd`/`sbrd_str`/`key_bucket`);
  chain walks are bounded (`MAX_NODES`, `MAX_EXTS`, 4 nodes per bucket in `score_ext_set`).
- The 32-byte RMW at `ext+0x38` covers only flags, path, pathlen, has_id/storage-class, fsid
  (0x38..0x57); refcount (0x34) and the id/link fields from 0x58 on are outside it. The path RMW
  writes inside an allocation whose header was just validated (magic, size = pathlen+0x11, ≥ 32
  usable bytes at sbx.m:338).
- Candidate order and dedupe (sbx.m:586-644), the `issued` latch (sbx.m:583), the probe
  (sbx.m:689-695) and the failure log (sbx.m:697-700) are unchanged and correct.
- No inconsistency found between the code and rows 1-16.

## Q1 — any BLOCKER / MAJOR / MINOR defects remaining?

None found. 0 BLOCKER / 0 MAJOR / 0 MINOR.

## Q2 — anything NEW, or previously noted and still open?

NEW (not counted):

- NIT — sbx.m:114 says the 18 buckets are "followed by counters and a lock at +0x90". The mutex is at
  `table + 0x98` (D:43401, D:43859, D:43863); +0x90 is one qword zeroed at creation (D:42368). The code
  reads nothing past +0x47, so this is wording only.
- INFO — the three legacy functions in sbx.m predate the R10 layout work and still encode the old
  model. They are outside the fix lane (untouched since import), have no caller in `sbx.m`, `sbx.h`
  or `vfs.m`, and are therefore not counted.
  - `int sbx_elevate(void)` sbx.m:703-745 (self-labelled `// broken`): reads `self_proc + 0x10` as
    "ourucred" (sbx.m:735) and writes launchd's ucred pointer there
    (sbx.m:739 `ds_kwrite64(self_proc + 0x10, launchducred);`). On this target +0x10 is `p_pptr`
    (row 1); the ucred lives at `p_proc_ro(+0x18)->p_ucred(+0x20)`, so `getuid()` can never change
    and the function always ends in "elevate failed" after having overwritten `p_pptr`. If any caller
    exists outside the named artifacts, this is a MAJOR; recommend deleting the function.
  - `uint64_t sbx_gettoken(pid_t pid)` sbx.m:750-858 and `char *sbx_copytoken(pid_t pid)`
    sbx.m:861-899: both read the constant slot `label + OFF_LABEL_SANDBOX` (0x10 = `l_perpolicy[1]`,
    sbx.m:790, 871) — the assumption `find_sandbox` dropped (sbx.m:279-282) — then scan 16 qwords of
    the table (sbx.m:818, 877), which runs through the storage buckets and the +0x90/+0x98 fields,
    and treat `ext + 0x40` / `+ 0x48` as a token buffer and length (sbx.m:841, 884-885), which for
    type-0 extensions are the path pointer and length (row 9). Their `ds_kread` calls are ungated
    (sbx.m:849, 0x3ff bytes; sbx.m:895, up to 0x2000 bytes). Read-only, log-only.
    `OFF_LABEL_SANDBOX`, `OFF_EXT_DATA`, `OFF_EXT_DATALEN` (sbx.m:52, 54, 55) exist for these two only.

OPEN (previously noted, unchanged, accepted as is):

- INFO sbx.m:574-575 — when consume fails without setting errno the line reads `errno=0: Success`
  (stated intent) (R16).
- INFO sbx.m:634-635 — ".../Documents$" abbreviates the regex at container.sb:9420, which also covers
  `/Documents/Inbox$` (R16).
- NIT sbx.m:558-559 — under a guest-container runtime the expected EPERM on candidate 1 is logged as
  `issue failed … (errno=1: Operation not permitted)` immediately before candidate 2 succeeds
  (R13 NIT-2, left as is in R14).
- INFO sbx.m:539 — the first type-0 extension of the container class wins (R13).
- INFO sbx.m:210, 217 — on the two mid-key `-1` returns `key_bucket` leaves `out` partly written;
  harmless at both call sites (sbx.m:387 `key[40] = "?"`, sbx.m:528 `name[40] = {0}`, and
  `key_bucket` presets `out[0]` and `out[outsz-1]` to 0) (R14).

## Not verified here

- On-device behaviour (the real issue/consume, the table's actual contents, the storage-class gate at
  issue time) — unchanged since R12's list of what the first device run must show.
- `vfs.m` was not compiled on this box (missing `choma/Fat.h`).
- Callers of the three legacy functions outside the named artifacts were not in scope and not read.

## Q3 — count

0 BLOCKER / 0 MAJOR / 0 MINOR; 1 NIT + 6 INFO, none of which changes behaviour.

VERDICT: PASS (0 findings)
