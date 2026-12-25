# sbx.m / sbx.h / vfs.m — review R18 (GLM), verification pass 3 of 3

## State

No source changes since R16 and R17. `sbx.m` (928 lines, md5 2bb9ec831820, mtime 17:12:47),
`sbx.h` (27 lines, c1a0e2b2c3d9, 13:52:50) and `vfs.m` (1953 lines, c1888b4e87b7, 15:07:38) in the
working tree are byte-identical to both the `/tmp/sbxr16/` and the `/tmp/sbxr17/` copies (`cmp`: no
difference). Fresh copies of this pass: `/tmp/sbxr18/`. No source file was edited.

## Method

- Full re-read of `sbx.m:1-928`.
- Every structural claim was re-derived from the decompile, XNU and the three profiles, independent of
  my earlier notes (`D:<line>` = `/tmp/sbxfix/sandbox_decomp.c`, `X:<file:line>` =
  `/tmp/sbxfix/xnu/xnu-11215.41.3`, `container.sb` / `baseline.sb` / `platform.sb` in
  `/tmp/sbxfix/sbdec/`). This pass followed three paths further than R16/R17 did:
  1. how the evaluator resolves `(extension "…")` — which extensions a class filter can see at all;
  2. how a consumed token becomes a file extension — the object lane P adds and the fix rewrites;
  3. every allow and deny rule that can see the probe path `/private/var/mobile/.rooootwashere`.
- Compile: same command as R17 (`clang-17 -fsyntax-only … -Wall -Wextra -Werror=implicit-function-declaration
  -Werror=objc-method-access sbx.m`) → rc 0, no diagnostic. `vfs.m` is unchanged and was reviewed by
  reading in R16/R17 (`vfs.m:768-915`, `vfs.m:916-960`); it still cannot be translated on this box
  (`Gecko/headers/xpf.h:3:10: fatal error: 'choma/Fat.h' file not found`).
- Harness re-run (R16 binaries, built from verbatim extracts of the byte-identical `sbx.m`):
  `/tmp/sbxr16/h/harness` 16 scenarios (`kbtests` cases=1155 fails=0 bucket(container)=6
  djb2=0x5624b9f2, `score`, `normal`, `normal_rp`, `lc`, `consumefail`, `home_slash`, `home2slash`,
  `home_trail`, `rewritten`, `twosl`, `slash`, `nontype`, `longkey`, `long6`, `wrongbucket`,
  `garbage`) and `/tmp/sbxr16/h/token` 9 scenarios (`null_class`, `null_path`, `nosym`, `issuefail`,
  `strdupnull`, `success`, `consume_ok`, `consume_fail_set`, `consume_fail_noset`) → all rc 0, no
  AddressSanitizer report.

## Re-derived facts (claim → evidence)

Rows 1-16 of the R17 table were derived again and still hold with the same citations:
`p_proc_ro +0x18` / `p_pptr +0x10` (X:bsd/sys/proc_internal.h:271-277); `p_ucred` at `proc_ro +0x20`
(X:bsd/sys/proc_ro.h:73-84); `cr_label +0x78` (X:bsd/sys/ucred.h:146-173); label slots
(X:security/_label.h:71-78, 86-89; X:security/mac_base.c:690-696); `ext_set = sandbox + 0x10`
(D:43373, D:43376); djb2 % 9 buckets (D:43403-43415) and the byte-keyed storage buckets at +0x48
(D:43880-43887); node layout (D:43424-43437); extension layout (D:43440-43460, D:43379-43380);
matcher (D:43773-43809); smalloc header (D:30759-30778, D:30817-30857); teardown (D:42457-42477);
issue flags (D:23366-23383, D:23460, D:23555-23558); lane P admission (container.sb:602, 708-764,
307-321, 296-306; baseline.sb:4037-4039); class buckets 0 / 6 / 8.

New in this pass:

| # | Claim | Evidence |
|---|---|---|
| 17 | `(extension "CLASS")` can only be satisfied by extensions issued under exactly that class name. This is why lane P issues `com.apple.app-sandbox.read-write` instead of relying on the rewritten container extension | D:32291-32341 (`case 0x17`): class string read from the compiled filter D:32293 / D:32297; `lVar19 = *(long *)(param_1 + 0x10)` D:32300; `lVar12 = FUN_fffffff009fcf7b0(lVar19,pcVar13);` D:32308; not found → unlock and fall through without a match D:32309-32312; only that node's list is walked: `plVar16 = *(long **)(lVar12 + 8);` D:32318, per extension D:32322-32330. The lookup D:43593-43626 is djb2 % 9 then `func_0xfffffff007f93798(plVar6[2],param_2)` (compare node key) |
| 18 | The container-class `file-write*` allow carries path filters the probe path does not meet; only lane P's class node admits the probe | container.sb:8949 `(allow file-write*` … the container branch 9037-9061: `(extension "com.apple.sandbox.container")` 9038, `(subpath "/private/var")` 9041, then `(require-any (_g7 "") …)` 9043-9054 — `_g7` is container.sb:8814-8847 (PersonaVolumes / `FRONT_USER_HOME`), the alternative is a `FRONT_USER_HOME`/`HOME` subpath 9045-9048 plus the container regexes 9050-9053 — or the PersonaVolumes subpaths 9058-9059. Probe admission: baseline.sb:4037-4046 `(allow file-write* (require-all (profile-flag "generic-sandbox-extension-support") (require-any (extension "com.apple.app-sandbox.read-write") …)))`, blanket `(deny file-write*)` baseline.sb:4047. The comment at sbx.m:491-505 states exactly this |
| 19 | No deny rule with a matching filter covers `/private/var/mobile/.rooootwashere` (a regular file directly under the mobile home, outside `HOME`) | container.sb: 9383 (`file-write*`, HOME `DateFormats.plist` / `springboard.plist*`), 9390-9392 (`${ANY_USER_HOME}/Library/Caches/GeoServices/tguid.bin`), 9394-9396 (`file-write-acl` only), 10239 (`file-write-create`, HOME Library literals), 10251-10276 (`file-write-create`: tguid.bin, or container extension + `/private/var` + any(`(_g0 "")` = 9398-9410, requires `vnode-type DIRECTORY`; `(_g1 "")` = 9411-9423, requires a `FRONT_USER_HOME`/`HOME` subpath; PersonaVolumes)), 10950 (`file-write-data`, HOME literals), 10957-10975 (`file-write-data`: tguid.bin, or container extension + Snapshots regex under HOME / PersonaVolumes), 10977 (`file-write-setugid`), 11729 (`file-write-unlink`, HOME literals), 11736-11752 (`file-write-unlink`: tguid.bin, or container extension + `/private/var` + `(_g0 "")` = 10979-10989, `FRONT_USER_HOME`/`HOME` subpath + container regexes). baseline.sb: 4047 (blanket), 4278-4290 (`/dev/random`), 4291 / 4293 / 4697 (blanket defaults). platform.sb is a separate top-level profile (`(version 1)`, `(allow default)` at platform.sb:1-2, 22 `deny file-write*`-family rules, no import); container.sb extends only `baseline` (container.sb:2). Which profile the app process runs under was settled in R12 (BRIEF-R12-REVIEW.md:67-74, Q5) and is not re-opened here |
| 20 | An extension whose flags have bit 13 clear satisfies the class filter outright; bits 13 and 14 only annotate the evaluation | D:32327-32328 `(uVar18 >> 0xd & 1) == 0` → match taken; otherwise remembered D:32329-32331 and D:32334-32339 set `0x10000` (bit 14) / `0x20000` (bit 13) in the evaluation state. Lane P's extension is created with flags 0 and the rewrite clears bit 3 only; a newly added extension is placed at the head of its class list (D:43485-43486), so it is the first one examined |
| 21 | The file extension lane P consumes is laid out exactly as the fix assumes, and its path chunk carries the header the fix checks | Consume path inside `FUN_fffffff009fb880c` (D:21484): class name copied D:23733-23743; type-0 branch D:23746-23795: `uVar17 = uStack_d8._4_4_ & 0xfffc7fff;` D:23781, path length `func_0xfffffff007e41ee0(puVar3 + 0x20)` D:23782, `FUN_fffffff009fcef8c(&lStack_a0,lVar36,puVar3 + 0x20,uVar30,uVar17)` D:23783-23784, then `+0x50` has_id / `+0x54` fsid / `+0x58` fileid / `+0x51` storage class from the token D:23786-23791; audit fields D:23832-23835; `FUN_fffffff009fcf244(lStack_a0,lVar36,lVar27)` (extension_add) D:23836. `FUN_fffffff009fcef8c` D:43188-43229: `*(undefined1 *)(local_48 + 0x36) = 0;` D:43204, `+0x38 = flags` D:43205, `lVar4 = FUN_fffffff009fbf298(param_2,param_4 + 1); *(long *)(lVar1 + 0x40) = lVar4;` D:43206-43207, `*(long *)(lVar1 + 0x48) = param_4;` D:43221, `+0x50 = 0` D:43222, `+0x51 = DAT_fffffff00a6a30f0` D:43223. `FUN_fffffff009fbf298` D:30793-30809: charges size + 0x10 (D:30799), `FUN_fffffff009fbf1f4(param_2)` D:30801, `*(uint *)(lVar2 + -0x10) = … \| 0x80000000;` D:30803. So the header size is `pathlen + 0x11` (row 11) and the magic word may have bit 31 set — sbx.m:341 masks it (`& 0x7fffffffu`), sbx.m:342 compares `pathlen + 0x11` |
| 22 | Token PID binding cannot reject lane P | D:23715-23723: only when token flag bit 12 (pid) or bit 13 (pidversion) is set and the current process differs → `"forbidden-extension-process-mismatch"`. Lane P issues and consumes in the same process (sbx.m:556, sbx.m:570) |
| 23 | `ext_set + 0x90` is the extension-handle counter; the mutex is at `+0x98` | D:23839-23846 `plVar40 = *(long *)(lVar36 + 0x10) + 0x90; … *plVar40 = lVar48 + 1; … *(long *)(lStack_a0 + 8) = lVar48;` (overflow check `"extension handle count overflow" @ extensions.c:530`, D:23848-23851); mutex D:43401, D:43859, D:43863 |
| 24 | The kext keeps no per-path verdict cache — there is nothing to invalidate after the in-place rewrite | The only "cache" string in the decompile is `"failed to grow bsddev cache"` D:1248 |

Reading conclusions on the fix lane (unchanged, now backed by rows 17-24 as well):

- `rewrite_file_ext` (sbx.m:333-362): header gates sbx.m:340-342 (magic with bit 31 masked, size
  `pathlen + 0x11`); `pathlen + 1 >= 32` sbx.m:338 keeps the 32-byte RMW inside the chunk and makes
  an already-rewritten entry (`"/"`, length 1) skip; window `+0x38..+0x57` sbx.m:344 = flags, path,
  pathlen, has_id, storage class, fsid — the fields D:43204-43223 / D:23786-23791 initialise;
  refcount (`+0x34`) and fileid (`+0x58`) are outside it. Path first, then length and flags
  (sbx.m:348-353), so a concurrent evaluation sees at worst a non-matching pair.
- Lane P (sbx.m:555-649): class sbx.m:556, consume sbx.m:570; the consumed extension is created by
  the type-0 branch (row 21) and inserted at the head of the `com.apple.app-sandbox.read-write` node
  (bucket 0, row 16; D:43485-43486) before `rewrite_table` runs (sbx.m:681-686), so it is rewritten
  together with the others. If lane P is not applied the probe cannot pass (row 18) and the failure
  line says so (sbx.m:697-699).
- Probe (sbx.m:689-695): admitted by baseline.sb:4037-4046 through the rewritten read-write
  extension (rows 17, 18, 20); no deny in row 19 matches it.
- `find_sandbox`, `score_ext_set`, `key_bucket`, `sbx_issue_token`: same reading as R17 — every
  kernel pointer followed is gated, chain walks are bounded, zero-score candidates are never chosen.
- No inconsistency found between the code and rows 1-24.

## Q1 — any BLOCKER / MAJOR / MINOR defects remaining?

None found. 0 BLOCKER / 0 MAJOR / 0 MINOR.

## Q2 — anything NEW, or previously noted and still open?

NEW (not counted):

- INFO — row 17/18: rewriting the container-class extension to `"/"` does not by itself widen the
  container-keyed rules. Every one checked pairs `(extension "com.apple.sandbox.container")` with
  further path filters — `file-write*` container.sb:9037-9061, `file-read-metadata` 6324 and 6398,
  `file-read-xattr` 7266, `network-inbound` / `network-bind` / `network-outbound` 13699 / 13783 /
  13894 (each `(subpath "/private/var")` plus `HOME` subpaths, container regexes or PersonaVolumes).
  The universal `file-write*` grant therefore comes from lane P alone, and the code and its comment
  say so (sbx.m:491-505). Behaviour is correct; this is context for whoever reads "rewrote N
  extensions".
- INFO — row 23 sharpens the R17 NIT below: `+0x90` is a real counter (extension handles), so
  "counters … at +0x90" is right; only the lock offset in that sentence is off.
- INFO — D:43377-43382 and D:40524: for one built-in profile (`… == &DAT_fffffff007e0ec58`) file
  extensions with storage class `DAT_fffffff00a6a30f0` / `…0f1` are dropped at add time and the
  `com.apple.security.exception.*` entitlement extensions are not applied. Under that profile lane P
  would report `issued+consumed` without inserting anything, `rewrite_table` would find no read-write
  entry, and the run would end in "sandbox escape verification failed (… lane P applied)" — a
  correct failure, not a false success. Which profile that is cannot be read from the decompile;
  on-device only.

OPEN (previously noted, unchanged, accepted as is):

- NIT sbx.m:113-114 — "followed by counters and a lock at +0x90": the mutex is at `table + 0x98`
  (D:43401, D:43859, D:43863); `+0x90` is the handle counter (D:23840-23843). The code reads nothing
  past `+0x47` (R17).
- INFO — legacy functions outside the fix lane, no caller in `sbx.m` / `sbx.h` / `vfs.m` (R17):
  `int sbx_elevate(void)` sbx.m:703-748 (`// broken` + function) writes launchd's ucred pointer to
  `self_proc + 0x10`, which is `p_pptr` on this target (X:bsd/sys/proc_internal.h:271-277) — MAJOR if
  any caller exists outside the named artifacts, otherwise recommend deleting it;
  `uint64_t sbx_gettoken(pid_t pid)` sbx.m:750-859 and `char *sbx_copytoken(pid_t pid)` sbx.m:861-901
  read the constant slot and the 16-qword table model `find_sandbox` dropped, with ungated
  `ds_kread` (sbx.m:849, sbx.m:895); read-only, log-only.
- INFO sbx.m:574-575 — `errno=0: Success` when consume fails without setting errno (R16).
- INFO sbx.m:634-635 — ".../Documents$" abbreviates container.sb:9420, which also covers
  `/Documents/Inbox$` (R16).
- NIT sbx.m:558-559 — under a guest-container runtime the expected EPERM on candidate 1 is logged
  as `issue failed …` right before candidate 2 succeeds (R13).
- INFO sbx.m:539 — the first type-0 extension of the container class wins (R13).
- INFO sbx.m:210, 217 — `key_bucket` leaves `out` partly written on its two mid-key `-1` returns;
  harmless at both call sites (R14).

## Not verified here

- On-device behaviour: the real issue/consume pair, the table's actual contents, the storage-class
  values `DAT_fffffff00a6a30f0` / `…0f1`, and which profile the `&DAT_fffffff007e0ec58` check names.
- `vfs.m` was not compiled on this box (missing `choma/Fat.h`); unchanged since R16.
- Callers of the three legacy functions outside the named artifacts were not in scope and not read.

## Q3 — count

0 BLOCKER / 0 MAJOR / 0 MINOR; 1 NIT + 9 INFO, none of which changes behaviour.

VERDICT: PASS (0 findings)
