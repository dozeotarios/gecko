# SBX Diagnosis Verification (Neon)

Review of GLM's diagnosis in `/root/gecko/docs/sbx-fix-report.md` against `/root/gecko/Gecko/kexploit/pe/sbx.m`, `/tmp/sbxfix/xnu/xnu-xnu-10063.101.15/`, `/tmp/sbxfix/kexts/com.apple.security.sandbox(.fixed)`, `/tmp/sbxfix/kexts/com.apple.kernel`, and `/tmp/sbxfix/sandbox_decomp.c`.

---

## Row 1 — XNU Credential-Chain Offset Table (§1.3)

### Verdict: CONFIRMED on offsets (with source-version and precision caveats)

All four offsets in §1.3 match the XNU headers in `/tmp/sbxfix/xnu/xnu-xnu-10063.101.15/` and `/root/gecko/Gecko/kexploit/offsets.m` (`18.0–18.3.x`):

| Field | Claimed (§1.3) | Verified Offset | Evidence (file:line) | Status |
|---|---|---|---|---|
| `proc->p_proc_ro` | `0x18` | `0x18` | `bsd/sys/proc_internal.h:262-268`: `union { LIST_ENTRY(proc) p_list; struct smr_node p_smr_node; }` (`+0x00..+0x0f`, 16 B via `bsd/sys/queue.h:482-487`), `p_pptr` (`+0x10`, 8 B), `proc_ro_t p_proc_ro` (`+0x18`). Matches `sbx.m:40`, `offsets.m:603`. | **CONFIRMED** |
| `proc_ro->p_ucred` | `0x20` | `0x20` | `bsd/sys/proc_ro.h:59-81`: `pr_proc` (`+0x00`), `pr_task` (`+0x08`), `__xnu_struct_group(proc_ro_data)` (`bsd/sys/cdefs.h:1268-1280`): `p_uniqueid` (`+0x10`, 8 B), `p_idversion` (`+0x18`, 4 B), `p_csflags` (`+0x1c`, 4 B), `SMR_POINTER(struct ucred *) p_ucred` (`+0x20`, 8 B via `osfmk/kern/smr_types.h:84-94`). `sizeof(struct proc_ro) == 0x80` under `CONFIG_MACF` (`syscall_filter_mask` `+0x28`, `p_platform_data` `+0x30..+0x3b` + 4 B pad, `task_tokens` `+0x40..+0x67` per `osfmk/mach/message.h:637-659`, `task_filters` `+0x68..+0x77`, `t_flags_ro` `+0x78`, `task_control_port_options` `+0x7c`). Matches `sbx.m:42`, `offsets.m:610` (`18.0-18.3.x`). | **CONFIRMED** |
| `ucred->cr_label` | `0x78` | `0x78` | `bsd/sys/ucred.h:147-177`: `cr_rw` (`+0x00`, 8 B), `cr_unused` (`+0x08`, 8 B), `u_long cr_ref` (`+0x10`, 8 B), `struct posix_cred cr_posix` (`+0x18`: `cr_uid` `+0x18`, `cr_ruid` `+0x1c`, `cr_svuid` `+0x20`, `cr_ngroups` `+0x24` [2 B], `__cr_padding` `+0x26` [2 B], `cr_groups[16]` `+0x28..+0x67` [64 B; `NGROUPS = NGROUPS_MAX = 16`, `bsd/sys/param.h:100`, `bsd/sys/syslimits.h:100`], `cr_rgid` `+0x68`, `cr_svgid` `+0x6c`, `cr_gmuid` `+0x70`, `cr_flags` `+0x74`), `cr_label` (`+0x78`, `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL("ucred.cr_label")`). Matches `sbx.m:43`, `offsets.m:611`. | **CONFIRMED** |
| `label->l_perpolicy[1]` | `0x10` | `0x10` | `security/_label.h:86-89`: `struct label **l_owner` (`+0x00`, 8 B), `long l_perpolicy[MAC_MAX_SLOTS]` (`+0x08`; slot 0 at `+0x08`, slot 1 at `+0x10`). Matches `sbx.m:44`, `offsets.m:654`. | **CONFIRMED** (layout; see caveat below on slot index) |

### Caveats & inaccuracies found in §1.3

1. **Wrong XNU version cited as "for this iOS line"**: §1.3 claims `xnu-10063.101.15` is "the open-source XNU for this iOS line". The extracted iOS 18.1.1 kernel binary (`/tmp/sbxfix/kexts/com.apple.kernel`) actually reports `Darwin Kernel Version 24.1.0 ... root:xnu-11215.42.1~1/RELEASE_ARM64_T8030`. `/tmp/sbxfix/xnu/xnu-xnu-10063.101.15` is Darwin 23.4 (iOS 17.4 / macOS 14.4, dated Mar 2024). The four offsets above did not move until iOS 18.4 (`offsets.m:109,603,610,611,654`), so the offsets still hold on 18.1.1, but `xnu-10063.101.15` is one major line behind.
2. **Slot index `1` for Sandbox is not proven by `security/_label.h`**: `security/_label.h:86-89` only proves `offsetof(struct label, l_perpolicy[1]) == 0x10`. That Sandbox occupies slot `1` (AMFI = 0, Sandbox = 1) comes from MAC policy registration order (`offsets.m:155,654`) and should be cross-checked against `com.apple.security.sandbox` (checked below). Also note `security/mac_label.c:167-177`: empty slots are encoded as `MAC_LABEL_NULL_SLOT` (`~0l = 0xffffffffffffffff`, `security/_label.h:83`), which would falsely pass `K(sandbox)` (`sbx.m:83,225`) on an unsandboxed process (not an issue here since the sideloaded app is container-sandboxed, §1.4).
3. **Minor inaccuracies in §1.3 prose**:
   - `p_platform_data` spans `+0x30..+0x3b` (3 × `uint32_t` = 12 B, followed by 4 B struct-group padding at `+0x3c..+0x3f`), not `0x30..0x3c`.
   - `cr_label` is declared with `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL("ucred.cr_label")` (data pointer, DA key, not IA key as stated in §1.3). `xpaci()` (`sbx.m:68-75`) still strips it on A13 because `XPACI` strips bits 54..39 regardless of key when `TBI1=0`, and `signptr()` (`sbx.m:78`, `pac_mask = 0xffffff8000000000` at `offsets.m:1037` for `t1sz_boot = 0x19`) is indeed a no-op on valid kernel pointers (`>= 0xffffffdc00000000`, `offsets.m:395`).
   - `SMR_POINTER(struct ucred *)` is indeed a plain `volatile T` wrapper in `osfmk/kern/smr_types.h:84-94` and `osfmk/kern/smr.h:71-134` (loaded via `smr_serialized_load` in `bsd/kern/kern_proc.c:912,1614`), so `kreadsmrguess()`'s unreachable `smrdecode()` branches (`sbx.m:94-103`) are harmless dead code.

## Row 2

Source: `/tmp/sbxfix/layout_listing.txt`

### Primary match: `FUN_fffffff009fcfaf4` (lines 43771–43812)

- **Signature**: `bool FUN_fffffff009fcfaf4(long param_1, long param_2, ulong param_3)`
- **Exact read lines**:
  - Line 43781 (`+0x48`, length): `uVar4 = *(ulong *)(param_1 + 0x48);`
  - Line 43784 (`+0x40`, pointer — prefix branch): `uVar3 = *(undefined8 *)(param_1 + 0x40);`
  - Line 43804 (`+0x40`, pointer — exact-match branch): `iVar2 = func_0xfffffff007f93768(param_2,*(undefined8 *)(param_1 + 0x40));`
- **What it does with each value**:
  - **`+0x48` (`uVar4`, length)**:
    - Branches on bit 3 of the flags byte at `param_1 + 0x38` (`(*(byte *)(param_1 + 0x38) >> 3 & 1) == 0`).
    - When bit 3 is `0` (prefix/directory match): checks `uVar4 <= param_3` (line 43783); passes `uVar4` as the 3rd (length) argument to `func_0xfffffff007f93768(param_2, uVar3, uVar4)` (line 43785); if the comparison returns `0`, uses `uVar4` as a byte offset into `param_2` to inspect `cVar1 = *(char *)(param_2 + uVar4)` (line 43787) for `'\0'` or `'/'`, and passes `(char *)(param_2 + uVar4)` to `func_0xfffffff007e41f70(..., ".sb-XXXXXXXX", 0xc)` (line 43794).
    - When bit 3 is `1` (exact match): checks `uVar4 == param_3` (line 43803) before comparing the strings.
  - **`+0x40` (`uVar3`, pointer)**:
    - When bit 3 is `0`: passed as the 2nd argument (`char *`) to `func_0xfffffff007f93768(param_2, uVar3, uVar4)` (line 43785); if the boundary character at `param_2 + uVar4` is not `'\0'`, `'/'`, or `".sb-XXXXXXXX"`, passed to `func_0xfffffff007f93798(uVar3, "/")` (line 43798) so that a `"/"` root prefix still matches (`return iVar2 == 0`).
    - When bit 3 is `1`: passed directly as the 2nd argument to `func_0xfffffff007f93768(param_2, *(undefined8 *)(param_1 + 0x40))` (line 43804), returning `iVar2 == 0`.

### Additional readers of the same `+0x40` (pointer) / `+0x48` (length) layout

1. **`FUN_fffffff009fcfa44` (lines 43736–43770)**
   - **Exact read lines**:
     - Line 43750: `if (*(ulong *)(param_2 + 0x48) < uVar3) {`
     - Line 43758: `lVar4 = *(long *)(param_2 + 0x40);`
   - **Usage**: When `*(char *)(param_2 + 0x36) == '\0'`, compares `*(ulong *)(param_2 + 0x48)` against `uVar3` (`*(ulong *)(*(long *)(param_1 + 0x20) + 0x168)`). If `+0x48 >= uVar3`, reads pointer `lVar4` from `+0x40`, compares `uVar3` bytes against `*(undefined8 *)(*(long *)(param_1 + 0x20) + 0x110)` via `func_0xfffffff007f93768`, and checks whether `*(char *)(lVar4 + uVar3)` is `'\0'` or `'/'`. On length mismatch or comparison failure, falls back to calling `FUN_fffffff009fcfaf4(param_2, ...)`. On match, sets `**(undefined1 **)(param_1 + 0x28) = 1` and stores it in `*param_4`.

2. **`FUN_fffffff009fce724` (lines 42700–42776)**
   - **Exact read lines**:
     - Line 42737: `if (*(long *)(param_2 + 0x48) != *(long *)(*(long *)(*(long *)(param_1 + 0x38) + 8) + 0x18)) {`
     - Lines 42740–42742: `iVar1 = func_0xfffffff007f93768(*(undefined8 *)(param_2 + 0x40), *(undefined8 *)(*(long *)(*(long *)(param_1 + 0x30) + 8) + 0x18));`
   - **Usage**: When `*(char *)(param_2 + 0x36) == '\0'`, requires `param_2 + 0x48` to equal the computed string length (`func_0xfffffff007e41ee0`) and compares `param_2 + 0x40` against the target string via `func_0xfffffff007f93768`; on match, populates `param_2 + 0x50`, `+0x54`, and `+0x58`.

3. **`FUN_fffffff009fcf900` (lines 43681–43735)**
   - **Exact read lines**:
     - Lines 43717–43719: `FUN_fffffff009fce9c0(local_220, local_218, param_2, *(undefined8 *)(param_1 + 0x40), *(undefined8 *)(param_1 + 0x48))`
   - **Usage**: Reads both fields from `param_1` and forwards `+0x40` (pointer) as argument 4 and `+0x48` (length) as argument 5 to `FUN_fffffff009fce9c0`.

4. **`FUN_fffffff009fcf244` (lines 43348–43555)** (via `long *` indexing: `[8]` = `+0x40`, `[9]` = `+0x48`)
   - **Exact read lines**:
     - Line 43443: `if (param_1[9] == plVar13[9]) {`
     - Line 43444: `uVar4 = plVar13[8];`
     - Line 43445: `lVar6 = param_1[8];`
   - **Usage**: When `*(char *)((long)param_1 + 0x36) == '\0'`, checks equality of the `+0x48` length fields (`param_1[9] == plVar13[9]`) and passes both `+0x40` pointers (`plVar13[8]`, `param_1[8]`) to `func_0xfffffff007e41f70(uVar4, lVar6)` to detect duplicate entries and increment the counter at `+0x34`.

## Row 3

Source: `/tmp/sbxfix/layout_listing.txt`

### Primary match: `FUN_fffffff009fcf7b0` (lines 43591–43629)

- **Signature**: `long FUN_fffffff009fcf7b0(long param_1, char *param_2)`
- **Field `+0x10` type**: **8-byte pointer** (`char *`), **not** a 4-byte value.
  - `plVar6` is typed `long *`, so `plVar6[2]` reads 8 bytes at byte offset `+0x10` of the `0x18`-byte node header (`+0x00`: next node pointer `*plVar6`, `+0x08`: extension list head `plVar6[1]`, `+0x10`: string pointer `plVar6[2]`).
- **Exact walk and read lines**:
  - Line 43617: `plVar6 = (long *)(param_1 + uVar3 * 8);` (bucket slot selected by djb2 hash of `param_2` modulo `9`, or `8` when `*param_2 == '\0'`)
  - Line 43619: `plVar6 = (long *)*plVar6;`
  - Line 43620: `if (plVar6 == (long *)0x0) { return 0; }`
  - Line 43623: `iVar1 = func_0xfffffff007f93798(plVar6[2],param_2);`
  - Line 43624: `} while (iVar1 != 0);`
  - Line 43625: `return (long)plVar6;`
- **What the walk does with `+0x10`**:
  - Dereferences each node header in the bucket chain (`plVar6 = (long *)*plVar6`), reads the pointer at `+0x10` (`plVar6[2]`), and passes it as the first argument to `func_0xfffffff007f93798(plVar6[2], param_2)` (string comparison against `param_2`, e.g., `"com.apple.sandbox.pty"` at line 5316).
  - Continues walking while `iVar1 != 0`; returns `(long)plVar6` when `iVar1 == 0`, or `0` if the chain terminates (`plVar6 == NULL`).

### Additional walks over the same `0x18`-byte node header (`+0x10` read as an 8-byte pointer)

1. **`FUN_fffffff009fcf244` (lines 43348–43555)**
   - **Read/walk lines**: Line 43418 (`plVar12 = (long *)*plVar12;`), Line 43437 (`iVar3 = func_0xfffffff007f93798(plVar12[2],param_3);`).
   - **What it does**: Walks the same djb2-`% 9` bucket chain comparing the `+0x10` string pointer (`plVar12[2]`) against `param_3`. If not found before `NULL`, allocates a `0x18`-byte node header, duplicates `param_3` via `FUN_fffffff009fbf55c(param_2, param_3)` into `plVar12[2]` (lines 43424–43425), sets `plVar12[1] = 0`, and prepends the node to the bucket before walking `plVar12[1]`.

2. **`FUN_fffffff009fce92c` (lines 42777–42806)**
   - **Read/walk lines**: Line 42790 (`for (plVar3 = *(long **)(param_1 + lVar2 * 8); plVar3 != (long *)0x0; plVar3 = (long *)*plVar3)`), Line 42794 (`(**(code **)(param_2 + 0x10))(param_2,plVar1,plVar3[2],&local_41);`).
   - **What it does**: Walks all 9 buckets and each node's `+0x08` list (`plVar1 = plVar3 + 1; while (plVar1 = (long *)*plVar1, plVar1 != 0)`), passing the node header's `+0x10` pointer (`plVar3[2]`) as the 3rd argument to the callback block until `local_41 != '\0'`.

3. **`FUN_fffffff009fce128` (lines 42388–42490)**
   - **Read/walk lines**: Lines 42456–42473 (`puVar5 = *(undefined8 **)(lVar7 + lVar8 * 8)`, `FUN_fffffff009fbf300(param_2,puVar5[2]);`, `puVar5[2] = 0;`).
   - **What it does**: Teardown walk over all 9 buckets; after freeing every entry on `puVar5[1]`, reads the `+0x10` pointer (`puVar5[2]`), frees it via `FUN_fffffff009fbf300`, clears `puVar5[2]`, and frees the `0x18`-byte node header.

4. **`FUN_fffffff009fcf844` (lines 43640–43680)**
   - **Read/walk lines**: Line 43658 (`iVar3 = (**(code **)(param_2 + 0x10))(param_2,puVar5,*(undefined8 *)(param_1 + 0x10));`).
   - **What it does**: Walks the `+0x08` list hanging off node header `param_1`, passing `*(undefined8 *)(param_1 + 0x10)` (8-byte pointer) as the 3rd argument to the predicate callback until non-zero.

### Companion table note (secondary 9-bucket table at `+0x48`)

- **`FUN_fffffff009fcfcd0` (lines 43871–43908)** and **`FUN_fffffff009fcedbc` (lines 43109–43143)** walk a separate 9-bucket list of `0x18`-byte nodes at `table + 0x48 + (param_3 % 9) * 8` (`plVar2 = (long *)*plVar2;`). There, `+0x10` is read as a **1-byte value** (`*(byte *)(plVar2 + 2) != param_3` at lines 43887 and 43138) rather than a pointer or 4-byte value.
- Across all 631 functions in `/tmp/sbxfix/layout_listing.txt`, no node-list walk reads `+0x10` of a node header as a 4-byte value.

## Row 4

Source: `/tmp/sbxfix/layout_listing.txt`

### Claim (1): **CONFIRMED**

> The function that adds an extension reads the field at `sandbox+0x10` as the extensions object, and its lock sits at `+0x98` inside a `0xb0`-byte object.

- **`extension_add` (`FUN_fffffff009fcf244`, lines 43348–43552)** — identified by `"extension_add failed"` at callers `FUN_fffffff009fb880c` (lines 23836, 23865) and `FUN_fffffff009fd0940` (lines 44841, 44868):
  - Reads `sandbox + 0x10` via `long *param_2`:
    - Line 43373: `lVar11 = param_2[2];`
    - Line 43376: `lVar11 = param_2[2];`
  - If `NULL`, lazily allocates the extensions object via `FUN_fffffff009fce078(param_2)` (line 43385) and stores the pointer at explicit offset `0x10` via `func_0xfffffff007ef911c(DAT_fffffff007e0e5b8,param_2,0x10,&local_58,8);` (lines 43390–43391).
  - Acquires and releases the lock at `+0x98`:
    - Line 43401: `func_0xfffffff007e975f0(lVar11 + 0x98);`
    - Line 43550: `func_0xfffffff007e984b8(lVar11 + 0x98);`
- **Extensions object size (`0xb0` bytes) and lock initialization/teardown at `+0x98`**:
  - `FUN_fffffff009fce078` (lines 42347–42384): charges/unrolls `0xb0` bytes at lines 42356 (`FUN_fffffff009fbef6c(param_1,0xb0)`) and 42363 (`FUN_fffffff009fbf190(param_1,0xb0)`), initializes the lock at `+0x98` at line 42366 (`func_0xfffffff007e96ba8(lVar2 + 0x98,DAT_fffffff00a6a3008,0)`), zeroes bucket tables `+0x00..+0x47` and `+0x48..+0x8f` plus `+0x90` and `+0xa8` (lines 42368–42377).
  - `FUN_fffffff009fce128` (lines 42388–42490): locks/unlocks/destroys `lVar7 + 0x98` (lines 42407–42408, 42478–42479) and accounts deallocation as `0xb0` bytes at line 42481 (`FUN_fffffff009fbf190(param_2,0xb0)`).

### Claim (2): **CONFIRMED**

> The file matcher reads `+0x48` as the path length, while `+0x50`, `+0x51`, `+0x54` and `+0x58` are `has_id`, storage class and id fields the matcher never reads.

- **File matcher (`FUN_fffffff009fcfaf4`, lines 43771–43809)**:
  - Reads `+0x48` as path length at line 43781 (`uVar4 = *(ulong *)(param_1 + 0x48);`), used in length comparisons and prefix indexing at lines 43783, 43785, 43787, 43794, and 43803.
  - Only accesses offsets `+0x48` (line 43781), `+0x38` (line 43782), and `+0x40` (lines 43784, 43804); never reads `+0x50`, `+0x51`, `+0x54`, or `+0x58`. (The helper `FUN_fffffff009fcfa44`, lines 43736–43770, likewise only reads `+0x36`, `+0x48`, and `+0x40`.)
- **Field roles of `+0x50`, `+0x51`, `+0x54`, `+0x58`**:
  - **`+0x50` (`has_id`, `bool`)**: initialized to `0` in `FUN_fffffff009fcef8c` (line 43222); set to `uVar17 != 0` from the parsed file token in `FUN_fffffff009fd0940` (line 44791) and `FUN_fffffff009fb880c` (line 23787); set to `1` on vnode-attribute lookup (`0x120000`) in `FUN_fffffff009fcf900` (line 43707) and `FUN_fffffff009fce724` (line 42766); gated before comparing `+0x54`/`+0x58` in `FUN_fffffff009fceadc` (line 42960) and `FUN_fffffff009fd1d44` (line 45603).
  - **`+0x51` (storage class, `byte`)**: initialized to `DAT_fffffff00a6a30f0` (`"<unknown>"`, line 25981) in `FUN_fffffff009fcef8c` (line 43223); populated from token byte `bVar18` in `FUN_fffffff009fd0940` (line 44796) and `FUN_fffffff009fb880c` (line 23792); checked/updated in `FUN_fffffff009fcf244` (lines 43379–43380, 43510), `FUN_fffffff009fcec04` (lines 43020, 43052), `FUN_fffffff009fcecec` (lines 43067–43068, 43103), and `FUN_fffffff009fcf900` (line 43716); storage-class log string at line 44154.
  - **`+0x54` (4-byte id) and `+0x58` (8-byte id)**: written when `has_id != 0` in `FUN_fffffff009fd0940` (lines 44792–44795) and `FUN_fffffff009fb880c` (lines 23788–23791), and from vnode attributes (`0x120000`) in `FUN_fffffff009fcf900` (lines 43708–43709) and `FUN_fffffff009fce724` (lines 42767–42770); compared in `FUN_fffffff009fceadc` (lines 42962–42963) and `FUN_fffffff009fd1d44` (lines 45604–45605).

### Claim (3): **REFUTED**

> `extension_create_file` allocates the path as exactly `len+1` bytes, and a writer fills `0x20` bytes starting at `da+32`.

Both halves of this claim are refuted by `/tmp/sbxfix/layout_listing.txt`:

1. **Path allocation is `len + 1 + 0x10` bytes (with a `0x10`-byte `'sbox'` prefix header), not `len + 1` bytes**:
   - `extension_create_file` (`FUN_fffffff009fcef8c`, identified by `"extension_create_file failed"` at lines 23794 and 44799) passes `param_4 + 1` (`len + 1`) to `FUN_fffffff009fbf298(param_2, param_4 + 1)` at line 43206, copies `param_4` bytes at line 43218, and writes the trailing NUL at `*(long *)(lVar1 + 0x40) + param_4` (line 43220).
   - However, `FUN_fffffff009fbf298` (lines 30791–30809) charges `param_2 + 0x10` bytes against the sandbox quota (line 30799) and calls `FUN_fffffff009fbf1f4(param_2)` (line 30801), which allocates `uVar1 = param_1 + 0x10` bytes (`len + 1 + 0x10`) at lines 30766–30768 (`func_0xfffffff008490408(uVar1)`), writes a 16-byte header (`*puVar2 = 0x73626f78` at line 30776, OR'd with `0x80000000` at line 30803; `puVar2[1] = (int)uVar1` at line 30777), and returns `puVar3 = puVar2 + 4` (`+0x10` past the allocation base, line 30775). `FUN_fffffff009fbf300` (`sfree`, lines 30827–30843) expects and validates that `-0x10` header.
2. **The `0x20`-byte write starts at `+0x10` (`+16`), not `+32` (`+0x20`)**:
   - The 32-byte (`0x20`-byte) HMAC writer fills `+0x10..+0x2f` via four 8-byte stores in `FUN_fffffff009fd0940` (lines 44837–44840: `+0x18`, `+0x10`, `+0x28`, `+0x20`) and in the inlined copy in `FUN_fffffff009fb880c` (lines 23832–23835: `+0x18`, `+0x10`, `+0x28`, `+0x20`).
   - Confirmed by the reader `FUN_fffffff009fd15d0` (line 45241: `FUN_fffffff009fd11b4(..., param_2 + 0x10)`) and `FUN_fffffff009fd11b4` (line 45050: `func_0xfffffff00a184fa8(0x20, local_70, param_2)`).
   - Writing `0x20` bytes starting at `+32` (`+0x20..+0x3f`) would overwrite `+0x30` (`puVar2 + 6`, line 43259), `+0x34` (`in_set` count, line 43261), `+0x36` (`type`, line 43204), and `+0x38` (`flags`, line 43205). No writer in `/tmp/sbxfix/layout_listing.txt` fills `0x20` bytes starting at `+32` (`+0x20`). (The only `+0x20` offset in file-extension token parsing is the read-only input path slice `puVar3 + 0x20` at lines 44786–44788 and 23782–23784.)

## Row 5

Source: Rows 2–4 above and `/tmp/sbxfix/layout_listing.txt` only (Row 1 and the report were not present/read).

- **(a) Four §1.3 offsets are correct for 18.1.1 — `UNCLEAR`**: Neither Row 1 nor the §1.3 text is available here, and `/tmp/sbxfix/layout_listing.txt` has no iOS `18.1.1` version string; the listing itself confirms `sandbox+0x10` (L43373/L43391), lock `+0x98` in a `0xb0`-byte table (L42356/L42366/L43401), bucket-node `+0x10` pointer (L43623), and file-extension `+0x40`/`+0x48` (L43781/L43784).
- **(b) §1.5 field encoding (no class pointer in `_sb_extension`) is correct — `AGREED`**: Every byte of the `0x70`-byte `_sb_extension` object (`FUN_fffffff009fcf060` L43243–L43261, `FUN_fffffff009fcef8c` L43204–L43225, `FUN_fffffff009fce34c` L42505–L42533, `FUN_fffffff009fd0940` L44791–L44851, `FUN_fffffff009fcf244` L43483–L43530) is accounted for with no class pointer; the class `char *` lives at `+0x10` of the `0x18`-byte hash-bucket node header (`FUN_fffffff009fcf7b0` L43623, `FUN_fffffff009fcf244` L43425) (full §1.5 text beyond that stated encoding was not read).
- **(c) C1 refuted as stated (node `+0x10` is a kernel pointer, but renamed node stays in its original hash bucket) — `AGREED`**: `FUN_fffffff009fcf7b0` (L43603–L43625) and `FUN_fffffff009fcf244` (L43402–L43437) confirm bucket-node `+0x10` (`plVar6[2]`) is a kernel `char *` compared via `func_0xfffffff007f93798` and looked up solely in bucket `djb2(class) % 9`, so renaming `+0x10` in place leaves the node in its original bucket.
- **(d) C2 refuted — `UNCLEAR`**: C2's claim text is absent from Rows 2–4 and `/tmp/sbxfix/layout_listing.txt` (Row 1 and the report were not read), so C2 cannot be ruled on directly beyond the offsets already confirmed in Rows 2–4.
- **(e) C3 refuted for matching, confirmed as mis-labeling — `AGREED`**: File matcher `FUN_fffffff009fcfaf4` (L43771–L43809) reads only `+0x38`, `+0x40`, and `+0x48` (never `+0x50`, `+0x51`, `+0x54`, or `+0x58`), while `FUN_fffffff009fd0940` (L44791–L44796), `FUN_fffffff009fcf900` (L43707–L43716), and `FUN_fffffff009fcec04` (L43020) confirm those four fields are `has_id`, storage class, and 32/64-bit id fields.
- **(f) C4 (`~37`-byte overflow claim) — `REFUTED` (No)**: No — the listing's `0x20`-byte write (`FUN_fffffff009fd0940` L44837–L44840; `FUN_fffffff009fb880c` L23832–L23835) fills `+0x10..+0x2f` of the `0x70`-byte zone-allocated `_sb_extension` object (`local_a0`), not the path allocation (`*(local_a0 + 0x40)`), refuting the `da+32` overflow premise (and note the `0x10`-byte `'sbox'` header at `ptr - 0x10`, L30775–L30777, is a prefix rather than trailing slack past `len + 1`).
- **(g) C5 (extension table lacks what the stage needs for this process) — `UNCLEAR`**: Static code in `/tmp/sbxfix/layout_listing.txt` cannot establish a live process's runtime extension contents or the unread stage's requirements; it only shows the table is lazily allocated on first `extension_add` (`FUN_fffffff009fcf244` L43383–L43391) and populated via runtime token consumption (`FUN_fffffff009fd0940` L44841) or kernel callers (`"com.apple.sandbox.container"` L39859, `"com.apple.sandbox.executable"` L40513, `"com.apple.sandbox.pty"` L5496, and group/system containers L52320/L52362/L52622).

## Row 6 — fix review

Source reviewed: `/tmp/sbxfix/fix_review.txt` (DIFF against documented build facts; no other files opened).
Total findings: **9** (2 critical, 2 high, 3 medium, 2 low).

### 1. Field-offset errors

1. **[CRITICAL] Wrong `_sb_extension.next` offset (`+0x78` instead of `+0x00`) and 16-byte OOB read**
   - **Diff lines:** `sbx.m` `+110` (`fix_review.txt:69`), `+341`–`+342` (`fix_review.txt:326`–`327`)
   - **Code:** `if (!sbrd(ext + 0x60, xb)) break; // covers next @0x78` followed by `uint64_t next = S(rd64(xb, 0x18));` (and comment `next @0x78`).
   - **Reason:** Documented `_sb_extension` size is `0x70` bytes with `next` at `+0x00` (and `file`-only `links` at `+0x60`/`+0x68`). Offset `ext + 0x78` is 8 bytes past the end of the struct, and `sbrd(ext + 0x60, xb)` reads 32 bytes `[ext+0x60, ext+0x80)` (16 bytes past `_sb_extension`) into adjacent heap memory. Because this read runs before `read_ext(ext, f)`, a page boundary at `ext+0x70` can skip `j == 0`; otherwise the loop reads garbage for `next`, truncating every extension chain after the first node or dereferencing an unrelated kernel pointer in adjacent heap memory (which `rewrite_file_ext` can then overwrite if `+0x36 == 0` and `+0x40`/`+0x48` look plausible).

*(Other verified offsets match the facts: `ext_set = *(sandbox + 0x10)`, `ec`/`esc` node `{next +0x00, ex_head +0x08, key +0x10}`, and `_sb_extension` `{type +0x36, flags +0x38 (exact = 1<<3), file.path +0x40, file.pathlen +0x48}`.)*

### 2. Unsafe writes

2. **[CRITICAL] Out-of-bounds 32-byte write into `smalloc(len+1)` path buffer**
   - **Diff lines:** `sbx.m` `+286`–`+291` (`fix_review.txt:271`–`276`)
   - **Code:** `if (... || pathlen == 0 || pathlen > 0x1000) return false; ... ds_kwrite(path, pb, KRW_LEN);`
   - **Reason:** Per the facts, `smalloc(len+1)` returns `ptr = base + 0x10` with only `len + 1` usable bytes; writing beyond `len + 1` overflows the 16-byte header (`0x73626f78` magic + size) of the next object. `rewrite_file_ext` has no check requiring `pathlen + 1 >= KRW_LEN` (`pathlen >= 31`), so for every file extension with `1 <= pathlen <= 30`, `ds_kwrite(path, pb, 32)` writes `32 - (pathlen + 1)` bytes past the allocation into the next object's header (and payload when `pathlen < 15`). Doing a read-modify-write via `sbrd` does not make this safe: no allocator lock or sandbox lock (`ext_set + 0x98`) is held between `sbrd` and `ds_kwrite`, so any concurrent allocation, free, or write to the adjacent object is overwritten with stale bytes. Additionally, `sbrd` does not check `ds_isvalid(path + KRW_LEN - 1)` against unmapped page boundaries.

3. **[HIGH] Unlocked 32-byte RMW at `ext + 0x30` overwrites `os_refcnt` (`+0x30..+0x35`)**
   - **Diff lines:** `sbx.m` `+284`, `+294`–`+296` (`fix_review.txt:269`, `279`–`281`)
   - **Code:** `read_ext(ext, f)` reads `[ext+0x30, ext+0x50)`, then after reading/writing `path`, `ds_kwrite(ext + 0x30, f, KRW_LEN)` writes all 32 bytes back.
   - **Reason:** While `[0x30..0x4f]` stays inside `_sb_extension` (`0x70`) and leaves `+0x50..` (`has_id`, `storage_class`, `id`, `id64`) intact, bytes `+0x30..+0x35` hold `os_refcnt` (`u16` refcount at `+0x34`). Writing `f` back non-atomically without holding `ext_set + 0x98` races with concurrent refcount updates (such as `extension_add` bumping refcount on duplicate type+flags+path or releases), risking refcount corruption, leaks, or use-after-free panics. This also contradicts the comment at `sbx.m` `+277` (`fix_review.txt:262`) claiming only `path[0..1]`, `pathlen`, and the exact flag are touched.

### 3. Non-file (`mach`/`iokit`/other) extension handling

4. **[MEDIUM] `ext_sane` under-validates `mach`/`iokit` (`1`, `2`) and misapplies their layout to types `3..6`**
   - **Diff lines:** `sbx.m` `+162`–`+164` (`fix_review.txt:129`–`131`)
   - **Code:** `if (type > 6) return false; if (type != EXT_TYPE_FILE) return K(b);`
   - **Reason:**
     - For `mach` (`1`) and `iokit` (`2`), the documented union is `+0x40 = 0`, `+0x48 = name (char *)`, `+0x50 = namelen (u64)`. `ext_sane` checks only `K(b)` (`+0x48`), failing to check `a == 0` (`+0x40 == 0`) and never reading/checking `namelen` (`+0x50`, outside the 32-byte `read_ext` window).
     - For `generic` (`3`) and `other` (`4/5/6`), the facts do not specify `+0x48` as a kernel pointer; applying `K(b)` to all `type != 0` falsely rejects valid `type 3..6` extensions whenever `+0x48` is not a kernel pointer.
   - *(Note: direct writes are properly gated on `type == EXT_TYPE_FILE` at `sbx.m` `+284` and `+348`, so `mach`/`iokit` extensions are not overwritten; however, Finding 1 causes any non-file head extension to prevent `rewrite_table` from reaching file extensions later in the same chain.)*

### 4. Table shape consistency

5. **[HIGH] `score_ext_set` awards `+2` unconditionally for every readable pointer in storage-class buckets (`b >= 9`)**
   - **Diff lines:** `sbx.m` `+209`, `+214`–`+216`, `+259` (`fix_review.txt:194`, `199`–`201`, `244`)
   - **Code:** `if (b >= N_CLASS_BUCKETS || key_is_name(S(rd64(nb, OFF_NODE_KEY)), NULL, 0)) { score += 2; }`
   - **Reason:** Contradicts the comment at `+197` (`"2 for a printable key (class buckets only)"`). Any readable kernel pointer in offsets `+0x48..+0x8f` (`b = 9..17`) scores `+2` (plus `+1` from `if (K(ext)) score++;` at `+209`) without verifying that `esc->key` at `+0x10` is a `u8` (not a pointer/garbage) or requiring `ext_sane` to pass. Because `find_sandbox` accepts any `score > 0` (`+259`) and never inspects `handle_count` (`+0x90`) or `count` (`+0xa8`), an unrelated struct containing pointers at `+0x48..+0x8f` can outscore a real extension table and be passed to `rewrite_table`. Conversely, a valid empty extension table (`count == 0`, all 18 buckets NULL) scores `0` and fails `find_sandbox` (breaking `sbx_ucredbyproc`).

6. **[MEDIUM] 32-byte `sbrd` over-reads `0x18`-byte `ec`/`esc` nodes and short strings without end-of-range validation**
   - **Diff lines:** `sbx.m` `+136`–`+138`, `+170`, `+189`, `+206`, `+323` (`fix_review.txt:95`–`97`, `137`, `156`, `191`, `308`)
   - **Code:** `sbrd` checks only `ds_isvalid(addr)` before reading `KRW_LEN` (32 bytes), and is called on `ec`/`esc` nodes (`+206`, `+323`) and `key`/`path` strings (`+170`, `+189`, `+287`).
   - **Reason:** Documented `ec` and `esc` node size is `0x18` (24) bytes, and `smalloc(len+1)` strings can be as small as 2 bytes. Reading 32 bytes over-reads 8 bytes past every `ec`/`esc` node (and up to 30 bytes past short strings); if an object ends at a page boundary adjacent to an unmapped page, `ds_isvalid(addr)` passes while `ds_kread(addr, buf, 32)` crosses into the unmapped page. *(Bucket reads `ext_set + b * 8` up to `b = 17` read `[0x88..0xa7]`, which stays within the `0xb0`-byte table.)*

7. **[LOW/MEDIUM] `esc` `u8` key passed through PAC-strip `S()`, plus unverified dual-bucket traversal/deduplication**
   - **Diff lines:** `sbx.m` `+327`–`+329`, `+315`–`+360` (`fix_review.txt:312`–`314`, `300`–`345`)
   - **Code:** `uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));` followed by `(keyp & 0xff)` for `b >= N_CLASS_BUCKETS`.
   - **Reason:** Per the facts, `esc node +0x10` is `key (u8)`, not a pointer; passing it through pointer PAC-stripping `S()` instead of reading `nb[OFF_NODE_KEY]` directly is a type mismatch. Additionally (**INFERRED** from `file`-only `+0x60/+0x68 links` alongside the 9 storage-class buckets `9..17`): if file extensions are indexed in both `ec` (`0..8`) and `esc` (`9..17`) buckets, `rewrite_table` neither deduplicates `ext` addresses across buckets (double-rewriting, double-counting, and recording `origlen = 1` on the second pass) nor distinguishes whether `esc` chains link through `+0x60/+0x68 links` instead of `+0x00 next`.

### 5. Additional defects in the diff

8. **[MEDIUM] `MAX_FILEEXTS` log cap aborts rewriting and overcounts failed rewrites**
   - **Diff lines:** `sbx.m` `+348`–`+356` (`fix_review.txt:333`–`341`)
   - **Code:** `if (type == EXT_TYPE_FILE && *nrec < MAX_FILEEXTS) { struct fileext *rec = &recs[(*nrec)++]; ... if (rewrite_file_ext(ext, rec)) rewritten++; }`
   - **Reason:** Although `MAX_FILEEXTS` (256) is commented `"rewritten extensions kept for the log"` (`+120`) and `rewrite_file_ext` handles `rec == NULL` (`+298`), gating the entire branch on `*nrec < MAX_FILEEXTS` silently skips rewriting any file extension past the 256th. `(*nrec)++` also advances even when `rewrite_file_ext` returns `false`, leaving an uninitialized record and consuming log slots on non-rewritten entries.

9. **[LOW] `rec->origflags` always sets `EXT_FLAG_EXACT`; `pathlen` upper bound mismatch**
   - **Diff lines:** `sbx.m` `+295`, `+302` (`fix_review.txt:280`, `287`), and `+164` vs `+286` (`fix_review.txt:131` vs `271`)
   - **Code:** `*(uint32_t *)(f + 0x08) &= ~EXT_FLAG_EXACT;` then `rec->origflags = rd32(f, 0x08) | EXT_FLAG_EXACT;`.
   - **Reason:** `origflags` is read after clearing `EXT_FLAG_EXACT` and then unconditionally ORed with `EXT_FLAG_EXACT`, falsely reporting `EXT_FLAG_EXACT` as set for extensions that were originally in prefix mode. Also, `ext_sane` (`+164`) checks `b < 0x1000` while `rewrite_file_ext` (`+286`) allows `pathlen <= 0x1000` (`pathlen > 0x1000`).

## Row 7 — revised change review

Source reviewed: `/tmp/sbxfix/fix_review_r2.txt` (lines 1–395).

### Summary by check

1. **Field-offset errors against the facts**: **0 findings.**
   All struct and table offsets match the documented layout (`_sb_extension` size `0x70`: `+0x00 next`, `+0x36 type`, `+0x38 flags` & bit `1<<3`, `+0x40 path`/`0`, `+0x48 pathlen`/`name`, RMW window `+0x38..+0x57` preserving `+0x50 has_id`, `+0x51 storage_class`, `+0x54 id`; extensions table `0xb0`: 9 class buckets `+0x00..+0x47`, 9 storage-class buckets `+0x48..+0x8f`; `ec`/`esc` nodes `0x18`: `+0x00 next`, `+0x08 ex_head`, `+0x10 key`).
2. **Unsafe writes (exceeding documented storage)**: **0 out-of-bounds write findings** (1 partial-write ordering defect below).
   - `ds_kwrite(path, pb, KRW_LEN)` (`L232`) is gated by `pathlen + 1 < KRW_LEN` (`L227`) and `sbrd(path, pb)` (`L228`), staying within `smalloc(len+1)`'s `len+1` usable bytes.
   - `ds_kwrite(ext + 0x38, w, KRW_LEN)` (`L238`) writes `+0x38..+0x57`, strictly inside `_sb_extension` (`0x70`), preserving `+0x40`/`+0x50`/`+0x51`/`+0x54` and leaving `os_refcnt` (`+0x30..+0x35`) and `links` (`+0x60/+0x68`) untouched.
3. **Handling of non-file (mach/iokit) extensions**: **0 unsafe-handling findings** (2 minor validation/consistency notes below).
   - `ext_sane` (`L102`) checks `+0x40 == 0 && K(+0x48)` for `type == 1 || type == 2`; `rewrite_file_ext` (`L224`) and `rewrite_table` (`L290`) gate strictly on `type == EXT_TYPE_FILE` (`0`), so mach/iokit/generic/other extensions are never dereferenced as file paths or written.
4. **Consistency with the table shape**: **3 findings** (listed below).

### Findings

1. **`fix_review_r2.txt:249, 256, 269–271` (`rewrite_table`) — Table shape / loop-bound contradiction & dead `esc` branch**:
   - The comment (`L249`) says `"Walks all 18 buckets"` and `L270–L271` branch on `if (b < N_CLASS_BUCKETS) ... else snprintf(key, ..., "storage-class#%llu", (unsigned long long)(keyp & 0xff))`, but the loop (`L256`) stops at `b < N_CLASS_BUCKETS` (`0..8`), so buckets `9..17` (`+0x48..+0x8f`) are never visited and `L271` is dead code.
   - Walking only `0..8` matches `L283–L284` (`next @ 0x00`, class-bucket chain), because storage-class (`esc`) chains link `_sb_extension` via `+0x60/+0x68` (`links`), and relies on every `extension_add` entry being reachable from buckets `0..8` within `MAX_NODES`/`MAX_EXTS`. If `L256` were ever widened to `N_BUCKETS`, both `L284` (`+0x00` instead of `+0x60` links) and `L269` (`S(rd64(nb, OFF_NODE_KEY))` reading 8 bytes + stripping on a `u8` key at `esc+0x10`) would be wrong for `b >= 9`. Either remove the stale comment and dead `else` branch (documenting why only `0..8` are walked) or implement proper `esc` traversal (`nb[OFF_NODE_KEY]` + `+0x60` links).

2. **`fix_review_r2.txt:136, 155–157, 175, 199` (`score_ext_set`, `find_sandbox`) — Comment mismatch and `esc` key range assumption / false-positive scoring**:
   - The comment (`L136`) says `"2 for a printable key (class buckets only)"`, contradicting `L155–L157` which also scores `esc` buckets (`b >= 9`).
   - `L155` checks `nb[OFF_NODE_KEY] < N_CLASS_BUCKETS` (`0..8`), asserting `esc` keys are in `0..8`, whereas the facts only document 9 storage-class buckets and `esc node (0x18): ... key (u8) +0x10` (a `u8` storage-class ID hashed into 9 buckets is not constrained to `< 9`). Conversely, `nb[0x10] == 0 < 9` awards `+2` to any zeroed non-`esc` kernel object referenced from `+0x48..+0x8f` even when `ex_head` (`+0x08`) is NULL/invalid, allowing a non-sandbox MAC slot to beat an empty table (`best_score = 0` at `L175`, `score > best_score` at `L199`).

3. **`fix_review_r2.txt:145, 265` (`score_ext_set`, `rewrite_table`) — 32-byte `sbrd` over 24-byte (`0x18`) `ec`/`esc` nodes (read-only page-boundary hazard)**:
   - Documented `ec node` and `esc node` size is `0x18` (24) bytes, while `sbrd(node, nb)` reads `KRW_LEN` (32) bytes and requires `ds_isvalid(node + 31)`. Because `sbrd` is read-only and validates both ends, it cannot fault or corrupt memory, but any valid `0x18`-byte node in the last 24 bytes of a page adjacent to an unmapped page will fail `sbrd` and silently terminate traversal of that bucket chain. (The same read-only page-end drop applies to `< 32`-byte strings in `sbrd(key, kb)` at `L109` and `sbrd(path, pb)` at `L128`.)

4. **`fix_review_r2.txt:232, 235` (`rewrite_file_ext`) — Partial mutation if second read fails (write ordering, non-OOB)**:
   - `ds_kwrite(path, pb, KRW_LEN)` (`L232`) mutates `ext->path` to `"/"` before `if (!sbrd(ext + 0x38, w)) return false;` (`L235`). If `L235` fails, `rewrite_file_ext` returns `false` while leaving `ext->path` overwritten with `"/"` and `ext->pathlen` still at `origlen`. Move `sbrd(ext + 0x38, w)` before `L230`.

5. **`fix_review_r2.txt:99, 101–103, 225, 292` (`ext_sane`, `rewrite_file_ext`, `rewrite_table`) — Minor non-file validation / pointer-strip notes**:
   - `L103` returns `true` unconditionally for `type` in `3..6` (`generic`/`other`), allowing arbitrary readable memory in `score_ext_set` to score `+2` whenever byte `+0x36` is `3..6`.
   - `ext->path` (`+0x40`) and `ext->name` (`+0x48`) at `L99, L101–L102, L225, L292` are not passed through `S(...)`, unlike `node->key` (`char *`) at `L154` and `L269` (harmless if untagged, inconsistent if stripping is needed).


## Row 8 — re-review (round 3)

Source reviewed: `/tmp/sbxfix/fix_review_r3.txt` (only file opened; no code edits).

### Summary by check
- **(1) Field-offset errors against the facts:** 0 findings.
  - `_sb_extension` (`0x70`): `+0x00 next` (L305–L306), `+0x36 type` (L59, L124, L175, L244, L309 via `read_ext` at `ext + 0x30` L120), `+0x38 flags` and exact-match bit `1u << 3` (L63, L257, L264, L310), file union `+0x40 path` / `+0x48 pathlen` (L125, L245, L256, L314, L317), mach/iokit union `+0x40 == 0` / `+0x48 name` (L128). The RMW window `ext + 0x38..+0x57` (L249, L258) preserves `+0x50..+0x57` (`has_id`, `storage_class`, `id`) and leaves `+0x30..+0x35` (`os_refcnt`), `+0x58` (`id64`), and `+0x60/+0x68` (`links`) untouched.
  - `extensions table` (`0xb0`): `N_CLASS_BUCKETS = 9` (`+0x00..+0x47`, L54, L163–L165, L279–L281), `N_BUCKETS = 18` (L53); storage-class buckets (`+0x48..+0x8f`) and tail fields (`+0x90 handle_count`, `+0x98 lock`, `+0xa8 count`) are not walked or written.
  - `ec node` (`0x18`): size `0x18` (L169, L288), `+0x00 next` (L178, L336), `+0x08 ex_head` (L60, L171, L301), `+0x10 key` (L61, L177, L292).
- **(2) Unsafe writes (exceeding documented storage):** 0 direct out-of-bounds writes on a valid table; 1 indirect risk via Finding 1 below.
  - `ds_kwrite(path, pb, KRW_LEN)` (L253) is gated by `if (pathlen + 1 < KRW_LEN) return false;` (L247) and `sbrd(path, pb, KRW_LEN)` (L248), keeping the 32-byte RMW within the `len + 1` usable bytes of `smalloc(len + 1)` without overflowing into the next object's header.
  - `ds_kwrite(ext + 0x38, w, KRW_LEN)` (L258) is gated by `sbrd(ext + 0x38, w, KRW_LEN)` (L249) and stays within `+0x38..+0x57` of the `0x70`-byte `_sb_extension`.
- **(3) Handling of non-file (`mach`/`iokit`) extensions:** 0 findings.
  - `ext_sane` (L123–L129) validates `type == 1 || type == 2` as `a == 0 && K(S(b))` (`+0x40 == 0`, `+0x48 name`), handles `type == 0` separately, and rejects `type >= 3` (no documented union layout).
  - `score_ext_set` (L175) counts only `type == EXT_TYPE_FILE` in `fileexts`; `rewrite_table` (L309–L324) only reads `+0x40`/`+0x48` and calls `rewrite_file_ext` for `type == EXT_TYPE_FILE`, logging only pre-union `type`/`flags` for non-file entries; `rewrite_file_ext` (L244) re-checks `type != EXT_TYPE_FILE`.
- **(4) Consistency with the table shape:** 1 finding (table-shape validation gap in `score_ext_set` / `find_sandbox` / `rewrite_table`).

### Findings (1)

1. **`fix_review_r3.txt` L172, L219, L293 (and L247–L258) — table-shape probe can accept a non-`ext_set` struct and pass it into `rewrite_file_ext`**
   - **Reason:**
     - In `score_ext_set` (L172), `if (K(ext)) score++;` awards `+1` per node merely because `*(node + 0x08)` looks like a kernel pointer, even when both `ext_sane(fb)` (L173) and `key_is_name(...)` (L177) return `false`.
     - In `find_sandbox` (L195, L219), `best_score` starts at `0` and any candidate with `score > 0` across `proc_ro + 0x10..0x40` and `slot = 0..3` is accepted. Contrary to the comment at L132 (`Class-bucket keys are printable C strings; a wrong table fails this on its first node`), a wrong candidate does not fail on a non-printable key: if the real extension table is empty (`score == 0`, a case L400–L402 handles) or has only 1 node (`score == 5`), any other probed kernel struct whose `+0x00..+0x47` contains pointers to objects with kernel pointers at `+0x08` can win `find_sandbox` with zero valid class keys and zero sane extensions.
     - `rewrite_table` (L293) ignores the boolean return value of `key_is_name(keyp, key, sizeof(key));` and still walks `ex_head`, and `rewrite_file_ext` (L247–L258) trusts `pathlen + 1 >= KRW_LEN` without verifying the documented `smalloc` header (`0x73626f78` magic at `path - 0x10`, `size` at `path - 0x08`), so a misidentified struct with `byte[+0x36] == 0`, a valid kernel pointer at `+0x40`, and `31 <= u64[+0x48] <= 0x1000` would receive two 32-byte writes.
   - **Suggested fix (not applied):** In `score_ext_set`, disqualify a candidate table if any visited node fails `key_is_name` (and optionally check the documented `djb2(key) % 9 == b` bucket invariant from `extension_add`), and do not award points solely for `K(ext)` without `key_is_name` / `ext_sane`. In `rewrite_table`, skip any node where `key_is_name` returns `false`, and optionally cross-check the `0x73626f78` `smalloc` magic at `path - 0x10` in `rewrite_file_ext`.


## Row 9 — re-review (round 4)

Reviewed `/tmp/sbxfix/fix_review_r4.txt` (lines 43–438) against the inline field-offset and table-shape facts (lines 12–41).

### Findings (3 — all under table-shape consistency)

1. **`/tmp/sbxfix/fix_review_r4.txt:136–137`, `:182`, `:311` (with `sbrd_str` at `:86–105`) — valid empty class name (`""`) in bucket 8 rejected (table-shape consistency):**
   - The `extension_add` fact (`:38`) specifies `bucket = h % 9 (empty name -> bucket 8)` (`0x1505 % 9 == 8`, which `class_bucket("")` at `:162–166` already computes).
   - `sbrd_str()` (`:90`, `:99`) returns `0` for both an invalid/unmapped pointer and a valid pointer to `""`, and `key_is_name()` (`:137`) explicitly rejects `n == 0` (`if (n == 0 || n >= sizeof(kb) - 1) return false;`).
   - Because `score_ext_set()` (`:182`) returns `0` on the first node that fails `key_is_name()`, any valid `ec` node with `key = ""` among the first 4 nodes of bucket 8 disqualifies the entire genuine `ext_set` table (causing `find_sandbox()` to fail). `rewrite_table()` (`:311–315`) also skips any `""` `ec` node and never walks its `ex_head` chain.

2. **`/tmp/sbxfix/fix_review_r4.txt:135–137`, `:181–182`, `:311` — valid class names >= 63 bytes rejected (table-shape consistency):**
   - `ec node` `key` at `+0x10` (`:24`) is an arbitrary NUL-terminated C string (`char *`), not bounded to 62 bytes (e.g., `com.apple.security.temporary-exception.files.absolute-path.read-write` is 69 bytes).
   - `key_is_name()` reads into `char kb[64]` (`:135`) and rejects `n >= sizeof(kb) - 1` (`:137`, i.e., lengths `>= 63`).
   - Any valid `ec` node with a `>= 63`-byte class name in the first 4 entries of any class bucket causes `score_ext_set()` (`:182`) to return `0` and disqualify the entire real `ext_set`, and causes `rewrite_table()` (`:311–315`) to skip that node and its extensions.

3. **`/tmp/sbxfix/fix_review_r4.txt:176–178`, `:191–194` — `score_ext_set()` does not disqualify unreadable buckets or non-NULL, non-kernel bucket/`next` pointers (table-shape consistency):**
   - The `0xb0` extensions table has 9 contiguous 8-byte `ec *` pointers at `+0x00..+0x47`, and each `ec` node has a `next` pointer at `+0x00`; every entry must be mapped and either `0` or a valid kernel pointer.
   - At `:176`, `!sbrd(ext_set + b * 8, hb, 8)` does `continue` rather than `return 0`.
   - At `:177–178` and `:191–194`, a non-zero bucket head or non-zero `next` that fails `K(...)` simply exits the loop instead of returning `0` to disqualify a non-table candidate.

### Clean checks

- **(1) Field offsets (0 findings):** `_sb_extension` (`+0x00 next` at `:327–328`, `+0x36 type` via `read_ext` base `+0x30` at `:59`, `:121`, `:125`, `:189`, `:257`, `:331`, `+0x38 flags` + `1<<3` at `:63`, `:266`, `:274`, `:281`, `:332`, `+0x40 path`/`0` at `:126`, `:258`, `:336`, `+0x48 pathlen`/`name` at `:126`, `:258`, `:273`, `:339`, `+0x50..+0x57` preserved via RMW at `:266`, `:275`, `+0x58..+0x6f` untouched), `extensions table` (`+0x00..+0x47` 9 class buckets at `:54`, `:174–176`, `:296–298`), `ec node` (`0x18`: `+0x00 next`, `+0x08 ex_head`, `+0x10 key` at `:60–61`, `:180–191`, `:305–323`), and `smalloc` header (`path - 0x10` magic `& 0x7fffffff == 0x73626f78`, `+4` size `== pathlen + 0x11` at `:262–264`) all match the documented facts.
- **(2) Unsafe writes (0 findings):** Only two writes exist (`rewrite_file_ext`), both within documented storage (with `KRW_LEN == 32`):
  - `:270` `ds_kwrite(path, pb, KRW_LEN)` is gated on `type == 0` (`:257`), `pathlen + 1 >= KRW_LEN` (`:260`), `smalloc` magic (`:263`), exact header size `pathlen + 0x11` (`:264`), and mapped 32-byte RMW (`:265`), staying inside the `pathlen + 1` usable bytes.
  - `:275` `ds_kwrite(ext + 0x38, w, KRW_LEN)` writes `[+0x38..+0x57]` inside the `0x70`-byte `_sb_extension`, avoiding `os_refcnt` (`+0x30..+0x35`), `type` (`+0x36`), `id64` (`+0x58`), and links (`+0x60/+0x68`), while preserving `path`, `has_id`, `storage_class`, and `id`.
- **(3) Non-file (mach/iokit) extensions (0 findings):** `ext_sane()` (`:129`) validates `type == 1 || type == 2` against `+0x40 == 0` and kernel pointer `name` at `+0x48` (and conservatively returns `false` for undocumented types `3..6` without disqualifying the node); `rewrite_table()` (`:334–346`) and `rewrite_file_ext()` (`:257`) gate path reads and writes strictly on `type == EXT_TYPE_FILE (0)`.

## Row 10 — re-review (round 5)

0 findings

## Row 11 — re-review (round 5, pass 2)

0 findings

## Row 12 — re-review (round 5, pass 3)

0 findings
