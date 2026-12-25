# Row 18 — `com.apple.security.sandbox` (2401.40.25.0.0) Structural Analysis

Source listing: `/tmp/sbxfix/sandbox_decomp.c` (`D:<line>`).
Optional cross-references: `/tmp/sbxfix/sbdec/{container,baseline,platform}.sb` and `/tmp/sbxfix/xnu/xnu-11215.41.3` (`X:<file:line>`).

---

## Q1. Exec-time profile selection (`FUN_fffffff009fca574`, `mpo_cred_label_update_execve`)

Context: `FUN_fffffff009fca574` (`D:39895-40610`) implements `mpo_cred_label_update_execve_t` (`X:security/mac_policy.h:527-541`), where `param_1` is `old_cred`, `param_2` is `new_cred` (`*(param_2 + 0x78)` is `cr_label`, `X:bsd/sys/ucred.h:173`), `param_3` is `proc_t`, `param_4` is `vp`, `param_6` is `scriptvp`, and `in_stack_00000010`/`0x18` are `macpolicyattr`/`macpolicyattrlen`.

### (a) What `FUN_fffffff009fac560` does to a string value
`FUN_fffffff009fac560(undefined8 param_1, ulong *param_2)` is defined at `D:665-693`. It does not parse, copy, or transform string contents; it unwraps an `OSObject *` into a borrowed C string and optional length:
1. `D:675`: Calls `func_0xfffffff00841f2dc(param_1, *(undefined8 *)PTR_DAT_fffffff007e0b720)` — `OSMetaClassBase::safeMetaCast(param_1, OSTypeID(OSString))` (`X:libkern/libkern/c++/OSMetaClass.h:413,812`; `PTR_DAT_fffffff007e0b720` is `OSString::metaClass`, matching the same cast on `"application-identifier"` at `D:40056`). If the cast returns `NULL`, it returns immediately (`D:676-678`, returning `0`/`NULL`; Ghidra types the function `void` because of the tail-call indirect jump at `D:687`).
2. `D:679-682`: If `param_2 != NULL`, calls vtable slot `+0x90` (`OSString::getLength()`, `X:libkern/libkern/c++/OSString.h:322`) and writes the 32-bit length (`uVar3 & 0xffffffff`) to `*param_2`.
3. `D:687`: Tail-calls vtable slot `+0xa8` (`OSString::getCStringNoCopy()`, `X:libkern/libkern/c++/OSString.h:366`), returning the internal `const char *` pointer.

In the caller (`FUN_fffffff009fca574`), both `"com.apple.private.sandbox.profile"` (`D:40103, D:40156-40157`) and `"com.apple.private.sandbox.profile:embedded"` (`D:40107, D:40109-40111`) require a non-NULL C string **and** a non-zero length (`local_228[0] != 0` / `local_260 != 0`). Failing either check logs `"hook..execve(): %s has an invalid %s entitlement."` (`D:40120, D:40167`), sets `bVar23 = false` (`D:40171`), and kills the process with `"invalid sandbox profile configuration"` (`D:40568-40576`).

### (b) Where the chosen name string (`local_2e0`) comes from before lookup, and expected value type
Before reaching the builtin lookup at `D:40458-40476`, `local_2e0` is populated through a strict precedence chain:
1. **AMFI seatbelt-profiles entitlement (highest precedence):** `func_0xfffffff0090d334c(param_2, &local_2f0, &local_2f4)` (`amfi_copy_seatbelt_profile_names()`, `D:40025, D:40031`). More than one profile fails with `"stacked profiles not supported"` (`D:40069-40070`); if `uVar4 == 1`, `local_2e0 = (char *)*local_2f0` (`D:40072-40079`). When non-NULL, `pcVar1 != NULL` bypasses both private entitlements and spawn attributes (`D:40100, D:40127, D:40137`).
2. **`com.apple.private.sandbox.profile:embedded` then `com.apple.private.sandbox.profile`:** If step 1 left `pcVar1 == NULL` (`LAB_fffffff009fcaa48`, `D:40138`), and at least one of `lVar14` (`"com.apple.private.sandbox.profile"`, `D:40103, D:40156`) or `lVar15` (`"com.apple.private.sandbox.profile:embedded"`, `D:40107, D:40110`) is non-NULL, `:embedded` (`lVar15`) wins over `lVar14` (`D:40145-40147`: `if (lVar15 == 0) lVar15 = lVar14;`). The chosen C string is heap-duplicated via `strlen` + `FUN_fffffff009fbf4dc` (`D:30888-30908`) into `pcStack_2d8` and stored in `local_2e0` (`D:40148-40151, D:40129`).
3. **Spawn attributes (`macpolicyattr`):** Parsed by `FUN_fffffff009fc7814` (`D:40093, D:37548-37563`), yielding `pcVar20 = (char *)(lVar8 + 0x10)` when `*(int *)(lVar8 + 8) != 0` (`D:40134-40136`). Used only when steps 1 and 2 yielded nothing (`D:40139-40143`).
4. **Exec policy evaluation (`op 0xbf`, `process-exec-update-label`) / no-sandbox sentinel:** If `local_2e0 == NULL` (`D:40189`), `FUN_fffffff009fd5f9c()` may set sentinel `local_2e0 = (char *)0x1` (`D:40254-40257`), and `FUN_fffffff009fbfe04(lStack_240, 0xbf, local_238, &local_260)` (`D:40268`) can supply a profile name via rule modifier `case 0xb` (`FUN_fffffff009fc3c6c`, `D:34438-34454`) written into `local_190` (`local_228 + 0x98` -> `local_2e0 = local_190`, `D:40269-40271`). Sentinel `(char *)0x1` is cleared back to `NULL` if `FUN_fffffff009fafa48(param_1) == 0` (`D:40350-40353`).
5. **Aliases and `"container"` default:** `"container2"` and `"plugin"` are rewritten to `"container"` (`D:40391-40398`). Only if `local_2e0` is **still** `NULL` and `(char)uStack_2a8 != '\0'` (container required — e.g. from `com.apple.private.security.container-required` via `FUN_fffffff009fd9b44` at `D:40345, D:52665-52703`, or appex detection at `D:40339-40342`) does `D:40415-40416` assign `local_2e0 = "container"`.

**Expected value:** A **builtin profile name** (non-empty `OSString` / NUL-terminated C string) — not SBPL source text or compiled bytecode. It is checked as a non-empty `OSString` (`D:675-687, D:40110-40111, D:40156-40157`), copied with `strlen` (`D:40148-40149`), compared against literal profile names (`"background-assets"`, `"keyboard"`, `"container2"`, `"plugin"`, `"container"`, etc., `D:40360-40406`), and resolved by name in the builtin tree (`D:40460, D:40467`). (The sole non-string value `local_2e0` can hold is the internal pointer sentinel `(char *)0x1` meaning unsandboxed, handled at `D:40445-40455`.)

### (c) `FUN_fffffff009fd4080` miss return value and caller behavior
In `FUN_fffffff009fd4080(undefined8 param_1)` (`D:47290-47326`):
- Locks `&DAT_fffffff00a6a3090` (`D:47299`) and searches the red-black tree rooted at `DAT_fffffff007e0e9c8` (`D:47300`), comparing `param_1` against `*(undefined8 *)(lVar3 + 0xa8)` via `func_0xfffffff007f93798` (`strcmp`, `D:47307`), walking left (`*(lVar3 + 0x10) + 0x10`) or right (`+ 0x18`) (`D:47308-47320`).
- When the name is **not in the tree**, the loop reaches `lVar3 == 0` (`D:47302`), unlocks `&DAT_fffffff00a6a3090` (`D:47304`), and returns **`0` (`NULL`)** (`D:47305`).

In the caller `FUN_fffffff009fca574` (`D:40458-40477`, where Ghidra omits the recovered `local_2e0` argument at the call sites `D:40460` and `D:40467`):
- When `lVar14 == 0`, execution skips `FUN_fffffff009fcd1dc` (`D:40461-40464`) and `FUN_fffffff009fccab0` (`D:40468-40473`), sets **`local_2e8 = "failed to assign builtin profile"`** (`D:40475`), jumps to `LAB_fffffff009fcb6e8` (`D:40476` -> `D:40449`: `FUN_fffffff009fcd634(local_260)`), then jumps to `LAB_fffffff009fcab9c` (`D:40450` -> `D:40570`).
- There it logs **`"Sandbox: hook..execve() killing %s[pid=%d, uid=%d]: (err=%d) %s%s"`** (`D:40571-40574`, substituting `local_2e8` = `"failed to assign builtin profile"`) and returns **`1` (`EPERM`)** (`D:40576`), aborting the execve.

### (d) Resolved record vs. `"container"` — replaced or merged?
**Used INSTEAD of `"container"` (not merged with `"container"`).**
- `local_2e0` stores a single profile name pointer. When an entitlement or spawnattr sets `local_2e0` to a non-NULL name (other than `"container2"`/`"plugin"` which are explicitly aliased to `"container"` at `D:40391-40396`), `D:40189` (`if (local_2e0 == 0)`) and `D:40415` (`else if (local_2e0 == 0) local_2e0 = "container";`) are both bypassed.
- At `D:40458-40472`, `FUN_fffffff009fd4080` looks up that single resolved name into `lVar14` and builds the sandbox from `lVar14` via `FUN_fffffff009fcd1dc(&local_260, lVar14, lVar8)` (`D:40462`, when `local_2c0 == 0`) or `FUN_fffffff009fccab0(&local_260, lVar14, lVar13)` (`D:40469`, when `local_2c0 != 0`).
- Inside `FUN_fffffff009fccab0` (`D:41522-41527`), `local_d0 = param_2` (`lVar14`) is the process's sole primary profile; the secondary slot `lStack_c8` (`param_1[1]`) is only set from `param_3` (`local_2c0`, an executable-path autobox overlay from `FUN_fffffff009fdae98`, `D:40186, D:53426-53463`) if `lVar14` has bit 12 (`extends-autobox`) set in `*(ushort *)(param_2 + 0x44)` (`D:41486, D:41524`) — never `"container"`.
- (At runtime, `FUN_fffffff009fbfe04` still evaluates the global `platform` profile `&DAT_fffffff007e0ea30` first at `D:31640` and any `extends-builtin` parent linked at `lVar14 + 0x18` upon delegation at `D:31570-31586`, but `"container"` is not part of the chain.)

### (e) `com.apple.private.sandbox.profile:embedded` — name lookup or parsed text?
**Name looked up the exact same way — never parsed as profile text.**
- `D:40107`: Reads `lVar22 = FUN_fffffff009fd1e28(param_2, "com.apple.private.sandbox.profile:embedded")`.
- `D:40109-40111`: Extracts borrowed C string + length via `lVar15 = FUN_fffffff009fac560(lVar22, &local_260)`, requiring non-NULL and non-zero length (else logs `"hook..execve(): %s has an invalid %s entitlement."` at `D:40120` and fails).
- `D:40139-40151`: When `seatbelt-profiles` (`pcVar1`) is absent, `lVar15` (`:embedded`) takes priority over `lVar14` (`"com.apple.private.sandbox.profile"`) via `if (lVar15 == 0) { lVar15 = lVar14; }` (`D:40145-40147`), and **both** take the identical copy path `uVar10 = strlen(lVar15); pcStack_2d8 = FUN_fffffff009fbf4dc(lVar15, uVar10); local_2e0 = pcStack_2d8;` (`D:40148-40151, D:40129`).
- From `D:40175` onward, `local_2e0` carries no distinction between `:embedded` and non-`:embedded`, passing directly into the same builtin RB-tree lookup `FUN_fffffff009fd4080` at `D:40460`/`D:40467` (with no SBPL or bytecode parser anywhere on the path).

---

## Q2. Implementation of the `extension-class` filter predicate

The bytecode filter evaluator is `FUN_fffffff009fc06d0(long param_1, long *param_2, code *param_3, uint *param_4)` (`D:31916-33235`), where `param_1` is the sandbox instance, `param_2` is the compiled profile record, `param_3` is the current decision-tree node offset in `*param_2`, and `param_4` (`uint *`) is the per-operation evaluation context struct.

- **Filter dispatch (`case 0x18`, `D:32434-32436`):**
  ```c
  case 0x18:
    pcVar14 = *(char **)(param_4 + 0x16);
    goto joined_r0xfffffff009fc1270;
  ```
- **Structure and field offset read:**
  - From the **evaluation context (`param_4`, `uint *`)**: reads `*(char **)(param_4 + 0x16)` — **byte offset `+0x58`** (`0x16 * 4`).
  - Confirmed by both the producer and the violation formatter:
    - In `FUN_fffffff009fd04a8` (`D:44244-44405`, called from extension-issuance `FUN_fffffff009fcfdc8` at `D:44142` and the syscall dispatch at `D:23465`), the evaluation context begins at stack slot `local_1f0` (`-0x1f0`) and stores `param_3` (the copied-in extension class C string `lVar10` from `D:44042, D:44054`, formatted into the token at `D:44163`) at `uStack_198` (`-0x198`, i.e., `local_1f0 + 0x58`, `D:44376`) before calling `FUN_fffffff009fbfe04(..., local_1f8, &local_1f0, &local_228)` (`D:44405`, with `local_1f8 = 0xe` for file extensions, `0x5e` mach, `0x3d` generic, `0x38` iokit, `0x44` posix-shm, `D:44378-44397`).
    - In the violation formatter (`D:38428-38429, D:38451, D:38466`), `*(long *)(piVar16 + 0x16)` (also `+0x58`) is formatted as `" extension-class:%s"` / `" target:%s extension-class:%s"`.
  - From the **compiled profile record (`long *param_2`)** and its decision-tree node (`param_3`):
    - `*param_2` (`profile + 0x00`): raw compiled bytecode buffer (`D:32004, D:32039`).
    - `param_2[1]` (`profile + 0x08`): buffer size bounds check (`D:32000, D:32038`).
    - `param_2[5]` (`profile + 0x28`): decision-tree node base offset (`D:33216`).
    - `param_2[6]` (`profile + 0x30`): compiled string/literal bytecode pool base offset (`D:33017`).
    - `*(ushort *)((long)param_2 + 0x46)` and `*(long *)((long)param_2 + 0x60)`: regex count and compiled regex pointer array (`D:33965-33971`).
    - Node bytes at `*param_2 + param_3`: byte `+1` holds `cVar5` (filter ID `0x18` in bits `0..6`, regex flag in bit 7, `D:32039-32040, D:33004`); bytes `+2..+3` hold the 16-bit operand (`D:33006, D:33017`); bytes `+4..+5` (match) and `+6..+7` (unmatch) hold next-node indices (`D:33211-33216`).
- **What it is compared against (`joined_r0xfffffff009fc1270`, `D:32997-33023`):**
  - If `pcVar14 == NULL`, the predicate stays false (`local_c1 = 0`, `D:32037, D:32998`). Otherwise its length is computed via `strlen` (`func_0xfffffff007e41ee0`, `D:33000-33001`).
  - **Bit 7 of `cVar5` clear (literal/pattern string, as in `container.sb:222` `(extension-class "com.apple.swift-playgrounds.executable")`):** `FUN_fffffff009fc2b20(param_2, param_2[6], param_3 + 2, &local_b8)` (`D:33017, D:33386-33412`) reads the 16-bit operand `u16` and resolves `param_2[6] + u16 * 8` in the profile's compiled string bytecode pool. `FUN_fffffff009fc36b4(&local_c1, param_2, param_4, local_b8, pcVar14, local_c0)` (`D:33019, D:34000-34298`) reads the 2-byte bytecode length at `*param_2 + local_b8` (`D:34031`) and runs the Seatbelt string-matching bytecode VM (literal byte slices via `FUN_fffffff009faecc8` / `memcmp` at `D:34095, D:2971-2990`, variable expansion via `FUN_fffffff009fc417c` at `D:34111`, char ranges via `FUN_fffffff009faed5c` at `D:34250`, end-of-string check `case 0` at `D:34129`, accept `case 10` at `D:34241`) against `pcVar14`, writing `0` or `1` to `local_c1`.
  - **Bit 7 of `cVar5` set (regex form):** `FUN_fffffff009fc2ac4(param_2, param_3 + 2, &local_b8)` (`D:33006`) reads the 16-bit regex table index and `FUN_fffffff009fc3610` (`D:33008, D:33954-33997`) runs `func_0xfffffff008f8e7c0` on `*(param_2 + 0x60)[index]` against `[pcVar14, pcVar14 + local_c0]`.

---

## Q3. Implementation of `%entitlement-is-bool-true`

In `FUN_fffffff009fc06d0`, the fast credential-entitlement query predicates are **`case 0x56`** (`D:33050-33069`), **`case 0x57`** (`D:33070-33088`), and **`case 0x58`** (`D:33089-33111`):
- `case 0x58` calls `func_0xfffffff0090d2428` (entitlement key-presence check -> `%entitlement-is-present`, confirmed by `FUN_fffffff009fcb924` at `D:40632-40637`).
- **Both `case 0x56` (`D:33050-33069`) and `case 0x57` (`D:33070-33088`)** call `func_0xfffffff0090d2348` (the AMFI boolean-true entitlement query, also used directly for `"com.apple.security.system-container"` at `D:52834, D:53016, D:53163` and `"com.apple.rootless.restricted-block-devices"` at `D:32611, D:32626`) with identical inputs, structure reads, and truth conditions. (Which of `0x56` vs. `0x57` is the exact numeric filter ID emitted for `%entitlement-is-bool-true` in the bytecode enum is **NOT VERIFIED** from `sandbox_decomp.c` alone, as both execute identical logic.)
- *(Contrast: the legacy two-step `OSObject`-allocating predicates `%entitlement-load` + `%entitlement-boolean` are `case 0x1e` at `D:32471-32494` — calling `FUN_fffffff009fd1e28` and caching the `OSObject *` at `param_4 + 0x1a` / byte offset `+0x68` — followed by `case 0x1f` at `D:32495-32500` calling `FUN_fffffff009fac634` -> `OSBoolean::getValue()` at `D:703-721`.)*

### Structure/bytes read and truth condition (`case 0x56` at `D:33050-33069` / `case 0x57` at `D:33070-33088, D:33102-33111`)
1. **Entitlement key string from compiled profile (`long *param_2`):**
   - `FUN_fffffff009fc2b20(param_2, param_2[6], param_3 + 2, &local_b8)` (`D:33052`/`D:33072`, `D:33386-33412`) reads the 2-byte `ushort` operand at `*param_2 + param_3 + 2` and computes `param_2[6] + u16 * 8` into the literal pool.
   - `FUN_fffffff009fc2d6c(param_2, pcVar13, &local_b8)` (`D:33056`/`D:33076`, `D:33496-33528`) reads a 2-byte `ushort` length `local_32` at `*param_2 + offset`, verifies the trailing byte `*param_2 + offset + 2 + (local_32 - 1) == '\0'`, and returns `pcVar13 = *param_2 + offset + 2` (the NUL-terminated entitlement key name).
2. **Process credential from evaluation context (`uint *param_4`):**
   - `FUN_fffffff009fbf968(param_4)` (`D:33059`/`D:33079`, defined `D:31160-31191`) ensures **`*(undefined8 *)(param_4 + 6)`** — **byte offset `+0x18`** (`kauth_cred_t` / `struct ucred *`) — is populated, lazily resolving `*(param_1 + 0x10)` (`proc_t`) via `FUN_fffffff009fbf90c` (`D:31135-31156`) and then fetching the cred via `func_0xfffffff0082b2fd8` (`proc_ucred`, `X:bsd/sys/proc.h:340`) or `func_0xfffffff0082b3368` (`kauth_cred_proc_ref`).
3. **AMFI query and output byte checked:**
   - Zeroes the low byte of stack slot `local_b8` (`local_b8 & 0xffffffffffffff00`, `D:33061`/`D:33081`).
   - Calls `iVar9 = func_0xfffffff0090d2348(*(undefined8 *)(param_4 + 6), pcVar13, &local_b8)` (`D:33062`/`D:33082`). (The internal implementation of `func_0xfffffff0090d2348` resides in the external AMFI kext, not in `sandbox_decomp.c`.)
   - Sets bit `0x80000` in `param_4[1]` (eval context flags word at byte offset `+0x04`, `D:33108-33110`).
4. **Value that makes it true:**
   - **`iVar9 == 0 && (char)local_b8 != '\0'`** (`D:33063` in `case 0x56`; `D:33103-33105` via `joined_r0xfffffff009fc18dc` in `case 0x57`, with `local_c1` pre-initialized to `0` at `D:32037`) — i.e., AMFI returns status `0` **and** writes a non-zero byte into the 1-byte boolean out-parameter `(char)local_b8`, setting `local_c1 = 1` and taking the match branch (`param_3 + 4`, `D:33211-33216`).

---

## Q4. Does `"container"` still evaluate `baseline.sb:3862-3867`, and how `(%extends-builtin "baseline")` is represented

**Yes — when a process is assigned `"container"`, the evaluated rule chain for `file-write*` still reaches and evaluates `baseline.sb:3862-3867`.**

### Representation of `(%extends-builtin "baseline")` in `sandbox_decomp.c`
1. **Profile flags (`record + 0x44`, `ushort`) and parent pointer (`record + 0x18`):**
   - `container.sb:2` declares `(%extends-builtin "baseline")` and `baseline.sb:2` declares `(accept-profile-extension)`.
   - When loading each builtin profile from `&DAT_fffffff007e0e910` (`"builtin collection"`, `D:26229`), `FUN_fffffff009fc6d2c` reads the 16-bit profile flags into `*(ushort *)(param_2 + 0x44)` (`D:36859-36863`) and calls `FUN_fffffff009fc5b3c(param_2, lVar5 + 4)` (`D:36888`).
   - In `FUN_fffffff009fc5b3c` (`D:36021-36087`):
     - **Bit 2** (`(*(ushort *)(param_1 + 0x44) >> 2 & 1) != 0`, mask `0x0004`, `D:36030`) indicates the profile extends a builtin parent. (Compare `D:26261-26263`, where `platform` panics on `DAT_fffffff007e0ea74 & 0x1004` with `"delegation not supported for platform profile"`.)
     - Reads the parent name string from bytecode (`FUN_fffffff009fc2b20` + `FUN_fffffff009fc2d6c`, `D:36036-36040`) and resolves it via `lVar3 = FUN_fffffff009fd4080(local_38)` (`D:36042`).
     - Verifies the parent has **bit 3** (`accept-profile-extension`, `(*(ushort *)(lVar3 + 0x44) >> 3 & 1) != 0`), belongs to `&DAT_fffffff007e0e910`, has a non-NULL name (`D:36044-36051`), and has no cycle (`FUN_fffffff009fc6900`, `D:36053-36057, D:36638-36671`).
     - Stores the parent profile pointer at **`*(long *)(param_1 + 0x18) = lVar3`** (`D:36058`) and retains it (`D:36059`).
   - Profile flags (including `(enable-profile-flag "common-rules")` from `container.sb:3`) are resolved across the `*(lVar5 + 0x18)` parent chain into `*(ulong *)(sandbox + 0x20)` by `FUN_fffffff009fccfbc` + `FUN_fffffff009fcd180` (`D:41578-41582, D:41654-41729`), and syscall masks are merged across `*(param_1 + 0x18)` by `FUN_fffffff009fc6124` (`D:36295-36345`).
2. **Runtime delegation walk (`FUN_fffffff009fbfe04`, `D:31564-31658`):**
   - For all operations other than `0xa7`, `FUN_fffffff009fbfe04` first evaluates the global `platform` profile `&DAT_fffffff007e0ea30` (`D:31640`). If `platform` allows (`(int)uVar15 == 0`, `D:31658`), control enters `LAB_fffffff009fbffd4` (`D:31566`).
   - It evaluates the process's primary profile `lVar7 = *param_1` (`"container"`) via `(**(code **)(param_4 + 0x10))(param_4, lVar7)` (`D:31568-31569` -> `FUN_fffffff009fbfdf0` -> `FUN_fffffff009fc05e4` -> `FUN_fffffff009fc06d0`).
   - Terminal nodes (`opcode == 1`, `D:32004-32013`) unpack a 24-bit action word into the high 32 bits of the return value, where bit 10 (`0x400`, shifted to `0x40000000000`) is the **delegate-to-parent** action.
   - The `while` loop at **`D:31570-31586`** checks `while ((uVar8 & 0x140100000000) == 0x40000000000)`: if bit 2 of `*(ushort *)(lVar7 + 0x44)` is set (`D:31571`), it advances `lVar14 = *(long *)(lVar7 + 0x18)` (`"baseline"`, `D:31575`), updates state/profile-flag base offsets if crossing collections (`D:31576-31583`), and re-evaluates the same operation and filter context against `lVar14` (`D:31584`).

### Reachability of `baseline.sb:3862-3867` under `"container"`
- `container.sb:22` sets `(delegate default)`. Its `file-write*` rules (`container.sb:8949-9392`) consist only of specific `(allow file-write* ...)` clauses (none matching `com.apple.security.system-container`, `com.apple.sandbox.system-container`, or `/private/var/containers/Data/System`) and two narrow `(deny file-write* ...)` blocks (`container.sb:9383-9392`, for three `${HOME}`/`${ANY_USER_HOME}` literals), with **no** catch-all `(deny file-write*)`.
- Consequently, any `file-write*` to a system-container path misses `container`'s explicit rules, hits the `(delegate)` terminal (`0x40000000000`), and `FUN_fffffff009fbfe04` (`D:31570-31586`) walks `*(container + 0x18)` to `"baseline"`, evaluating `baseline.sb:3862-3907` (and the non-reporting allow at `baseline.sb:3943-3987`), where `(profile-flag "common-rules")` is also satisfied via `container.sb:3`. (`platform.sb:46200-49386` has no blanket `deny file-write*` for `/private/var/containers/Data/System`.)

---

## Q5. `FUN_fffffff009fcb924` (`D:40615-40662`)

`FUN_fffffff009fcb924(long param_1)` (`D:40617-40662`) is a cached "is-platform-binary" predicate over the sandbox evaluation context `param_1`: it first checks a 2-bit cache in bits 12-13 of `*(uint *)(param_1 + 4)` (`uVar3 = *(uint *)(param_1 + 4) >> 0xc & 3`, returning `uVar3 == 1` if non-zero, `D:40627-40629`; later storing `0x1000` for true or `0x2000` for false at `D:40654-40660`), and on cache miss decides whether the process qualifies as a platform binary by querying AMFI against **`*(param_1 + 0x18)`** — the process's **`kauth_cred_t` (`struct ucred *`)** lazily cached at byte offset `+0x18` of the evaluation context by `FUN_fffffff009fbf968` (`D:31160-31191`, `X:bsd/sys/ucred.h:146,189`; `*(param_1 + 0x10)` is the corresponding `proc_t`, `D:31145`). At `D:40632`, `func_0xfffffff0090d2428(*(param_1 + 0x18), "platform-application", &local_23)` checks whether the `"platform-application"` entitlement key is **present** (the same AMFI presence helper used by `case 0x58` / `%entitlement-is-present` at `D:33101`), so a non-zero **`local_23`** (with `iVar2 == 0`) means the key exists on the credential — which immediately triggers a follow-up `func_0xfffffff0090d2348(*(param_1 + 0x18), "platform-application", &local_22)` boolean-true check (`D:40635-40641`), returning `false` if the key is present yet not boolean `true` (`local_22 == 0`, e.g., explicitly `false`). Next, at `D:40644-40649`, `func_0xfffffff0090d2348(*(param_1 + 0x18), "com.apple.private.amfi.can-execute-cdhash", &local_21)` checks whether that entitlement is boolean **`true`**, so a non-zero **`local_21`** (with `iVar2 == 0`) means the process holds `com.apple.private.amfi.can-execute-cdhash = true` and is disqualified (`return false`, `D:40648-40649`); only when neither disqualifier fires does the helper fall through to `func_0xfffffff0082b5c6c(*(param_1 + 0x10))` (`D:40652`, inferred `csproc_get_platform_binary(proc)`, `X:bsd/kern/kern_cs.c:870`, external symbol names for `090d2428`/`090d2348`/`082b5c6c` NOT VERIFIED from this listing alone) to return whether the process's code-signing blob marks it a platform binary.
