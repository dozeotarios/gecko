# Row 19 — Sandbox Extension Issue/Consume and Evaluation Analysis

## Q1. `container.sb` `file-issue-extension` branches

- **Active `define` forms (`_g11`–`_g17`)**: The definitions in force at `/tmp/sbxfix/sbdec/container.sb:708-764` are the initial definitions at `container.sb:151-342` (`_g11` at `151-287`, `_g12` at `288-293`, `_g13` at `294-295`, `_g14` at `296-306`, `_g15` at `307-321`, `_g16` at `322-338`, `_g17` at `339-342`). No redefinitions appear before `(deny file-issue-extension ...)` at `container.sb:1728`; later redefinitions of `_g10`–`_g17` start at `container.sb:8855` (`file-write*`), `9520` (`file-write-create`), `10418` (`file-write-data`), and `11125` (`file-write-unlink`).
- **Matched top-level branch in `(allow file-issue-extension ...)` (`container.sb:602-1727`)**: Across all top-level `require-any` branches, only branch `container.sb:708-764` (`(require-all (extension "com.apple.sandbox.container") (require-any ...))`) is satisfiable by a process holding `com.apple.sandbox.container` (path `"/"`) and `com.apple.sandbox.executable` (path `"/"`) without Apple signing identifiers or private entitlements, when issuing class `"com.apple.app-sandbox.read-write"` for a path inside its data container.
- **Matched sub-branches inside `container.sb:708-764`**:
  1. **`container.sb:729-746`** — `(require-all (subpath "/private/var") (require-any (_g12 "") (_g15 "") (_g16 "") ...))`:
     - **`(_g15 "")` (`container.sb:733`, defined `307-321`)**: Matches `(extension-class "com.apple.app-sandbox.read-write")` (`309`) AND `(_g14 "")` (`312`, defined `296-306`), which checks `(require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}"))` (`298-301`) AND `(regex #"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$")` (`304`). Because of the `$` end anchor, this admits **both** exact directories `/private/var/mobile/Containers/Data/Application/<UUID>/Documents` and `.../Documents/Inbox` (and does not match arbitrary children like `.../Documents/file` or the container root).
     - **`(_g16 "")` (`container.sb:734`, defined `322-338`)**: Requires `(subpath "${FRONT_USER_HOME}")` or `(subpath "${HOME}")` (`324-327`), and matches `.../Documents` and `.../Documents/Inbox` via `(_g15 "")` (`329`), as well as exact directories `.../Library`, `.../Library/Caches`, `.../Library/Caches/Snapshots`, `.../Library/Preferences`, and `.../Library/SyncedPreferences` (`331`, anchored `$`, with `(extension-class "com.apple.app-sandbox.read-write")` at `334`).
     - `_g12` (`288-293`, called at `711, 732`) requires `"com.apple.quicklook.readonly"` and does not match. `_g11` (`151-287`, called via `_g17` at `713, 750, 756`) has a `"com.apple.app-sandbox.read-write"` sub-branch at `242-246`, but it requires `(subpath "/private/var/PersonaVolumes")`.
  2. **`container.sb:747-762`** — `(require-all (subpath "/private/var") (require-any (_g17 "") (require-all (require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}")) (require-any (_g17 "") (regex #"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+/Documents/Inbox(/|$)")))))`:
     - Contains **no** `(extension-class ...)` filter; it therefore admits `.../Documents/Inbox` and any subpath underneath `.../Documents/Inbox/...` for any extension class including `"com.apple.app-sandbox.read-write"`.
- **Deny rules check**: `(deny file-issue-extension ...)` at `container.sb:1728-1745` only denies firmware/factorydata paths, and `platform.sb:10855-10870` (binary op 14 starting at `K:0xfffffff00777eaa0`, terminating at `K:0xfffffff007782df0` with `flags = 0x0` ALLOW) only denies `com.apple.sandbox.oopjit`, `com.apple.swift-playgrounds.executable`, and `/private/var/OOPJit`.

---

## Q2. Extension issue and consume handlers & data structures

- **Syscall dispatcher**: `FUN_fffffff009fb880c` (`D:21484`, `K:0xfffffff009fb880c`, `switch(param_2)` at `D:22546`):
  - **Issue**: `case 5` (`D:23285-23611`, standalone `FUN_fffffff009fcfdc8` at `D:43951-44235`, `K:0xfffffff009fcfdc8`).
  - **Consume**: `case 6` (`D:23612-23909`, standalone `FUN_fffffff009fd0940` at `D:44590-44914`, `K:0xfffffff009fd0940`).

### (a) Same extension-set object as evaluator?
**Yes.**
- Consume (`FUN_fffffff009fd0940`, `D:44638-44639`, inlined `D:23626-23627`) obtains the process's `struct sandbox *` via `proc_ucred` (`K:0xfffffff0082b2fd8`) -> `FUN_fffffff009faf8c4(*(ucred + 0x78))` (`D:3653-3669`, calling `mac_label_get` at `K:0xfffffff0085ab994`), then calls `FUN_fffffff009fcf244(entry, sandbox, class_name)` (`D:44841`).
- `FUN_fffffff009fcf244` (`D:43348-43552`) reads `lVar11 = param_2[2]` (`*(sandbox + 0x10)`, `D:43375`). If NULL, it lazily allocates the `0xb0`-byte extension set via `FUN_fffffff009fce078(sandbox)` (`D:42347-42384`, `D:43385`) and stores it at `sandbox + 0x10` via `zalloc_ro_update_field` (`func_0xfffffff007ef911c(DAT_fffffff007e0e5b8, param_2, 0x10, &local_58, 8)`, `D:43391`, `K:0xfffffff007ef911c`).
- Evaluator `case 0x17` (`(extension "X")`, `D:32292-32425`) reads `lVar19 = *(long *)(param_1 + 0x10)` (`D:32300`) and calls `FUN_fffffff009fcf7b0(lVar19, class_name)` (`D:32308`, `D:43591-43627`) on that exact pointer.

### (b) Objects created and field offsets
1. **Extension set** (`0xb0` bytes, `kalloc_type` `site.typeof(*extensions)` @ `K:0xfffffff007e0f988`, `D:42356-42380`):
   - `+0x00..+0x47`: `ec *class_buckets[9]` (indexed by `djb2(class_name) % 9`)
   - `+0x48..+0x8f`: `esc *storage_class_buckets[9]` (indexed by `storage_class % 9`, `D:43111`)
   - `+0x90`: `int64_t next_handle` (`D:42368`, `D:44846-44854`)
   - `+0x98`: `lck_rw_t` lock (16 bytes, `D:42366`, `D:43400`, `D:43551`)
   - `+0xa8`: `uint32_t` mach/generic extension count (`D:42377`, `D:43487-43497`)
2. **Class node (`ec`)** (`0x18` bytes, `kalloc_type` `site.typeof(*ec)` @ `K:0xfffffff007e0fb48`, ptr signature `'111'`, created in `FUN_fffffff009fcf244` at `D:43419-43434` if absent):
   - `+0x00`: `ec *next` (bucket singly-linked list)
   - `+0x08`: `ex *entries` (head of extension entry list)
   - `+0x10`: `char *name` (fresh copy via `FUN_fffffff009fbf55c`, `D:43425`)
   - No hash, bucket index, or flags field is stored in the class node; the bucket is computed on demand from `name`.
3. **Extension entry (`ex`)** (`0x70` bytes, `kalloc_type` `site.typeof(*ex)` @ `K:0xfffffff007e0fb08`, ptr signature `'12222222132211'`, allocated by `FUN_fffffff009fcf060` `D:43233-43275`, populated for file extensions by `FUN_fffffff009fcef8c` `D:43186-43229` & `FUN_fffffff009fd0940` `D:44787-44857`):
   - `+0x00`: `ex *next` (singly-linked list within class node, `D:43480-43481`)
   - `+0x08`: `int64_t handle` (initialized to `-1` at `D:43258`; set to `++*(ext_set + 0x90)` on first consume insertion at `D:44845-44854`)
   - `+0x10..+0x2f`: 32-byte token HMAC digest (`D:44837-44840`)
   - `+0x30`: `os_refcnt` (4 bytes, `D:43257`, `D:43479`)
   - `+0x34`: `int16_t in_set_count` (set to `1` on insert `D:43482`; incremented up to `0x400` on duplicate `D:43456-43460`)
   - `+0x36`: `uint8_t kind/type` (`0`=file, `1`=mach, `2`=iokit_registry_entry_class, `3`=generic, `4`=posix_ipc/string, `5`/`6` in evaluator `D:32379-32404`)
   - `+0x38`: `uint32_t flags` (bit 2 `0x04` = non-file prefix match `D:43778`; bit 3 `0x08` = file exact match when set / prefix match when clear `D:43741`; bit 13 `0x2000` and bit 14 `0x4000` propagate eval bits `0x20000`/`0x10000` at `D:32333-32343`)
   - `+0x40`: `char *path` (for `kind == 0`, `D:43206`)
   - `+0x48`: `uint64_t path_len` (for `kind == 0`, `D:43222`; union with string ptr for non-file kinds `D:43298`)
   - `+0x50`: `uint8_t has_vnode_id` (`D:43223`, `D:44790`)
   - `+0x51`: `uint8_t storage_class` (`D:43224`, `D:44795`)
   - `+0x54`: `uint32_t fsid` (`D:44792`)
   - `+0x58`: `uint64_t fileid` (`D:44793`)
   - `+0x60`: `ex *sc_next`, `+0x68`: `ex **sc_prev` (doubly-linked storage-class list, `D:43515-43530`)

### (c) Fresh path allocation
**Yes.** `FUN_fffffff009fcef8c` (`D:43205-43222`) allocates `path_len + 1` bytes via `FUN_fffffff009fbf298(sandbox, path_len + 1)` (`D:30791-30807`), which wraps `FUN_fffffff009fbf1f4` (`D:30757-30784`) to allocate `path_len + 1 + 0x10` bytes, writes a `0x10`-byte tracked header at `ptr - 0x10` (`magic = 0x73626f78 | 0x80000000`, `size = path_len + 0x11`), copies the path bytes with `memcpy` (`K:0xfffffff007e30970`), and writes a trailing NUL. It is a dedicated writable heap buffer; updating bytes in-place (within the existing allocation, leaving the `-0x10` header intact) remains valid for `FUN_fffffff009fbf300` (`D:30816-30857`) on teardown.

### (d) Bucket index (`djb2(name) % 9`)
Using the exact loop in `FUN_fffffff009fcf244` (`D:43401-43414`) and `FUN_fffffff009fcf7b0` (`D:43601-43615`) (`uint32_t h = 0x1505; h = h * 0x21 + (int)(char)c; bucket = h % 9`):
- `"com.apple.app-sandbox.read-write"` -> `h = 0x58219971` (`1478596977`) -> **`1478596977 % 9 = 0`** (`*(ext_set + 0x00)`).
- For reference: `"com.apple.sandbox.executable"` -> `0xffa99ad1 % 9 = 4` (`+0x20`); `"com.apple.sandbox.container"` -> `0x5624b9f2 % 9 = 6` (`+0x30`).

---

## Q3. API surface, syscall commands, `flags`, and entitlements

- **User-visible call path**:
  - Userspace wrapper implementations `sandbox_extension_issue_file` / `sandbox_extension_consume` reside in `libsystem_sandbox.dylib` (not present in kernelcache or XNU; exact userspace wrapper code is **NOT VERIFIED**).
  - XNU syscall alias: `___sandbox_ms` -> `___mac_syscall` (`X:libsyscall/Platforms/syscall.map:3`), BSD syscall `#381` `int __mac_syscall(char *policy, int call, user_addr_t arg)` (`X:bsd/kern/syscalls.master:563`, `X:security/mac.h:165`).
  - Kernel entry: `__mac_syscall` (`X:security/mac_base.c:1564`, `K:0xfffffff0085aace0`):
    1. `copyinstr` (`K:0xfffffff0085aad38` -> `K:0xfffffff007fb570c`) copies `policy` (`"Sandbox"`).
    2. `mac_proc_check_mac_syscall` (`X:security/mac_base.c:1579`, `K:0xfffffff0085aad88`) invokes `mpo_proc_check_syscall_mac` (`ops + 0x388`, `K:0xfffffff007e0bd10` -> `K:0xfffffff009fbc900`, `D:26709-26843`), which evaluates op `0xae` (`system-mac-syscall`). `container.sb:14096` has unconditional `(allow system-mac-syscall)` (and `baseline.sb:6289-6306` explicitly allows calls `5` and `6` for `"Sandbox"`).
    3. Matches `mpc->mpc_name == "Sandbox"` (`K:0xfffffff0085aaf4c-0xfffffff0085aaf5c`; `mac_policy_conf` at `K:0xfffffff007e0b928`, name at `K:0xfffffff0078f82fe`, `mpc_ops` at `K:0xfffffff007e0b988`) and calls `mpc_ops->mpo_policy_syscall` (`ops + 0x3a8`, `K:0xfffffff007e0bd30`, PAC diversifier `0xfee3`) -> `FUN_fffffff009fb880c` (`K:0xfffffff009fb880c`, `D:21484`).
- **Syscall command values handled by `FUN_fffffff009fb880c` (`D:21843-25346`)**:
  - `1` (default in `1..0x1d` switch -> `FUN_fffffff009fba830`, sandbox init), `2` (check), `3` (clear state/note), `4` (container query), **`5`** (extension **issue**; `0x38`-byte arg struct `{class_ptr, type, path_ptr, flags, out_token_ptr, pid, pidversion}` at `D:23322`), **`6`** (extension **consume**; `0x18`-byte arg struct `{token_ptr, token_len, out_handle_ptr}` at `D:23624`), `7` (extension release, `FUN_fffffff009fd133c`), `8` (extension path update/lookup), `0xc`, `0xd`, `0xe`, `0xf`, `0x10` (returns `ENOTSUP`), `0x15`, `0x16`, `0x1c`, `0x1d` (`9..0xb, 0x11..0x14, 0x17..0x1b` return `ENOTSUP` `0x2d`).
  - Higher commands: `0x2e` (`D:22532`), `0x34`, `0x35`, `0x37`, `0x3d`, `0x41` (state flags), `0x42`, `0x43`, `0x45` (`D:22358-22530`), `0x4f`, `0x50` (`D:21846-21870`), `0x103..0x107` (`D:21845, 21872-22355`).
- **`flags` argument bits in `case 5` (`D:23357-23595`, `D:44028-44215`, `K:0xfffffff009fcff8c-0xfffffff009fd0364`)**:
  - `0x0002` (bit 1): canonical-path verification (`D:23426-23438`); returns `EPERM` if caller path != canonicalized path.
  - `0x0004` (bit 2): prefix match for **non-file** extensions (`D:43778`); returns `ENOTSUP` (`0x2d`) for `type == 0` (`D:23369-23379`).
  - `0x0008` (bit 3): **exact match** (no subpath) for **file** extensions (`D:23383-23388`); when clear (`flags == 0`), `FUN_fffffff009fcfaf4` (`D:43741`) does **prefix/subpath** matching; when set, exact-length comparison (`D:43760`). **Sandboxed caller restriction**: at `D:23469` / `K:0xfffffff009fd0114-0xfffffff009fd0138`, if `sandbox != NULL` and `(uVar21 & 0xfffc3fff) != 0` (which includes bits `0x0004`, `0x0008`, `0x2000`), issue fails with `EPERM` and logs `"forbidden-issue-extension-with-flags"`.
  - `0x0010` (bit 4): no-report on the `file-issue-extension` policy check (`D:23359`, `D:23476`, `D:44314-44317`).
  - `0x0020` (bit 5): no-follow flag passed to `FUN_fffffff009faf05c` / vnode lookup (`D:23421`, `D:3256`).
  - `0x0040` (bit 6): skip storage-class lookup (`D:23364-23368`, `D:44035-44038`).
  - `0x2000` / `0x4000` / `0x8000` (bits 13–15): internal/user-intent propagation flags (`D:23399-23408`, `D:23498-23505`, `D:32333-32343`; bit 15 is masked out at consume `D:44788`).
  - `0x10000` / `0x20000` (bits 16–17): bind token to target `pid` (`+0x28`) and `pidversion` (`+0x30`) (`D:23572-23593`, checked at consume `D:44729-44736`).
  - **Read vs write**: Not represented in `flags`; read/write access is governed solely by the extension class string (e.g. `"com.apple.app-sandbox.read"` vs `"com.apple.app-sandbox.read-write"`).
- **Entitlement check**: None. `FUN_fffffff009fcfdc8` checks no entitlements; for `type == 0` it calls `FUN_fffffff009fd04a8` (`D:44242-44434`) which evaluates op `0x0e` (`file-issue-extension`) via `FUN_fffffff009fbfe04` (`D:44402`), i.e. purely `platform` (allows) + the `container` Q1 rule.

---

## Q4. Evaluator path for `file-write-create` on `/private/var/mobile/x`

`FUN_fffffff009fbfe04` (`D:31512-31655`) evaluates op `0x1f` (`31 = file-write-create`, called e.g. at `D:11109, 12435, 13784, 28113`) against `platform` first (`&DAT_fffffff007e0ea30`, `D:31640`, `K:0xfffffff0077742c0`). For a regular non-SIP/non-datavault path `/private/var/mobile/x`, `platform` reaches terminal `K:0xfffffff007782df0` (`flags = 0x0`, `ALLOW`), so evaluation proceeds to `container` (`*param_1`, `D:31568`).

- **(a) Does `container` yield a decision before `baseline`?**
  **No final allow/deny decision — it delegates to `baseline`.** Tracing `container` op `31` (`node_idx = 0x5a38`, `K:0xfffffff0077d9dc8`, corresponding to `container.sb:9675-10276`) for a regular file at `/private/var/mobile/x` (with `FRONT_USER_HOME = /private/var/mobile`, no Apple signing identifier or private entitlements) fails all `(allow file-write-create ...)` and `(deny file-write-create ...)` predicates and reaches terminal node `0xa080` at `K:0xfffffff0077fd008` with `flags = 0x400` (`DELEGATE`, matching `(delegate default)` at `container.sb:21`). In `FUN_fffffff009fbfe04` (`D:31570-31584`), `(uVar8 & 0x140100000000) == 0x40000000000` and `(*(ushort *)(container + 0x44) >> 2 & 1) != 0` (`container` `pflags = 0x0804` at `K:0xfffffff00779dd26`) cause the loop to advance to parent `baseline` (`*(container + 0x18)`).
- **(b) Does `(profile-flag "generic-sandbox-extension-support")` evaluate true?**
  **Yes.**
  - In the builtin collection (`K:0xfffffff007791e10`, size `0xb13f6`, `D:26229`), `"generic-sandbox-extension-support"` is `enabled_flags[8]` and `profile_flags[7]`.
  - `container` (`K:0xfffffff00779dd26`, `pflags = 0x0804`, `eflags_idx = 0x379a`) encodes a 3-byte enabled-flags bitmask `fe ff 21` (`0x21fffe`, decoded by `FUN_fffffff009fc6808` `D:36583-36624`), where bit `8` is `1` (matching `container.sb:10`).
  - At sandbox creation (`FUN_fffffff009fccab0` `D:41578-41585` -> `FUN_fffffff009fcc8f8` `D:41381` -> `FUN_fffffff009fccfbc` `D:41654-41725` -> `FUN_fffffff009fcd180` `D:41729-41738`), bit `7` (`0x80`) is set in `*(uint64_t *)(sandbox + 0x20)` (full mask `0x000000002047fdf0`).
  - During `container` -> `baseline` delegation, both profiles belong to the same builtin collection (`&DAT_fffffff007e0e910`), so `*(lVar14 + 0xb0) == *(lVar7 + 0xb0)` at `D:31576` keeps the flag-index base offset `param_3[0x29] == 0`. In `FUN_fffffff009fc06d0` `case 0x5d` (`D:33151-33164`), `(profile-flag "generic-sandbox-extension-support")` tests `(*(uint64_t *)(sandbox + 0x20) >> 7) & 1`, which evaluates to **`1` (true)**.
- **(c) Does `baseline.sb:4037` allow it?**
  **Yes.**
  - In `baseline` (`K:0xfffffff0077920ce`), op `31` (`file-write-create`) points to the exact same root bytecode node `0x745b` (`K:0xfffffff0077e6ee0`) as op `29` (`file-write*`).
  - Tracing `0x745b` on `/private/var/mobile/x` reaches `K:0xfffffff0077e6fb0` (`case 0x5d`, `pf[7] = "generic-sandbox-extension-support"` -> true) -> `K:0xfffffff0077e6fb8` (`case 0x17`, `extension "com.apple.app-sandbox.read-write"`, `D:32292-32343`).
  - `FUN_fffffff009fcf7b0` (`D:43591`) finds the class node in bucket `0`; `FUN_fffffff009fcfaf4` (`D:43734-43766`) sees `type == 0`, `flags` bit 3 clear (prefix mode), `path_len == 1 <= 21`, `memcmp("/private/var/mobile/x", "/", 1) == 0`, and hits the explicit `strcmp(entry_path, "/") == 0` branch (`D:43755-43757`) -> returns `true`.
  - Match branch jumps directly to terminal node `0xa07f` (`K:0xfffffff0077fd000`, `flags = 0x0` -> **`ALLOW`**).
- *(Scope note: additional VFS operations beyond `file-write-create`, such as `file-write-data`, were not traced here and are **NOT VERIFIED**.)*

---

## Q5. Ordering and extension-set walk conditions

- **Caller's existing rewrite walk condition**: **NOT VERIFIED** (the existing code outside `/tmp/sbxfix/` is not in the authorized read list).
- **Verified kernel extension-set layout and traversal (`FUN_fffffff009fce92c`, `D:42779-42804`)**:
  - The kernel walks all 9 buckets `lVar2 = 0..8` at `*(long **)(ext_set + lVar2 * 8)`, iterates class nodes via `*(ec + 0x00)`, and iterates entries via `*(ec + 0x08)` -> `*(ex + 0x00)`.
  - If issue+consume executes before a rewrite pass that iterates all 9 buckets `0..8` and rewrites every file entry (`*(uint8_t *)(ex + 0x36) == 0`), the new entry is reached at **bucket `0`** (`*(ext_set + 0x00)`), whereas `"com.apple.sandbox.executable"` is at **bucket `4`** (`+0x20`) and `"com.apple.sandbox.container"` is at **bucket `6`** (`+0x30`).
- **Field-by-field comparison and scoring risks** (consumed `"com.apple.app-sandbox.read-write"` at `D:44787-44860` vs launch-time `container` at `D:39848-39859` & `executable` at `D:40509-40516`):
  - **Class node flags**: None exist — `ec` is only 3 pointers (`0x18` bytes: `+0x00 next`, `+0x08 entries`, `+0x10 name`, `K:0xfffffff007e0fb48`), so there is no class-node flag mismatch risk.
  - **Bucket index**: Must scan bucket `0` (`*(ext_set + 0x00)`), not only buckets `4` and `6`.
  - **Class name length & prefix**: `"com.apple.app-sandbox.read-write"` is **32 bytes** (vs 27 for `container` and 28 for `executable`) and starts with `"com.apple.app-sandbox."` rather than `"com.apple.sandbox."`. Any rewrite filter checking `"com.apple.sandbox."` or `len < 32` would skip it.
  - **Entry `handle` (`+0x08`)**: Consumed entries get a positive handle `>= 1` (`++*(ext_set + 0x90)`, `D:44845-44854`), whereas launch-time `container`/`executable` entries retain `-1` (`0xffffffffffffffff`, `D:43258`). Any predicate requiring `handle == -1` would skip the consumed entry.
  - **Entry `hmac` (`+0x10..+0x2f`)**: Populated (non-zero 32 bytes, `D:44837-44840`) vs all-zeros on launch-time entries.
  - **Entry `kind` (`+0x36`), `flags` (`+0x38`), `in_set_count` (`+0x34`)**: Identical (`kind == 0`, `flags == 0` when issued with `flags = 0` and held container extension has `flags = 0`, `in_set_count == 1`).
  - **Entry `path` (`+0x40`) & `path_len` (`+0x48`)**: Identical `FUN_fffffff009fbf298` tracked allocation (`0x10`-byte header with `0xf3626f78` at `path - 0x10`, `D:30791-30807`); in-place update of bytes to `"/"` + setting `*(ex + 0x48) = 1` keeps teardown (`FUN_fffffff009fbf300`, `D:30816-30857`) intact.
  - **Vnode/storage-class fields (`+0x50..+0x58`, `+0x60..+0x68`)**: `has_vnode_id (+0x50) = 1`, `fsid`, `fileid`, `storage_class` are populated (matching `executable`, differing from `container` where `+0x50 == 0`), and `FUN_fffffff009fcfaf4` (`D:43734-43766`) does not inspect them.
