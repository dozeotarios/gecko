# SBX fix report — "Arm Engine (DS + SBX + VFS)" stops at "Sandbox escape setup failed."

- Device: iPhone 11 (`iPhone12,1`, A13), iOS 18.1.1 (build `22B91`), stock, paid dev cert via Sideloadly.
- Repo: `/root/gecko` @ `0b4ad40` (= `origin/main`), tree clean.
- Observed: DS (DarkSword) succeeds (`TASK_TNEXT_OFFSET 0x50`, `THREAD_MUPCB_OFFSET 0xb8`, `PROC_PID_OFFSET 0x28`, `t1sz_boot 0x19`); SBX callback returns `false` → `Gecko/classes/GeckoManager.swift:318` logs `"Sandbox escape setup failed."`; VFS never runs.
- No `(sbx)` device log lines were supplied, so the root cause below is established statically: XNU source for the exact iOS line + the Sandbox.kext binary from the exact build, decompiled.

Status: Row 1 in progress — sections 1.1–1.6 are findings so far; **1.7 is appended when the Ghidra decompile lands.**

---

## Row 1 — Diagnose

### 1.1 Where the `false` comes from (call chain)

- `GeckoManager.swift:298-323` `prepareSandboxForAppAction()` → `sbxescape { success in guard success else { … "Sandbox escape setup failed." } }` (`:314-318`).
- `GeckoManager.swift:1340-1364` `sbxescape()` → `sbx_ready = (sbx_escape(ds_get_our_proc()) == 0)`; completion gets that bool. Nothing else can produce `false` here except the `guard ds_ready, !sbx_running` at `:1341` which returns **without** calling the completion (would hang, not fail — ruled out because the error text did appear).
- So the failure is inside `Gecko/kexploit/pe/sbx.m` `sbx_escape()` (`:208-288`), which returns `-1` at exactly one of these points:
  1. `:217` `self_proc == 0` after `ourproc()` fallback → `"failed to obtain ucred"`;
  2. `:219` `sbx_ucredbyproc()` finds nothing → `"failed to obtain ucred"`;
  3. `:222` `cr_label invalid`; 4. `:226` `sandbox invalid`; 5. `:230` `ext_set invalid`;
  6. `:283-286` `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644) < 0` → `"sandbox escape verification failed (errno=…)"`.

`GeckoManager.swift:1340` passes `ds_get_our_proc()` (`darksword.m:1653`), which DS just populated successfully, so (1) is excluded. The rest need the kernel layout.

### 1.2 What SBX actually does (`pe/sbx.m`, untouched since import `39193f7`)

```
proc+0x18 → proc_ro          (OFF_PROC_PROC_RO)
scan proc_ro+0x10..0x40 for X where *(X+0x78) and *(*(X+0x78)+0x10) are kernel ptrs   → ucred  (expects +0x20)
ucred+0x78 → label.cr_label  (PAC-signed)
label+0x10 → sandbox (l_perpolicy[1])
sandbox+0x10 → ext_set (OFF_SANDBOX_EXT_SET)   <-- Sandbox.kext-private
16 buckets: hdr = *(ext_set + 8*s); chain hdr+0 = next
  ext   = *(hdr+0x08)   (OFF_SANDBOX_EXT_SET node → _sb_extension)
  class = *(hdr+0x10)   (must be a kernel ptr for the class rewrite to run)
  patchext(ext):  da=*(ext+0x40) path ptr, dl=*(ext+0x48) len;  write "/" + NULs over da[0..0x20);
                  set *(ext+0x48)=1, *(ext+0x50)=-1  (0x20-byte chunk write at ext+0x40)
  setrwclass(hdr): write "com.apple.app-sandbox.read-write" at da+32, zeros at da+64, *(hdr+0x10)=da+32
fill empty buckets with the first non-empty head; verify with open() above.
```

Every kernel write is a whole 0x20-byte chunk (`darksword.m:684` `early_kwrite32bytes`, `:719` `kwrite_length`), so each of the three writes above overwrites 32 bytes of kext-private memory, and `setrwclass` writes **0x60 bytes past the start of the path buffer** (`da+32 .. da+96`).

### 1.3 Credential-chain offsets: MATCH (not the bug)

Hardcoded in `sbx.m:38-45` and identical to `offsets.m` for iOS 18.0–18.3.x and to the open-source XNU of this iOS line. Source used: tag `xnu-11215.41.3` (`apple-oss-distributions/xnu`) — the 18.1.1 kernelcache reports `Darwin Kernel Version 24.1.0 … root:xnu-11215.42.1~1/RELEASE_ARM64_T8030`, its exact tag `xnu-11215.42.1` is not published (404), so the nearest published tag on the same train was used (an earlier pass over `xnu-10063.101.15`, the iOS 18.0 line, gave the same numbers; correction credited to the parallel review in `docs/sbx-verification-neon.md`):

| Field | sbx.m | offsets.m | XNU source (arm64e layout computed from the headers) |
|---|---|---|---|
| `proc->p_proc_ro` | `0x18` | `off_proc_p_proc_ro 0x18` | `bsd/sys/proc_internal.h` (iOS 18 block) |
| `proc_ro->p_ucred` | `0x20` | `off_proc_ro_p_ucred 0x20` (18.0–18.3.x) | `bsd/sys/proc_ro.h`: `pr_proc 0x0, pr_task 0x8, p_uniqueid 0x10, p_idversion 0x18, p_csflags 0x1c, p_ucred 0x20 (SMR_POINTER), syscall_filter_mask 0x28, p_platform_data 0x30..0x3c, task_tokens 0x40…` (sizeof 0x80) |
| `ucred->cr_label` | `0x78` | `off_ucred_cr_label 0x78` | `bsd/sys/ucred.h`: `cr_rw 0x0, cr_unused 0x8, cr_ref 0x10, cr_posix 0x18 (… cr_flags 0x74), cr_label 0x78`, declared `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL("ucred.cr_label")` |
| `label->l_perpolicy[1]` (sandbox) | `0x10` | `off_label_l_perpolicy_sandbox 0x10` | `security/_label.h`: `struct label { struct label **l_owner; long l_perpolicy[MAC_MAX_SLOTS]; }` → slot 1 at 0x8+0x8 |

Pointer decoding is also fine on A13: `ispac()` is true (app is built `ARCHS = arm64e`, A12+ runs it as arm64e), so `xpaci()` strips the PAC on `cr_label` (signed with the process-independent **data** key: `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL` = `__ptrauth(ptrauth_key_process_independent_data, 1, …)`, `libkern/os/base.h:354`; `XPACI` just clears bits 54..T1SZ, so it works on data-key PACs too); with `t1sz_boot 0x19` the PAC lives in bits 54..39 and `signptr()`'s `| 0xFFFFFF8000000000` is an identity for zone/kernel addresses (`≥ 0xFFFFFFDC00000000`, bits 39+38 set). Note `kreadsmrguess()` never reaches its `smrdecode(…,2/3)` branches because `K(pac)` accepts any raw kernel-shaped value — harmless here (SMR pointers are plain `volatile T` in XNU source, `osfmk/kern/smr_types.h`), but it is dead code.

Conclusion: `sbx_ucredbyproc()`, `cr_label` and `sandbox` resolve correctly on 18.1.1; failure points 2–4 above are excluded. **What is left is everything below `sandbox` — the Sandbox.kext-private structures — or the final `open()` (6).**

### 1.4 Entitlement reality on this install (why SBX is even needed)

- `Config/Gecko.entitlements` (ldid CI build) carries `com.apple.private.security.no-sandbox`, `platform-application`, etc. A paid developer certificate cannot grant those; Sideloadly re-signs with the dev profile, so the effective entitlements are the ones in `Config/Gecko.sideload.entitlements` (`extended-virtual-addressing`, `increased-memory-limit` only).
- Therefore the app runs **inside a container sandbox**: `l_perpolicy[1]` is non-NULL (so `"sandbox invalid"` is unlikely), and the only way to write `/var/mobile/...` is to make the container profile's `(allow file-write* (extension "com.apple.app-sandbox.read-write"))` rule match — which is what SBX's rewrite of the process's extension set tries to do. No `get-task-allow`/`platform-application` gap is involved: DS needs no entitlements (ICMPv6-filter KRF) and it already worked.

### 1.5 The unknown is Sandbox.kext — evidence pulled for the exact build

Sandbox.kext is closed-source (not in the XNU tree: `security/` has no sandbox dir), `sbx.m` has no per-version offsets for it, and the upstream LARA `main` copy of `sbx.m` is byte-identical for iOS 17+ (LARA only added an `ios16_system()` branch, `IOS16_OFF_SANDBOX_EXT_TABLE 0x08`, `IOS16_BUCKET_COUNT 18`) — so there is no upstream fix to port.

Pulled from Apple's CDN without the 7.9 GB IPSW (HTTP `Range` on the ZIP central directory → single member):

- `https://updates.cdn-apple.com/2024FallFCS/fullrestores/072-30464/F3499E8B-69CE-42A6-A947-3E8EA2EB2462/iPhone12,1_18.1.1_22B91_Restore.ipsw` (7,932,700,434 B) → member `kernelcache.release.iphone12b` (deflate, 18,640,941 → 18,650,575 B, CRC32 `0x8260a31e` verified).
- IM4P `krnl`, `KernelManagement_host-463.40.2`, payload LZFSE (`bvx2`), **not encrypted**; decompressed with `blacktop/ipsw v3.1.763` → Mach-O arm64e fileset, 55.4 MB, kernel base `0xfffffff007004000` (matches `utils.m` fallback base).
- `ipsw kernel extract --all --imports` → `com.apple.security.sandbox`: KEXT_BUNDLE, UUID `8A0A00B1-7FDB-3A65-B366-4B8636B41FB1`, source version `2401.40.25.0.0`, `__TEXT` at `0xfffffff00776e200`, `__text` 0x30568 B, fully stripped (0 symbols). Local copy `/tmp/sbxfix/kexts/` (not committed — Apple binary).

What the kext says about itself (no disassembly needed):

1. `__DATA_CONST.__kalloc_type` (stride 0x40, `struct kalloc_type_view`, size = raw >> 16) — exact allocation sizes:

   | kalloc type | signature | size |
   |---|---|---|
   | `site.struct sandbox_state` (= `struct sandbox`) | `12288222` | **0x40** |
   | `site.typeof(*extensions)` | `1111111111111111112222` | **0xb0** (176) |
   | `site.typeof(*ex)` (= `_sb_extension`) | `12222222132211` | **0x70** (112) |
   | `site.typeof(*esc)` | `112` | 0x18 |
   | `site.typeof(*ec)` | `111` | 0x18 |

   (`1`=8-byte, `2`=4-byte, `3`=2-byte fields; the signature lists scalars only, so struct sizes exceed the sum.)
2. `__cstring` carries the clang type encoding of the extension object:

   `^{_sb_extension={?=^{_sb_extension}}q[32C]{os_refcnt=AI}ASCI(?={?=*QBCIQ{?=^{_sb_extension}^^{_sb_extension}}}{?=^{OSObject}*Q})}`

   → `_sb_extension`: `+0x00 next (_sb_extension *)`, `+0x08 int64`, `+0x10 char[32]`, `+0x30 struct os_refcnt`, `+0x38 atomic u16, +0x3a atomic u8, +0x3c u32`, `+0x40` union: **file variant** `{ const char *path @0x40; uint64 @0x48; u8 @0x50; u8 @0x51; u32 @0x54; uint64 @0x58; struct{_sb_extension *, _sb_extension **, _sb_extension *} @0x60 }` | iokit variant `{ OSObject *, const char *, uint64 }`.

   So `OFF_EXT_DATA 0x40` (path pointer) is still right on 18.1.1, and `OFF_EXT_DATALEN 0x48` lands on the `uint64` after it. No field of `_sb_extension` is a class pointer — the class lives in the bucket node, and the two 0x18-byte node types (`esc` `112`, `ec` `111`) differ in exactly that third field. Which one backs the class table is settled by the decompile in 1.7: it is `ec` (`{next, ex_head, const char *key}`), i.e. a pointer.
3. Relevant log/format strings confirm the kext tracks per-sandbox memory for extensions (`"%s exhausted sandbox memory capacity; may be leaking extensions"`, `"sandbox %p leaked %llu bytes"`, `_sfree_data_track`, `"allocation header marked as sandbox tracked (%p)"`) — i.e. extension path buffers carry tracking headers, which matters for the 0x60-byte overwrite in `setrwclass`.
4. The bucket node is validated in-kext only by class *name*: `extensions.c` strings `"com.apple.sandbox.container"`, `"com.apple.sandbox.executable"`, `"Sandbox extension sentinel"`, `"in set count underflow"`.

Chained fixups: the kext's pointers are `DYLD_CHAINED_PTR` kernel-cache encodings (`target = v & 0xFFFFFFFFF`, `next = (v >> 51) & 0xFFF`, absolute = `0xfffffff007004000 + target`); 1,755 of them were rewritten to absolute addresses in `__const`/`__DATA_CONST`/`__DATA` (`/tmp/sbxfix/scripts/fixups.py`) before import so the decompiler resolves them. Ghidra 12.1.4 headless (`DumpDecomp.java`, all functions → `/tmp/sbxfix/sandbox_decomp.c`) is running.

### 1.6 Candidates as stated before the decompile (verdicts in 1.7)

- **C1 — class rewrite never runs** (bucket node third field was assumed to be a u32).
- **C2 — `ext_set` offset moved** (`*(sandbox+0x10)` not the `extensions` object).
- **C3 — path/len/type fields** (`+0x48`/`+0x50` semantics).
- **C4 — heap smash** (`setrwclass` writes 0x60 B past `da`, `patchext` 0x20 B).

### 1.7 Ghidra decompile results (Sandbox.kext `2401.40.25.0.0`, iOS 18.1.1)

Source: `/tmp/sbxfix/sandbox_decomp.c` — Ghidra 12.1.4 headless, all 631 functions of `com.apple.security.sandbox` with its 1,755 chained fixups rewritten to absolute addresses. The kext is stripped, so functions are cited by vmaddr (`file offset = addr − 0xfffffff00776e200` only inside `__TEXT`; `__text` lives at `0xfffffff009fab5d0…0x9fdcb38`, file `0x194000`). Names in **bold** are assigned by me from behaviour and log strings. Kernel callees outside the kext were identified by disassembling them in the decompressed kernelcache and matching XNU source.

**Structures (all offsets in bytes):**

```
struct sandbox_state (0x40)  +0x00 ps (profile-state ptr; ps+0xb0 = owning profile collection)
                             +0x10 extensions *ext_set          ← OFF_SANDBOX_EXT_SET 0x10  (confirmed)
struct extensions (0xb0)    +0x00..+0x48  9 buckets keyed by class name   (ec nodes)
                             +0x48..+0x90  9 buckets keyed by storage class (esc nodes, u8 key)
                             +0x90 int handle_count   +0x98 lck_mtx_t lock   +0xa8 int count
struct ec (0x18)            { ec *next @0; _sb_extension *ex_head @8; const char *key @0x10 }  kalloc 'site.typeof(*ec)'
struct esc (0x18)           { esc *next @0; _sb_extension *ex_head @8; uint8_t key @0x10 }  kalloc 'site.typeof(*esc)'
struct _sb_extension (0x70) { next @0; id @8; u8 ident[32] @0x10; os_refcnt @0x30 (u16 refcount @0x34);
                               u32 flags @0x38; u8 type @0x36 (0 file, 1 mach, 2 iokit, 3 generic, 4/5/6 other);
                               union @0x40: file { char *path @0x40; u64 pathlen @0x48; bool has_id @0x50;
                                                  u8 storage_class @0x51; u32 id @0x54; u64 id64 @0x58; esc links @0x60/@0x68 }
                                            | mach/iokit { 0 @0x40; char *name @0x48; u64 namelen @0x50 } }
```

**Functions:**

| vmaddr | identified as | what it shows |
|---|---|---|
| `0xfffffff009faf8c4` | **`label_get_sandbox(label)`** | calls kernel `mac_label_get(label, *(int *)0xfffffff007e0b91c)`; the int is the kext's `mpc_field_off` global, i.e. the slot MAC handed out at registration. Kernel `mac_label_get` (`0xfffffff0085ab994` = `security/mac_label.c` `mac_label_get`): returns `label->l_perpolicy[slot]` with 0 ↔ `~0` decoded. |
| `0xfffffff009fcf244` | **`extension_add(ext, sandbox, classname)`** ("extension_add failed") | `ext_set = *(sandbox + 0x10)`; takes the lock at `ext_set + 0x98`; **autobox rule**: `if (ps->collection == &autobox_collection && ext->type == 0 && (ext->storage_class == sc_<unknown> || == sc_<none>)) return 0;` — the extension is *silently not added*. Hash `h = 0x1505; h = h*0x21 + c`, bucket `h % 9`; node found by `strcmp(node->key, classname)`, else a new `ec` is allocated and `key` is a kext-private copy of the class name (`0xfffffff009fbf55c`). Insert: `ext->next = node->ex_head; node->ex_head = ext` (LIFO). Same type + flags + path already present → refcount bump, no new node. If `storage_class == sc_<none>` the ext is also linked into the second table (through `+0x60/+0x68`). |
| `0xfffffff009fcf7b0` | **`find_node(ext_set, name)`** | `bucket = hash(name) % 9` (empty name → 8), walk `next`, `strcmp(node->key, name)`. |
| `0xfffffff009fcef8c` | **`extension_create_file(&ext, sandbox, path, len, flags)`** | `type = 0`, `flags = token flags`, **`path buffer = smalloc(len + 1)` — exactly the string size**, `pathlen = len`, `has_id = 0`, `storage_class = sc_<unknown>`, `path[len] = 0`. |
| `0xfffffff009fcf11c` | **`extension_create_mach/iokit`** | `type = 1/2/4`, `+0x40 = 0`, `+0x48 = smalloc copy of the name`, `+0x50 = strlen`. |
| `0xfffffff009fcfaf4` | **`ext_path_matches(ext, path, pathlen)`** | see code below. A rewritten extension (`path = "/"` + NUL, `pathlen = 1`) matches **every absolute path** in prefix mode; in exact mode (`flags & 8`) only the literal `/`. |
| `0xfffffff009fc06d0` | **`eval_expr(profile, expr, ctx)`**, `case 0x17` = `(extension "class")` | file ops need a path (`ctx+0xf0`) and a resolved vnode path (`0xfffffff009fbfa44`, failure → no match); `node = find_node(ext_set, class)`; **no node → no match**; then for `ext = node->ex_head; ext; ext = ext->next`: match iff `ext->type == 0 && ext_path_matches(ext, ctx->path, ctx->pathlen) && !(ext->flags & (1<<13))`. |
| `0xfffffff009fc8be8` | **policy description** | profile types by `flags >> 29`: 1 System, 2 XProtect, 3 Sandbox — reported as `"Protobox"` when the sandbox's collection is the autobox collection —, 4 `"Autobox"`. The autobox collection is loaded at start from an embedded blob (`0xfffffff007843260`, `0xb2ac9` bytes; boot-tunable `sandbox.autobox.index`, default 2). |
| `0xfffffff009fdb340` | **storage-class register** | `register_storage_class(name, default_id, out_id)`; at start: `"<unknown>" → 0`, `"<none>" → 1`; more can be registered via the kext's syscall interface (`0xfffffff009fdaf5c` path). |

```c
bool ext_path_matches(ext, const char *path, size_t pathlen) {
    size_t elen = ext->pathlen;                       // +0x48
    if (!(ext->flags & (1 << 3))) {                   // prefix mode
        if (elen <= pathlen && strncmp(path, ext->path, elen) == 0) {
            char c = path[elen];
            if (c == '\0' || c == '/') return true;
            if (memcmp(path + elen, ".sb-XXXXXXXX", 12) != 0) return strcmp(ext->path, "/") == 0;
        }
    } else if (elen == pathlen) {                    // exact mode
        return strncmp(path, ext->path, elen) == 0;
    }
    return false;
}
```

**Verdicts on 1.6:**

- **C2 REFUTED** — `*(sandbox + 0x10)` is the `extensions` object (`extension_add` reads `param_2[2]`, lock at `+0x98` sits inside the 0xb0-byte object). `OFF_SANDBOX_EXT_SET` is right.
- **C1 REFUTED as stated** — the class table's node is `ec {next, ex_head, const char *key}`: `*(hdr+0x10)` *is* a kernel pointer, so `setrwclass()` runs. But it can only take effect by accident: the evaluator finds a node by `hash(class) % 9` **then** `strcmp`, and the renamed node stays in its original bucket, so it is only found under `"com.apple.app-sandbox.read-write"` if its original class already hashed into that bucket. (If the process really holds a read-write extension, its own node is in that bucket and the path rewrite alone suffices.)
- **C3 REFUTED for matching, CONFIRMED as mis-labeling** — `+0x48` is the path length and is used exactly as `patchext()` assumes; `+0x50` is `has_id`, `+0x51` the storage class, `+0x54`/`+0x58` ids. The file matcher never reads them, so the `0xff` fill is harmless for the `open()` — and unnecessary. It does overwrite the storage class with `0xff`.
- **C4 CONFIRMED as a real hazard, plus two more found in the decompile:**
  1. `extension_create_file` allocates `path` as exactly `len+1` bytes. `setrwclass()` writes `da+32 .. da+96` (`sbx.m:135-136`): for the ~59-byte container paths that is a **~37-byte overflow into the sandbox's tracked allocator**; `patchext()` itself writes 0x20 bytes over any path shorter than 31 chars.
  2. `patchchain()` patches the head extension of *every* node without checking `ext->type`. For mach/iokit extensions `+0x40` is 0 and `+0x48` is the **name pointer**: the 0x20-byte chunk write sets `name = 1`, `namelen = ~0` (`sbx.m:116-118`), and the evaluator later does `strncmp(arg, ext->name, …)` on it (`0xfffffff009fcfbb8`) → kernel dereference of address 1 → panic on the next `mach-lookup`/iokit check of that class. A process holding such extensions would crash rather than fail, so this is not the observed `false`, but it must not ship.
  3. The loop over 16 slots (`sbx.m:241-263`) covers the 9 class buckets plus 7 of the 9 storage-class buckets (`+0x48..+0x78`). Harmless (same extension objects), but it is not the table `sbx.m` thinks it is walking; it stops before the lock and counters.

**New candidate C5 — the container extension is never in the table (autobox).** `extension_add` drops file extensions with storage class `<unknown>`/`<none>` for every sandbox whose profile collection is the *autobox* collection (policy shown as "Protobox"/"Autobox"). On such a process the container's `com.apple.app-sandbox.read-write` extension never enters `ext_set`, there is nothing for SBX to rewrite, and the write stays denied → `open()` fails → `"sandbox escape verification failed"`. Whether Gecko's Sideloadly container on 18.1.1 is in that collection, and which profile rule grants container writes there, is what the embedded-profile decode (next step) has to settle.

**What this rules out:** the credential chain and both `sbx.m` offsets into kext-private memory are correct on 18.1.1, and the matcher semantics still make a `/` extension a universal prefix. So the failure is *not* "offsets changed"; it is either C5 (the extension table does not contain what SBX needs for this process) or the slot-index assumption (`label->l_perpolicy[1]`; see the note in 1.3: slots are assigned in registration order and an unused slot reads `~0`, which passes `K()`), or a profile rule other than `(extension …)` governing `/var/mobile`.

**Parallel review:** `docs/sbx-verification-neon.md` (untracked, written 02:59 by a separate reviewer seat, not by this report's author) re-derived the 1.3 table against the XNU headers with file:line evidence and confirmed all four rows; its corrections (XNU tag line, data-key PAC, `p_platform_data` span `+0x30..+0x3b`, unused-slot `~0`) are folded into this revision. Its rows 2–5 (extension layout, C1–C4) were not yet written when this section was produced; the verdicts above are this report's own and supersede C1 as originally stated.


## Row 2 — Fix

**What the old `pe/sbx.m` got wrong** (against Sandbox.kext `2401.40.25.0.0`, iOS 18.1.1 — §1.7):
- it walked 16 slots of `ext_set` (the table is 0xb0: 9 class buckets +0x00..+0x47, 9 storage-class buckets +0x48..+0x8f, handle_count at +0x90, lock at +0x98, count at +0xa8);
- it patched only a node's head extension (`node->ex_head` at +0x08) and assumed the extension chain links at +0x78 (`_sb_extension` is 0x70 bytes; `next` is at +0x00);
- it treated every extension type as having `path`/`pathlen` at +0x40/+0x48 (mach/iokit extensions hold 0 at +0x40 and a `name` pointer at +0x48);
- its writes overran the path buffer (usable bytes = `pathlen+1`): `patchext` wrote `+0x48=1` and a 0xFF fill over +0x50.. (storage class/in), `setrwclass` wrote 32 bytes at `path+32` without checking the `smalloc` header (`0x73626f78` at `path-0x10`);
- `setrwclass` pointed the node key into the path buffer and re-filled empty buckets with a duplicate node — teardown (`free(node->key)`, node free) would then free a bad pointer.

**Change — `Gecko/kexploit/pe/sbx.m` only (346 insertions, 120 deletions; DS stage untouched).**
- `sbrd()` reads exactly `len` bytes (1..32) with `ds_isvalid()` on both ends; field reads past `len` return 0.
- `read_ext()` reads the +0x30..+0x5f window; `ext_sane()` vets the union per type (file: path ptr + pathlen; mach/iokit: +0x40==0 + name ptr; other types: no pointer checks).
- `find_sandbox()` — probes the 4 MAC `l_perpolicy[]` slots (slot = registration order, not a constant) and scores each candidate `ext_set`: 9 class buckets readable, links kernel pointers, every visited node's `key` a printable C-string whose djb2 (`h=0x1505; h=h*0x21+c; h%9`) equals its bucket index; 2 points/node, +2 for a sane head extension; best score wins (empty table fails closed).
- `rewrite_table()` — walks the 9 class buckets, the node chain (next +0x00, key +0x10) and the extension chain (next +0x00, type +0x36); only type 0 (file) extensions are touched; skips nodes whose name hashes to another bucket.
- `rewrite_file_ext()` — requires `pathlen+1 >= 32`, the `smalloc` header at `path-0x10` (`magic 0x73626f78`, `size == pathlen+0x11`), then RMW-writes `"/\0"` at `path`, `pathlen=1` and clears `EXT_FLAG_EXACT` (1<<3) in a 32-byte window at `ext+0x38` (flags/path/pathlen/has_id/storage_class/id; leaves os_refcnt/type/id64/links alone).
- `sbx_escape()` keeps the final `/var/mobile` open() verification. No rename, no re-link, no bucket fill.

**Verification:** host harness (`/tmp/sbxfix/hosttest/sbx_host_test.c` + regenerated included block, ASan+UBSan) EXIT=0. Independent reviews: `docs/sbx-fix-review-glm-r4.md` → PASS (22/22 scenarios, 11/11 single-guard mutants flip; 0 blocking); `docs/sbx-verification-neon.md` rows 10-12 → 0 findings ×3 in a row. Earlier rounds/reviews: `docs/sbx-fix-review-glm.md`, `-r2`, `-r3`, `docs/sbx-fix-review-*.md`, `docs/sbx-fix-round*-builder.md`.

## Row 3 — Build & handoff

- Pushed `c4ed2fc` to origin/main.
- GitHub Actions run: https://github.com/dozeotarios/gecko/actions/runs/51564281995 — `build` job success, `release` job success.
- Artifact `release-ipa` (Gecko.ipa; artifact id 17760045541) and nightly release `nightly_20261224102845-c4ed2fc` → https://github.com/dozeotarios/gecko/releases/tag/nightly_20261224102845-c4ed2fc (Gecko.ipa, 9,533,395 B).

## Row 4 — R7–R18 rounds, build & handoff (2026-12-25)

- `pe/sbx.m` / `pe/vfs.m` / `pe/sbx.h` changed again: lane P (`sbx_issue_own_readwrite`: issue `com.apple.app-sandbox.read-write` on the container `<home>/Documents` path, consume it, no mkdir), `find_sandbox` l_perpolicy slot probe + ext_set scoring, `rewrite_file_ext`/`rewrite_table` (type-0 only, smalloc-checked 32-byte RMW), `key_bucket` djb2 % 9, sandbox_extension_consume/_release resolved via libSystem (`sbx_sandbox_sym`) instead of `libsandbox.dylib`.
- 3 consecutive verification passes, both reviewers, 0 findings each: R16 (`docs/sbx-r16-review-glm.md`, `sbx-r16-review-neon.md`), R17 (`sbx-r17-review-glm.md`, `sbx-r17-review-neon.md`), R18 (`sbx-r18-review-glm.md`, `sbx-r18-review-neon.md`). Earlier rounds: `docs/sbx-r7..r15-*`, `docs/sbx-r10-synthesis.md`, `docs/sbx-round6-design-*.md`, `docs/sbx-round7-analysis.md`.
- Pushed `3e3712c` to origin/main; GitHub Actions run https://github.com/dozeotarios/gecko/actions/runs/51836099953 build+release success.
- Nightly release `nightly_20261225192921-3e3712c` → https://github.com/dozeotarios/gecko/releases/tag/nightly_20261225192921-3e3712c (Gecko.ipa, 9,535,599 B).

## Row 5 — R19–R31 round: lane-P child-path fix (EPERM), 3/3 reviews, build & handoff (2026-12-26)

- Device log (2026-12-25 13:44): `own read-write extension: issue failed for .../Documents (errno=1: Operation not permitted)` — lane P returned EPERM because the compiled container profile's `(deny file-issue-extension ...)` rule (C:9520) anchors regexes on exact dir paths `...(/Documents|/Documents/Inbox)$` (C:310-312) and `...(/Library|/Library/Caches|...|/Library/SyncedPreferences)$` (C:329-331, via `_filter20` C:322 / `_filter19` C:296) and deny wins over the `(allow ...)` rule whose path regex `...(/tmp|/Library|/Documents)(/|$)` (`_filter79` C:2000/C:2011) admits a child path. The evaluated path is the resolved vnode path (`FUN_9faf05c` stores a NULL residual on first-try success, D:3290, D:3303-3304; the path filter resolves it via `FUN_9fbfa44` -> `FUN_9faeedc`, D:31254), so a trailing slash does not help. Two independent evaluators agree: my blob DAG walker (op 0x0e entry 0x5d7f -> ... -> 0xa07e deny) and `ipsw_parser` `Sandbox.check` (.../Documents -> deny, .../Documents/.sbx_rw -> allow). Reports: `docs/sbx-r19-neon.md`, `docs/sbx-r19-glm.md`, `docs/sbx-r20-neon.md`, `docs/sbx-r20-glm.md`.
- Change — `Gecko/kexploit/pe/sbx.m` only (frozen diff `/tmp/sbxfix/r29.diff`, +68/-15): `sbx_issue_own_readwrite()` now issues for a child path `<dir>/.sbx_rw` (create with `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW`, 0600; the issue is still attempted if the create failed; consume; unlink on success or when created, ENOENT suppressed; `errno` read once into a local for each log; comments anchored to C:/D: lines), falling back to the bare directory if the child issue fails.
- Reviews: R21–R25 Neon iterations (1 MINOR + NITs -> 0) and GLM R21/R24 (PASS 0 blocking, 4 -> 3 NITs, all applied), R26 (Neon PASS - 0 findings; GLM PASS + 2 optional NIT, applied), then 3 consecutive 0-finding passes on the frozen diff: R29, R30, R31 — Neon (`sbx-r29..r31-neon.md`) PASS - 0 findings each; GLM (`sbx-r29..r31-glm.md`) PASS — 0 findings each. Docs: `docs/sbx-r21..r31-{neon,glm}.md`, `docs/BRIEF-R19-ISSUE.md`, `docs/BRIEF-R21-ISSUE.md`.
- Pushed `c4424e2` to origin/main; GitHub Actions run https://github.com/dozeotarios/gecko/actions/runs/51910098685 build+release success.
- Nightly release `nightly_20261226064013-c4424e2` -> https://github.com/dozeotarios/gecko/releases/tag/nightly_20261226064013-c4424e2 (Gecko.ipa, 9,535,736 B; sha256 84d3c0b77ea5af760c60a2f5838259b2d42e3b628bb0bd9bbbad0a6171d7980c; arm64e; contains the `.sbx_rw` string). Device verification pending operator install: expect `own read-write extension: issued+consumed <container>/Documents/.sbx_rw (handle=N)`, no `.sbx_rw` left, probe open of /var/mobile/.rooootwashere succeeds -> `escaped!`.

## Row 6 — R32–R46 round: route TCC capture/restore through `tccd` RemoteCall (3/3 reviews, build & handoff) (2026-12-27)

- R32 root-cause review: direct `stat()`/`open()`/`sqlite3_open_v2()` on `/private/var/mobile/Library/TCC/TCC.db` is denied by `platform`'s storage-class `TCC` policy (`node[10122] deny` for `file-read-metadata`, `file-read-data`, `file-write-data`, and `file-issue-extension`), and `vfs_make_accessible` cannot issue a `TCC` storage-class extension. A `stat` ordering/VFS grant rewrite cannot work; the TCC path must use `tccd`'s own process context. Reports: `docs/sbx-r32-neon.md`, `docs/sbx-r32-glm.md`.
- Change — `Gecko/classes/ProfileEngine.swift` and `Gecko/kexploit/pe/rc.m` only (frozen diff `/tmp/sbxfix/r44.diff`, sha256 `f6247db0fdc9c0cfe138a2f9ea35eb79db4afa0acf2f81b311f93206f7bbe07a`): removed all direct TCC.db path access and `vfs_make_accessible` grants from `ProfileEngine.swift`; `archiveDatabaseInputs()` omits TCC; TCC capture uses `rc_tcc_db_snapshot()` via `tccd` RemoteCall and stages `TCC.db` + optional `TCC.db-wal` (no `-shm`), opens `SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX` with 8000 ms `busy_timeout`, `PRAGMA wal_checkpoint(TRUNCATE)`, and `sqliteQuickCheck`, refusing `RC_TCC_FILE_FAILED` main/WAL; SQL literals round-trip all SQLite types (`NULL`, `Int64.min`, floats with POSIX locale/±Inf/NaN, text with quote escaping and embedded NUL via `CAST(x'...' AS TEXT)`, blobs as `x'...'`). Capture/reset/restore execute via `rc_tcc_exec_sql` as one atomic `BEGIN IMMEDIATE; ...; COMMIT;` script (reset deletes matching `access`/`clientversions` rows before a destructive reset; restore inserts data columns under fresh rowids, so restored TCC rows never collide with another app reusing an archived rowid). Exact verification uses `canonicalTCCRow`, which ignores `_rowid`/`rowid` while keeping table identity and normalized values, in both restore verification and post-identity final verification. In `rc.m`: `tccd` session begin scans uid-501 `tccd` with identity validation; `rc_tcc_read_remote_file` keeps sole buffer ownership until success, frees exactly once on every failure, and never issues a remote call after a timed-out call (`*transportHealthy` guards both `done:` frees); `rc_tcc_read_probe`, `rc_tcc_exec_sql` (5000 ms `sqlite3_busy_timeout`, transports healthy across close/free, `__attribute__((objc_precise_lifetime))` remote release before unlock), and `rc_tcc_db_snapshot` (16-byte SQLite header, byte-identical main/WAL stability re-reads, WAL stability skipped when WAL status is `RC_TCC_FILE_FAILED`) hold `g_tcc_remote_lock` across each session, clear `session.remote` on both ownership-transfer branches, tear down once, and release `remote` before unlocking; sessions are released exactly once and `RemoteCall -dealloc` is idempotent after explicit destroy.
- Reviews: R32 FAIL 1 BLOCKER/1 MAJOR/1 MINOR/1 NIT (root-cause + VFS-helper hazards) -> R33 pivot to the RemoteCall snapshot/SQL lane FAIL 1 BLOCKER/1 MAJOR/3 MINOR/3 NIT (Swift `createDirectory` throw compile error, missing `sqlite3_busy_timeout`, keyword/NUL/log/nil-`==` issues) -> R34 FAIL 2 MINOR (WAL re-read gate, transport-health chaining) -> R35 FAIL 1 MAJOR/1 MINOR (uninitialized RemoteCall locals/cleanup ordering during close/free transport failure) -> R36 FAIL 1 MINOR/2 NIT (session_begin remote ownership) -> R37 FAIL 1 MINOR/1 NIT (session.remote transfer, later retracted as ARC false positive) -> R38 PASS 1 NIT each (release before unlock on exception path) -> R39 PASS 1 NIT each (unreachable `@catch` around `remote = nil`) -> R40 PASS 0/0/0/0 both -> R41 Neon PASS 0; GLM FAIL 2 MINOR (buffer leak after early ownership move; archived-rowid pin in restore INSERT, empirically `UNIQUE constraint failed: access.rowid`) -> R42 PASS 0/0/0/0 both -> R43 Neon FAIL 1 MINOR (transportHealthy guard on helper teardown frees), GLM PASS 1 NIT same issue -> R44, R45, R46: three consecutive verification rounds on the unchanged frozen diff `/tmp/sbxfix/r44.diff`, both Neon and GLM PASS 0 findings (0 BLOCKER/0 MAJOR/0 MINOR/0 NIT) each. Docs: `docs/sbx-r32..r46-{neon,glm}.md`.
- Identity verified after freeze: `ProfileEngine.swift` sha256 `2e58fdd8490a0a1815c4767069476f9f2dcfbde71baa7ef0e33129a2bc12675f`; `rc.m` sha256 `85d5830450078164f82f86139959b57dd4d2cd083878d45fe5f9ff9aeb52bf47`; HEAD `0a804d6`; live diff byte-identical to frozen `/tmp/sbxfix/r44.diff`; `rc.m` keeps CRCRLF endings (2189 lines, 0 bare-LF mismatches).
- Pushed `e862199` to origin/main; GitHub Actions run https://github.com/dozeotarios/gecko/actions/runs/52084823953 build+release success.
- Nightly release `nightly_20261227090139-e862199` -> https://github.com/dozeotarios/gecko/releases/tag/nightly_20261227090139-e862199 (Gecko.ipa, 9,541,882 B; sha256 6dc1d5553b4b0c02c6cb5b15c72daf06ec5ea4f81f77d36f616d420be38c6522; arm64e; bundle `com.gecko.gecko`; contains `_rc_tcc_db_snapshot`/`_rc_tcc_db_snapshot_free` and `canonicalTCCRow` symbols and the `gecko_tcc_snapshot_` staging prefix). Device verification pending operator install: expect TCC capture/restore log lines such as `tcc: captured ... row(s)`, `verify tcc reset: PASS (...)`, and `tcc: restored ... exact verification PASS` (no direct `TCC.db` EPERM path), produced through `tccd` RemoteCall snapshots/SQL.

