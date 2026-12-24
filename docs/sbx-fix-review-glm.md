# SBX fix review — `Gecko/kexploit/pe/sbx.m` (uncommitted diff)

Reviewed: `git diff` of `Gecko/kexploit/pe/sbx.m` at HEAD `0b4ad40` + working tree
(`1 file changed, 291 insertions(+), 121 deletions(-)`; new block = `sbx.m:106-452`, old
`sbx_elevate`/`sbx_gettoken` untouched at `sbx.m:454-685`).

Reference layout: `docs/sbx-fix-report.md` §1.7, `docs/sbx-verification-neon.md` Rows 2–5,
and the decompile itself (`/tmp/sbxfix/sandbox_decomp.c`, cited by line).

**Independence note.** The seat writing this review is the one that authored the diff earlier
in the same session; the operator switched it to verifier-only. Every finding below was
re-derived from the decompile and XNU source in this review pass, not from memory of the
implementation — but it is not an independent-author review.

## Verdict: **FAIL** (not mergeable as is)

| # | Finding | Ruling | Severity |
|---|---|---|---|
| F1 | Extension-list link read at `ext+0x78`; the kext links class lists at `+0x00` and storage-class lists at `+0x60` | **REFUTE** | blocking (only the head extension of every node is visited; 16-byte read past the object) |
| F2 | Fixed 32-byte write at `ext->path`; usable space is exactly `len+1` | **REFUTE** | safety (out-of-bounds kernel-heap write for paths shorter than 31 chars) |
| F3 | 32-byte RMW of `ext+0x30..0x50` rewrites the live reference counters | AGREE it works / UNCLEAR risk | low (recommend a window at `ext+0x38`) |
| F4 | Only type-0 extensions are rewritten; `+0x50..+0x58` untouched | **AGREE** | — |
| F5 | No rename / fill / relink; teardown and hash invariants preserved | **AGREE** | — |
| F6 | Effectiveness depends on classes the process already holds | **UNCLEAR** | design limit — C5 stays open |
| F7 | MAC slot probing and fail-closed on an empty table | **AGREE** | — |
| F8 | Minor: dead `recs`, wrong `origflags`, double visit, `ext_sane` for types 3–6 | notes | cosmetic |
| F9 | Host harness encodes F1 and currently exits non-zero; Neon Row 4 (3) is a mis-read | process | no green evidence exists |

---

## (1) Does the diff address the real root cause?

**AGREE** that it removes every defect the report *confirmed* in the old code; **UNCLEAR**
that it fixes the reported failure, because the on-device cause was never established
(§1.7: "either C5 … or the slot-index assumption … or a profile rule other than
`(extension …)`").

- **C1 (as corrected in §1.7)** — the old code renamed a node to
  `com.apple.app-sandbox.read-write` and filled empty buckets. The diff drops the rename
  entirely and instead makes *every* file extension a universal prefix, so any
  `(extension "<class>")` filter matches any absolute path for a class the process holds
  (`sandbox_decomp.c:32305-32327`: `find_node` → walk → type 0 → `ext_path_matches` →
  `!(flags & 1<<13)`). **AGREE** — this is the right repair for the rename side effects.
- **C3** — the `0xff` fill is gone; `has_id +0x50`, `storage_class +0x51`, ids `+0x54/+0x58`
  are never written (`sbx.m:291-296` touch only `path[0..1]`, `+0x48`, bit 3 of `+0x38`).
  **AGREE.**
- **C4** — the 64-byte class-name write into the path buffer is gone. **AGREE**, but a
  smaller overflow of the same kind is introduced for short paths (F2).
- **Mach/iokit corruption** (§1.7 C4.2) — non-file extensions are never written
  (`sbx.m:284`, `sbx.m:348`). **AGREE.**
- **Slot assumption** — `label->l_perpolicy[1]` is replaced by probing all slots and scoring
  the table (`sbx.m:232-271`). **AGREE.**
- **C5 (autobox / table lacks what the stage needs)** — **not fixed, by design**: there is
  nothing in the table to rewrite. The diff does *detect* it and fails closed without
  writing (`sbx.m:426-429`, F7). Whether C5 is the live cause is still open; the new log
  lines are what will settle it on the device.

## (2) Helpers against the decompiled layout

### `sbrd` / `read_ext` / `ext_sane` (`sbx.m:136-165`) — AGREE
- `read_ext` reads one 32-byte window at `ext+0x30`: covers `+0x36 type`, `+0x38 flags`
  (`*(uint *)(plVar16 + 7)`, `sandbox_decomp.c:32322`), `+0x40 path`, `+0x48 pathlen`
  (`:43781`, `:43784`). Correct.
- `ext_sane` file branch: `K(path) && 0 < pathlen < 0x1000`. Correct for
  `extension_create_file` (`:43204-:43220`).
- `ext_sane` non-file branch: `K(*(ext+0x48))` — correct for mach/iokit (`+0x48` is the
  name copy, `+0x50` its length, `FUN_9fcf11c`), **unverified for types 3–6**; scoring only.
- `ds_isvalid()` gates the base address only; a 32-byte window at the end of a slab page
  can still cross into an unmapped page. Not a defect of the layout, noted under safety.

### `find_sandbox` (`sbx.m:232-271`) — AGREE
- `MAX_MAC_SLOTS 4` (`sbx.m:117`) matches XNU `security/_label.h:71-78`
  (`CONFIG_VNGUARD → 4`, else 3; `config/MASTER:459 options CONFIG_VNGUARD`); slots at
  `label + 0x8 + slot*8` (`sbx.m:249`) match `struct label` and `mac_label_get`
  (`security/mac_label.c:184-190`). Unused slots read `~0` and are rejected by `K()`.
- An all-empty table scores 0; `score > best_score` (`sbx.m:259`) never fires, so
  `best_uc == 0` and `sbx_escape` returns `-1` before any write (`sbx.m:426-429`). Good.

### `rewrite_file_ext` (`sbx.m:282-305`) — mixed
- `+0x48 = 1` and clearing bit 3 of `+0x38` (`sbx.m:294-295`) are the right fields:
  bit 3 selects whole-path compare (`:43782`). **AGREE.**
- "/" + `pathlen 1` matches every absolute path: `strncmp(path,"/",1)==0`, then
  `path[1]` is not `/` or NUL, the `.sb-XXXXXXXX` test fails, and `strcmp(path,"/")==0`
  returns true (`:43785-:43799`). **AGREE.**
- **F2 REFUTE** — `sbrd(path, pb)` (`sbx.m:287`) reads and `ds_kwrite(path, pb, KRW_LEN)`
  (`sbx.m:291`) writes 32 bytes at `path`. The allocation is `len + 1 + 0x10` bytes with a
  16-byte `sbox` header *before* the returned pointer
  (`FUN_9fbf298(param_2, param_4 + 1)` `:43206`; `FUN_9fbf1f4` allocates `param_1 + 0x10`
  `:30766-:30776`; `sfree` validates the header at `-0x10` `:30827-:30843`; Neon Row 4 (3)).
  So usable space is exactly `len + 1`, and any extension with `len < 31` receives an
  out-of-bounds write of up to 31 bytes into the following slab bytes. The bytes written
  are the ones just read, so it is usually silent — but it is a real write past the
  allocation, with a page-crossing fault hazard. DarkSword cannot write less
  (`darksword.m:719-730 kwrite_length` is 32-byte chunks).
  An alternative that never touches the buffer: set `pathlen = 0`. The fast path takes the
  slow path whenever `ext->pathlen < ctx->pathlen` (`:43750`), and `ext_path_matches`
  with `elen == 0` returns true at `path[0] == '/'` (`:43783-:43791`). At minimum, guard on
  `pathlen + 1 >= KRW_LEN` before writing the buffer.
- **F3** — `ds_kwrite(ext + 0x30, f, KRW_LEN)` (`sbx.m:296`) rewrites `+0x30` (os_refcnt,
  `func_0xfffffff0084713dc(param_1 + 6, 0)` `:43482`) and `+0x34` (in-set count, set to 1
  `:43486`, bumped on duplicate add, zeroed at teardown `:42460`). The read (`sbx.m:284`)
  and the write are two DarkSword calls apart, so a concurrent increment in that window is
  lost. The fields the rewrite needs are `+0x38` and `+0x48`; a 32-byte window at
  `ext+0x38` covers only fields that are fixed after creation (flags, path, pathlen,
  has_id, storage class, ids — Neon Row 4 (2)). **Recommendation**, low severity.

### `rewrite_table` (`sbx.m:311-379`) — **F1 REFUTE (blocking)**
- Buckets: 18 heads at `ext_set+0x00..0x88`, lock `+0x98` inside a 0xb0 object
  (`:42356-:42377`, `:43401`). Node = `{next @0, ex_head @8, key @0x10}` for class
  buckets (`:43617-:43625`), `{next @0, ex_head @8, u8 key @0x10}` for storage buckets
  (`:43880-:43887`). **AGREE.**
- **The extension chain is followed through the wrong field.** `sbx.m:341-342` read 32
  bytes at `ext+0x60` and take `*(ext + 0x78)`. The kext links class lists at `+0x00`
  (`*param_1 = plVar12[1]; plVar12[1] = param_1;` on insert `:43483-:43485`; evaluator
  `plVar16 = (long *)*plVar16;` `:32326`) and storage-class lists at `+0x60`/`+0x68`
  (`param_1[0xc] = lVar6; *(long **)(*plVar13 + 0x68) = param_1 + 0xc;` `:43522-:43535`;
  `lVar3 = *(long *)(lVar3 + 0x60);` `:43902`). Teardown walks `*local_68` for class lists
  and `local_68[0xc]/[0xd]` for storage lists (`:42453-:42485`). `_sb_extension` is 0x70
  bytes (§1.7, Neon Row 5(b)), so `+0x78` is not a field at all. The header comment
  `sbx.m:110` ("next @0x78 … holds from the old code") is wrong on both counts: the old
  code never walked extension lists, and the link is at `+0x00`.
- **Consequence:** the value at `+0x78` is whatever follows the object (padding or the
  next slab element). Normally it fails `K()` and the loop ends after the head, so **only
  the newest extension of each node is rewritten**; older ones in the same class never are.
  If a bogus value happens to pass `K()`/`ds_isvalid`, `rewrite_file_ext` would operate on
  a foreign object. The read itself overruns the object by 16 bytes.
- `MAX_EXTS 32`, `MAX_NODES 128` are safe bounds. Keys are read as strings only for
  `b < 9` (`sbx.m:328`) and as a byte for storage buckets. **AGREE.**

### `sbx_escape` (`sbx.m:405-452`) — AGREE
Discovery → rewrite → probe `open()` with `errno` logged on failure (`sbx.m:441-450`).
Order is right; nothing is written unless the table scored above zero.

## (3) Safety

- **Non-file extensions:** never written (F4). The old `patchchain` fault (name pointer →
  1, length → `~0`, then `strncmp` at `:32320`) is gone. **AGREE.**
- **Teardown:** nothing is renamed, inserted or re-linked, so `FUN_9fce128` still frees
  every extension once and every key once (`:42456-:42473`). **AGREE (F5).**
- **Overflows:** F2 (short path buffers) and the 16-byte read overrun in F1 are the two
  remaining ones. Both are avoidable.
- **Storage class / ids:** untouched. **AGREE.**

## (4) What is still missing for a working stage

1. Fix the link field: class buckets follow `*(ext + 0x00)`; storage buckets follow
   `*(ext + 0x60)` (or walk only the 9 class buckets — every extension is on exactly one
   class list, the storage link is additional).
2. Guard or drop the path-buffer write (F2).
3. **F6 UNCLEAR — the design limit that must be stated in the Row 2 summary.** The rewrite
   only helps for classes the process already holds. The evaluator looks the class up by
   name first (`:32305`), so if the write rule names a class the process has no extension
   for, the probe still fails. The old rename made *any* node answer to
   `com.apple.app-sandbox.read-write` (at the cost of teardown faults); the diff does not.
   The stage therefore works iff (a) the table holds ≥ 1 file extension of the class the
   write rule names, and (b) that rule has no further `require-all` filter. Neither is
   proven statically. For reference, the evaluator hash is 32-bit
   (`uint uVar2 = 0x1505; uVar2 = uVar2 * 0x21 + c` `:43603-:43608`), so
   `com.apple.app-sandbox.read-write` → bucket 0, `…read` → 4, `…mach` → 2,
   `com.apple.sandbox.container` → 6.
4. Extensions carrying flag bit 13 never match (`(uVar18 >> 0xd & 1) == 0` `:32324`); the
   rewrite cannot change that. Flags are logged (`sbx.m:353`), so a device run shows it.
5. Nothing is restored afterwards: every rewritten extension stays universal for the life
   of the process. Intended, but say so.
6. Device evidence to capture on the next run: the `proc_ro+0x.. cand=… slot=… score=…
   nodes=… file-exts=…` lines (`sbx.m:256-258`), the per-node class names and extension
   types (`sbx.m:332-:366`), and the probe `errno`. Those three decide between C5, "class
   absent" and "rule not extension-only".

## Minor notes (F8)

- `sbx.m:432` `static struct fileext recs[256]` is filled and never read (8 KB dead).
- `sbx.m:302` `origflags = rd32(f, 0x08) | EXT_FLAG_EXACT` records bit 3 as set whatever
  it was.
- After F1 is fixed, an extension with a storage class ≠ `<none>` sits on both lists and
  will be rewritten twice (`pathlen == 1` passes the `pathlen == 0` check at `sbx.m:286`);
  `rewritten`/`nrec` double-count. Harmless.

## Process (F9)

- `/tmp/sbxfix/hosttest/sbx_host_test.c` links its fixtures through `+0x78` (`:129`), so a
  green run would not have proven the walk, and it accepts the short-buffer overrun
  (`alloc(PATH3, 0x10)` `:93`, check `:157`). As left on disk it exits non-zero at
  `sbx_host_test.c:183` (`nwr == 3 + 2 + 2 + 1`; the code makes 6 writes). There is no
  green evidence for this diff.
- Neon Row 4 claim (3) "REFUTED" is a mis-read: it verified the *kext's* writers (HMAC at
  `+0x10`, `sbox` header) while report C4 was about `setrwclass()` in `sbx.m`. Its header
  finding (`len + 1 + 0x10`, header before the pointer) actually supports C4 for short
  paths and F2 here.
