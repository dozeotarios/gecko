# sbx-r9-glm — how to write S[0] (RO-zone field), or find another allow-default profile

Target: iPhone12,1 (A13), iOS 18.1.1; kernelcache.release.iphone12b (xnu-11215.41.3), unslid base
`0xfffffff007004000`; kext com.apple.security.sandbox 2401.40.25.0.0. Analysis only, nothing in the app was edited.
Evidence tags: `D:` = /tmp/sbxfix/sandbox_decomp.c (Ghidra line), `K:` = disassembly of the decompressed kernelcache
(all addresses unslid, +slide at runtime), `X:` = /tmp/sbxfix/xnu/xnu-11215.41.3, `sbdec:` = /tmp/sbxfix/sbdec,
`dark:` = /root/gecko/Gecko/kexploit/darksword.m, `RC:` = /root/gecko/Gecko/kexploit/TaskRop/RemoteCall.m.
Round 8 facts (brief items 1-7) are accepted and not re-derived. The 40-minute box was overrun; items I could not
close are marked NOT VERIFIED rather than guessed.

## VERDICT (3 lines)

1. Q1 physmap store is NOT viable on this build: it is a PPL/XNU_MONITOR kernel without SPTM (its `phystokv` is the arm_vm_init.c one, at K:0xfffffff007fb97dc), and every RO-zone page is "locked down" when it is entered into the kernel pmap — `pmap_phys_write_disable` -> `pmap_ppl_lockdown_page(va, PVH_FLAG_LOCKDOWN_RO, true)` rewrites the XPRR index of the PHYSMAP-ALIAS PTE to XPRR_PPL_RW_PERM (X:osfmk/arm/pmap/pmap.c:6172-6177, 6601-6603, 12503-12507, 12060-12095), so `ds_kwrite64(phystokv(pa(S)), P)` is an EL1 store to a PPL-only page = kernel data abort = panic. Do not try it on the only device.
2. Q2 RemoteCall -> `zalloc_ro_mut` is NOT feasible either: RemoteCall resumes a USER thread at EL0 (RC:759-806 writes `state->__pc = pc` into an `arm_thread_state64_internal` signed with the user-PC discriminator), so it cannot execute a kernel C function; and even with a kernel-call primitive there is no legal `new_data` source holding `P` — 0 plain u64 and 0 chained-fixup rebases equal to 0xfffffff007e0ea30 in the whole kernelcache and kext image, and `P` itself fails `zalloc_ro_mut_validate_src` (X:osfmk/kern/zalloc.c:7211-7221).
3. Q3/Q4: no alternative allow-default object — "baseline" is deny-default (sbdec:baseline.sb:4-8: `(allow default … (profile-flag "disable-enforcement"))` is overridden by the later `(deny default)`), and the only lane left that needs no RO-zone write is Design L (Q4): redirect the label slot `*(label+0x10)` to a writable COPY of `S` whose `[0] = P` and whose `+0x18` companion count is pinned >= 2 — the slot's writability is NOT VERIFIED and is the first thing to check (TASK 3).

## Q1 — RO-zone write via the physical aperture

### a) physmap / `phystokv` for this build

This kernelcache is NOT the SPTM variant. `phystokv` is a real function at **K:0xfffffff007fb97dc** (found from the
TrustCache branch of `arm_vm_prot_init`, which calls it at K:0x7fb9fxx right after `SecureDTGetProperty`); it contains no
SPTM call and its shape is exactly X:osfmk/arm64/arm_vm_init.c:376-393 (unified non-SPTM pmap: the tree has no
osfmk/arm64/pmap.c; `X:osfmk/arm64/sptm/` does not apply). Decoded:

```
phystokv(pa):                                         // arm_vm_init.c:376-393
  for i in 0..7 while ptov_table[i].len != 0:        // ptov_table @ K:0xfffffff0079bf120, 8 * {pa, va, len} (0x18 each)
      if ptov_table[i].pa <= pa < ptov_table[i].pa + len:  return pa - ptov_table[i].pa + ptov_table[i].va
  if pa < gPhysBase or (pa - gPhysBase) >= real_phys_size:
      panic("phystokv: illegal PA: 0x%llx; phys base 0x%llx, size 0x%llx")     // string @ K:0xfffffff007057685
  return (pa - gPhysBase) + gVirtBase
```

Globals read by it (unslid; names assigned by matching the disassembly to the source — these are non-exported
symbols, so the name↔address mapping is inferred from the instruction shape, not from a symbol table):
`ptov_table` = K:0xfffffff0079bf120, `gPhysBase` = K:0xfffffff007a0e7e0, `real_phys_size` = K:0xfffffff0079bf1e0,
`gVirtBase` = K:0xfffffff007a0c8d8. All are `SECURITY_READ_ONLY_LATE` (arm_vm_init.c:339-346): zero on disk,
runtime values must be read with KR.

Do not hardcode `0xfffffff000000000`. The app comment at dark:1666-1672 ("physmap VA base 0xfffffff000000000 maps DRAM
base 0x800000000, proven by VA 0xfffffff0345a8000 -> phys 0x8345a8000") is the static `gVirtBase` mapping, which only
applies to PAs outside every ptov entry. General RAM is a ptov entry whose `va` is `physmap_base` =
`phystokv(topOfKernelData) + (early_random() & ARM64_PHYSMAP_SLIDE_MASK)`, rounded to a twig under XNU_MONITOR
(arm_vm_init.c:1889-1925) — i.e. per-boot random. Zone pages live in that entry, so the implementer must evaluate the
loop above with the live table. (The exact slide value on this unit: NOT VERIFIED.)

### b) page-table walk to the PA of a kernel VA

**NOT VERIFIED / moot.** After c) the PA of `S` is useless, so the walk was not derived. What is known: the kernel page
tables are PPL-owned (`pmap_ppl_lockdown_page` panics "belongs to PPL" for PPL pages, pmap.c:12060-12095), and the
kernel's own `kvtophys` runs inside the PPL. Coding a walker from EL0-side KR over PPL pages is the wrong lane.

### c) Is the physmap alias of an RO-zone page writable by XNU? — NO (this kills the path)

- X:osfmk/arm/pmap/pmap.c:6122/6172-6177 (`pmap_enter_options_internal`): `ro_va = (pmap == kernel_pmap) && zone_spans_ro_va(v, v + page_size)`.
- pmap.c:6601-6603: `if (ro_va && kr == KERN_SUCCESS) pmap_phys_write_disable(v);`
- pmap.c:12492-12509: `pmap_phys_write_disable` — doc "Removes write access from the Physical Aperture … Designed to work only with the zone allocator's read-only submap"; under XNU_MONITOR it is `pmap_ppl_lockdown_page(va, PVH_FLAG_LOCKDOWN_RO, true)`.
- pmap.c:12060-12095 (`pmap_ppl_lockdown_page_with_prot`): sets the PVH lockdown flag, then `new_xprr_perm = ppl_writable ? XPRR_PPL_RW_PERM : XPRR_KERN_RO_PERM; pmap_set_xprr_perm(pai, XPRR_KERN_RW_PERM, new_xprr_perm)` with the comment "Update the physical aperture mapping to prevent kernel write access." `pmap_set_xprr_perm` (pmap.c:1529-1543) computes `kva = phystokv(pa)`, edits the XPRR bits of THAT physmap PTE (pmap.c:1446-1516; page-granular, panics if the aperture PTE is invalid), flushes the TLB for it and `sync_tlb_flush()`.
- pmap.c:12295-12314 (`pmap_ro_zone_lock_phy_page`, runs in the PPL): `if (!(pvh_get_flags(pvh) & PVH_FLAG_LOCKDOWN_RO)) panic("%s: Physical page not locked down %llx")` — the kernel itself asserts that every RO-zone page is locked down in the aperture before the PPL writes it via `memcpy(phystokv(pa), …)` (pmap.c:12384-12401). The alias is writable from the PPL only.
- The page is released from lockdown only when its last kernel mapping is torn down (pmap.c:4287-4289, `pmap_ppl_unlockdown_page_locked(pai, PVH_FLAG_LOCKDOWN_RO, true)`).
- Build proof in this kernelcache: the strings `Physical page not locked down` @ K:0xfffffff0070535ae, `belongs to PPL` @ 0x7051225/0x7051a9e/0x70531e0/0x705328d/0x70563c4, `already locked down/executable` @ 0x70532cd, `Physical address of mapping changed while setting LOCKDOWN` @ 0x70532ff are all present (the `#if XNU_MONITOR` code is compiled in). Config: X:pexpert/pexpert/arm64/board_config.h sets `XNU_MONITOR 1` for T8030 (iPhone12,1).

Net: the RO protection is in BOTH mappings — AP read-only on the RO-submap VA, XPRR PPL-only on the physmap alias. The
brief's premise (item 5 / Q1c "RO protection is only in the normal kernel VA mapping") is wrong for this build.

### d) VERDICT

`ds_kwrite64(phystokv(pa(S)), P)` is NOT reliable — it is expected to panic. Failure modes, in order of certainty:
1. EL1 store to a PPL_RW page → permission fault → `Kernel data abort` panic (deterministic, no TLB race: the aperture PTE is flushed at lockdown).
2. Even a DarkSword READ through the alias is unsafe: the numeric XPRR permission table is closed-source (not in the xnu tree), so whether the kernel domain keeps read access to a `XPRR_PPL_RW_PERM` page is NOT VERIFIED. Read `S` through its own submap VA only.
3. Physmap holes: `phystokv` panics on PA outside `[gPhysBase, gPhysBase+real_phys_size)`; the DarkSword region gate (dark:1678-1682) accepts the full 6 GB aperture including the beyond-DRAM hole it documents.
4. Alignment/d-cache/i-cache are irrelevant once 1 holds.

## Q2 — RO-zone write via a kernel function call

### a) `func_0xfffffff007ef911c` = `zalloc_ro_mut`

Structure matches X:osfmk/kern/zalloc.c:7228-7256 exactly (assert on the RO zid range; `skip_src_check` only for `ZONE_ID_AMFI_OSENTITLEMENTS` when `CS_CONFIG_CSM_ENABLED`; `zalloc_ro_mut_validate_src`; then `pmap_ro_zone_memcpy(zid, elem, offset, new_data, size)`). It is not in the export symbol map, so the name is inferred from structure + the paired `zalloc_ro_mut_atomic` (0xfffffff007ef92d0, R8) — NOT VERIFIED by symbol.

Source validation (zalloc.c:7211-7221): `src` must satisfy one of
- `from_current_stack(src, size)` — inside the calling thread's own kernel stack (zalloc.c:7150-7155): not controllable from a hijacked EL0 thread, and there is no calling thread anyway (see b);
- `from_ro_map(src, size) && zid == zone_index_from_ptr(src)` — an element of the SAME zone (`sandbox.profiles`, zid 10): its first 8 bytes would be copied into `S[0]`, i.e. the head of another profile object (a u32 count + flags), never `P`; `P` itself is kext `__DATA_CONST`, not in the RO submap (brief item 2), so `src = P` panics "zalloc_ro_mut failed: source (%p, phys %p) not from RO zone map";
- `from_const_memory(src, size)` = `rorgn_contains(src, size, true)` (zalloc.c:7162-7167): kernelcache const memory whose 8 bytes equal `P`.

### b) RemoteCall feasibility and the const search

- RemoteCall cannot call a kernel function. RC:759-806 (`signState:withState:pc:lr:`) puts the target PC into `arm_thread_state64_internal.__pc` and signs it with the USER PC discriminator (`__DARWIN_ARM_THREAD_STATE64_USER_DIVERSIFIER_MASK`, `ptrauth_string_discriminator_special("pc")`), or stores it raw without PAC; the thread resumes at EL0. A kernel address there is not executable (kernel aperture is `ARM_TTE_TABLE_AP(ARM_TTE_TABLE_AP_USER_NA)`, arm_vm_init.c:2012-2013). In rc.m / RemoteCall.m every kernel value is only read (`rc_is_kernel_ptr` RC:344-357; kstack walk RC:664, 975-1176); no path sets a kernel PC.
- Const search for `&DAT_fffffff007e0ea30` (slide 0): kernelcache image — plain u64 `0xfffffff007e0ea30`: 0 hits; chained-fixup rebase payload (low 36 bits) `0xe0aa30`: 0 hits among 377,688 rebased qwords in `__DATA_CONST` (K:0xfffffff007970000..0x7e30000) and 0 in the whole file; kext binary: 0 plain, 0 rebase. No const-memory source holding `P` exists in either image. (A const pointer to some OTHER usable allow-default profile was not searched exhaustively: NOT VERIFIED, but see Q3 — no such object is known.)

### c) VERDICT

Not feasible, and strictly harder than Q1: it would need (i) a kernel-PC primitive Gecko does not have and (ii) a const `P` source that does not exist. Drop it.

## Q3 — Alternative allow-default profile in zone `sandbox.profiles`

### a) What is compiled at boot

- Boot path: `FUN_fffffff009fc69c8(&DAT_fffffff007e0e910, "builtin collection", &DAT_fffffff007791e10, 0xb13f6, FUN_fffffff009fd3a7c)` (D:26229-26231): a 0xb13f6-byte collection blob at kext+0x78de10 plus a per-profile handler.
- Handler `FUN_fffffff009fd3a7c` (D:46990-47040): rejects empty names ("cannot register builtin profile with no name"), inserts each compiled profile into the RB tree rooted at `DAT_fffffff007e0e9c8`, keyed by `strcmp` on the name at profile+0xa8 (D:46999-47017), duplicate name → "builtin %s already exists".
- Names with on-disk evidence (the collection encoding was not decoded; full enumeration NOT VERIFIED): `baseline` (sbdec:baseline.sb), `container` (sbdec:container.sb, opens with `(%extends-builtin "baseline")`, sbdec:container.sb:2), `platform` (sbdec:platform.sb; raw blob sbdec:platform.bin, 142,937 bytes). Plaintext "baseline" also occurs at kext+0x8ee32 next to path literals (`/dev/aes_0`, `/dev/`), outside the collection blob — its role NOT VERIFIED.

### b) What "baseline" does for `file-write-create` on `/private/var/mobile/x`

SBPL precedence: the LAST matching rule wins — the same ordering that makes `platform` allow-default (`(allow default)` at sbdec:platform.sb:2, then `(deny …)` blocks such as file-write-create at :58234/:64399 on top). Applied to baseline (sbdec:baseline.sb):

```
4   (allow default (with report) (profile-flag "disable-enforcement"))   <- earlier, and flag-filtered
8   (deny default)                                                        <- later: wins
```

So unless the profile has `disable-enforcement` enabled the allow does not even match, and even if it did the later
`(deny default)` overrides it. The specific `(allow file-write* …)` rules (sbdec:baseline.sb:3862-4043) are gated on
`(require-all (%entitlement-is-bool-true "com.apple.security.system-container") (extension "com.apple.sandbox.system-container") …)`
(baseline.sb:3862-3867) and `(deny file-write*)` sits at baseline.sb:4047. Result: `file-write-create` on
`/private/var/mobile/x` → DENY. `container` extends `baseline` and is the profile we are escaping from.

### c) Retention

The tree node reference keeps every builtin profile alive for the boot; the u32 count at +0x40 is runtime state and
cannot be read statically — NOT VERIFIED. It is one KR read: `*(u32 *)(cand + 0x40)`.

### d) VERDICT

Not viable: every known zid-10 object is deny-default. `P` (kext `__DATA_CONST`, allow-default) remains the only
allow-default evaluator target.

## Q4 — Other lanes with hard evidence

- **Design L — swap the pointer TO `S`, not `S` itself (new; needs one plain write).** `struct sandbox` is consumed
  only through the pointer handed to its entry points: the evaluator does `lVar7 = *param_1` (D:31568) and the release
  `FUN_fffffff009fcd634(sb)` (D:41873-41895) only reads `*(sb+0x18)+8`. Brief/R8 reach `S` as `*(label+0x10)`. If that
  slot is in ordinary kernel memory (it is NOT inside `sandbox.sandboxes`, whose RO submap range is
  `[*(K:0xfffffff0079b8558), *(K:0xfffffff0079b8560))` per R8), then: (1) KR-dump the 0x60 bytes of the real `S`;
  (2) build a copy in a kernel-writable buffer the app owns (e.g. DarkSword's physically contiguous IOSurface memory,
  dark:358-372 / 410-423) with `[0] = P`, the companion count pinned (`*(u32*)(*(copy+0x18)+8) += 1`, Neon R8 item 4 —
  or point `copy+0x18` at a fake companion whose `+8` is >= 2), and the real `S` left untouched; (3) write the copy's
  kaddr into `label+0x10`. Evaluation then uses `P`; on exit the release sees count != 0 and returns before
  `FUN_9fcce38`, so `P` is never released (no `zone_require_ro` panic). No RO-zone page is written.
  NOT VERIFIED: (i) the label slot's address chain and its zone/writability; (ii) that no other reader of `struct
  sandbox` dereferences a self-pointer or checks `sb` against the zone (R8 listed release callers at D:3706, 22471,
  22487, 25427, 25695, 40449, 40455, 40565, 42232, 49497 — the hook that drives process exit was not traced line by
  line); (iii) the lifetime of the buffer must exceed the process's.
- `ds_kwritezoneelement` / `kwrite_zone_element` (dark:1606-1643) is NOT an RO-zone writer despite the name: it is
  `early_kwrite32bytes` in 0x20 steps (dark:684), i.e. the same plain store as `ds_kwrite64`, with the same panic risk
  on RO pages.
- A syscall/MAC path that assigns `S[0]` of an existing process, a container-profile allow satisfiable by choosing a
  path, and using the writable ext_set (`S+0x10`) to defeat path predicates: NOT VERIFIED (not reached inside the box).

## TASKS FOR THE IMPLEMENTER

1. Do NOT attempt `ds_kwrite64(phystokv(pa(S)), P)` or any DarkSword store/read through the physmap alias of an
   RO-zone page (Q1c/d): XPRR lockdown makes it a kernel panic. Do not attempt RemoteCall -> `zalloc_ro_mut` (Q2).
2. Keep the existing ext_set ("/") lane untouched while evaluating Design L; it is the known-good fallback.
3. Design L, read-only checks first (KR only, no writes until all pass):
   a. For the target process, locate the label slot and confirm `*(label+0x10) == S` and that `S == *(S)`'s owner by
      checking `*(u64 *)(S + 0x00)` against the current profile pointer.
   b. Read the live RO submap bounds `ro_lo = *(K:0xfffffff0079b8558)`, `ro_hi = *(K:0xfffffff0079b8560)` (+slide);
      REQUIRE `label` and `label+0x10` to lie outside `[ro_lo, ro_hi)`. If the label is inside the RO submap, stop:
      Design L is dead and no write lane is known.
   c. KR-dump `S[0..0x60]`; allocate the copy in kernel-writable memory the app controls and knows the kaddr of; set
      `copy[0] = P = slide + 0xfffffff007e0ea30`; verify `*(u32 *)(P + 0x40) >= 1` by KR.
   d. Pin the release: either `*(u32 *)(*(copy+0x18) + 8) += 1` in the COPY's companion pointer target (if shared with
      the real `S`, this is Neon's single writable bump) or point `copy+0x18` at a fake companion with `+8 >= 2`.
   e. Single 8-byte write: `*(label+0x10) = copy`. Then verify with a real `open(O_CREAT)` on
      `/private/var/mobile/x` and with a kill/exit of a throw-away sandboxed test process carrying the same swap
      BEFORE applying it to any process whose death would be costly.
4. If a read of `phystokv`-style addresses is ever needed, evaluate the ptov loop of Q1a with live values of
   `ptov_table` (K:0xfffffff0079bf120), `gPhysBase` (K:0xfffffff007a0e7e0), `real_phys_size` (K:0xfffffff0079bf1e0),
   `gVirtBase` (K:0xfffffff007a0c8d8); never hardcode the physmap base.
5. Record as NOT VERIFIED in the hand-off: label chain/zone (3a-b), the non-release readers of `struct sandbox`, the
   full list of builtin profile names, the XPRR read permission of the kernel domain on `XPRR_PPL_RW_PERM` pages.
