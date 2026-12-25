# BRIEF R9 — how to write ONE 8-byte RO-zone field (S[0]), or find another allow-default profile

Repo `/root/gecko` (Gecko, iPhone12,1 / A13, iOS 18.1.1). ANALYSIS ONLY — do not edit app code.
Time-box 40 min. Everything below is for the EXACT build: kext `com.apple.security.sandbox`
2401.40.25.0.0, kernelcache iphone12b (unslid base `0xfffffff007004000`).

Artifacts on this box:
- `/tmp/sbxfix/sandbox_decomp.c` — Ghidra decompile (cite `D:<line>`)
- `/tmp/sbxfix/kexts2/com.apple.security.sandbox` — the kext binary (unslid)
- `/tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed` — kernelcache image
- `/tmp/sbxfix/symmap/kernelcache.release.iphone12b.decompressed.symbols.json` — 11198 export names
- `/tmp/sbxfix/xnu/xnu-11215.41.3/` — xnu source of the same generation
- `/tmp/sbxfix/sbdec/{container,baseline,platform}.sb` — decompiled builtin profiles
- `/tmp/sbxfix/kdis.py`, `kdis2.py`, `ksym.py` — disassembly helpers
- `/root/gecko/docs/sbx-r8-glm.md` and `/root/gecko/docs/sbx-r8-neon.md` — round 8 (read both first)
- `/root/gecko/Gecko/kexploit/TaskRop/RemoteCall.h|.m`, `/root/gecko/Gecko/kexploit/pe/rc.m` —
  the app's RemoteCall / TaskRop stack

## Established in round 8 (accept; do not re-derive)

1. `S` = the per-process `struct sandbox` (0x60 bytes, zone `sandbox.sandboxes`, DAT_fffffff007e0e5b8,
   created with 0x2800000 = ZC_READONLY), reached as `*(label+0x10)`.
   `S[0]` = the profile pointer the evaluator reads (`FUN_9fbfe04`: `lVar7 = *param_1`, D:31568).
   `S[0x08]` = autobox profile ptr. `S[0x10]` = ext_set (kalloc heap, writable — the current
   working lane rewrites its extension paths to "/"). `S[0x18]` = companion object (kalloc,
   WRITABLE; its `+8` is a u32 refcount tested in fun_9fcd634). `S+0x58` = persistent refcount.
2. `P` = static platform profile at `0xfffffff007e0ea30` (+slide) in the kext `__DATA_CONST`.
   It is allow-default ((allow default) + denies, sbdec/platform.sb). It is NOT an element of
   the RO zone `sandbox.profiles` (DAT_fffffff007e0cd58).
3. Design P (S[0] := P, never restore): evaluator behaviour is equivalent to "unsandboxed"
   (GLM R8 Q6). On destroy `FUN_9fcce38` -> `FUN_9fc72c0(P)` -> zalloc_ro_mut_atomic's PPL
   path -> `zone_require_ro` FAILS (P is not in the RO zone submap) -> kernel panic;
   and P+0x40 count is 0 (underflow) too.
4. Neon R8: the destroy is reached only from `FUN_9fcd634`:
   `if (sb == 0 || dec(*(sb+0x18)+8) != 0) return; FUN_9fcce38(sb, ...)`.
   So `*(u32 *)(*(S + 0x18) + 8) += 1` — one plain write to a WRITABLE kalloc object — skips the
   destroy forever => P is never released => no panic. (`S[0x18]` + 8 is currently the companion's
   count; making it permanently non-zero leaks the sandbox — acceptable.)
5. RO-zone element pages are mapped read-only to XNU (pmap / SPTM RO-zone table type / PPL);
   `zalloc_ro_mut` (func_0xfffffff007ef911c) / `zalloc_ro_mut_atomic` (func_0xfffffff007ef92d0)
   write the RO page through the physical aperture (`phystokv(pa)`). A plain DarkSword KRW store
   (setsockopt ICMP6_FILTER -> kernel memcpy to a kernel VA) to an RO-zone page is ASSUMED to
   fault (never tested — a fault is a kernel panic).
6. `S[0] = NULL` is not usable (evaluator panics "no profile to evaluate").
7. Zone ids per Neon R8: `sandbox.profiles` = 10, `sandbox.sandboxes` = 9 (verify before relying).

## THE OPEN QUESTION

With 4, the ONLY missing piece is: **how does a userland/KRW-only primitive put the 8-byte
value `P` into `S[0]` (an RO-zone element)?** — or else, a different allow-default object.

## QUESTIONS (answer each with file:line / address evidence; say NOT VERIFIED where you could not)

Q1 — **RO-zone write via the physical aperture** (chosen path: `ds_kwrite64` at a VA).
  a) Where is the physmap base for this build? Find the global (e.g. `physmap_base`, or an
     equivalent kernel global) by disassembling a user of it (`phystokv` in
     osfmk/arm64/sptm/arm_init_sptm.c:1138, or an inlined caller): give its unslid address and
     the exact `phystokv(pa)` arithmetic (from the disasm of that function / the libsptm call).
  b) Give the exact page-table walk to get the PA of an arbitrary kernel VA on this device
     (16K pages, A13 / SPTM): where the kernel page-table root is stored (a global? `kernel_pmap`?
     what field / symbol), the L1/L2/L3 index shifts for 16K, and what the leaf entry looks like
     (bits to mask). Prove each step with xnu source file:line and/or disasm.
     Give a concrete algorithm (pseudo-code) the implementer can code from KR only.
  c) Verify that the RO protection is only in the normal kernel VA mapping and NOT in the
     physmap VA for the same PA (so a store to phystokv(pa) is writable by XNU): cite the
     SPTM/arm pmap code or disasm. Also: does SPTM enforce anything on the physmap mapping?
  d) VERDICT: is `ds_kwrite64(physmap_base + pa(S), P)` reliable? What could go wrong
     (16K alignment of the RO-zone table type, TLB, physmap holes, i-cache/d-cache)?

Q2 — **RO-zone write via a kernel function call (RemoteCall / TaskRop)**.
  a) `func_0xfffffff007ef911c` in the decompile is `zalloc_ro_mut` — confirm against xnu
     (zalloc.c:7230) and find its real symbol/name + unslid address (via xnu match / disasm).
     Exact signature `(zone_id_t zid, void *elem, vm_offset_t offset, const void *new_data,
     vm_size_t new_data_size)` and the SOURCE validation it does: xnu zalloc.c
     `zalloc_ro_mut_validate_src` (7214): src must be from the current thread's kernel stack,
     OR from the RO zone map with the same zid, OR from const memory (`from_const_memory`).
     What does that mean for us, i.e. can we pick a src that passes?
  b) Gecko has the RemoteCall/TaskRop stack (`RemoteCall.h`: `doRemoteCallStableWithTimeout:
     functionName:functionPointer:args:argCount:`; find in `rc.m` an example that calls a
     KERNEL C function with arguments). Could we call `zalloc_ro_mut(zid, S, 0, src, 8)`
     from there? What is the kernel-read arg/deref convention there (kaddr args are fine?).
     If src must be const memory: search the kernelcache/kext for an 8-byte constant equal to
     `&DAT_fffffff007e0ea30` (the P pointer) — does one exist? (Try a byte search for the u64
     0xfffffff007e0ea30 / with slide=0 base in the image and in the kext.)
  c) VERDICT: is RemoteCall -> zalloc_ro_mut feasible, and is it simpler or harder than Q1?

Q3 — **Alternative allow-default profile object in zone `sandbox.profiles` (zid 10)**.
  a) The builtin collection is compiled at boot (`FUN_9fc69c8` / `FUN_9fc7234` call sites,
     D:26120-26122, D:26246-26248) and registered in a name-keyed RB tree rooted at
     DAT_fffffff007e0e9c8 (name at `+0xa8`). Is there a COMPILED "baseline" record in that tree
     (sbdec/baseline.sb starts `(allow default (with report) (profile-flag "disable-enforcement"))`
     then `(deny default)`; container.sb opens `(%extends-builtin "baseline")`)?
     Which names are actually compiled at boot — enumerate them with evidence.
  b) If a "baseline" (or any other) profile object exists in zid 10: what would the evaluator do
     for `file-write-create` on `/private/var/mobile/x` with it? (does the `(allow default …)`
     survive compile, or does `(deny default)` win for that op?) Cite sbdec lines.
  c) Is it retained (count at +0x40 >= 1) so Design-P-teardown would be balanced?
  d) VERDICT: viable target for `S[0]` instead of P (given the Neon companion-count bump)?

Q4 — **Anything else** you can see with hard evidence: a kext/syscall path that writes S[0] to
  an existing process's sandbox; a container-profile allow we can satisfy by choosing a path we
  can create; a way to use the writable ext_set to defeat the path predicates; etc.

## OUTPUT

Write `/root/gecko/docs/sbx-r9-glm.md`: a 3-line VERDICT at the top, then Q1–Q4 with evidence,
then a final section `## TASKS FOR THE IMPLEMENTER` (nothing else). Reply in the pane with only
the 3-line verdict.
