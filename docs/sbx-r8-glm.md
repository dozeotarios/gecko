# sbx-r8-glm — persistent profile-pointer swap (Design P) teardown safety

Target: iPhone11 (A13, iOS 18.1.1), kernelcache.release.iphone12b (xnu-11215.41.3), kext
com.apple.security.sandbox 2401.40.25.0.0 (unslid base 0xfffffff007004000). Analysis only; nothing in
the app was edited. Evidence: `D:` = /tmp/sbxfix/sandbox_decomp.c (Ghidra decompile, line numbers),
`K:` = disassembly of /tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed,
`X:` = /tmp/sbxfix/xnu/xnu-11215.41.3 sources, `I:` = /tmp/sbxfix/r7/init_dis.txt.

## VERDICT (3 lines)

1. Design P is NOT teardown-safe: FUN_9fcce38 (D:41621) releases `*(sandbox+0x00)` through FUN_9fc72c0 -> `zalloc_ro_mut_atomic` (0xfffffff007ef92d0 -> 0xfffffff0085ef5e4), which validates the ELEMENT ADDRESS inside the PPL; `&DAT_fffffff007e0ea30` is kext `__DATA_CONST`, not a "sandbox.profiles" zone element, so every sandbox destroy (process exit, kill, exec) panics in `zone_require_ro` ("address not in a ro zone") before the count (+0x40, which is 0) is ever read.
2. No compensating write exists with the available primitive: the "ledger" is a u32 INSIDE the object at +0x40 (there is no external entry to add to), the panic precedes any count read, and `struct sandbox` itself lives in ZC_READONLY zone "sandbox.sandboxes" (D:25945, flags 0x2800000) — so even Design P's primary write to `sandbox+0x00` targets a PPL-protected page (NOT VERIFIED that DarkSword's KRW can write it without a kernel fault; the kernel itself only writes that struct through `zalloc_ro_mut` / `zalloc_ro_mut_atomic`, D:43391, D:3687, D:3696).
3. Design W does not rescue it: the restore is a userland action, and a SIGKILL / jetsam / crash that lands inside the window ends the thread before the restore runs -> the same teardown panic (plus 2 KRW ops per syscall against DarkSword's ~50k-ops-per-boot budget, darksword.m:555-556). Recommendation: ship neither P nor W; keep the extension-path rewrite (sbx.m:340-345, kalloc heap only) as the sandbox lane.

---

## 0. Corrections to earlier round documents (established first, because they change the answer)

| Claim in earlier docs | What the artifacts show | Evidence |
|---|---|---|
| RO zone `DAT_fffffff007e0cd58` is named "domain.profiles" (Neon), sandbox struct zone "domain.domaines" | The strings `domain.*` do not occur in the decompile at all. `DAT_fffffff007e0cd58` = zone **"sandbox.profiles"** (0xb8, reserved id 1 = ZC_RO_ID_PROFILE), `DAT_fffffff007e0e5b8` = zone **"sandbox.sandboxes"** (0x60, reserved id 0 = ZC_RO_ID_SANDBOX), also "sandbox.syscallmasks" (id 3) and "sandbox.autobox.index" (id 2). All four created by `func_0xfffffff007efb880(name,size,0x2800000,id)` = `zone_create_ro`. | D:25940, D:25942, D:25945, D:26101; X:osfmk/kern/zalloc.h:236-247 (`zone_create_ro_id_t`: ZC_RO_ID_SANDBOX, ZC_RO_ID_PROFILE, ZC_RO_ID_PROTOBOX, ZC_RO_ID_SB_FILTER) |
| `struct sandbox` (0x60, ":25945") is a writable object (round 7) | Flags 0x2800000 = ZC_READONLY (0x00800000) | ZC_ZFREE_CLEARMEM (0x02000000). The sandbox struct is an element of a READ-ONLY zone; the kernel never stores to it directly: allocation via `zalloc_ro` + `zalloc_ro_mut` (D:41586-41587), the ext_set pointer via `zalloc_ro_mut` (D:43391), the struct's own refcount via `zalloc_ro_mut_atomic` (D:3687, D:3696), and every accessor first runs `zone_require_ro(zone,0x60,sandbox)` (D:41278, D:41284, D:41346). | X:osfmk/kern/zalloc.h:127-200 (flag values); X:osfmk/kern/zalloc.c:9888 (`zone_create_ext(name,size,ZC_READONLY|flags,reserved_zid,NULL)`) |
| sbx.m currently "swaps the profile pointer and restores after one open" (brief) | /root/gecko/Gecko/kexploit/pe/sbx.m contains no profile-pointer swap and no restore. `sbx_escape` rewrites file-extension path buffers in place (`ds_kwrite(path,...)` sbx.m:340, `ds_kwrite(ext+0x38,...)` sbx.m:345) then opens/unlinks `/var/mobile/.rooootwashere` (sbx.m:497-498). The only other kernel write in the file is a ucred swap `ds_kwrite64(self_proc + 0x10, launchducred)` (sbx.m:546). | sbx.m:340-345, 497-498, 546 |
| `FUN_9fc7144` is a "per-process / per-cpu tracker" (brief Q1) | It is `profile_state_of(profile)`: `state = *(profile+0x10); zone_require_ro(profiles,0xb8,profile); if (*state == profile) return state; ...` and returns the shared per-compiled-profile `profile_state` object. Bytes +0xc/+0xd and int +8 read by FUN_9fc7358 are fields of THAT state object. | D:37025-37060 |
| `func_0xfffffff007ef909c` (unidentified, 3 args) | = `zone_require_ro(zone_id, elem_size, elem)` — a kernel function in __TEXT_EXEC called directly by the kext (not a wrapped stub): range check against `*(0xfffffff0079b8558..560)` (RO submap), elem_size from table 0xfffffff0079bd9a0, alignment `(va & 0x3fff)*elem_size < 0x4000`, zone-meta index (table 0xfffffff0079b85b0, u16 & 0x3ff) == zid, else `bl 0xfffffff0085d8d00` (panic helper). | K:0xfffffff007ef909c-0xfffffff007ef9118; X:osfmk/kern/zalloc.c:7333-7348 |

---

## Q1. Semantics of `func_0xfffffff007ef92d0(zone, ptr, 0x40, 0x44, delta)` and of FUN_9fc7144

**Identity.** `0xfffffff007ef92d0` is a kernel "wrapped call" stub: `b 0xfffffff007e42ffc` -> `mov x15,#0x4d; b 0xfffffff007e38050`; the dispatcher at 0xfffffff007e38050 bumps a per-thread depth counter (thread+0x158) and calls table entry `*(0xfffffff0079bd610 + 0x4d*8)`; the entry is chained-fixup encoded (0x80410000015eb5e4 -> low 36 bits + 0xfffffff007004000) = **0xfffffff0085ef5e4**. That function is `zalloc_ro_mut_atomic` (K:0xfffffff0085ef5e4..0xfffffff0085ef7xx):

```
x23 = elem + offset                      ; va being modified
bl 0xfffffff007e4157c (kvtophys) ; pa==0 -> panic path
if (pa < *(0xfffffff0079e0b90) || pa >= *(0xfffffff0079e0b98)) -> 0x85ef78c: panic
bl 0xfffffff0085ec4f8   ; zone_require_ro(zid, elem_size, va)  -> 0x85ec638: panic
bl 0xfffffff0085ec3d4 ; bl 0xfffffff007fb97dc
op 0x44 -> ldaddal w20, w20, [x0]        ; returns OLD value in x0
```

Source match: X:osfmk/kern/zalloc.h:961-966 (`zalloc_ro_mut_atomic(zone_id, elem, offset, zro_atomic_op_t op, uint64_t value)`), zalloc.h:931 (`ZRO_ATOMIC_ADD_32 = 0x00000040 | 4` = 0x44), zalloc.c:7265-7277 (calls `pmap_ro_zone_atomic_op` under ZSECURITY_CONFIG(READ_ONLY)), X:osfmk/arm64/sptm/pmap/pmap.c:10699-10720 (`pmap_ro_zone_atomic_op_internal`: `kvtophys_nofail(va+offset)`, `pmap_ro_zone_validate_element_dst`, then `__zalloc_ro_mut_atomic`), pmap.c:10518-10536 (validation: panics "ZoneID %u outside RO range", calls `zone_require_ro`), X:osfmk/kern/zalloc_internal.h:977-997 (`__zalloc_ro_mut_atomic`: ADD -> `os_atomic_add_orig`, i.e. returns the OLD value).

**Semantics.** It is NOT a ledger keyed by pointer. It is an atomic add of `delta` on the u32 stored INSIDE the profile object at `+0x40` ("persistent refcount"), performed by the PPL after verifying, by address, that the element belongs to zone `DAT_fffffff007e0cd58` ("sandbox.profiles"). Return value = the value that was at +0x40 before the add.

- Retain `FUN_9fc7234` (D:37109-37127): `if (p) { lock(p->profile_state+8); old = zalloc_ro_mut_atomic(PROFILES, p, 0x40, ADD_32, 1); if (old == 0xffffffff) panic("%s: overflow"); }`
- Release `FUN_9fc72c0` (D:37129-37155): `if (p == 0) return; old = zalloc_ro_mut_atomic(PROFILES, p, 0x40, ADD_32, -1); if (old != 0) { deferred path FUN_9fc7358(p); return; } panic("%s: underflow");`
- Deferred path `FUN_9fc7358` (D:37157-37187): `state = FUN_9fc7144(p); if (state->+0xc != 0 && state->+8 == (u8)state->+0xc + (u8)state->+0xd + 1) FUN_9fc73dc(p); if (dec(&state->+8) == 0) FUN_9fc7508(p);` — i.e. the destructor runs only when the last user of the shared `profile_state` is gone.
- Destructor `FUN_9fc7550` (D:37277-37420): `if (p[0x16] != 0) panic("released collection's reference to profile"); if (p->+0x40 != 0) panic("unexpected persistent refcount (%u) on profile %p"); ...; FUN_9fbf084(*p) [free the blob]; ...; if (p[3] != 0) FUN_9fc72c0(parent)`.
- `FUN_9fc7144` (D:37025-37060) = `profile_state_of`: returns `*(profile+0x10)` after `zone_require_ro(PROFILES,0xb8,profile)`; so the "+0xc/+0xd bytes" are fields of the per-compiled-profile state, not of a per-process or per-CPU tracker.

**Important consequence:** the validation is on the ADDRESS, not on the count. A release of any pointer that is not an element of "sandbox.profiles" panics inside `zalloc_ro_mut_atomic` before the count is read; "+1 to a ledger entry" cannot prevent that.

## Q2. Count of the platform profile and what FUN_9fc72c0(platform) does

**Count = 0.** The kext initialiser builds the platform profile in place (I:1024-1060 = D:26235-26256): it stores `+0x00 = 0xfffffff00776efb0`, `+0x08 = 0x22e59`, `+0x20/+0x28/+0x30/+0x38 = 0x2e/0x1b0/0x13e48/0x2e`, `+0x44 = 0`, `+0x48 = 0`, `+0x4b = 0`, `+0x4c = 0`, `+0x88/+0x90/+0x98 = 0x2e`; it never writes `+0x40`. No code retains or releases the platform profile: the only callers of FUN_9fc7234/FUN_9fc72c0 are creation (D:41522, D:41525), the parent release in the destructor (D:37405), teardown (D:41621-41622) and autobox creation (D:47013); none passes `&DAT_fffffff007e0ea30`.

**What a release does (in order):**
1. `zalloc_ro_mut_atomic(PROFILES, &DAT_...ea30, 0x40, ADD_32, -1)` -> 0xfffffff0085ef5e4: `kvtophys` of the kext __DATA_CONST page succeeds (valid kernel page, inside the kernel-managed range checked at 0x85ef640-0x85ef65c).
2. `bl 0xfffffff0085ec4f8` = `zone_require_ro(zid, elem_size, va)`: the VA is compared with the RO submap range `*(0xfffffff0079b8558), *(0xfffffff0079b8560)` and with the zone-meta index; a kext __DATA_CONST address fails -> branch to **0xfffffff0085ec638: panic(...)**. The panic text is taken from the source (`zone_id_require_ro_panic`, X:osfmk/kern/zalloc.c:7309 `"zone_require_ro failed: address not in a ro zone (addr: %p)"`, :7319-7326 for the wrong-zone-id variants); the exact in-binary string for the 0x85ec638 target was NOT read back (the kd.py read of 0xfffffff0070553435 returned no bytes), so which of the three `zone_require_ro` messages fires is NOT VERIFIED — all three are panics. The kext's own copy of the same check (`0xfffffff007ef909c`, K:0xfffffff007ef90b8-0x7ef9118) is identical.
3. Never reached: the `ldaddal` would have returned 0 -> `FUN_9fc72c0` would panic `"%s: underflow"` (D:37129-37155).

So FUN_9fc72c0(platform) = kernel panic, deterministically, for every sandbox whose `+0x00` slot holds the platform profile when `FUN_9fcce38` runs.

## Q3. Is `func_0xfffffff0085d2df8` a panic?

**Yes.** K:0xfffffff0085d2df8: `pacibsp; sub sp,sp,#0x20; stp x29,x30,[sp,#0x10]; add x29,sp,#0x10; add x8,x29,#0x10; str x8,[sp,#8]; mov x6,x30; xpaci x6; add x1,sp,#8; mov w2,#0; mov x3,#0; mov x4,#0; mov x5,#0; mov x7,#0; bl 0xfffffff007e7d330` — this is `panic(const char *str, ...)`: a `va_list` built from the stack (`x1`), `x2..x5 = 0`, `x6 = __builtin_return_address(0)`, `x7 = NULL`, then `panic_trap_to_debugger(str, &va, 0, NULL, 0, NULL, caller, NULL)`. Source: X:osfmk/kern/debug.c:1028-1034. Corroboration: the PPL bad-call path jumps here with `Lppl_bad_call_panic_str` "ppl_dispatch: failed due to bad arguments/state" (X:osfmk/arm64/locore.s:2375-2376; string at 0xfffffff00a39c048; call at K:0xfffffff007e38144), and `kvtophys_nofail` panics through it (K:0x85ef78c, string at 0xfffffff007051da4 "%s: Invalid or non-kernel-managed physical page returned, pa: %#llx, va: %p @%s:%d"). The function does not return; the decompiler's `uVar15 = func_...(...); return uVar15;` shapes are artifacts.

## Q4. Verdict on Design P and the smallest compensating write

**Design P (persistent swap of `*(sandbox+0x00)` to the platform profile, never restored) is REJECTED.**

Teardown `FUN_9fcce38(sandbox, arg)` (D:41606-41650):
```
if (sandbox->+0x58 != 0) panic("unexpected persistent refcount (%u) on sandbox %p");
FUN_9fc72c0(sandbox[0]);        // D:41621  <- releases whatever is at +0x00
FUN_9fc72c0(sandbox[1]);        // D:41622  <- releases +0x08 (autobox)
... ext_set teardown, 4 syscall-mask frees (sandbox[6..9]), lock destroy,
if (arg->+0x10 > sandbox->+0x50) return; panic("sandbox %p leaked %llu bytes");
```
It is reached from `FUN_9fcd634` (D:41873-41895), the sandbox release (`if (sb==0 || dec(*(sb+0x18)+8) != 0) return; FUN_9fcce38(sb, ...)`) whose callers include the credential/label update paths (D:22471, D:22487, D:25427, D:25695, D:40449, D:40455, D:40565, D:42232, D:3706) and directly from the creation error path (D:41599). Exactly which MAC hook drives the exit path was NOT VERIFIED line by line; it is irrelevant to the verdict because the sandbox is destroyed at process exit in every case (the 0x60 object would otherwise leak, and the "leaked %llu bytes" check at D:41645 exists precisely for that destroy path).

Therefore with Design P the sequence on EVERY process exit, SIGKILL, jetsam, crash or exec is: `FUN_9fc72c0(platform)` -> panic "zone_require_ro failed: address not in a ro zone" (Q2). Not a race; deterministic.

**The brief's candidate compensations, evaluated:**
- "add +1 to the platform's ledger entry": there is no ledger entry (Q1); the count is the u32 at `platform+0x40` inside kext `__DATA_CONST` (written once at init, I:1024-1060; unwritable through the kernel mapping once the kext's const segment is protected — NOT VERIFIED for DarkSword, same primitive limitation as the sandbox struct) and, even if written, irrelevant: the panic is raised by the address check before the count is read.
- "remove the container entry": teardown releases the pointer at `sandbox+0x00`, whatever it is; the container profile's count (container+0x40, in the RO zone "sandbox.profiles", unwritable by a plain KRW) is not consulted for our sandbox at all.
- "point sandbox+0x08 too": teardown releases `sandbox[1]` as well (D:41622) -> a second, identical panic; strictly worse.

**Smallest write that makes the destroy not panic:** `*(u64 *)(sandbox + 0x00) = <the pointer that was there before the swap>` (8 bytes, the retained container-profile pointer read before the first write). Equivalently `0` also survives destroy (`FUN_9fc72c0(0)` returns at once, D:37129-37133) but cannot be left there during life: FUN_9fbfe04 loads `lVar7 = *param_1` (D:31568) and calls the evaluator with it; a NULL profile panics "no profile to evaluate" (Neon, D:31977-31979). Either way the write must happen BEFORE destroy on every exit path — which is exactly Design W's restore, with its race (Q5). There is no persistent value for `sandbox+0x00` that is both allow-default and destroy-safe: allow-default objects are the static platform profile (not a zone element) and nothing else (compiled profiles are created only by `FUN_9fc69c8` at boot for the builtin and autobox collections, D:26120-26122, D:26246-26248; a sandboxed process cannot `sandbox_init` a new one). NOT VERIFIED: whether any runtime-compiled (containermanagerd-supplied) profile object is allow-default; none was found in the decompile paths read.

**Precondition that is itself unproven (applies to P and W):** the write target `sandbox+0x00` is in ZC_READONLY zone "sandbox.sandboxes" (section 0). RO-zone pages are mapped read-only in the kernel page tables and are modified by the PPL through the physical aperture (X:osfmk/arm64/sptm/pmap/pmap.c:10629-10631 "ensures the element being modified is from a read-only zone", :10675-10677 "belongs to a read-only zone, via the physical aperture", :10038 `ro_data_pa // kernel read-only data address`). DarkSword writes via `set_target_kaddr` -> `setsockopt(ICMP6_FILTER)` (darksword.m:533-548), i.e. a kernel-side memcpy through the normal kernel mapping; `ds_isvalid` only checks the kernel address range (darksword.m:1684-1690), never page permissions. Whether that store faults on an RO page was NOT VERIFIED (it cannot be probed safely: a fault is a kernel panic). The existing sbx.m lane never writes the sandbox struct, only extension path buffers (kalloc heap). Treat "KRW can write a ZC_READONLY element" as unproven and dangerous to test.

## Q5. Design W (windowed swap, restore after one op)

- **Per-process object, pointer not cached across calls: YES.** The 0x60 sandbox struct is allocated per `FUN_9fccab0` call (D:41586-41587), the shared profile pointer is stored at +0x00 at creation (D:41604-41605 after the retain at D:41522), and the evaluator re-reads `*param_1` on every operation (D:31568); the only state kept across the platform pass and the process pass lives in the per-call `param_3` structure (D:31552-31566, D:31598-31600). No path reads `sandbox+0x00` and retains it (callers of FUN_9fc7234 listed in Q2).
- **But W fails on exit paths outside the process's control.** The restore is userland code executed after the syscall returns. On SIGKILL / jetsam / a crash in another thread / `exec`, threads inside a syscall are aborted and terminated in the kernel on the syscall-return path; they never execute the userland restore. The sandbox is then destroyed with `+0x00 = platform` -> the Q2 panic. The window is the duration of one open/write/rename/unlink/chmod, so the probability per kill is small, but the failure is a kernel panic (device reboot), and kills of an app process are routine (swipe-up, jetsam, launchd).
- **Primitive budget.** Each windowed op costs two KRW writes; DarkSword counts every read/write as an ICMPv6 socket op and documents that cumulative bursts past ~50k per boot degrade the primitive and have panicked the phone (darksword.m:555-556). Design W is unsuitable for anything but a handful of ops per boot — and the unproven RO-zone write (Q4) applies to every one of them.

Verdict: Design W is NOT acceptable as a persistent lane; at best it is a one-shot experiment on a disposable boot.

## Q6. Evaluator behaviour when the process profile IS the platform profile object

- Evaluation order: platform first (`(**(code **)(param_4 + 0x10))(param_4,&DAT_fffffff007e0ea30)`, D:31640); the process profile is evaluated only if the platform pass returned errno 0 and its flag bit 38 is clear (D:31567-31568), which is the normal path for every sandboxed process today. With Design P the second pass evaluates the same object with the same context: result identical to "unsandboxed process" (sandbox == 0 skips the second pass, D:31567).
- Delegation: the loop at D:31569-31586 follows `+0x18` only while the previous pass returned the "delegated" encoding (0x40000000000) and only if the profile's flags bit 2 (extend) is set; the platform profile has flags 0 (`+0x44`, I:1024-1060), so a delegated result would break out and hit `panic("unresolved delegation")` (D:31635). This cannot happen in practice: unsandboxed processes run today with the same "platform only" evaluation and would hit the same panic (D:31635 is outside the `param_1 != 0` block). NOT VERIFIED by decoding the platform blob's nodes that no node produces "delegated"; the empirical argument stands.
- Profile-identity special cases keyed on `param == &DAT_fffffff007e0ea30` in the evaluator and filter code: FUN_9fc283c "platform sandbox invalid (%s)" (D:33236-33244) is reached only when a profile FAILS validation; the platform profile is validated at init (D:26251-26254: FUN_9fc5b3c, FUN_9fc5d0c, FUN_9fc5fd4, FUN_9fc6124 all return 0) and passes as the platform on every op -> unreachable for Design P. The filter evaluator FUN_9fc3c6c has one identity branch for the "static storage class" filter (D:34467-34480): for the platform profile it performs the id lookup (`FUN_9fdb154(local_48, 2, &ctx[0x1a7])`), for any other profile it returns 1. With Design P the second pass takes the platform branch with the same context the first pass already uses -> no new behaviour. FUN_9fc6fe0 (D:36947-36975) and the mfop handlers at D:2233 / D:34467 / D:50032 compare an explicitly passed profile pointer, not `*(sandbox+0)`; unaffected. FUN_9fc05e4(0,&platform,0xbe,ctx) at D:35133 / D:35319 evaluates the platform profile standalone on purpose — evidence that the object is a valid evaluator input.
- Masks: the four syscall masks are copied from the profile at sandbox CREATION (D:41544-41572 from `profile+0x68..+0x80`, mask-parent `param_3+0x68..`, defaults `DAT_...e650/658/660/668`, flag-byte offsets `+0x4e..+0x51`), stored in the sandbox struct (+0x30..+0x48) and never re-derived from the swapped pointer. Design P therefore keeps the container masks (harmless for an allow-default profile; it only restricts syscall mask checks). The platform profile's own `+0x68..+0x80` and `FUN_9fc6328` (D:36357, init D:26256) are used only when a sandbox is created WITH the platform profile, which never happens today; contents NOT VERIFIED (not needed for the verdict).

## Q7. Platform masks / state as a process profile

Covered in Q6 last bullet: irrelevant to Design P/W because masks are fixed at creation (before any swap) and the evaluator reads only `+0x00/+0x08/+0x20..+0x38/+0x44/+0x48/+0x4b/+0x4c` of the profile, all of which are valid for the platform object (it is evaluated on every op of every process today, D:31640). Residual: any code that treats "the process profile" as a member of a collection (`+0xb0 != 0`) — none found in the paths read (the only `+0xb0` uses are creation D:41530, the delegate loop D:31577, the destructor D:37314).

## Q8. Residual risks of Design P, ranked

1. **Certain kernel panic at sandbox destroy** (Q2, Q4): every exit / kill / exec. Severity: device reboot, every run.
2. **Primary write likely faults** (Q4 precondition): target is a ZC_READONLY zone element; NOT VERIFIED that DarkSword can store there. Severity: kernel panic at write time, on the very first attempt.
3. **Primitive budget / stability** (Q5): every KRW op is an ICMPv6 socket op; ~50k ops/boot ceiling documented in darksword.m:555-556.
4. **Kext/kernel drift**: all addresses are for kext 2401.40.25.0.0 and kernelcache iphone12b; the stub -> table-entry decode (`0xfffffff007ef92d0 -> 0xfffffff0085ef5e4`) must be redone per build (table 0xfffffff0079bd610, chained-fixup base 0xfffffff007004000).
5. **Unverified blob property**: platform profile contains no delegate-producing node (empirically supported by unsandboxed processes not panicking at D:31635; NOT VERIFIED by decoding).
6. **Semantics of double evaluation** (Q6): harmless; platform masks are not applied (masks frozen at creation).

---

## Evidence index

- Decompile (/tmp/sbxfix/sandbox_decomp.c): zone creation D:25940, 25942, 25945, 26101; platform init D:26235-26256 (+ I:1024-1060); sandbox refcount ops D:3687, 3696; FUN_9fbfe04 D:31512 (process pass 31567-31568, delegate loop 31569-31586, panics 31635, 31642, platform pass 31640); FUN_9fc05e4 D:31860; FUN_9fc2d6c callers D:32283..33076; FUN_9fc283c D:33236-33250; FUN_9fc3c6c D:34327 (identity branch 34467-34480); FUN_9fc05e4(0,&platform,0xbe) D:35133, 35319; FUN_9fc5b3c/5d0c/5fd4/6124/6328 D:36019, 36089, 36206, 36275, 36357; FUN_9fc6fe0 D:36947-36975; FUN_9fc7144 D:37025-37060; FUN_9fc7234 D:37109-37127; FUN_9fc72c0 D:37129-37155; FUN_9fc7358 D:37157-37187; FUN_9fc73dc D:37189-37253; FUN_9fc7508 D:37255-37275; FUN_9fc7550 D:37277-37420 (parent release 37405); FUN_9fccab0 D:41446-41604 (retain 41522/41525, masks 41544-41572, alloc 41586-41587, store 41604-41605, error destroy 41599); FUN_9fcce38 D:41606-41650 (releases 41621-41622, leak panic 41645); FUN_9fcd634 D:41873-41895 (callers 3706, 22471, 22487, 25427, 25695, 40449, 40455, 40565, 42232); zone_require_ro on sandbox D:41278, 41284, 41346; ext_set via zalloc_ro_mut D:43391; autobox retain D:47013.
- Kernel disassembly (/tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed, tool /tmp/sbxfix/r8/kd.py): panic 0xfffffff0085d2df8; zalloc_ro_mut_atomic 0xfffffff0085ef5e4 (kvtophys range panic 0x85ef78c, zone_require_ro panic 0x85ec638); zone_require_ro 0xfffffff007ef909c; dispatcher 0xfffffff007e38050 (table 0xfffffff0079bd610); strings 0xfffffff007051da4, 0xfffffff0070508d4 ("pmap.c"), 0xfffffff007051df7 ("kvtophys_nofail"), 0xfffffff007055bf2 ("__zalloc_ro_mut_atomic"), 0xfffffff007055c09 ("zalloc_internal.h").
- xnu-11215.41.3: osfmk/kern/zalloc.h:127-200 (ZC_* values), :236-247 (RO zone ids), :913-937 (ZRO_ATOMIC_*), :961-997 (zalloc_ro_mut_atomic macros), :1039-1052 (zfree_ro); osfmk/kern/zalloc_internal.h:977-997; osfmk/kern/zalloc.c:7265-7277, 7309, 7319-7326, 7333-7348, 9888, 10134-10135; osfmk/arm64/sptm/pmap/pmap.c:10518-10536, 10629-10631, 10675-10677, 10699-10720, 10038; osfmk/kern/debug.c:1028-1034 (panic); osfmk/arm64/locore.s:2375-2376.
- App sources: /root/gecko/Gecko/kexploit/pe/sbx.m:44 (KRW_LEN), 340, 345, 497-498, 546; /root/gecko/Gecko/kexploit/darksword.m:533-548 (set_target_kaddr), 555-556 (op counter), 1684-1690 (ds_isvalid).

## TASKS FOR THE IMPLEMENTER

1. Do NOT implement Design P (persistent swap) and do NOT ship Design W (windowed swap). Both end in `zone_require_ro failed: address not in a ro zone` at sandbox destroy (D:41621 -> D:37129 -> 0xfffffff007ef92d0 -> K:0x85ec638); W additionally depends on a userland restore that a kill inside the window skips.
2. Treat `struct sandbox` ("sandbox.sandboxes", ZC_READONLY) and `struct profile` ("sandbox.profiles", ZC_READONLY) as PPL-protected: no KRW writes to either. The existing extension-path rewrite in sbx.m:340-345 stays the only sanctioned write lane (kalloc heap). Remove from the round-7 doc the claim that the sandbox struct is writable (":25945").
3. Do not attempt to "test" whether DarkSword can write an RO-zone page on the operator's device: a fault is a kernel panic and there is no in-kernel probe that distinguishes "RO page" from "writable" without a store. If the capability is ever needed, it is a new primitive (write through the physical aperture or a PPL-bypassing path), not a KRW change.
4. If an "unsandboxed for the whole process life" lane is still required, the kernel-side requirement is: a value for `sandbox+0x00` that is (a) an element of "sandbox.profiles", (b) retained once for this sandbox (count >= 1 at +0x40 so the destroy release is balanced and the destructor is not run), (c) allow-default. No such object exists on this build (platform profile fails (a); builtin/autobox profiles fail (c)); this needs a design round of its own, not a tweak of P.
5. Keep the build-specific decode procedure with the notes: stub `0xfffffff007ef92d0` -> dispatcher table `0xfffffff0079bd610[0x4d]` (chained-fixup: low 36 bits + 0xfffffff007004000) -> `0xfffffff0085ef5e4`; re-derive for any new kext/kernelcache (tool: `/tmp/sbxfix/r8/kd.py <addr> <nbytes_hex>`).
6. Doc hygiene: fix zone names ("sandbox.profiles", "sandbox.sandboxes"; the "domain.*" names do not exist in the decompile), record that `FUN_9fc7144` returns the per-compiled-profile `profile_state` (`*(profile+0x10)`), that `func_0xfffffff007ef909c` is `zone_require_ro`, and that sbx.m contains no profile-pointer swap today.
