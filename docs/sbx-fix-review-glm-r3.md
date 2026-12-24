# SBX fix review — round 3 (GLM, verifier only)

Reviewed: `/root/gecko/Gecko/kexploit/pe/sbx.m` working tree vs HEAD — `git diff` is
`sbx.m:106-480`, 317 insertions / 120 deletions; `git status` shows it as the only
tracked change and nothing committed. Inputs: `docs/BRIEF-SBX-FIX-ROUND3.md` (15 edits),
`docs/sbx-fix-round3-builder.md`, `docs/sbx-verification-neon.md` Row 7 (lines 241-311),
and my round-2 review `docs/sbx-fix-review-glm-r2.md`.

No code was edited. Everything I built or ran lives under `/tmp/sbxfix/r3v/` (scratch).

## Verdict: **PASS** (mergeable)

The condition I attached in round 2 (N1, the over-reads) is discharged, with evidence
below that goes further than inspection: the kernel read primitive copies exactly the
requested length, and a page-end test that the shipped harness cannot express shows the
round-2 reads faulting where the round-3 reads do not. Nothing new is blocking. The
round-1 caveat is unchanged: on-device effectiveness is still unproven (F6 / C5) — a PASS
here means "correct and safe as far as static review, the harness and the decompile can
show", not "it works on the phone".

## What I ran

- **Block identity**: `/tmp/sbxfix/hosttest/sbx_block.inc` is byte-identical to `sbx.m:106-480`
  (375 lines; regenerated with the brief's §2 snippet and compared).
- **Shipped harness**, fresh build in scratch (`cc -g -fsanitize=address,undefined`):
  `--- all checks passed`, `EXIT=0`, stderr empty, no sanitizer diagnostics. 18 compiler
  warnings, all `%llx`/`uint64_t` format warnings.
- **Whole-file compile surface**: no use of any changed static (`sbrd`, `sbrd_str`,
  `key_is_name`, `path_prefix`, `score_ext_set`, `rewrite_table`, `read_ext`, `ext_sane`)
  outside `sbx.m:130-479`, so the `sbrd` signature change cannot break code the harness
  does not compile (`sbx.m:481+`).
- **Page-end test (new, scratch)**: `/tmp/sbxfix/r3v/pageend_range.c` — same stubs as the
  shipped harness but with the *device* model of `ds_isvalid` (a range check, not a
  per-page one), and the small objects placed so they end exactly at a page boundary with
  the next page unmapped: a 0x18-byte node, a 0x28-byte label whose slot 3 is the last
  thing on the page, a 6-byte key string in a 16-byte allocation, and a 0x70-byte
  extension. Result for the round-3 block: `PAGEEND OK`, `EXIT=0`, `score=5`.

## Round-2 findings

| Finding | Status | Evidence |
|---|---|---|
| N1 32-byte over-reads | **Fixed** | see below |
| N2 path written before the window was read | **Fixed** | window read `sbx.m:312` now precedes the path write `sbx.m:316`; if either read fails nothing has been written |
| N3 stale comment, dead `else`, log strings | **Fixed** | comment `sbx.m:332-338`; `else` gone (`sbx.m:356`); logs `sbx.m:462`, `sbx.m:464`. Two comments still overstate safety — R1 |
| N4 short paths skipped | Unchanged, now documented | `sbx.m:310`, log `sbx.m:464`. The write primitive is 32-byte only (`darksword.m:719-731` does a 32-byte RMW for any shorter size), so a short buffer cannot be rewritten in place safely |

### N1 — why it is closed

Three independent pieces:

1. **The primitive honours the length.** `ds_kread` → `kread_length` (`darksword.m:709-717`)
   → `early_kread` (`darksword.m:614-640`) issues `getsockopt(ICMP6_FILTER)` with
   `optlen = size`. On the kernel side (XNU 11215.41.3, the iOS 18.1.x tree) the GET
   handler passes `MIN(sizeof(struct icmp6_filter), optlen)` to `sooptcopyout`
   (`bsd/netinet6/icmp6.c:3140-3151`), which copies `MIN(len, sopt_valsize)` bytes
   (`bsd/kern/uipc_socket.c:5824-5844`). So a 0x18-byte `sbrd` really is a 0x18-byte
   kernel read — nothing inside the primitive rounds up to 32.
2. **Every struct read is now exact.** bucket head 8 (`sbx.m:228`, `:344`); node 0x18
   (`:232`, `:351`); extension 0x20 at +0x30 (`:183`); `cr_label` 8 (`:267`); label slot 8
   (`:272`); `ext_set` pointer 8 (`:274`); chain link 8 (`:368`). The two 32-byte reads
   that remain are gated by `pathlen + 1 >= 32` (`:310-311`) and by the object size
   (`ext+0x38..+0x57` inside 0x70, `:312`).
3. **Strings are read in 8-byte chunks** (`sbrd_str`, `sbx.m:148-167`). The over-read past
   the terminator is at most 7 bytes, and `ceil8(len+1) <= roundup16(len+1)`, so a chunk
   never leaves the containing allocation for any 16-byte-granular allocator.

Mutation proof (scratch copies of the block, one read reverted to its round-2 form each
time, run under the page-end test):

| Mutant | Result |
|---|---|
| node read back to 32 bytes | `FAULT read 0xfffffff00040bfe8` (the node), exit 2 |
| label slot read back to 32 bytes | `FAULT read 0xfffffff000413fe8` (label slot 1), exit 2 |
| string chunk widened 8 → 31 | `FAULT read 0xfffffff00041bff0` (the key), exit 2 |

## Neon Row 7

| Neon | Status | Evidence |
|---|---|---|
| 1 "18 buckets" comment + dead `esc` branch | **Fixed** | `sbx.m:332-338`, `:356`. The new comment's claim — every `extension_add` entry is reachable from buckets 0..8 — is correct: the insertion routine (`sandbox_decomp.c:43352-43557`) selects the bucket by `djb2(class) % 9` (`:43415`), creates the node with the class-name copy as key (`:43425`), inserts it at the bucket head via `+0x00` (`:43428`), and links the extension at the head of `node->ex_head` with `ext->next = old head` (`:43485-43486`). The lookup routine uses the same hash (`:43615`) |
| 2 comment mismatch / `esc` key range / false-positive scoring | **Fixed**, residual is F6 | comment `sbx.m:222-223`; storage buckets are no longer scored (`:225`); the `u8 < 9` assumption is gone. What remains is that selection is still best-score-wins (`:282`) over candidates whose pointers are range-checked only — R5 |
| 3 32-byte reads over 0x18 nodes and strings | **Fixed** | N1 |
| 4 path written before the window read | **Fixed** | N2 |
| 5 `ext_sane` true for types 3..6; `path`/`name` not through `S()` | **Fixed** | `sbx.m:192` returns false for generic/other; `S()` applied at `:190-191`, `:308`, `:377` |

## New findings — none blocking

**R1 — two comments claim a safety net that does not exist (low, documentation).**
`sbx.m:134` ("DarkSword throws on unmapped kernel addresses") and `sbx.m:147` ("shrinks a
chunk that would cross the end of mapped memory"). `ds_isvalid` is a two-range test
(`darksword.m:1684-1696` → `ds_addr_in_mapped_region`, `:1678-1682`: zone map + kernel VM,
physmap); `set_target_kaddr` throws only on that test (`:533-552`). The chunk-shrink loop
in `sbrd_str` (`sbx.m:157`) can therefore only trigger within 7 bytes of
`0xfffffff17fffffff`. Behaviour is fine — the protection is the exact lengths, not the
shrink — but the wording invites someone to rely on it later.

**R2 — the shipped harness cannot see page-end over-reads (low, test).**
`sbx_host_test.c:33` stubs `ds_isvalid` as `mapped(addr)`, which is per-page and therefore
*stricter* than the device. An over-read past a page end is refused by the stub instead of
faulting, so the round-2 code passed this harness while carrying the fault. The scratch
page-end test fixes that by using the range-only model; adopting it (and its fixtures)
would make N1 a regression test rather than a review conclusion.

**R3 — caps stop silently (informational).** `MAX_EXTS = 32` (`sbx.m:366`) and
`MAX_NODES = 128` (`:349`): when a cap is hit the loop ends with no log line, so a class
node holding more than 32 file extensions leaves the rest unrewritten without a trace.
One log line each would make the device log honest.

**R4 — carried, cosmetic.** `N_BUCKETS` (`sbx.m:115`) is now unused. `recs` is still
write-only (`sbx.m:455-456`). N4 trade-off stands: the alternative `pathlen = 0` with
prefix mode matches at the first `strncmp(ctx, path, 0)` in `FUN_fffffff009fcfaf4`
(`sandbox_decomp.c:43773-43812`) and needs no buffer write at all, which would also cover
short paths — a design choice, not a defect.

**R5 — carried F6, the real device-run risk (unchanged by this round).** `find_sandbox`
probes 7 `proc_ro` fields × 2 decodings × 4 label slots (`sbx.m:260-283`); every
dereference is gated by the range check only, and the winner is whichever candidate scores
highest. For a process whose real table is empty (score 0) a wrong candidate that happens
to score would be walked by `rewrite_table`. The writes still need a type-0 extension with
a kernel path pointer and a sane `pathlen`, so this is unlikely, not impossible. A cheap
tightening would be to require a minimum per-node score (printable key + sane head
extension) before a candidate is eligible. Fail-closed either way when nothing scores.

## Line map (round 3, `sbx.m`)

`sbrd` 138-145 · `sbrd_str` 148-167 · `read_ext` 182-184 · `ext_sane` 186-193 ·
`key_is_name` 196-209 · `path_prefix` 211-221 · `score_ext_set` 224-252 ·
`find_sandbox` 255-294 · `rewrite_file_ext` 305-331 · `rewrite_table` 339-406 ·
`sbx_ucredbyproc` 408 · `sbx_escape` 432.
