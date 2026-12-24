# SBX fix review — round 2 (`Gecko/kexploit/pe/sbx.m`, uncommitted diff)

Re-review of every F1–F9 finding from `docs/sbx-fix-review-glm.md` against the round-2
code (`git diff --stat`: `1 file changed, 296 insertions(+), 121 deletions(-)`; new block
`sbx.m:106-458`). Inputs: `docs/BRIEF-SBX-FIX-ROUND2.md`, `docs/sbx-fix-round2-builder.md`,
the decompile (`/tmp/sbxfix/sandbox_decomp.c`), XNU 11215.41.3, and my own harness run.
No code edited.

## Verdict: **PASS** (mergeable) — one caveat, one condition

Both round-1 defects that blocked (F1, F2) and the two low ones (F3, F8) are fixed and I
could re-derive each fix from the decompile. The caveat is unchanged from round 1: on-device
effectiveness is still unproven (F6 / C5). A PASS here means "correct and safe as far as a
static review and the host harness can show", not "the stage works on the phone".

**Condition before the device run (N1):** round-2 edit 1.2 does not close the over-read
finding it was written for. Either give `sbrd` a length (DarkSword reads accept any size up
to 32) or accept the residual read over-runs explicitly — a kernel fault on the phone costs
a reboot and a re-jailbreak, so it should be a decision, not an accident.

## Independent verification performed

- `/tmp/sbxfix/hosttest/sbx_block.inc` is byte-identical to `sbx.m:106-458` (regenerated
  from the brief's snippet), so the harness exercises the current code.
- Harness re-run by me: builder's binary → `--- all checks passed`, `EXIT=0`, 35 output
  lines, no ASan/UBSan diagnostics; a fresh `cc -g -fsanitize=address,undefined` build of
  the same source → same result. Scratch files removed afterwards.
- `git status`: only `sbx.m` modified; nothing committed.

## F1–F9 status

| # | Round-1 finding | Status | Evidence |
|---|---|---|---|
| F1 | chain link read at `+0x78` | **FIXED** | `sbx.m:346-347` reads at `ext` and takes `*(ext+0x00)`; `sbx.m:319` walks the 9 class buckets only. Matches insert `*param_1 = plVar12[1]` (`sandbox_decomp.c:43483`) and the evaluator `plVar16 = (long *)*plVar16` (`:32326`). Harness fixtures now link at `+0x00`. |
| F2 | 32-byte write into a `len+1` buffer | **FIXED** | `sbx.m:290` returns false when `pathlen + 1 < 32`, so the write at `sbx.m:295` only happens with ≥ 32 usable bytes (`len+1+0x10` allocation minus the `0x10` header, `:30766-:30776`). Harness: `PATH3` (`/tmp`) untouched, logged `not rewritable`. |
| F3 | RMW of the reference counters | **FIXED** | write window moved to `ext+0x38..+0x57` (`sbx.m:298-301`): flags, path, pathlen, has_id, storage class, id. `+0x30`/`+0x34` (`:43482`, `:43486`) are no longer written. |
| F4 | non-file extensions never written | still holds | `sbx.m:287`, `sbx.m:353`. |
| F5 | no rename/fill/relink | still holds | `sbx.m:312-314`; teardown `:42456-:42473` untouched. |
| F6 | only helps for classes the process holds | **open (design limit)** | unchanged; see caveat. |
| F7 | slot probing, fail-closed | still holds | `sbx.m:235-273`; `_label.h:71-78`. |
| F8 | dead `recs`, wrong `origflags`, double visit | 2 of 3 fixed | `origflags` reads the pre-write flags (`sbx.m:307`); double visit gone with class-bucket-only walk. `recs[256]` (`sbx.m:437`) is still write-only. |
| F9 | harness encoded F1, exited non-zero | **FIXED** | fixtures link at `+0x00`; exits 0 (my run). |

Other round-2 edits checked against the decompile:
- `ext_sane` mach/iokit `a == 0 && K(b)` (`sbx.m:165`): the constructor zeroes every field
  including `+0x40`/`+0x48` (`:43243-:43262`), then mach/iokit creation sets `+0x48` to
  the name copy. **AGREE.** `return true` for types 3–6 is looser than before but only
  affects scoring.
- Storage-bucket key `u8 < 9` (`sbx.m:218`): consistent with `sc % 9` bucketing
  (`:43871-:43908`). Scoring only.
- `MAX_FILEEXTS` no longer caps rewrites (`sbx.m:360-361`); the array bound is still
  respected. **AGREE.**

## New findings (none blocking)

**N1 — edit 1.2 does not do what it claims (low severity, but the open item).** `sbx.m:138`
adds `ds_isvalid(addr + KRW_LEN - 1)` "so the last byte of the 32-byte read is mapped". But
`ds_isvalid` is an address-range test, not a mapping test: `darksword.m:1678-1696` accepts
anything in `[0xffffffdc00000000, 0xfffffff000000000)` (zone map + kernel VM) or
`[0xfffffff000000000, 0xfffffff180000000)` (physmap). The comment at `sbx.m:134`
("DarkSword throws on unmapped kernel addresses") is likewise inaccurate — it throws on
*out-of-range* addresses; an unmapped address inside the range would fault in the kernel.

32-byte reads that still run past small objects (all read-only, same slab page unless the
object ends a page, none introduced by round 2 — LARA's code did the same):

| read | object | over-read |
|---|---|---|
| `sbrd(node, nb)` `sbx.m:328`, `sbx.m:208` | `ec`/`esc` node, 0x18 bytes | 8 bytes; kalloc size class is 32 so it stays inside the element |
| `sbrd(label + 0x8 + slot*8)` `sbx.m:249` | `struct label`, 0x28 (4 slots) or 0x20 (3) | up to 24 bytes; slot 3 on a 3-slot label reads entirely outside |
| `key_is_name` `sbx.m:172` | key string | only for keys ≤ 15 chars; every sandbox class name is longer |
| `path_prefix` `sbx.m:355` → read at `:189` | path string | **runs before the short-path guard at `sbx.m:290`**, so a short path is still read 32 bytes wide |

After F1/F2 every read of an `_sb_extension` and every write is in bounds. The cheap fix is a
length parameter on `sbrd`: `ds_kread` accepts any size up to `EARLY_KRW_LENGTH`
(`darksword.m:622-628`, `:647-660`), so the node, label-slot and string reads can ask for
24, 8 or `min(len+1, 32)` bytes. Failing that, state the residual honestly instead of as fixed.

**N2 — write ordering in `rewrite_file_ext` (low).** The path buffer is written at
`sbx.m:295` before the struct window is read at `sbx.m:298`. If that read fails, or a
DarkSword exception is thrown between `:295` and `:301`, the extension is left as
`path = "/"` with its original `pathlen`, which matches nothing (strncmp stops at the NUL
mismatch; `:43785-:43791`) — the process silently loses that allowance. Unreachable in
practice today because both reads target the same object and `ds_isvalid` is deterministic,
but the shape is wrong: read the struct window first, then write both. The transient state
between the two writes is harmless (non-matching), so the comment at `sbx.m:296` holds.

**N3 — cosmetic.** `sbx.m:312` still says "Walks all 18 buckets"; the `else` at
`sbx.m:334` is dead; `rewrote %d of %d` (`sbx.m:440`) can read `300 of 256` past the
record cap; `sbx.m:442` says "holds no file extensions" also when it holds only short ones.

**N4 — trade-off to state in the Row 2 summary.** Extensions with `len < 31` are now
skipped instead of made universal. Container paths are long so the practical loss is small,
and `not rewritable` is logged per extension. An alternative that needs no buffer write
exists (`pathlen = 0`: the fast path always takes the slow path for `elen < ctxlen`,
`:43750`, and `strncmp(…, 0) == 0` then `path[0] == '/'`, `:43783-:43791`); not required.

## Caveat — F6 / C5 (unchanged)

The evaluator still looks the class up by name before any extension is consulted
(`:32305`), so the stage works only if the process holds a rewritable file extension of
the class the write rule names, with no further `require-all` filter, and without flag
bit 13 set (`:32324`). Those are properties of the device run, not of this diff. The log
lines at `sbx.m:259`, `sbx.m:339-:372` and `sbx.m:455` are what will decide it.

## Cross-check against Neon Row 6 (`docs/sbx-verification-neon.md:176-240`)

Neon's Row 6 (written 06:21, before the round-2 edits at 06:39) reviews the *round-1* diff.
Its nine findings against the current code:

| Neon | Severity | Round-2 status |
|---|---|---|
| 1 `next` at `+0x78`, 16-byte read past the object | critical | fixed — `sbx.m:346-347` |
| 2 out-of-bounds 32-byte write into the path buffer | critical | fixed — `sbx.m:290`; its "no last-byte check" sub-point produced edit 1.2, which is ineffective (N1) |
| 3 unlocked RMW over `os_refcnt` | high | fixed — window at `ext+0x38`, `sbx.m:298-301` |
| 4 `ext_sane` for mach/iokit and types 3–6 | medium | changed — `sbx.m:160-167`; `namelen` (`+0x50`) still unchecked, scoring only |
| 5 `+2` for every readable pointer in storage buckets | high | narrowed — `sbx.m:218` now reads the `u8` key directly and requires < 9; still best-score-wins with no `handle_count`/`count` check |
| 6 32-byte `sbrd` over-reads nodes and strings | medium | **not closed** — N1 |
| 7 `u8` key through `S()`; dual-bucket double walk | low/medium | fixed — storage buckets are no longer walked (`sbx.m:319`); the `S()` path survives only as dead code at `sbx.m:334` |
| 8 `MAX_FILEEXTS` aborts rewriting; `nrec` advances on failure | medium | fixed — `sbx.m:360-361` |
| 9 `origflags`; `pathlen` bound mismatch | low | fixed — `sbx.m:307`; `<= 0x1000` in both places |

On Neon 5's second half ("a valid empty table scores 0 and fails `find_sandbox`, breaking
`sbx_ucredbyproc`"): confirmed as behaviour (`sbx.m:398-405` returns 0), but no consumer
regresses. The only reference outside `sbx.m` is the declaration at
`Gecko/kexploit/pe/sbx.h:14`; there are no callers in the tree, and the old code returned 0
in the same situation (HEAD `sbx.m:392-393`, "invalid ext_set").
