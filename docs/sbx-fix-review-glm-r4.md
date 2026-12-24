# SBX fix review — round 4 (GLM, verifier only)

Reviewed: `/root/gecko/Gecko/kexploit/pe/sbx.m` working tree, block `sbx.m:106-509`
(404 lines). The file changed once during this review — round 5 landed at 08:49:26
while I was reading — so this verdict covers rounds 4 **and** 5 together, on the
current text. Inputs: `docs/BRIEF-SBX-FIX-ROUND4.md` (5 code edits, 3 fixture edits),
`docs/sbx-fix-round4-builder.md`, `docs/BRIEF-SBX-FIX-ROUND5.md` (3 edits),
`docs/sbx-fix-round5-builder.md`, `docs/sbx-verification-neon.md` Row 8 (lines 277-302)
and Row 9 (lines 304-331), and my round-3 review `docs/sbx-fix-review-glm-r3.md`.
Nothing is committed (`git status`: `sbx.m` is the only tracked change).

No code was edited. Everything I built or ran lives under `/tmp/sbxfix/r5v/` (scratch).

## Verdict: **PASS** (mergeable)

Every guard added in rounds 2-5 is present, is load-bearing (removing any one flips at
least one of my 22 scenarios), and the block passes 22/22 scenarios under both memory
models plus the page-end test. No blocking finding. Two new low findings (N1, N2) and
five carried items (R1-R5) follow; none is a reason to hold the merge.

## What I ran

- **Identity.** Current `sbx.m:106-509` is byte-identical to the shipped include
  `/tmp/sbxfix/hosttest/sbx_block.inc` (08:51:13) → the builder's EXIT=0 was on this text.
- **Shipped harness, fresh build** in scratch (`/tmp/sbxfix/r5v/ship/`, ASan+UBSan):
  `EXIT=0`, 35 output lines, stderr empty.
- **My 22-scenario probe** (`/tmp/sbxfix/r5v/probe.c`, page model; `probe_range.c`,
  range-only "device" model with page-aware cross-page reads): **22/22 pass in both
  models**, stderr empty on every passing scenario. No removed symbol survives
  (`key_is_name`, `class_bucket`: 0 hits in `sbx.m`); no block-static is used outside
  the block.
- **Page-end test** (`pageend_r5.c`: node / label / key / ext allocations ending exactly
  at page boundaries, range-only model): `PAGEEND OK`, `EXIT=0`.
- **11 single-guard mutants** of the current block (`/tmp/sbxfix/r5v/mut2/M*`), each run
  against all 22 scenarios and against the shipped harness.
- **Kext side re-check** (`/tmp/sbxfix/sandbox_decomp.c:43348-43432`): `extension_add`
  hashes the class name with `h = h * 0x21 + (int)c` (signed byte) starting at
  `0x1505`, bucket `h % 9`, no charset or length validation, and copies the name with a
  strdup-like helper. The code only accepts bytes `0x20-0x7e`, where signed and unsigned
  agree, so there is no hash divergence for any name the code accepts.

## Round-4 findings

| # | Finding | Status | Evidence |
|---|---|---|---|
| Row 8-1 | scoring gives points for `K(ext)` alone; `rewrite_table` ignores the key check and trusts `pathlen` | **Fixed** | `score_ext_set` `sbx.m:240-269`: 2 points only for a node whose key hashes into its bucket; `rewrite_table` `sbx.m:382` skips; header check `sbx.m:332-334` |
| Row 9-1 | valid empty class name (`""`, bucket 8) disqualifies the real table | **Fixed (round 5)** | `key_bucket` returns `h % 9` at the NUL, `8` for `""` (`sbx.m:211-213`); scenario `empty8` found and both paths rewritten; mutant `M9` flips it |
| Row 9-2 | valid class names ≥ 63 bytes rejected | **Fixed (round 5)** | no length limit in `key_bucket` (`sbx.m:204-219`); scenarios `long63`, `long70`, `real69` (the 69-byte `com.apple.security.temporary-exception.files.absolute-path.read-write`) all found and rewritten; mutant `M10` (cap at 63) flips `long70` and `real69` |
| Row 9-3 | unreadable bucket → `continue`; non-kernel head / `next` just ends the loop | **Fixed** | `sbx.m:244` `return 0`, `sbx.m:246` `if (raw && !K(node)) return 0`, `sbx.m:263` `if (!K(node)) return 0`; scenarios `unrbucket`, `nonkhead`, `nonknext` refused with zero writes; mutants `M6`, `M7`, `M8` flip them |

Brief edits: 1.2, 1.3, 1.4, 1.5 are in the file and verified below. 1.1 (64-byte
`key_is_name`, reject ≥ 63) was correct for round 4 and is superseded by round-5 edit
1.1, which is what the file now has. Fixture edits 2.1-2.3 are in
`sbx_host_test.c:129-130` (bucket-0 node keyed `com.apple.app-sandbox.read0`) and
`:124`, `:128` (smalloc headers for PATH1 / PATH2).

## Round-5 edits (1.1-1.3)

Present and correct. `key_bucket` (`sbx.m:199-219`) streams the name in 8-byte chunks,
returns the kext's bucket, `-1` for an unmapped pointer or a non-printable byte.
`score_ext_set` requires `hb2 == b` (`sbx.m:252`); `rewrite_table` uses
`kbucket < 0 || kbucket != b` as its skip test (`sbx.m:382`). The builder report is
accurate: three OLD blocks matched, include is 404 lines, `EXIT=0`.

## Mutation results (current block)

| Mutant | Removed guard | Flips | Shipped harness |
|---|---|---|---|
| M1 | bucket equality in scoring (`sbx.m:252`) | `badbucket`, `emptyname` accepted and rewritten | survives |
| M2 | printable check (`sbx.m:215`) | `nonprint` accepted; bad 5th node followed | survives |
| M3 | node skip in `rewrite_table` (`sbx.m:382`) | `skipnode`, `skipwrongbucket` followed, 3 rewrites | survives |
| M3b | bucket half of the skip test | `skipwrongbucket` followed | survives |
| M4 | smalloc header check (`sbx.m:332-334`) | `badmagic`, `badsize`, `freedhdr`, `nohdr` rewritten | survives |
| M6 | unreadable bucket → `continue` (`sbx.m:244`) | `unrbucket` accepted | survives |
| M7 | `raw && !K(node)` (`sbx.m:246`) | `nonkhead` accepted | survives |
| M8 | trailing `!K(node)` (`sbx.m:263`) | `nonknext` accepted | survives |
| M9 | empty name rejected (round-4 form) | `empty8` disqualified | survives |
| M10 | 63-byte cap (round-4 form) | `long70`, `real69` disqualified | survives |
| M11 | `& 0x7fffffff` mask (`sbx.m:333`) | every tracked header refused, base `rewritten=0` | **killed** |

All eleven guards bite. The shipped harness kills one of them — see R2.

## New findings — none blocking

**N1 — `key_bucket` is the one unbounded loop in the block (low, robustness).**
`sbx.m:204-219` reads until a NUL, a non-printable byte, or the end of mapped memory.
Measured (`probe longkey`: key pointing at 2 MiB of `'A'`, next page unmapped):
262,166 kernel reads, 175 ms in-process — on the device each read is one `getsockopt`.
Every other loop in the block is capped (`MAX_NODES`, `MAX_EXTS`, 4, 9). Reaching this
needs a range-valid key pointer with no NUL or non-ASCII byte nearby, which real kernel
memory rarely offers, and the outcome is a slow failure, not a write. The longest real
class name I know of is 69 bytes; a cap of 128 would bound it with no loss.

**N2 — `key_bucket` leaves `out` unterminated when the name fills it (low, latent).**
`sbx.m:212` writes the terminator only when `n < outsz`, and the copy loop stops at
`n + 1 < outsz` (`sbx.m:217`). Shown with a 50-char name into `char out[40]`: `out[39]`
keeps its prior value. Harmless today only because the sole reader initialises
`char key[40] = "?"` (`sbx.m:379`) and `name[48]` in `score_ext_set` (`sbx.m:250`) is
never read. One line fixes it: `out[outsz - 1] = 0;` beside `out[0] = 0` (`sbx.m:202`).

## Carried from round 3

**R1 — comments overstate safety (low, documentation), unchanged.** `sbx.m:134` and
`sbx.m:147`; the same "shrink" wording now also describes `key_bucket` (`sbx.m:207`)
without a comment. `ds_isvalid` is a two-range test; the shrink can only trigger within
7 bytes of a range end.

**R2 — the shipped harness cannot see most guards (low, test), now measured.** Its one
fixture is a clean table plus a decoy that scores 0, so it kills 1 of 11 mutants (M11).
The round-4 and round-5 guards have no regression test of their own. My 22 scenarios and
the page-end test are one-file additions (`/tmp/sbxfix/r5v/probe.c`, `pageend_r5.c`);
porting `badbucket`, `nonprint`, `empty8`, `real69`, `skipnode`, `unrbucket`, `nonkhead`
and the four header cases would close this. The harness `ds_isvalid` stub remains
per-page, stricter than the device.

**R3 — caps stop silently (informational), unchanged.** `MAX_NODES = 128`
(`sbx.m:118`), `MAX_EXTS = 32` (`sbx.m:119`): no log line when a cap is hit.

**R4 — cosmetic, unchanged.** `N_BUCKETS` (`sbx.m:115`) unused; `recs` write-only
(`sbx.m:488`); the "nothing to rewrite" log (`sbx.m:493`) still says
`pathlen+1 < 32` although the header mismatch is now the likelier reason.

**R5 — carried F6, reduced.** `find_sandbox` (`sbx.m:275-314`) still dereferences on the
range check alone, but a wrong candidate now needs nine readable buckets, kernel links,
and, in every visited node, a printable name that hashes into its bucket before it can
score. The empty-table case (score 0) still fails closed.

## Builder reports

`sbx-fix-round4-builder.md` is accurate for its revision (395-line include, `EXIT=0`);
its edit 1.1 no longer describes the file. `sbx-fix-round5-builder.md` is accurate and
was reproduced by a fresh build of the current block.

## Line map (round 4, current `sbx.m`)

`sbrd` 138-144 · `sbrd_str` 148-167 · `read_ext` 181-184 · `ext_sane` 185-193 ·
`key_bucket` 199-219 · `path_prefix` 221-232 · `score_ext_set` 240-269 ·
`find_sandbox` 275-314 · `rewrite_file_ext` 325-354 · `rewrite_table` 363-435 ·
`sbx_ucredbyproc` 437-459 · `sbx_escape` 461-508.
