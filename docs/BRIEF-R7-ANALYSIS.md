# BRIEF R7 — deterministic root cause + minimal PERSISTENT fix (analysis only)

Owner: GLM (`w4V:p6`). Time-box: 45 min. Analysis only — do NOT edit any code.
Deliverable: `/root/gecko/docs/sbx-round7-analysis.md` (write early, refine as you go).

## Context

Gecko (our own iPhone 12 mini, iOS 18.1.1, our own app). Round-5 extension rewrite (commit
`c4ed2fc`) shipped; `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)` inside a
normal app process still returns -1 errno 1. Your C1 diagnosis (docs/sbx-diagnosis-glm.md): every
`file-write-create` allow in the `container` profile is `require-all` with path predicates that this
path does not satisfy. Round-6 design (docs/sbx-round6-design-glm.md) proposed Design A: overwrite
the u16 op-table entry for op `0x1f` (at `*(profile+0x20) + 0x3e`) with the index of an allow
decision node, windowed (restore after the `open()`). Neon picked A.

Operator requirement (verbatim): "no cheap paths. we need deterministic analysis and find root
causes always so we fix them." Nothing may stay "not verified" if it can be verified from the
artifacts. This round must end with a mechanism proven end-to-end, not a plausible patch.

## Inputs (all local)

- Evaluator decompile: `/tmp/sbxfix/sandbox_decomp.c` (unslid base `0xfffffff007004000`; boot slide `0x14a60000`).
- Decompiled policy: `/tmp/sbxfix/sbdec/container.sb`, `/tmp/sbxfix/sbdec/baseline.sb`, `/tmp/sbxfix/sbdec/platform.sb`; `platform_blob.bin`; `sbx_ops.json` under `/tmp/sbxfix/diag/`.
- Docs: `docs/sbx-diagnosis-glm.md`, `docs/sbx-round6-design-glm.md`.
- App flow: `Gecko/classes/GeckoManager.swift:1470-1531` (`sbxoverwrite`: open(tmp, `O_WRONLY|O_CREAT|O_EXCL`) → write → fsync → close → [chmod] → rename → fallback open(path, `O_WRONLY|O_CREAT|O_TRUNC`)); `Gecko/kexploit/pe/sbx.m` (`sbx_escape`, `sbx_elevate`, current `sbxready` gate).
- You may write scratch scripts under `/tmp/sbxfix/r7/` (a deterministic replay of the evaluator is welcome).

## Part A — deterministic decision trace (core deliverable)

1. State which profile object the app process actually gets (builtin `container`? a copy?) and how
   you know (cite evidence).
2. Produce the **full node walk** for op `0x1f` (`file-write-create`) and the path
   `/private/var/mobile/.rooootwashere` (or `/var/mobile/.rooootwashere` — state which form the
   evaluator sees): op-table entry → node index/address → each filter node (index, type, matched /
   not matched, which branch taken) → final deny return. Numbers, addresses, line refs.
3. Do the same for every other op the app flow needs: `file-write-data 0x20`, `file-write-unlink`,
   `file-write-create` for the tmp file in the same dir, `file-write-set-mode`/chmod, rename
   source/dest ops, `fsync`, `file-read-metadata`/`stat`, plus anything `open` itself evaluates
   (`vnode_check_open` is NOT registered — confirm or refute from `diag/sbx_ops.json`).
4. Platform profile check: `platform.sb` is `(allow default)` with explicit denies. Evaluate the
   applicable deny clauses for this path (deterministically; only the clauses that can match the
   path matter) and say whether platform can deny it. Also check the static base profile
   `&DAT_fffffff007e0c5f8` if decodable at all.
5. Re-verify each row of `docs/sbx-round6-design-glm.md` §1 (evaluator facts table) against the
   decompile lines: VERIFIED or WRONG (with line).

## Part B — the fix (must be PERSISTENT)

Round-6 assumed a windowed restore after `open()`. But the app's purpose is to overwrite system
files: `sbxoverwrite` needs create+data+fsync+chmod+rename(+unlink) to succeed **repeatedly** for
the life of the process. So decide the persistent design:

- Exact bytes/offsets to write and the exact allow decision node you point at (decode its hdr and
  prove it yields errno 0 via the evaluator's return path; state the value you write for every op).
- Whether the op table is writable (heap vs kext const blob) — resolve with evidence, not "check on
  device first" if you can prove it from the allocator/layout in the listing.
- What happens to other processes / the same process later if the table is shared (blast radius).
- The precise sequence in `sbx_escape` (what to read, verify, write, read back, which probe ops to
  run, what `sbxready` should gate on). Keep it to kernel r/w only (no function calls).
- Compare with the Design B fallback (fake profile behind `*(sandbox+0)`, `docs/sbx-round6-design-glm.md` §4). State the final recommendation and why.

## Part C — open questions to close with evidence

1. Is `*(sandbox+0x00)` per-process heap or a shared builtin object? Find the allocation/copy
   site(s) in the decompile. Does a write to the profile survive respring / persist across exec?
2. Is the op table writable memory (heap/smalloc/kalloc) or kext rodata? Evidence?
3. Return encoding: what exact value does the evaluator return for a decision node? Confirm
   `(hdr & 0x1401) == 0` ⇔ errno 0 ⇔ allow, and what `FUN_9fbfe04` does with it.
4. `MAC_LABEL_NULL_SLOT` / `FUN_9fcc8a8` / the truncate hook — still relevant? (only if they affect
   the chosen fix).
5. Any layer that can still deny after the patch (platform deny, static base profile, ops with
   separate evaluation, non-vnode hooks like `vnode_check_write` for the later `write(2)`).

## Part D — residual risks + device verification plan

- What to check on device after the build (app log, `idevicesyslog` sandbox deny lines).
- What can still go wrong (per-op entries we missed, shared table, read-only writes silently failing).

## Output format

Numbered findings, each with `file:line` evidence and a VERIFIED / NOT VERIFIED tag. Finish with
a 5-line bottom line: root cause (one sentence), fix (exact), blast radius, confidence, open items
(should be none or explicit).
