# sbx.m row 29 re-review (GLM)

Input: `/tmp/sbxfix/r29.diff` (md5 cf8e0b90…, identical to `git -C /root/gecko diff -- Gecko/kexploit/pe/sbx.m`:
4 hunks against HEAD, +68/−15) and the tree `/root/gecko/Gecko/kexploit/pe/sbx.m` as of 05:46:48 (md5
9bff65b9…, unchanged during this review; the only modified tracked file). Read-only apart from this file.
`C:` = `/tmp/sbxfix/r20/container_ipsw.sb`, `D:` = `/tmp/sbxfix/sandbox_decomp.c`.

## Verdict

PASS — 0 findings. Clear to commit.

## Q1 — diff and deltas

- r29.diff is identical to the workspace diff, and the r26→r29 delta of the tree is exactly the two
  edits the notes describe (10 insertions, 6 deletions):
  - sbx.m:499-501 anchor list is now `(C:296, C:310-312, C:322, C:329-331, C:9520: _filter20/_filter19)`.
    C:322 is `(define _filter20`, which C:9539 / C:9545 reference and which embeds `_filter19` at C:339 /
    C:348 — correct. C:296, C:310, C:331, C:2000 / C:2011, C:9520 re-verified unchanged.
  - sbx.m:572 `int ierr = errno;`, log at sbx.m:573-574 uses `ierr` (the notes say 571-573).
  - sbx.m:667-673 `} else { int cerr = errno; if (cerr != EEXIST) { log } }` (the notes say 666-672).
  - sbx.m:679-685 `uerr` block, unchanged since R26 (the notes say 676-682).
- All three failure logs now capture errno before logging. Control flow is unchanged: EEXIST stays
  silent, every other error is logged once, nothing else moved. The deltas are correct and complete.

## Q2 — remaining findings

None. Checks run on the R29 tree:

- iOS compile (iPhoneOS15.6 SDK, ARC, modules, `-Wall -Wextra` + the project's three
  `-Wno-unused-*`): 0 diagnostics; `-O2` object builds.
- Host ASan harness on verbatim sbx.m:569-701: A / P / L / X / Y / G give the same results as R26
  (`fd_delta=0`, no leftover child, 0 ASan / LSan errors). Forced failures print
  `create failed … (errno=5: Input/output error)`, `issue failed … (errno=1: Operation not permitted)`,
  `unlink failed … (errno=13: Permission denied)`.
- Probe note: with a `strerror` that clobbers errno, the R26 code prints the same as R29 on this
  compiler (errno is read before the `strerror` call). I therefore have no evidence that the old double
  read ever misbehaved; the edit is consistency only, as the notes say.
- Correction to my R26 report: its strict-warning line ("nothing inside sbx.m:490-749 / 919-962") was
  wrong. `-Wsign-conversion` reports two sites in those ranges — sbx.m:536:26 (`ext_set + b * 8`) and
  sbx.m:930:50 (`ext_set + (i * 8)`). Both are untouched by the diff, benign non-negative offsets, and
  outside the project's warning set. No action needed.

## Q3 — clear to commit?

Yes: commit → CI IPA → device test. Expected device log for lane P is unchanged:
`own read-write extension: issued+consumed <container>/Documents/.sbx_rw (handle=N)`, no
`unlink failed`, then `escaped!`.
