# sbx R31 — independent re-review of the frozen lane-P fix (GLM), round 3

Scope: `/tmp/sbxfix/r31_notes_glm.txt` (ROW 31). Read-only; nothing modified but this file.

## Verdict

**PASS — 0 findings.** Diff identical to R29/R30; all premises re-derived and extended to the
create and unlink legs, which earlier rounds had not checked against the compiled profile.

## 1. Diff identity

- `sbx.m` md5 `9bff65b9…`, mtime 05:46:48 — unchanged since R29; only modified tracked file.
- `/tmp/sbxfix/r29.diff` == `git diff -- Gecko/kexploit/pe/sbx.m` (md5 `cf8e0b90…`, +68/−15).
- Reference files unchanged: `container_ipsw.sb` (03:54:50), `sandbox_decomp.c` (Dec 24).

## 2. New this round — every operation the lane performs, walked in the compiled profile

Earlier rounds walked only file-issue-extension. The lane also creates, opens for writing and
unlinks the child. I swept all 192 ops of the container record for three paths. Op numbers come
from the decompiled hooks: create hook `FUN_9fb3e1c` D:12426-12435 checks op `0x1f` for
VREG/VDIR/VLNK/VSOCK/VFIFO targets (device nodes get `0x12` first); open hook D:10601-10623 uses
`0x16` for FREAD and `0x20` for FWRITE; `0x27` sits between setugid (`0x26`) and xattr (`0x28`).
Filter type `0x1d` is `(vnode-type X)`: payload 1 = regular file, 2 = directory, 5 = symlink
(D:32457-32470).

| op | `<H>/Documents` | `<H>/Documents/.sbx_rw` | `<H>/Documents/x` |
|---|---|---|---|
| `0x0e` file-issue-extension (class read-write) | deny | allow | allow |
| `0x1f` file-write-create, regular-file target | deny | allow | allow |
| `0x20` file-write-data | allow | allow | allow |
| `0x27` file-write-unlink | deny | allow | allow |
| other write ops `0x1d`, `0x21`-`0x24`, `0x26`, `0x28` | allow | allow | allow |

Result: the create, the open for writing, the issue and the unlink of the child are all allowed
by the container record itself (not delegated), and no operation denies the child path while
allowing the bare directory. The child path is never a worse choice than the directory for any op.
The Documents-anchored deny appears under three ops (`0x0e`, `0x1f`, `0x27`) and nowhere else,
which matches the regex structure at C:310 / C:331.

## 3. Premises re-checked (unchanged from R30, re-verified)

- Deny regexes anchored on `…/Documents$` / `…/Library/…$` (C:296-331, C:9520); allow is
  `_filter79` at C:2000-2011 under C:9406-9426.
- Evaluated path = resolved node path: residual NULL on first-try success (D:3290, D:3303-3304),
  builder `FUN_9faeedc` (D:3201, D:3210-3213), used at D:31254. Trailing `/` or `/.` never
  reaches the regexes, so the child file is genuinely required.
- Issued token is a serialised string (D:23514-23545); unlink after consume is safe.
  `rewrite_file_ext` (sbx.m:333-362) depends on the smalloc header, not path content.
- Diff items at sbx.m:597-701 and 961-980: `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, 0600; fd closed
  before issue; `created` flag; unlink on success-or-created; ENOENT suppressed (sbx.m:680-683);
  errno read once per log site (sbx.m:572-574, 668-671, 679-685); dedupe; `issued` flag.
- Every anchor cited in the diff resolves to the described line: C:296, 310-312, 322, 329-331,
  2000, 2011, 9520; baseline.sb:4037; D:23366-23376, 23380-23381, 23460, 23555-23558, 3290,
  3303-3304, 31254.

## 4. Host harness (verbatim sbx.m:569-701, `PATH_MAX` 1024, ASan/LSan)

Rebuilt from the current tree; the extract is byte-identical to sbx.m:569-701.

| scenario | result |
|---|---|
| A default | rc 0, 1 issue, 1 consume, 1 open / 1 close, fd delta 0, child removed |
| P pre-existing child | rc 0, not created, not removed |
| L pre-existing symlink | rc 0, not created, not removed |
| X create fails (EIO) | logged with errno, falls back to directory, rc 0 |
| Y issue denied for child only | child unlinked, directory issued, 2 issue calls, rc 0 |
| U unlink fails (EACCES) | rc 0, child left in place |
| G everything denied | rc −1, 8 issue calls, 0 consumes — fails closed |

0 ASan/LSan errors. iOS compile of the tree: `-Wall -Wextra` 0 diagnostics.

One note on my own method: my first pass through the loop mis-set the env vars (`set -- $s`
keeps `NAME=value` as one word), which made G look like rc 0. Re-run with explicit assignments
gives the table above. No code involvement.

## 5. Answers

- Diff identical and premises sound: **yes.**
- BLOCKER / MAJOR / MINOR / NIT remaining: **none.**
- Clear to commit → CI IPA → device test: **yes.**

Residual risk is unchanged and only checkable on hardware: the real kernel must return the same
decisions for the child path. The profile walk says it will, and a miss fails closed (rc −1).
