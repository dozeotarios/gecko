# BRIEF R13 — re-review after R12 fixes

Round 12 review (docs/sbx-r12-review-glm.md, docs/sbx-r12-review-neon.md) found
no blocker, three MINOR (GLM), two NIT (GLM), one HIGH-RISK blind spot (Neon),
one LOW-RISK blind spot (Neon) and one comment error (Neon). All were fixed in
the working tree (uncommitted, /root/gecko). Your job: verify each fix is
correct and check that the fixes introduced nothing new. Read the working-tree
diff (`git -C /root/gecko diff`, 3 files: Gecko/kexploit/pe/sbx.m, sbx.h,
vfs.m). Do NOT edit source files. Report only.

## What changed since R12 (all in Gecko/kexploit/pe/)

1. GLM MINOR-1 — log ordering: `issued+consumed` is now logged only after
   `handle < 0` is ruled out (inside `sbx_consume_own_readwrite`).
2. GLM MINOR-2 — `realpath(home)` failure no longer aborts: the raw HOME is
   used with `/private` prepended when it starts with `/var/`.
3. GLM MINOR-3 — `mkdir(path, 0755)` (EEXIST ignored) runs before each issue
   attempt so the Documents vnode exists.
4. GLM NIT-4 — `#define MAC_SYS_SANDBOX_EXTENSION_ISSUE 461` deleted.
5. GLM NIT-5 — the consume/release typedefs moved into sbx.h as
   `sbx_consume_fn` / `sbx_release_fn`; sbx.m and vfs.m use them.
6. NEON comment — the flags comment now says the caller check
   `(flags & 0xfffc3fff) == 0` (D:23455) rejects 0x4, 0x8 and 0x2000 with EPERM.
7. NEON HIGH-RISK (LiveContainer / overridden HOME) — `sbx_issue_own_readwrite`
   now takes the `ext_set` from `find_sandbox` and tries up to two candidate
   paths before giving up: (1) the HOME-derived `<container>/Documents`
   (realpath or `/private` + raw HOME), then (2) `<container>/Documents` where
   `<container>` is read from the process's own extension table: the class
   node keyed `com.apple.sandbox.container` (bucket walk via key_bucket), its
   type-0 extension path (`container_path_from_ext_set`). Trailing slashes are
   stripped; duplicate candidates are skipped; success in either marks
   `issued`.
8. NEON LOW-RISK (stale root-owned probe file) — unchanged (accepted: the
   probe is created/removed by uid 501; a prior root run can only leave the
   file if created by uid 0, which the device does not do).

## Answer with file:line evidence

Q1. Is each of the 8 items above really fixed in the working tree, and is the
    fix correct (flags, errno handling, bounds, kernel-read safety)?
Q2. `container_path_from_ext_set`: is the class key string, bucket walk,
    key_bucket usage, type-0 path read, `l < outsz` bound and trailing-slash
    handling correct? Can it pick a wrong path (e.g. a rewritten `/`, the
    executable extension, a non-container class) or crash on a short chain?
Q3. Candidate loop: is the mkdir-before-issue ordering safe, is the duplicate
    skip correct, and does `issued = true` happen only on success? Any
    regression to the R11 path when HOME is normal (candidate 1 must still be
    the first and only attempt there)?
Q4. The typedef move (sbx.h) and the vfs.m use: any ABI/link/compile change?
Q5. Anything NEW introduced by these edits (memory, ordering, logs, bounds)?

Deliver: /root/gecko/docs/sbx-r13-review-glm.md (GLM) or
/root/gecko/docs/sbx-r13-review-neon.md (Neon).
End with: VERDICT: PASS (0 findings) or VERDICT: FINDINGS (n).
