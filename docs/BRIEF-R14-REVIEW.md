# BRIEF R14 — re-review after the R13 findings were addressed

R13 (docs/sbx-r13-review-glm.md, docs/sbx-r13-review-neon.md) found:

- GLM: 3 NIT (wrong D: citations in the flags comment; noisy candidate-1 log in
  the guest-container case; walking all 9 buckets in container_path_from_ext_set
  + unused <dlfcn.h> in vfs.m) and 3 INFO (key_bucket NUL-termination,
  mkdir comment, first type-0 ext).
- Neon: 3 FINDINGS — (1) mkdir on .../Documents is denied by container.sb
  (file-write-create deny) and logs a deny report, (2) key_bucket leaves
  name[40] non-terminated for keys >= 40 bytes (container_path_from_ext_set's
  local char name[40]), (3) wrong D: citations in the flags comment.

All were fixed in the working tree (uncommitted, /root/gecko/Gecko/kexploit/pe/):

1. Removed mkdir(path, 0755) and the <sys/stat.h> include. The comment now says
   container.sb:10251-10263 denies file-write-create on .../Documents$ while the
   container extension holds (so mkdir would fail EPERM / log a deny report),
   and the issue path lookup falls back to the parent vnode on ENOENT
   (FUN_9faf05c -> FUN_9faeedc).
2. key_bucket: on entry `if (out && outsz) { out[0] = 0; out[outsz - 1] = 0; }`
   and on the NUL terminator `out[n < outsz - 1 ? n : outsz - 1] = 0;` — so the
   output is always terminated. container_path_from_ext_set now also inits
   `char name[40] = {0};`.
3. Flags comment citations: check `(flags & 0xfffc3fff) == 0` at D:23460,
   EPERM at D:23555-23558, file-extension 0x4 refused with ENOTSUP (0x2d) at
   D:23366-23376.
4. container_path_from_ext_set: the wanted literal's djb2 hash is computed once
   and only that class bucket (index 6) is walked (the evaluator hashes the
   class name too, so a node with this key can only be there).
5. Candidate composition uses a single separator (`%s%sDocuments`, sep = "" when
   the container already ends in '/'), so a "/" container no longer yields
   "//Documents".
6. consume-failure log now carries errno; the no-candidate message wording
   changed; sbx_issue_token sets errno = ENOSYS when the issue symbol is NULL.
7. vfs.m: the now-unused <dlfcn.h> include was removed.
8. GLM NIT-2 (candidate-1 issue-failure log line in the guest-container case)
   is left as is: the log is honest about the failed attempt and it is followed
   by the success line. Treat as accepted unless it breaks something.

Verify with file:line evidence (do NOT edit source files; report only):

Q1. Is each of 1-7 correct? In particular: is dropping mkdir right (does the
    issue path really fall back on ENOENT, and is the deny at
    container.sb:10251-10263 real)? Is the key_bucket termination correct at
    all exit points (including the early -1 returns)?
Q2. Does walking only bucket djb2(want) % N_CLASS_BUCKETS keep the container
    class findable exactly as before? Can a node keyed "com.apple.sandbox.container"
    live in another bucket?
Q3. Is the single-separator change safe for all container values (including
    "/" and values with trailing slashes)?
Q4. Any NEW issue introduced by these edits?
Q5. Do you now count 0 findings? If you have remaining non-blocking remarks,
    list them explicitly as NIT/INFO.

Write: /root/gecko/docs/sbx-r14-review-glm.md
End with: VERDICT: PASS (0 findings) or VERDICT: FINDINGS (n)
