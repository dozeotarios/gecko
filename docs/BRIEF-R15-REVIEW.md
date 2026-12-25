# BRIEF R15 — re-review after the R14 remarks

R14 outcome:
- GLM: FINDINGS(1) → 1 NIT (comment says container.sb:10251-10263 denies
  file-write-create on .../Documents$, but GLM reads the deny's Document$
  regex as Persona-only, so says the justification is wrong) + 4 INFO
  (key_bucket -1 returns leave out partially written; duplicate djb2 hash;
  errno read after free(); flags comment says "non-zero flags" while the
  check is (flags & 0xfffc3fff) == 0).
- Neon: PASS (0 findings) + 4 NIT/INFO (key_bucket -1 early returns; errno
  after free; comment range is 10251-10276 not 10251-10263; sbx_issue_token
  NULL args leave errno stale; D:23460 checks the surviving flags).

Changes in the working tree (uncommitted, /root/gecko/Gecko/kexploit/pe/sbx.m):

1. No-mkdir comment now: "container.sb:10251-10276 denies file-write-create on
   .../Documents$ while the container extension holds (its (_g1 "") at 10261 is
   the define block at container.sb:9398-9432, whose Documents regex is at 9422;
   the PersonaVolumes Documents regex is at 10267)."
2. key_bucket: the two early -1 returns (read failure / non-printable byte) now
   also set out[0] = 0 when out && outsz.
3. score_ext_set: key_bucket(S(rd64(nb, OFF_NODE_KEY)), NULL, 0) instead of the
   unused uninitialised char name[48].
4. New helper djb2_str() (same hash as key_bucket's loop); the inline hash loop
   in container_path_from_ext_set now calls it.
5. sbx_consume_own_readwrite: `int err = errno; int64_t handle = consume(token);
   if (handle < 0) err = errno; free(token);` then logs err / strerror(err).
   sbx_issue_token: `char *copy = strdup(token); int err = errno; free(token);
   errno = err;`.
6. sbx_issue_token: `if (!extension_class || !path) { errno = EINVAL; return NULL; }`
7. Flags comment: "the caller check (flags & 0xfffc3fff) == 0 at D:23460
   refuses the surviving flag bits (0x4, 0x8, 0x2000) with EPERM — D:23555-23558;
   for file extensions flag 0x4 is refused earlier with ENOTSUP (0x2d) —
   D:23366-23376".
8. Accepted as-is (no change): the eager container-path KRW walk before
   candidate 1, sbrd_str without clamping (Neon INFO 2).

Verify with file:line evidence (do NOT edit source files; report only):

Q1. Are edits 1-7 correct (each verified or refuted)?
Q2. THE DISPUTE: which (_g1 "") does the (deny file-write-create ...) at
    container.sb:10251 bind to — the definition in the define block at
    container.sb:9398-9432 (Documents regex at 9422) or the later one at 10280
    (iTunes regex)? Say how the decoded file's define order works and cite the
    exact lines. Is the deny real for a normal (non-Persona) container path
    /private/var/mobile/Containers/Data/Application/<UUID>/Documents?
Q3. Is the errno capture in 5 correct and free of new problems (including the
    handle >= 0 path, and the strdup path when strdup returns NULL)?
Q4. Any NEW issue introduced by these edits?
Q5. Do you now count 0 findings? Keep any remaining remarks as NIT/INFO.

Write: /root/gecko/docs/sbx-r15-review-glm.md   (GLM)
Write: /root/gecko/docs/sbx-r15-review-neon.md  (Neon)
End with: VERDICT: PASS (0 findings)  or  VERDICT: FINDINGS (n)
