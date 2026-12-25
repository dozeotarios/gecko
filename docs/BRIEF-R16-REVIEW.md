# BRIEF R16 — re-review after the R15 remarks

R15 outcome:
- Neon: PASS (0 findings), 2 NIT + 2 INFO.
- GLM: FINDINGS(1) — 1 NIT + 4 INFO; withdrew the R14 "Persona-only" NIT
  (both reviewers now agree the deny at container.sb:10251-10276 is real and
  binds to the define at 9411-9423).

All remaining remarks addressed in the working tree
(/root/gecko/Gecko/kexploit/pe/sbx.m):

1. No-mkdir comment: citation fixed to container.sb:9411-9423, Documents regex
   at 9420 (was 9398-9432 / 9422), and the wording on what a mkdir would do:
   "A missing dir would be denied (EPERM + deny report); an existing one stops
   at EEXIST.  Only candidate 1 (guest-container path) could create one."
2. sbx_consume_own_readwrite: `int err = 0; errno = 0;` before consume (no
   dead errno load; consume-failure log prints errno=0 if consume set none).
3. Flags comment: added "and for class extensions flag 0x8 — D:23380-23381".

Verify with file:line evidence (do NOT edit source files; report only):

Q1. Are edits 1-3 correct?
Q2. Anything NEW introduced by these edits?
Q3. Count findings: a "finding" is a defect you require changed
    (BLOCKER/MAJOR/MINOR). NIT/INFO remarks are listed separately and do NOT
    count. End with: VERDICT: PASS (0 findings)  or  VERDICT: FINDINGS (n)

Write: /root/gecko/docs/sbx-r16-review-glm.md   (GLM)
Write: /root/gecko/docs/sbx-r16-review-neon.md  (Neon)
