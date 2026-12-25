# sbx-r10-glm — lane verification (BRIEF-R10-LANES)

Prefixes: `D:` = line in /tmp/sbxfix/sandbox_decomp.c (sandbox kext), `K:` = kernelcache VA of the
kext (disassembly), `sbdec:` = /tmp/sbxfix/sbdec/<profile>.sb (ipsw-decompiled builtin profiles),
`X:` = xnu source. Nothing was run on the device. Verdict per lead: CLOSED (evidence) / NOT VERIFIED.

## 0. Verdict

1. E3 CLOSED: no path-free alternative exists for `file-write-create` / `-data` / `-unlink` on a path
   outside the app container except one that needs two true boolean entitlements
   (`com.apple.Contacts.database-allow` ∧ `com.apple.private.amfi.can-execute-cdhash`); the
   swift-playgrounds branch the brief points at is unreachable from those three rules.
2. Rule precedence CORRECTED (R9 was wrong): the first profile in the chain `container → baseline`
   that yields a decision wins, and a profile's op-program stops at its first decision, so
   `sbdec:baseline.sb:4037` (extension `com.apple.app-sandbox.read-write` …) is the live gate and
   `(extension "…")` is a path-bound filter (the held extension must cover the operation's path).
3. E1 closed as not usable, E2 / E5 / K1 / K2 NOT VERIFIED (time-box); the only remaining lane that
   needs no kernel write is the two-entitlement alternative in (1), and whether AMFI lets a
   Sideloadly-signed app carry those entitlements on 18.1.1 is the open question (E5).

## 1. Evaluator facts established this round (all from the decompile/disassembly)

- Profile-chain evaluation `FUN_fffffff009fbfe04` (D:31514-31660). Per profile it calls the step
  function `FUN_fffffff009fbfdf0` (K:0xfffffff009fbfdf0-fdfc: `w2=[it+0x30]` op, `x8=[it+0x20]`
  compiled profile, `x3=[it+0x28]` → tail-call `FUN_9fc05e4`). `FUN_9fc05e4` (D:31863-31884,
  K:0xfffffff009fc05e4-0670) resolves the op's program (`FUN_9fc0674`: op table at profile+0x20,
  u16 per op, `FUN_9fc2b20(profile, [profile+0x28], table+op*2, &node)`) and runs the VM
  `FUN_9fc06d0` (D:31923+), which interprets instructions until a decision opcode (D:31955-32030).
- Chain walk (D:31570-31592): `while (result & 0x140100000000) == 0x40000000000` (no decision) →
  `node = *(node+0x18)` and evaluate the next profile. ⇒ the FIRST profile of the chain that yields a
  decision decides; `container` is evaluated before its `%extends-builtin "baseline"` parent
  (sbdec:container.sb:2). For every op ≠ 0xa7 the platform profile object `DAT_fffffff007e0ea30`
  is evaluated first (D:31558-31565, K:0xfffffff009fbff24-ff50; "denying due to unresolved
  delegation in platform profile" D:31560).
- Consequence for rule order: sbdec files print the op-program order, and the VM stops at the first
  decision, so the reading consistent with the code is FIRST-match, not last-match.
  Cross-check: `sbdec:container.sb:24 (allow darwin-notification-post)` precedes
  `sbdec:baseline.sb:17-23 (allow … (profile-flag "disable-enforcement")) (deny …)`; under
  last-match every containerized app would be unable to post Darwin notifications.
  **`docs/sbx-r9-glm.md:105` ("the LAST matching rule wins") is wrong and should be retracted.**
- `(extension "X")` = VM filter type 0x17 (D:32300-32420). For file operations (ctx type 1) it
  finds the class bucket `FUN_9fcf7b0(ext_set, X)` and requires an entry of kind 0 whose path
  matches the operation path: `FUN_9fcfaf4(entry, ctx[0x44] /*path*/, ctx[0x5a] /*len*/)`
  (D:32315-32335). No path-matching entry → no match. Global (kind 3) entries only satisfy
  non-vnode ctx types (D:32405-32412). ⇒ `(extension "com.apple.sandbox.container")` is
  PATH-BOUND; it holds only for paths inside the app's own container.
- `(entitlement "K")` = type 0x1e (D:32471-32493, K:0xfffffff009fc0eec-0f40): object is fetched
  from AMFI per cred (`FUN_9fd1e28(cred, key)`) and cached in the evaluation context
  (ctx+0x60/+0x68) only for the duration of the evaluation.
- `(%entitlement-is-bool-true "K")` = type 0x1f (D:32495-32500, K:0xfffffff009fc0f48-0f70,
  K:0xfffffff009fc1a54): the object must be an OSBoolean (`FUN_9fac634`, K:0xfffffff009fac634-6b4,
  cast via classref `PTR_DAT_fffffff007e0b738`) and `isTrue()` must equal the node's operand.
- `extension-class`: the VM filter that implements it was NOT identified (candidates 0x38 / 0x3a /
  0x3b at D:32751-32820 test the context's storage-class byte ctx[0x1a7] against the ext set via
  `FUN_9fce92c` / `FUN_9fcfcd0`; name→type table not recovered). NOT VERIFIED.

## 2. E1 — `com.apple.private.sandbox.profile` (string) — CLOSED (not usable as a lane)

- The entitlement value is used as a builtin profile NAME and must be an OSString:
  `FUN_9fac560` (D:665-697) = `OSDynamicCast(classref PTR_DAT_fffffff007e0b720)` then
  `getCStringNoCopy()`/`getLength()`; wrong type → "invalid %s entitlement" (D:40120, D:40167),
  child killed with EINVAL (hook path D:40103-40140).
- A name only selects a profile already in the builtin RB tree (R9 §a, D:46990-47040); there is
  no builtin that is allow-default for `file-write*` on arbitrary paths (`sbdec:platform.sb` is
  allow-default but is evaluated as the platform profile for every process already; it is not
  selectable as the process profile — assignment path NOT VERIFIED). No gain even if AMFI
  admitted the entitlement. Whether a Sideloadly-signed app can carry it: NOT VERIFIED (E5).

## 3. E2 — `:embedded` profile — NOT VERIFIED (not reached in the time-box)

## 4. E3 — container.sb path-free branches for the three ops — CLOSED

Scanner: /tmp/sbxfix/r10/scan10.py + simp10.py (ordered pass, `(define …)` snapshots per rule;
output /tmp/sbxfix/r10/simp_v2.txt). Macro scoping matters: `_g11` is defined five times
(`sbdec:container.sb:151, 8861, 9540, 10424, 11130`).

- `(allow file-write-create` :9675, `(allow file-write-data` :10512, `(allow file-write-unlink`
  :11224: the `_g11` in force is the :9540 / :10424 / :11130 definition, whose first conjunct is
  `(subpath "/private/var/PersonaVolumes")` (:9540-9543). The path-free branch
  `(extension-class "com.apple.swift-playgrounds.executable") ∧ (%entitlement-is-bool-true
  "com.apple.private.swift-playgrounds.executable-provider")` (:222-223) exists only in the :151
  definition, which is in force solely for `(allow file-clone)` (:28) and
  `(allow file-issue-extension` (:602-760, uses at :717/:722/:727, `_g17` :339).
- The `com.apple.sandbox.container` alternative of :9675 (:9763-9787) is one require-any
  alternative among many (no global extension conjunct), and it needs `(extension
  "com.apple.sandbox.container")` = filter 0x17 = path-bound (§1) plus `(subpath "/private/var")`.
- After removing every path-bound alternative, the only path-free allow conditions for
  `/private/var/mobile/x` in the three rules are the same one:
  `(%entitlement-is-bool-true "com.apple.Contacts.database-allow") ∧
  (%entitlement-is-bool-true "com.apple.private.amfi.can-execute-cdhash")`
  (`sbdec:container.sb:9677-9685`; same alternative inside :10512 and :11224 — simp_v2 lines
  "ALLOW file-write-data" / "ALLOW file-write-unlink"). Both are AMFI-served OSBoolean
  entitlements (§1); neither is an extension, so no extension rewrite helps.
- Every other allow that survives for this path is extension-based and therefore path-bound at
  the extension entry: `sbdec:baseline.sb:4037-4046`
  (`(allow file-write* (require-all (profile-flag "generic-sandbox-extension-support")
  (require-any (extension "com.apple.app-sandbox.read-write") (extension
  "com.apple.security.exception.files.absolute-path.read-write") (extension
  "com.apple.security.exception.files.home-relative-path.read-write"))))`), then
  `(deny file-write*)` :4047. This corrects R9's reading that those baseline allows are dead.
- Extension self-issue lane (new, from `(allow file-issue-extension` :602): the branch
  `(require-all (extension "com.apple.sandbox.container") (require-any (_g12 "") (_g13 "")
  (_g17 "") …))` (:714-717) has no class restriction (`_g17` :339-342 = container extension ∧
  `_g11@151`), so a process satisfying the swift-playgrounds branch could issue an extension of
  any class — but only for a path the container extension already covers (filter 0x17 is
  path-bound). For an arbitrary path the lane closes at the first conjunct. How the issue
  operation sets the context (class, path) was not read beyond D:44030-44200 / D:44242
  (`FUN_9fd04a8`, token ";%0*llx;…;%s", "forbidden-issue-extension-with-flags" D:44192):
  NOT VERIFIED, but it cannot bypass the path test of §1.
- `(allow file-clone)` :28 is unconditional in `container`; a clone still needs write access to
  the destination directory, so it is not a lane.

## 5. E4 — does `container` inherit `baseline` — CLOSED (yes, by chain, not by inclusion)

- Inheritance is delegation, not copy: `container`'s rules are evaluated first; `baseline` is
  consulted only when `container` yields no decision for the op (§1 chain walk; `%extends-builtin
  "baseline"` at sbdec:container.sb:2). The compiled collection encoding was not decoded, so
  "container's blob contains baseline's rules" is NOT VERIFIED and, given the chain, not needed.

## 6. E5 — signing reality (AMFI vs provisioning profile on 18.1.1) — NOT VERIFIED

- AMFI kext decompile was produced (/tmp/sbxfix/r10/amfi_decomp.c, 1,163,017 bytes) but not read.
- Open question that decides lane (1): can a Sideloadly-signed app carry
  `com.apple.Contacts.database-allow` + `com.apple.private.amfi.can-execute-cdhash` as true
  booleans so that AMFI serves them to the sandbox (docs/sbx-fix-report.md §1.4: the current
  signing carries only 2 kernel entitlements)? Minimal on-device test (not run): add both keys to
  Config/Gecko.sideload.entitlements, reinstall, `open("/private/var/mobile/x", O_CREAT)`,
  expect success if lane (1) is real, EPERM otherwise.

## 7. K1 / K2 — NOT VERIFIED (not reached in the time-box)

- K1 (`mac_label_set` callers X:security/mac_label.c:200, X:security/mac_vfs.c:2765,
  X:bsd/kern/kern_guarded.c:914) and K2 (sandbox syscall command list) were not read.

## 8. Corrections to earlier docs

- docs/sbx-r9-glm.md:105 — precedence is first-decision-in-chain-order (container, then baseline),
  not last-match. Everything in R9 that relied on "baseline `(deny …)` overrides" must be re-read:
  baseline.sb:4037-4046 is live for every containerized process with the
  `generic-sandbox-extension-support` flag (container.sb:10 enables it).
