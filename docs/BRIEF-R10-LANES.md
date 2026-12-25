# BRIEF-R10 — lanes after R9 (entitlements / RO-write call sites / syscall surface)

Same target as R8/R9: iPhone12,1 (A13), iOS 18.1.1; kernelcache.release.iphone12b
(xnu-11215.41.3), unslid base `0xfffffff007004000`; Sandbox.kext 2401.40.25.0.0.
Analysis only, no app edits required. Cite `D:<line>` for /tmp/sbxfix/sandbox_decomp.c,
`X:<file:line>` for /tmp/sbxfix/xnu/xnu-11215.41.3, `K:<addr>` for the image.

## Accepted from R9 (not re-derived)

- No RO-zone write lane: a plain KR store to a RO-zone page is an EL1 store to a
  PPL-locked page (arrives by XPRR lockdown of the physmap alias) => data abort;
  RemoteCall cannot run a kernel C function (it resumes at EL0) so
  RemoteCall -> zalloc_ro_mut is out; no allow-default object in `sandbox.profiles`.
- **Design L is dead too**: `struct label` is allocated from MAC_LABEL, a
  ZC_READONLY zone => `label->l_perpolicy[0]` (label+0x10, the sandbox pointer
  slot) is itself in the RO submap. Any plain write there faults. (xnu
  osfmk/kern/zalloc.h ZONE_ID_MAC_LABEL / ZC_READONLY; confirmed by the
  slot the evaluator reads at D:31568.)
- Current app state: `Gecko/kexploit/pe/sbx.m` rewrites every file extension's
  path to "/" (prefix match). Still `EPERM` on `/private/var/mobile/...` because
  in the `container` profile every `(allow file-write-create` branch is
  conjoined (`require-all`) with a path test on the request path.

Goal of R10: find a lane that needs **no RO-zone write** (eligibility via
entitlement/signing, or a path-independent allow we can satisfy by rewriting a
heap object), or find a **userland-driven kernel path** that does a legal
`zalloc_ro_update_field`/`zalloc_ro_mut` on a field we care about.

## New leads I opened while scoping R10 (verify each; do not trust)

- **E1. `com.apple.private.sandbox.profile`** (string = profile NAME) is read in
  the execve path: D:40103-40140 (`lVar13 = FUN_9fd1e28(param_2,
  "com.apple.private.sandbox.profile")`, then FUN_9fac560 / local_2e0 / lookup).
  Need: exact semantics (does the named profile replace `container`? where is
  the name resolved - the builtin RB tree DAT_...e9c8?), and whether any of the
  279 builtin profiles would allow `file-write-create` on `/private/var/mobile/x`.
  A sweep decoding every profile name is in progress under /tmp/sbxfix/r9/all/
  (from `ipsw sb list` names, /tmp/sbxfix/r9/sbnames.txt).
- **E2. `com.apple.private.sandbox.profile:embedded`** also read (D:40107,
  FUN_9fac560), looks like an embedded profile text/blob.
- **E3. container.sb has a PATH-FREE branch in its file-write rules**:
  `(require-all (extension-class "com.apple.swift-playgrounds.executable")
  (%entitlement-is-bool-true "com.apple.private.swift-playgrounds.executable-provider"))`
  at sbdec/container.sb:222-223, inside `(define (_g11 _)` at :151, and `_g11` is
  used by `(allow file-write-create` @9675, `(allow file-write-data` @10512,
  `(allow file-write-unlink` @11224 (and the `(allow file-write` group).
  The top-level condition of those rules still is
  `(extension "com.apple.sandbox.container")` — the extended path rewrite makes
  that true. If we can get (a) a `(extension-class ...)` match and (b) the bool
  entitlement true, file-write-* is allowed for ANY path.
  - for (a): which fields does the `extension-class` matcher read? R8 notes say
    the extension object has class fields at +0x50 (has_id / storage_class / ids)
    that the kext compares; those are heap (writable). Also could just issue an
    extension with that class name (`sandbox_extension_issue_file`-style syscall).
  - for (b): find the evaluator's implementation of `%entitlement-is-bool-true`
    (which structure it walks) and what a sideloaded app can make true.
- **E4. system-container lane**: baseline.sb:3862-3867 allows file-write* under
  `(require-all (%entitlement-is-bool-true "com.apple.security.system-container")
  (extension "com.apple.sandbox.system-container") ...)`; need to confirm whether
  `container` inherits baseline rules (sbdec/container.sb:2 `(extends-builtin ...)`
  or the rule content is inlined) and whether the allow survives for us.
- **K1. kernel-driven RO writes**: `mac_label_set` (X:security/mac_label.c:200)
  does a validated RO-zone write through zalloc_ro_update_field. Callers:
  X:security/mac_vfs.c:2765 (`mac_vnode_label_set`) and X:bsd/kern/kern_guarded.c:914
  (vnguard, writes `data` into `label_slot` of a vnode's label). Can a
  userland-triggered path make it write a chosen pointer into the slot the
  sandbox evaluator reads, on a cred or vnode label?
- **K2. sandbox kext syscalls**: enumerate the MAC policy's mpo_syscall commands
  (the handler behind the `MAC_SYS_SANDBOX_EXTENSION_ISSUE = 461`-style numbers)
  and check for a "set/apply profile" command, or an extension issue that takes
  an arbitrary class name.

## TASKS

1. **E1 semantics first** (decompile, no device): trace the execve profile
   choice from D:40103 to the lookup + apply. State exactly what
   `com.apple.private.sandbox.profile = "<name>"` does, what happens for an
   unknown name, and whether it is used at all when the profile collides with
   the container profile from launchd. Same for `:embedded`.
2. **E1 scan**: from /tmp/sbxfix/r9/all/*.sb (or by writing your own decoder),
   list builtin profiles whose file-write-create (and -data/-unlink) on
   `/private/var/mobile/x` would be ALLOW. Deliver: name + rule line + why.
   (decode: `/tmp/sbxfix/ipswbin/ipsw sb dec /tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed <name> -O out.sb`)
3. **E3 check**: what the `extension-class` / `%entitlement-is-bool-true`
   evaluator implementations read (function + line), and whether the class match
   can be obtained by rewriting an existing extension's heap fields (which exact
   offsets/fields, given the R8 sbx.m layout notes), or only by issuing a new
   extension.
4. **E4 check**: does the `container` profile's rule tree actually contain the
   baseline system-container write allow (evidence)?
5. **E5 signing reality**: read docs/sbx-fix-report.md §1.4. The device app is
   re-signed by Sideloadly with a dev profile; effective entitlements =
   Config/Gecko.sideload.entitlements (2 kernel entitlements only). What does
   AMFI (kext at /tmp/sbxfix/kexts/amfi) enforce about signature entitlements
   vs provisioning profile on 18.1.1? Can a sideloaded dev-signed app carry
   `com.apple.private.sandbox.profile` / `com.apple.private.swift-playgrounds.executable-provider`?
   Give the check function / mechanism if you can find it in the kext, else say
   NOT VERIFIED and describe the minimal on-device test (what log line / state
   to read).
6. **K1/K2**: the two kernel-path questions above (mac_label_set callers;
   mpo_syscall command list).

## Evidence rules

Every claim: D:<line> / X:<file:line> / K:<addr> / sbdec:<file:line>.
Mark anything unproven as NOT VERIFIED. Prefer a short, exact answer over a long
one; if the box time runs out, report what closed and what is open.

## Files

- /tmp/sbxfix/sandbox_decomp.c — listing (D:)
- /tmp/sbxfix/xnu/xnu-11215.41.3 — XNU source (X:)
- /tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed — image (K:)
- /tmp/sbxfix/sbdec/{container,baseline,platform}.sb, platform.bin — decoded profiles
- /tmp/sbxfix/ipswbin/ipsw — decoder; /tmp/sbxfix/r9/sbnames.txt — 276 names; /tmp/sbxfix/r9/all/ — decoded profiles
- /tmp/sbxfix/kexts/amfi — AMFI kext, /tmp/sbxfix/kexts2/com.apple.security.sandbox — sandbox kext
- docs/sbx-r8-glm.md, docs/sbx-r9-glm.md, docs/sbx-r9-neon.md, docs/sbx-fix-report.md
