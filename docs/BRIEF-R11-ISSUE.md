# BRIEF R11 — Lane P: issue + consume a read-write extension (NO new kernel writes)

Round 10 closed. Read `docs/sbx-r10-synthesis.md` first (it corrects the R9
"last rule wins" claim, adjudicates the two R10 reports, and lists the two
open lanes). Then answer the questions below with file:line / address evidence
from the decompile, independently. Whoever reads this, verify everything
yourself — do not trust the synthesis.

## What we know (verified, see synthesis)

- Gecko's ext_set (`S+0x10` in Sandbox.kext) holds ONLY two file extensions:
  `com.apple.sandbox.executable` (bucket 4) and `com.apple.sandbox.container`
  (bucket 6). No `com.apple.app-sandbox.read-write` class node exists.
- `sbx.m` rewrites every file extension's path to "/" (prefix, len=1), then
  probes `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)`
  → EPERM, and `GeckoManager.swift:318` reports "Sandbox escape setup failed.".
- The evaluator walks `platform → container → baseline`; first profile that
  yields a decision wins, a profile stops at its first decision; container has
  `(delegate default)` (`sbdec:container.sb:21`) so paths it does not cover
  fall through to `baseline`, which ends with `(deny default)`
  (`sbdec:baseline.sb:10`) after
  `(allow file-write* (require-all (profile-flag "generic-sandbox-extension-support")
    (require-any (extension "com.apple.app-sandbox.read-write")
                 (extension "com.apple.security.exception.files.absolute-path.read-write")
                 (extension "com.apple.security.exception.files.home-relative-path.read-write"))))`
  at `sbdec:baseline.sb:4037-4046`, then `(deny file-write*)` at :4047.
- `(extension "X")` is a path-bound filter: class node lookup by name (djb2%9)
  + an entry must match the op path (prefix flag + length).
- `container.sb:708-760` inside `(allow file-issue-extension ...)` has
  `(require-all (extension "com.apple.sandbox.container") (require-any ...
     (require-all (subpath "/private/var")
        (require-any (_g12 "") (_g15 "") (_g16 "") ...))))`
  with `_g15` (`container.sb:307-321`) =
  `(require-all (extension-class "com.apple.app-sandbox.read-write")
     (require-any (_g13 "") (_g14 "") (require-all (subpath "/private/var/PersonaVolumes") ...)))`
  and `_g14` (`container.sb:296-306`) =
  `(require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}"))
   (require-any (_g13 "") (regex #"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$"))`
  and `_g13` = subpath `"/private/var/PersonaVolumes/…/Documents/Inbox"`.

## The hypothesised lane (must be verified, not assumed)

A container process can call
`sandbox_extension_issue_file("com.apple.app-sandbox.read-write",
  "<own container>/Documents", 0)` (class + path match the :708 branch),
then `sandbox_extension_consume(token)` — inserting a class
`com.apple.app-sandbox.read-write` node into the SAME ext_set (`S+0x10`) the
evaluator reads — and then the existing path rewrite to "/" makes that node
match every path, so `baseline.sb:4037` allows `file-write*` and
`open("/var/mobile/.rooootwashere", …)` succeeds.

## Questions (answer each with evidence; say NOT VERIFIED when it is)

Q1. Macro scope: at `container.sb:602-760` which `_g11/_g12/_g13/_g14/_g15/
    _g16/_g17` definitions are in force (confirm they are the :151-340 ones and
    no later redefinition shadows them). Give the exact branch the call
    `class="com.apple.app-sandbox.read-write" path="<container>/Documents"`
    matches, if any; note if the path must be `/Documents/Inbox` instead.

Q2. In Sandbox.kext decompile (`/tmp/sbxfix/sbxdecomp/dec/`): find the
    mac_syscall handlers for **extension issue** and **extension consume**
    (search for the "com.apple.sandbox.extension" / syscall op tables). Confirm
    (a) consume inserts into the same ext_set object at `sandbox+0x10`;
    (b) what struct is added (class node vs entry), field offsets: path
    pointer, path length, flags (prefix/exact bits), kind; (c) whether the
    newly created class node is placed in bucket `djb2(name)%9` and whether
    `FUN_9fcf7b0`/`FUN_9fcfaf4` would find it after insert; (d) whether the
    path is copied to kalloc'd memory (so `sbx.m`'s rewrite of its path bytes
    is safe).

Q3. API surface: exact signature(s) of `sandbox_extension_issue_file` (and
    `sandbox_extension_consume` / `release`) in libsystem_sandbox.dylib on iOS
    18; dlsym'able names; required flags argument values (0? O_RDWR?);
    return value; is it a MAC syscall (which op id) gated by the
    `file-issue-extension` allow and does it need any entitlement? Does
    Gecko (Sideloadly-signed, container sandbox) satisfy those preconditions
    at the time `sbxescape` runs?

Q4. After consume: will the evaluator accept the new node for
    `/private/var/mobile/.rooootwashere` (container has no decision there per
    our notes; baseline:4037 requires `(profile-flag
    "generic-sandbox-extension-support")` — container.sb:10 enables it), and
    does anything in container/ platform deny `file-write-create`/`-data` on
    that exact path before baseline is reached?

Q5. Ordering inside `sbx.m`: current `sbx_escape()` does find_sandbox →
    rewrite_table → open probe. Design the minimal change: issue+consume
    before `rewrite_table` (so the new entry is rewritten to "/" too), or
    after? Any risk that rewrite_table's bucket walk mis-scores the new node?

Q6. Fallback check (cheap): for completion, confirm whether the entitlement
    lane (entitlement `com.apple.private.sandbox.profile` = `"MobileBackup"`
    → `(allow default)` builtin; `sbx-r10-glm.md` claimed no allow-default
    builtin exists — that is wrong, `MobileBackup.sb:1-2` is `(allow
    default)`) is realistic for a Sideloadly-signed app (does AMFI honour
    platform-only/restricted entitlements with a dev cert?). One paragraph.

Deliverable: `docs/sbx-r11-<you>.md` with VERDICT: Lane P VIABLE / NOT VIABLE
/ BLOCKED and the exact code-level change to `Gecko/kexploit/pe/sbx.m`.
