# SBX R10 synthesis — what changed, what is confirmed, what is next

Round 10 closed (Neon 05:39, GLM 07:13) against `BRIEF-R10-LANES.md`.
This file is the adjudication of both reports + my own checks. It supersedes
the precedence claim in `docs/sbx-r9-glm.md:105`.

## 1. What R10 settled (both independent reports agree)

1. **Precedence (corrected, GLM `sbx-r10-glm.md` §1 + Neon Q4, same conclusion):**
   the evaluator walks the profile chain `platform → container → baseline`
   (`D:31570-31592`, `FUN_9fc05e4`/`FUN_9fc06d0`) and the **first profile that
   yields a decision wins**; a profile's op-program stops at its first decision.
   `container` has `(delegate default)` at `sbdec:container.sb:21`, so a path
   the container rules do not cover falls through to `baseline`
   (`(deny default)` at `sbdec:baseline.sb:10`).
   R9's "the LAST matching rule wins" is retracted.
2. `(extension "X")` is a **path-bound filter** (VM filter 0x17, `D:32300-32420`):
   `FUN_9fcf7b0(ext_set, X)` finds the class node, then an entry must match the
   operation path (`FUN_9fcfaf4`). Our rewrite (path "/" + prefix) makes it
   match every absolute path. It does NOT make the rule's other path tests
   (`subpath`, `regex`, `literal`) true.
3. **E3 closed**: in `container.sb` the `_g11` in force for
   `file-write-create` :9675 / `-data` :10512 / `-unlink` :11224 is the
   :9540 definition (first conjunct `subpath "/private/var/PersonaVolumes"`).
   Every `(allow file-write-*)` alternative on that path is path-bound, except
   the two-entitlement one (:9677-9685) `com.apple.Contacts.database-allow`
   ∧ `com.apple.private.amfi.can-execute-cdhash` (bool-true). The
   swift-playgrounds branch is in the :151 `_g11` (file-clone / issue rules),
   not in the three write rules.
4. **E1 semantics (Neon Q1a-e)**: `com.apple.private.sandbox.profile` /
   `:embedded` / `seatbelt-profiles` select a profile **by name** from the
   builtin RB tree (`FUN_9fd4080`, `D:47290-47326`); the selected profile
   replaces `container` (single slot, no merge). Unknown name → execve
   aborted with "failed to assign builtin profile" (`D:40571`) → EPERM.
   `:embedded` is NOT profile text, just a name string.
5. **Baseline is the live gate**: `sbdec:baseline.sb:4037-4046`
   ```
   (allow file-write*
     (require-all (profile-flag "generic-sandbox-extension-support")
       (require-any (extension "com.apple.app-sandbox.read-write")
                    (extension "com.apple.security.exception.files.absolute-path.read-write")
                    (extension "com.apple.security.exception.files.home-relative-path.read-write"))))
   (deny file-write*)
   ```
   (`generic-sandbox-extension-support` is enabled by container.sb:10).
   So: **any process holding one of those three extension classes, whose
   extension path covers the request path, is allowed `file-write*` on ANY
   path** (container yields no decision for `/private/var/mobile/x`, see §2).
6. Device state (`/tmp/sbxfix/why_fail.txt`): the Gecko ext_set holds exactly
   **two** file extensions — `com.apple.sandbox.executable` (bucket 4) and
   `com.apple.sandbox.container` (bucket 6). **No read-write class node exists.**
   That is why the "/" rewrite alone still gives EPERM.

## 2. Adjudications (where the two reports disagree)

| point | GLM R10 | Neon / my check | verdict |
|---|---|---|---|
| allow-default builtin | "no builtin is allow-default for file-write* on arbitrary paths" | `sbdec:MobileBackup.sb:1-2` = `(allow default)` + denies only `mobile_image_mounter`, `file-write-setugid`, `file-write-unlink` on `/private` `/private/var` `/private/var/run`, `job-creation`, `system-kas-info` ⇒ `/private/var/mobile/.rooootwashere` create+data allowed; `nointernet.sb` also `(allow default)` | **GLM wrong / sweep missed it.** `ipsw sb query path-write /private/var/mobile/.rooootwashere --graph graph.json` confirms only `file-write-setugid` + exact-literal unlink denies for `MobileBackup` (`/tmp/sbxfix/q_pw.txt:526-556`) |
| extension-class filter id | not identified (0x38/0x3a/0x3b candidates) | Neon Q2: filter 0x18, operand = profile string pool, compare via `FUN_9fc36b4`/`FUN_9fc3610` | Neon's reading is the one to re-derive if a design depends on it |
| profile selectable? | "assignment path NOT VERIFIED" | Neon Q1a-e: name lookup only, single slot | both agree: name from the builtin RB tree |

## 3. Where we are now — the two open lanes (both need no RO-zone write)

Current `sbx.m` (`Gecko/kexploit/pe/sbx.m`, 741 lines) rewrites every file
extension's path to "/" then probes `open("/var/mobile/.rooootwashere")`.
Still EPERM. The missing piece is a **read-write class extension node** or a
different profile; the kernel RW is already there.

### Lane P — issue + consume a read-write extension (userland, no new kernel doubles)
`container.sb:708-760` `(allow file-issue-extension (require-all (extension
"com.apple.sandbox.container") (require-any ... (require-all (subpath
"/private/var") (require-any (_g12) (_g15) (_g16) ...)))))` with
`_g15 = require-all (extension-class "com.apple.app-sandbox.read-write")
(require-any _g13 _g14 ...)` and `_g14 = (subpath HOME|FRONT_USER_HOME) ∧ regex
/Containers/(Temp/)?Data/…(/Documents|/Documents/Inbox)$` — i.e. a container
process may issue class `com.apple.app-sandbox.read-write` for its own
`/private/var/mobile/Containers/Data/Application/<uuid>/Documents` (class +
path both satisfied). Then `sandbox_extension_consume(token)` inserts a class
node into the same ext_set; the existing path-rewrite makes it universal;
`baseline.sb:4037` then allows `file-write*` on any path.
**Status: my own reading, NOT VERIFIED by Neon or GLM. Must be the R11 round.**

### Lane E — entitlement lane (signing change, no kernel)
`com.apple.private.sandbox.profile` = `"MobileBackup"` (or `nointernet`) via
the app's signature ⇒ allow-default profile (GLM's E1 closed this wrongly, see
§2). Or the two-entitlement pair in container.sb:9677-9685. Both need AMFI to
let a Sideloadly dev-signed app carry the entitlement (E5: NOT VERIFIED).

## 4. Next round (R11)

Design + verify **Lane P** first (no re-signing, no new kernel writes; the
device already ships `sbx.m` with the rewrite that this lane completes). Ask
Neon and GLM to independently confirm/adjust, then implement + verify 3/3.

See `docs/BRIEF-R11-ISSUE.md`.
