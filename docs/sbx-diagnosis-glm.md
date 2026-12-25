# SBX EPERM diagnosis — why `open(O_CREAT)` still fails after the extension rewrite

Author: pi (GLM) · 2026-12-24 · answers `/tmp/sbxfix/why_fail.txt`

Target: iPhone12,1 / iOS 18.1.1, `com.apple.security.sandbox` from the matching
kernelcache (decrypted, `/tmp/sbxfix/kernelcache.dec/kernelcache.release.iphone12b.decompressed`).
All `0xfffffff0…` addresses below are **unslid kernelcache addresses** (decompile base
`0xfffffff007004000`, file `/tmp/sbxfix/sandbox_decomp.c`). For the boot in the device log
(`kernel_base 0xfffffff021a64000`) the slide is `0x14a60000`.

Status of this document: written under a time-box. Everything marked **verified** was read in the
decompile, in the decompiled profiles, or in XNU source in this session. Everything marked
**not verified** is an open item — none of them changes the ranking, but they are listed in §5.

---

## 0. TL;DR

1. **Most likely cause (C1): the rewrite worked, but it cannot be enough.** In the profile an iOS
   app runs, `(extension "com.apple.sandbox.container")` is never the sole guard of a
   `file-write-create` allow. Every such allow is a `require-all` whose other legs are path
   predicates (`subpath "/private/var"` AND one of: `${HOME}` + a regex that only matches
   `…/Containers/(Temp/)?Data/<UUID>/<UUID>/…`, or `…/Documents/Inbox`, or
   `…/Library/SyncedPreferences`). `/private/var/mobile/.rooootwashere` satisfies only
   `subpath "/private/var"`. No allow fires, evaluation ends on `baseline`'s `(deny default)`,
   errno 1 = EPERM. Making the extension predicate universally true changes nothing.
2. The kernel side of that is mechanical and verified: in the rule-graph evaluator a filter node
   that matches just follows its **match edge** (u16 at node+4) to the next filter node. The
   extension node's match edge leads to the path filters, not to a decision.
3. The other candidates (wrong MAC slot, flags bit 13 still set, write not landed, a deny from the
   platform profile or from the hook itself) are each closed or made unlikely by what was read;
   §4 lists the kernel-r/w-only checks that would close them on device.

---

## 1. What the probe does vs. what the kernel does

### 1.1 Probe (from `why_fail.txt`)

`Gecko/kexploit/pe/sbx.m` rewrites both file extensions found on the process's sandbox
(`com.apple.sandbox.executable`, `com.apple.sandbox.container`) in place: 32 bytes of path →
`"/",0`, `pathlen (+0x48) = 1`, flag bit 3 cleared at `+0x38`; then
`open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)` → `errno 1`.

Device log (verbatim facts): `slot=0 sandbox=0xffffffde21b24d10 score=0 nodes=0`;
`slot=1 sandbox=0xffffffdceed44b20 ext_set=0xffffffdfefaf3040 score=8 nodes=2 file-exts=2`;
`ucred=0xffffffdceecd61a0 mac-slot=1`; two file extensions rewritten (bucket 4 `executable`,
bucket 6 `container`, both `flags=0x0`).

### 1.2 Kernel path for `open(O_CREAT)` of a new regular file (**verified**)

| Step | Address / source | What it does |
|---|---|---|
| MACF create hook body | `FUN_fffffff009fb3e1c` (`sandbox_decomp.c:12269`) | `sandbox = FUN_9faf8c4(cred->cr_label)` (label at `ucred+0x78`). Reads `va_type`. VREG/VDIR/VLNK/VSOCK/VFIFO → evaluate operation `0x1f`; device-node types → `0x12` then `0x1f`; other types → report `forbidden-file-create-unsupported`. |
| Op `0x1f` | `sbdec/opts.txt` index 31 | `file-write-create` (index 29 = `file-write*`, 32 = `file-write-data`). |
| Label → sandbox | `FUN_fffffff009faf8c4` = `mac_label_get(label, *(u32 *)0xfffffff007e0b91c)` + `FUN_9fcc8a8` | The slot index is the kext's `mpc_field_off` (global in `__DATA_CONST,__const`, file offset `0x1cca6c`, file value 0 — written at registration). |
| Slot assignment | XNU 11215 `security/mac_base.c:690-698` | `slot = ffs(mac_slot_offsets_free) - 1; … *mpc->mpc_field_off = slot;` — first free slot at registration. |
| Label read | XNU 11215 `security/mac_label.c:184-190` | `mac_label_get` returns `mac_label_slot_decode(label->l_perpolicy[slot])`. |
| Evaluation driver | `FUN_fffffff009fbfe04` | Evaluates, in order: the **platform profile** (`&DAT_fffffff007e0ea30`), then the kext's **static base profile** (`&DAT_fffffff007e0c5f8`), then the **process profile** (the `sandbox` object) when the previous result carries flag `1<<40`, then its delegate chain. |
| Per-op lookup | `FUN_9fbfdf0` → `FUN_9fc05e4` → `FUN_9fc0674` → `FUN_9fc06d0` | No op-table entry → `0x500000001` (deny, errno 1). |
| Rule-graph evaluator | `FUN_fffffff009fc06d0` (`sandbox_decomp.c:31916-33235`) | See §2.1. |

`FUN_fffffff009fb2e88` (`:10468`, the write check) and `FUN_fffffff009fb39cc` (`:11703`, rename)
are **not** on this path. There is no kauth vnode listener in the kext (no `kauth`/`listener`
strings); only MACF hooks.

---

## 2. Ranked candidate causes

### C1 — HIGH. The extension is only one leg of a conjunction; no allow matches the path

**Claim.** The predicate `(extension "com.apple.sandbox.container")` is true after the rewrite,
but the only `file-write-create` allow that contains it needs more, so evaluation falls to
`(deny default)`.

**Exact kext conditions (verified):**

- `FUN_9fc06d0`, filter tail: after any filter node is evaluated,
  `next = u16 at node+4 (match) | node+6 (unmatch)`, target = `profile[5]` (rule base) `+ 8*next`;
  a node with no valid edge → return `0x500000000 | 1`. A matching filter never decides — it
  only selects the edge. So `require-all (extension X) (paths…)` compiles to
  *extension node → match edge → path filter nodes → … → decision*.
- `FUN_9fc06d0`, `case 0x17` (`sandbox_decomp.c:32291-32316`): `ext_set = *(sandbox+0x10)`;
  lock `ext_set+0x98`; `FUN_9fcf7b0(ext_set, class_name)` (bucket by hashed class name; 0 → no
  match); candidate loop needs `byte +0x36 == 0 && FUN_9fcfaf4(ext, state path, state len) &&
  (flags(+0x38) >> 13 & 1) == 0`; on match `state[1] |= 0x10000`, on miss `|= 0x40000`.
- Matcher `FUN_fffffff009fcfaf4(ext, path, pathlen)`: with flag bit 3 clear → prefix semantics:
  `extlen <= pathlen && memcmp(path, ext->path, extlen)==0` and then `path[extlen]` is `'\0'`,
  `'/'`, or `".sb-XXXXXXXX"`, **or** `strcmp(ext->path, "/") == 0`. With `/`, len 1, the last
  clause is true for every path. The predicate is true after the rewrite.
- Profile content, decompiled from this kernelcache with `ipsw sb dec` (`sbdec/container.sb`):
  - `:9675` `(allow file-write-create …)`; the container branch `:9762-9790` is
    `(require-all (extension "com.apple.sandbox.container") (require-any
      (require-all (subpath "/private/var") (require-any _g11
        (require-all (require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}"))
          (require-any _g11
            (regex #"…/Library/Preferences/\.GlobalPreferences\.plist|…/PeoplePicker\.plist$")
            (regex #"…/Documents/Inbox(/|$)")
            (regex #"…/Library/SyncedPreferences(/|$)")))))
      (subpath "…/Documents/Inbox")
      (subpath "…/Library/SyncedPreferences")))`.
  - `_g17` (`:9642`) = `(require-all (HOME subpaths) (require-any _g16 (regex #"(…Containers/(Temp/)?Data/[^/]+/[^/]+((/tmp|/Library)|/Documents)(/|$)…")))`
    — every alternative is bound to the app's own container directories.
  - `_g11` (`:9540`) alternatives: `_g10` (`:9520`, require-all), `_g7` (`:9454`, require-all),
    `_g4` (`:9441`, regex on `/private/var/(mobile|euser[0-9]+)/Media/…/iTunes_Control/…`),
    and `(require-all (extension-class "com.apple.aned.read-only"|…"com.apple.swift-playgrounds.executable") (paths under /private/var…))`.
  - The deny rules for this op (`:10239`, `:10251`) do not match the path (they need
    `…/Library/Caches/…`, `…/Library/Preferences`, `…/Library/SyncedPreferences`, …).
- Terminal: `sbdec/baseline.sb:8` `(deny default)`; `container` opens with
  `(%extends-builtin "baseline")` and `(delegate default)`.

**Evaluation for `/private/var/mobile/.rooootwashere` (extension predicate = true):**

| Leg in the container branch | Result |
|---|---|
| `(extension "com.apple.sandbox.container")` | true (after the rewrite) |
| `(subpath "/private/var")` | true |
| `_g11` | false (all alternatives are specific paths/classes) |
| `(subpath "${HOME}")` | true only if `${HOME}` = `/private/var/mobile` (see §5) — irrelevant, next leg fails either way |
| regexes after `${HOME}` | **false** — each requires `…/Containers/(Temp/)?Data/<UUID>/<UUID>/…` (Preferences plists, `Documents/Inbox`, `Library/SyncedPreferences`) |
| `…/Documents/Inbox`, `…/Library/SyncedPreferences` subpaths | false |

→ no allow alternative matches in `container`; `delegate` → `baseline` `(deny default)` → errno 1.
Independent of `${HOME}` and independent of the extension rewrite.

**Structural scan (verified, `/tmp/sbxfix/sbx_tree.py`):** of the 42 references to
`(extension "com.apple.sandbox.container")` in `container.sb`, for `file-write*`: allow hits 1,
deny 0; `file-write-create`: allow 1, deny 1; `file-write-data`: allow 1, deny 1;
`file-write-unlink`: allow 2, deny 1 — **every allow hit is inside a `require-all` with path
conjuncts of the same shape**. There is no extension-only file-write allow in this profile.

**Device evidence that confirms C1 (kernel r/w only, no new process):**

- **E1a — differential file probes, no rewrite involved.** Create the same file name inside the
  app's own container: `<container>/Documents/.probe`, `<container>/tmp/.probe`,
  `<container>/Library/.probe`. These are allowed by the *non-extension* alternative
  (`${HOME}` ∧ regex `…/[^/]+/[^/]+((/tmp|/Library)|/Documents)(/|$)`) with the extensions left
  untouched. Expected: all three succeed, `/var/mobile/.rooootwashere` fails before **and** after
  the rewrite. That result = the path decides, the extension does not.
- **E1b — read the process profile's graph for op `0x1f`.** Profile struct = the `sandbox` object
  (`0xffffffdceed44b20` in that log): `+0x10` ext_set, `+0x18` delegate-next, `+0x20` op table
  (u16 per op; entry for `0x1f` at `+0x5e`), `+0x28` rule base, `+0x30` node base.
  Node = rule base `+ 8*index` (scale per `FUN_9fbfdf0`/`FUN_9fc05e4` — re-check in the
  decompile before coding it). Follow the chain: the first node should be a filter
  (byte 0 == 0) of type `0x17` (byte 1 `& 0x7f`), its string argument
  `com.apple.sandbox.container`, and its match edge (u16 at node+4) should land on **another
  filter node** (byte 0 == 0), not a decision. That is the on-device proof of the conjunction.
- **E1c — host-side cross-check (not run, time-box).** `ipsw sb graph export <KC> -O graph.json`,
  then `ipsw sb query path-write /private/var/mobile/.rooootwashere --graph graph.json` — expect
  `container` not among the allows; for `<container>/Documents/x` among them.

---

### C2 — MEDIUM (assumption to close). Gecko's process profile is assumed to be `container`

**Claim.** The rule analysis in C1 assumes the process profile is the builtin `container`.
That was **not verified** on device or from the platform profile in this time-box.

**What supports it (verified):** the process's sandbox carries exactly the two classes the
profile family uses (`com.apple.sandbox.executable`, `com.apple.sandbox.container`), and
`container` is the builtin profile that references the container class (42 refs). The platform
profile (`sbdec/platform.sb`, blob `0xfffffff00776efb0`, size `0x22e59`) is `(allow default)` with
only targeted denies — it cannot by itself be the denying profile, so *some* process profile denies.

**Not verified:** the rule that assigns `container` to this process. `grep 'default-sandbox
"container"' sbdec/platform.sb` has 0 hits — the platform profile references neither
`com.apple.sandbox.container` nor `com.apple.sandbox.executable` by name (0 hits each), so the
assignment uses a different form that was not read.

**Device evidence:** in E1b, compare the profile's blob (rule base, length) against the builtin
`container` blob from the kernelcache (`ipsw sb list <KC>` → `container`; the builtin collection
begins at kext file offset `0x23c10`). Same bytes ⇒ the profile is `container`. Different ⇒ dump
the op-`0x1f` chain and read it with the node format in §2.1 of C1.

---

### C3 — LOW-MEDIUM. The rewrite landed but the extension predicate is still false for the create state

Sub-causes, each with its exact condition:

| # | Sub-cause | Exact kext condition | Device evidence |
|---|---|---|---|
| C3a | Wrong MAC slot | `FUN_9faf8c4` reads `*(u32 *)0xfffffff007e0b91c` (device `0xfffffff01b86b91c` with slide `0x14a60000`). If it is not 1 on this boot, the rewritten slot-1 object is not the one consulted. | Read that u32 → must be `1`. (Consistent with the log: slot 0's object has no extension table.) |
| C3b | Flag bit 13 set | Match requires `(flags(+0x38) >> 13 & 1) == 0`; the rewrite clears only bit 3. | Read u32 at `ext+0x38` for both rewritten extensions → bit 13 = 0, bit 3 now 0. |
| C3c | Write did not land | Matcher reads `ext->path (+0x40)` and `extlen (+0x48)`. | Read back `+0x30..+0x50` and the 32 path bytes → `+0x48 == 1`, bytes `2f 00 …`. |
| C3d | Path resolution failed inside the filter | For state kind 1, `case 0x17` calls `FUN_9fbfa44(state)` first; non-zero → the evaluation returns that error (`0x5_00000000 | err`), not a profile decision. | Covered by E1a: if container paths can be created, resolution works. |
| C3e | Type byte | Match needs `byte +0x36 == 0` (file extension). | Both device extensions are file extensions (`type==0` enforced by the rewrite). |

None of these can rescue the probe: even with all of them clean, C1 still denies the path.

---

### C4 — LOW. EPERM from a different check on the same `open()`

| # | Source | Exact condition | Status |
|---|---|---|---|
| C4a | The hook's own type deny | `FUN_9fb3e1c`: `va_type` outside {VREG, VDIR, VLNK, VSOCK, VFIFO} and not a device type → `forbidden-file-create-unsupported`. | Not applicable: `open(O_CREAT)` creates `VREG` → op `0x1f`. |
| C4b | Platform profile | `sbdec/platform.sb:58234` `(deny file-write-create …)` branches need `/AppleInternal`, `/Developer` (without `com.apple.MobileStorageMounter`), specific mounts, or `storage-class-extension`/`file-attribute datavault|sip-protected` predicates; profile starts `(allow default)`. | None applies to a plain new file in `/private/var/mobile`. |
| C4c | Static base profile (`&DAT_fffffff007e0c5f8`) | Evaluated before the process profile; its op-`0x1f` rules were not decoded in this time-box. | **Not verified** — see §5. If E1b shows the deny decision inside the process profile, this is closed. |
| C4d | vnode permission bits | Not Sandbox: would give `EACCES` (13). | Observed errno 1 → a MACF/Sandbox decision. |

**Device evidence:** a console capture from the host (`idevicesyslog`, works on a non-jailbroken
device) for a line like `Sandbox: Gecko(<pid>) deny(1) file-write-create /private/var/mobile/.rooootwashere`.
Presence is conclusive for a profile decision; absence is not (report modifiers on an unmatched
default deny were not verified).

---

### C5 — Informational. The `com.apple.sandbox.executable` rewrite is a no-op for file operations

`grep -c '"com.apple.sandbox.executable"' sbdec/container.sb` → 0. The profile never references
that class, so rewriting it cannot affect `file-write-create`. Harmless, but also useless for
this probe.

---

## 3. Answers to the five questions in `why_fail.txt`

1. **Is `case 0x17` the mechanism that would allow `file-write*` in an app profile, and which
   classes?** It is the mechanism by which the kernel evaluates `(extension "CLASS")` — filter
   type `0x17`, `FUN_9fc06d0` `:32291`. But it does not *allow* anything by itself: it only picks
   the match edge. In `container` the classes are `com.apple.sandbox.container` (42 refs) and the
   `extension-class` forms `com.apple.aned.read-only`, `com.apple.clouddocs.version`,
   `com.apple.foundation.upload-prep.read-write`, `com.apple.mediaserverd.read`,
   `com.apple.swift-playgrounds.executable`, `com.apple.classkit.read-write` — every one
   conjoined with path predicates. `com.apple.sandbox.executable` is not referenced at all.
2. **Does the rewrite leave a needed field/flag?** For the *predicate*: no. `case 0x17` uses the
   type byte `+0x36`, the path/length `+0x40/+0x48`, and flag bit 13. It does not consult
   storage class, `has_id`, `id`, or any cache. Bits 13/14 only feed state bookkeeping
   (`0x20000`/`0x10000`); storage class belongs to `case 0x3b`
   (`storage-class-extension`), which is not in this allow. The insufficiency is in the rule
   structure (C1), not in the rewrite.
3. **Can the profile deny `file-write*` to `/var/mobile` independently of extension filters?**
   Yes — by absence of a matching allow, not by a deny rule. Every allow alternative is a
   conjunction with container-bound path predicates; the chain ends on `baseline`'s
   `(deny default)` (`baseline.sb:8`). The explicit deny rules for the op do not match the path.
4. **Is `mac-slot=1` really the slot the file checks consult?** By construction yes, provided the
   kext's `mpc_field_off` is 1 on this boot: `FUN_9faf8c4` reads the label at the slot stored in
   `0xfffffff007e0b91c`, which XNU assigns as the first free slot at registration
   (`security/mac_base.c:690-698`). Confirm with C3a's 4-byte read.
5. **Can it be tested with the same kernel r/w alone?** Yes — §4. The decisive test is E1a
   (three file creations inside the container, no rewrite needed) plus E1b (read the op-`0x1f`
   graph). No function-call primitive is required.

---

## 4. Device-side checks from kernel r/w alone (cheapest first)

1. **E1a (file ops only, no r/w).** Before running the SBX stage: create
   `<container>/Documents/.probe`, `<container>/tmp/.probe`, `<container>/Library/.probe`
   → expect success; create `/var/mobile/.rooootwashere` → expect EPERM. After the rewrite: the
   same two results. Outcome: C1 confirmed, C3/C4 largely closed (path resolution works, the deny
   is path-based).
2. **C3a (one 4-byte read).** `*(u32 *)(kernel_base + 0xe0791c)` → `1`.
3. **C3b/C3c (two 32-byte reads).** For each rewritten extension: `+0x38` bit 13 clear, bit 3
   clear; `+0x48 == 1`; path bytes `2f 00`.
4. **E1b (profile graph read).** From `sandbox+0x20` read the u16 for op `0x1f`, then the node
   chain. Expect: filter `0x17` (string `com.apple.sandbox.container`) → match edge → filter node
   (not a decision). Also compare the blob with the kernelcache's `container` blob (C2).
5. **Log capture (host).** `idevicesyslog` during the probe: a `deny(1) file-write-create` line
   for the path confirms a profile decision.

What success looks like for each candidate:

| If … | Then |
|---|---|
| container files succeed, `/var/mobile` fails before and after the rewrite | C1 confirmed; the rewrite approach cannot widen `file-write` in this profile |
| container files also fail | not C1 — look at C3d/C4c, read the op-`0x1f` chain (E1b) |
| slot read ≠ 1 | C3a — rewrite the slot the kext actually reads |
| bit 13 set on a rewritten extension | C3b — clear it in `rewrite_file_ext` |
| profile blob ≠ builtin `container` | C2 — decode the op-`0x1f` chain of the actual profile |

---

## 5. Not verified (kept explicit)

- Which profile Gecko's process carries (assumed `container`); the platform-profile rule that
  assigns it was not found with the pattern tried.
- The op-`0x1f` rules of the kext's static base profile `&DAT_fffffff007e0c5f8` (evaluated before
  the process profile).
- The value of `${HOME}` for this process (the ipsw authors infer `/private/var/mobile`; they did
  not read it from the kernel). Immaterial for C1.
- Bodies of `_g7`, `_g10`, `_g16` (heads re-read: `require-all` forms; the full pass earlier in
  the session found every alternative path-bound, but they were not re-read line by line here).
- Whether an unmatched `(deny default)` produces a log line.
- `ipsw sb query` was not run against the kernelcache.

---

## Appendix — reproduction

```
cd /tmp/sbxfix
./ipswbin/ipsw sb list kernelcache.dec/kernelcache.release.iphone12b.decompressed
./ipswbin/ipsw sb dec kernelcache.dec/kernelcache.release.iphone12b.decompressed container -O sbdec/container.sb
./ipswbin/ipsw sb dec kernelcache.dec/kernelcache.release.iphone12b.decompressed baseline  -O sbdec/baseline.sb
./ipswbin/ipsw sb opts kernelcache.dec/kernelcache.release.iphone12b.decompressed          # sbdec/opts.txt
python3 sbx_tree.py sbdec/container.sb com.apple.sandbox.container file-write-create,file-write-data
```

Sources read: `/tmp/sbxfix/why_fail.txt`, `/tmp/sbxfix/sandbox_decomp.c` (`FUN_9fb3e1c` `:12269`,
`FUN_9fb2e88` `:10468`, `FUN_9fb39cc` `:11703`, `FUN_9fbfa44` `:31227`, `FUN_9fc06d0` `:31916`,
`case 0x17` `:32291`, `FUN_9fc3c04` `:34304`, `FUN_9fc3c6c` `:34327`, `FUN_9fc6808` `:36925`),
`/tmp/sbxfix/sbdec/{container,baseline,platform}.sb`, `/tmp/sbxfix/sbdec/opts.txt`,
`/tmp/sbxfix/sbx_tree.py`, XNU 11215.41.3 `security/mac_base.c`, `security/mac_label.c`.
