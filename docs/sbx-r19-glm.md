# sbx R19 — why `sandbox_extension_issue_file(...)` returns EPERM (GLM)

Investigation only. No file edited except this report. Sources: `/tmp/sbxfix/sandbox_decomp.c`
(Sandbox.kext 2401.40.25.0.0, cited `D:<line>`; raw disassembly cited `K:0x…`), decoded profiles
`/tmp/sbxfix/sbdec/{container,baseline,platform}.sb`, device log `/tmp/sbxfix/r19_device.txt`,
`/root/gecko/docs/sbx-r11-neon.md`, `pe/sbx.m`.

## Verdict

**The profile text does not deny this request.** Under the kext's real filter semantics,
`container.sb:602` alternative E (`container.sb:708-764`) is satisfied for the dumped state and the
call should be allowed. The EPERM therefore means the sandbox the evaluator saw at call time was
**not** the two-node set that was dumped, or the evaluation context differed from what the dump
implies. Which of those it is cannot be settled offline; the discriminating device reads are in §5.

What is ruled out (each verified in the decompile, not assumed):

- It is not `${HOME}` / `${FRONT_USER_HOME}` resolution as the primary cause (§4).
- It is not a literal slot 0 in the kext: the decompiler's `0` is a loaded global (§2).
- It is not the `deny` rules as the *origin* of the decision; they only catch the fall-through (§3).
- It is not a "generic extension" requirement: `file-issue-extension` uses the ordinary
  file-extension prefix match (§1). (My R19 working note had this backwards for a while; §1 is
  the corrected reading, from the jump table, not from the decompile.)

## 1. Q1 — evaluation trace of the op 0x0e request

**Entry.** `sandbox_extension_issue_file` (libsystem_sandbox) → `__mac_syscall` → kernel
`mac_syscall` (`K:0xfffffff0085aaf4c-0x85aaf5c`) selects `mpc_name == "Sandbox"`
(`mac_policy_conf` `K:0xfffffff007e0b928`) → `mpo_policy_syscall` (ops+0x3a8, `K:0xfffffff007e0bd30`)
→ `FUN_fffffff009fb880c` (`D:21484`, switch body `D:21843-25346`). Command `5` copies the 0x38-byte
argument struct `{class_ptr, type, path_ptr, flags, out_token_ptr, pid, pidversion}` (`D:23322`)
and calls `FUN_fffffff009fcfdc8(proc, args)` (`K:0xfffffff009fcfdc8`, `D:43951-44238`).
(`sbx-r11-neon.md:76-78`; the userspace wrapper itself is still unverified.)

**`FUN_9fcfdc8`, type 0 (file).**

- `type > 6` → errno 0x16 (`D:44038`). Request flags 0x4 / 0x8 with type 0 → errno 0x2d
  (`D:44076-44094`). Ours: type 0, flags 0 — pass.
- Sandbox of the caller: `lVar15 = FUN_fffffff009fafb50(param_1)` (`D:44110`, §2).
- Path resolution `FUN_fffffff009faf05c(path, &path_out, &residual, &vnode, flags>>5&1)`
  (`D:44112`; body `D:3243-3321`): lookup via `func_0xfffffff00800292c`; ENOENT (returns 2) falls
  back to the parent directory plus the residual name; path rebuilt by `FUN_9faeedc`. Output
  `local_288` is the vnode, `local_298` the residual (NULL when the full path resolved).
- `vnode_getattr`-shaped call `func_0xfffffff008030950(vnode, &attrs, vfs_context)`
  (`K:0xfffffff009fd0184-0x9fd0198`); error → fail with that errno (`K:0xfffffff009fd0198`).
- **Check that can return EPERM #1** — `K:0xfffffff009fd0108-0x9fd0138` (also `D:23458-23467`,
  `D:44140-44196`): if the sandbox is non-NULL **and** `(w21 & 0xfffc3fff) != 0`, where `w21` is
  the request flags (bits 2/3 are already rejected above for type 0), it logs
  `"forbidden-issue-extension-with-flags"` (`FUN_9faedec(3, …)`) and returns errno 1. With
  flags 0, `w21 == 0`, so this branch is **not** taken — unless the userspace wrapper adds flags.

**Policy check.** `FUN_fffffff009fd04a8(proc, sb, class, 0, path, vnode, residual, …)`
(`D:44244-44434`) builds the evaluation context (`D:44371-44398`): `ctx[0] = 1` (operation
class = file), `ctx+4 = 1` (mode; 3 only when request flag bit 16 is set), `ctx+8 = 0xe`
(file-issue-extension), `ctx+0x10 = proc`, `ctx+0x18 = credential` (filled by
`FUN_9fbf968`, `D:31162-31193`), `ctx+0x58 = class string`, `ctx+0xf0 = vnode`,
`ctx+0xf8 = residual`. Then `FUN_fffffff009fbfe04(sb, 0xe, &ctx, &hook)` (`D:44405`).

**Check that can return EPERM #2 — the decision.** `FUN_9fbfe04` (`D:31514-31746`): an unresolved
delegation in the platform profile yields `0x500000001` with the message
`"denying due to unresolved delegation in platform profile"` (`D:31640-31644`); otherwise it walks
the profile chain from `*sb` while a profile answers `0x40000000000` (delegate), following
`profile+0x18` (`D:31567-31586`), and takes the first non-delegating answer (`D:31587-31632`).
Any non-zero result makes `FUN_9fd04a8` return 1 (`D:44427`); the caller's `cbz w0` at
`K:0xfffffff009fd0238` then falls to `K:0xfffffff009fd023c` → NULL, errno 1. An allowed result
(0) continues to storage-class visibility (`FUN_9fcfc38`, `D:43838-43867`, never an error) and
token creation. **This is the path the device hit** (errno 1, no other errno is possible here).

**Per-profile evaluation.** `FUN_9fbfdf0` → `FUN_9fc05e4` (`D:31499-31508`, `D:31863-31883`) →
`FUN_9fc0674` (`D:31888-31912`: bit `op` in the bitmap at `profile+0x20`, else "no rules →
delegate"; then the rule's bytecode position) → `FUN_9fc06d0(sb, profile, pc, ctx)` (`D:31922`).

**The filters this request exercises.**

- `(extension "X")` — case 0x17, `D:32291-32433`. `ext_set = *(sb+0x10)` (`D:32300`); because
  `*ctx == 1` and the vnode is set, the canonical path is built first (`FUN_9fbfa44`,
  `D:31227-31323`, `K:0x9fbfa44`: path → `ctx+0x110`, length → `ctx+0x168`). `node =
  FUN_9fcf7b0(ext_set, "X")`. The inner switch is on **`*ctx`, the operation class**
  (`K:0xfffffff009fc0d28-0x9fc0d54`, table `K:0xfffffff009fc27e4`, 15 entries, base
  `K:0xfffffff009fc0d4c`), decoded:

  | `*ctx` | target | meaning |
  |---|---|---|
  | 1 (every file operation, **including op 0x0e**) | `K:0x9fc0d58` | file path match over type-0 extensions |
  | 7 | `K:0x9fc21a8` | type 1 (mach) |
  | 8 | `K:0x9fc21f0` | type 2 (iokit registry class) |
  | 6 | `K:0x9fc2160` | type 4 (iokit user-client class) |
  | 11 | `K:0x9fc2240` | type 5 |
  | 15 | `K:0x9fc2288` | type 6 |
  | 2,3,4,5,9,10,12,13,14 | `K:0x9fc22d0` | type 3 (generic) |

  The file path match (`K:0x9fc0d5c-0x9fc0dc8`) walks `node->ex_head`, keeps `type == 0`
  extensions and calls `FUN_9fcfaf4(ext, path, len)` (`D:43773-43809`): `ext->pathlen <= len`,
  `memcmp(path, ext->path, ext->pathlen) == 0` and the next character is `\0` or `/`
  (exact-length compare when flag bit 3 is set). A miss sets `ctx[0x1a8] |= 0x40000`; flag bits
  13/14 of the matched extension set `0x10000` / `0x20000`.
  **For the device state this is TRUE**: the 84-character container path is a prefix of
  `…/5A36EB53-…/Documents` and `path[84] == '/'`.
- `(extension-class "X")` — case 0x23, `D:32435-32440`: compares the **class being issued**
  (`ctx+0x58`) with X, valid on op 0x0e. It is *not* "the process holds an extension of class X".
  TRUE for `"com.apple.app-sandbox.read-write"`.
- `(subpath "/private/var")` — default path filter, `D:32046-32063`. TRUE.
- `(subpath "${HOME}")` / `(subpath "${FRONT_USER_HOME}")` — variable filters, §4.

**Which check can fail.** Only the policy decision. By text and semantics, alternative E is:
`(extension "com.apple.sandbox.container")` TRUE ∧ `(subpath "/private/var")` TRUE ∧
`(_g15 "")` = `(extension-class "com.apple.app-sandbox.read-write")` TRUE ∧ `(_g14 "")` =
`(subpath "${FRONT_USER_HOME}") ∨ (subpath "${HOME}")` ∧ (regex `…(/Documents|/Documents/Inbox)$`
TRUE). The only conjuncts that depend on live state are the extension prefix (needs the dumped
node at evaluation time) and the two HOME variables.

## 2. Q2 — which sandbox / extension set, which slot

`FUN_9fafb50` (`K:0xfffffff009fafb50`): `bl 0xfffffff0082b2fd8` (`proc_ucred`), `ldr x16,
[x0, #0x78]!` (`cr_label`, PAC-diversified, `autda`), tail-calls `FUN_9faf8c4` (`D:3653-3670`).
There the second argument is **not a literal 0**: `K:0xfffffff009faf8d8-0x9faf8e0` is
`adrp x8, 0xfffffff007e0b000; ldr w1, [x8, #0x91c]; bl 0xfffffff0085ab994` — the kext's
`mpc_field_off` global at `0xfffffff007e0b91c`, i.e. the slot MAC assigned at registration
(`sbx-fix-report.md:132`). The decompile's `func_0xfffffff0085ab994(param_1,0)` (`D:3664`,
`D:3693`) is a Ghidra artefact. `XNU security/_label.h:86-88`: `struct label { …; long
l_perpolicy[MAC_MAX_SLOTS]; }`.

So the evaluator consults the sandbox stored in the process credential's label at the **kext's
registration slot**, and `*(sb+0x10)` is the extension set used by `(extension …)`. The finder in
`pe/sbx.m:283-331` does **not** read `0xfffffff007e0b91c`; it scores all four `l_perpolicy[]`
slots and keeps the best (`score=8 nodes=2` → slot 1; slot 0 scored 0 with 0 nodes). That is the
one link between "the dumped set" and "the evaluated set" that nothing on the device has
confirmed. Slot 1's object is unmistakably a Sandbox extension set (djb2 buckets, class names),
so the kext's slot is most likely 1 — but that is inference, not a read.

## 3. Q3 — how decisions combine across platform / baseline / container

- **Across profiles: first non-delegating profile wins.** `FUN_9fbfe04` starts at `*sb`
  (container.sb, whose header says `%extends-builtin "baseline"` and `(delegate default)`,
  `container.sb:2,21`) and follows `+0x18` (baseline → platform) only while the answer is the
  pure delegate code `0x40000000000` (`D:31570-31586`). Not deny-wins, not last-match.
- **Within a profile: first matching rule in source order** decides; a profile with no matching
  rule for the operation delegates (`FUN_9fc0674`, `D:31888-31912`).
- For this operation the relevant rules, in order: `container.sb:602` allow → `container.sb:1728`
  `(deny file-issue-extension (require-all (require-not (extension "com.apple.app-sandbox.read"))
  (require-not (extension "…read-write")) (require-not (extension "…absolute-path.read-only")) …))`
  → baseline's allow rules (`baseline.sb:83-1215`, all other classes) → `baseline.sb:1245`
  `(deny file-issue-extension)`, unconditional → `platform.sb:10855` is never reached for a
  container process.
- **Can they deny the request?** Yes — but only as the fall-through. `container.sb:1728` matches a
  process that holds none of the three listed extensions for the path (true here) *and* its
  remaining path conditions (per `sbx-r11-neon.md:14`, firmware/factory-data paths only — false
  for Documents); then `baseline.sb:1245` denies unconditionally. Either way the deny is a
  **consequence** of `container.sb:602` not matching, not an independent cause. `platform.sb:10855`
  (oopjit / swift-playgrounds classes) cannot match.

## 4. Q4 — `${HOME}` / `${FRONT_USER_HOME}`, and other ways `(_g15 "")` could be false

- Variable filters resolve through `FUN_9fc417c(profile, ctx, idx, path, len)` (`D:34575-34614`):
  table at `profile+0x58`, count `*(byte *)(profile+0x4a)`, entry `{u32 type, arg}`; type 4 =
  `FUN_9fc473c` (home of the process uid), type 5 = `FUN_9fc46b8` (home of the front user). The
  table belongs to the **profile**, so the issue context (class string at `ctx+0x58`) does not
  disturb it. Result = length of the matched home prefix, cached per context at `ctx+0xa8+8*type`.
- `${HOME}` — `FUN_9fc473c` (`D:34867-34894`): `ustate = *(ctx+0x48)`; if unset,
  `FUN_9fbf968(ctx)` then `kauth_cred_getuid(*(ctx+0x18))` → `ustate_lookup(uid)`; no ustate →
  0 (false); prefix `*(ustate+0x18)`.
- `${FRONT_USER_HOME}` — `FUN_9fc46b8` (`D:34840-34861`): `ustate = *(ctx+0x50)` else
  `ustate_lookup(DAT_fffffff00a6a2c40)`. At kext init (`D:26140-26150`) the front user is uid
  0x1f5 with home `"/private/var/mobile"` and temp `"/private/var/mobile/tmp"`
  (`FUN_9fcba1c`); only if that creation fails is the front uid set to 0xffffffff.
- **Expected values for this process: `/private/var/mobile` for both.** An app process (uid 501)
  gets HOME from the same uid-501 ustate; a process whose uid has no ustate would lose `${HOME}`
  but still match `${FRONT_USER_HOME}`. Since `_g14` is `(subpath "${FRONT_USER_HOME}") ∨
  (subpath "${HOME}")`, **both would have to fail**. That needs the init-time default to have
  failed *and* the caller's uid to have no ustate. Not the primary cause.
- Other ways `(_g15 "")` (`container.sb:307-321`) could be false: `(_g13 "")` is false (a literal
  `subpath` containing `[^/]+`, `container.sb:294-295`); the PersonaVolumes branch is false; so
  everything rests on `(_g14 "")` (`container.sb:296-306`): the HOME disjunction **and** the
  anchored regex `#"^/private/var/(((mobile|euser[0-9]+)|[-0-9A-F]+)|Users/[^/]+)/Containers/
  (Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$"`. The regex is evaluated against the
  kernel-built `ctx+0x110`, which is `^/private/var/…`-anchored: a path the kernel renders without
  `/private` (or a Documents directory that resolves elsewhere) would fail it. Every other
  alternative of E is closed to this request: `_g12`, `_g17`, `_g11` and the read / mediaserverd /
  airdrop branches require other extension classes or entitlements (`container.sb:151-293`).

## 5. Q5 — ranked candidate causes and the next check

1. **The evaluator's sandbox was not the dumped two-node set** (slot / sandbox identity). If the
   kext's registration slot (`*(int *)0xfffffff007e0b91c`) is not the finder's scored slot 1 —
   slot 0 is `sandbox=0xffffffde21b27880 ext_set=0xffffffdceed1a818`, score 0, nodes 0 — then
   `(extension "com.apple.sandbox.container")` is false for every alternative, `container.sb:602`
   does not match, and the request falls to `container.sb:1728` / `baseline.sb:1245` → EPERM.
   *For:* it is the only conjunct of E that reads live kernel state the dump has not tied to the
   kext's own slot. *Against:* slot 1's object is a genuine Sandbox set and AMFI normally holds the
   other slot.
2. **HOME variables unresolved at evaluation time** (both ustate lookups failing: init default
   failed and the caller's uid has no ustate). Makes `_g14`, hence `_g15`, hence E false. Unlikely
   on a normally booted device, but it is the only *semantic* way E fails with the dumped set.
3. **The profile attached at `*(sb+0x00)` is not the decoded `container`** (different build, or an
   evaluation error such as `"truncated"` / `"bad filter type"`, `D:31974-32003`, which also
   return `0x500000001` → errno 1).
4. **The kernel-built path differs from the issued one** (e.g. rendered without `/private`, or
   Documents resolving elsewhere) → anchored regex false.
5. **`"forbidden-issue-extension-with-flags"`** — errno 1 as well; only if the userspace wrapper
   passed non-zero flags (wrapper unverified, `sbx-r11-neon.md:71`).

**Cheap next check (no code change):** read the kernel's own deny line for the failing call — on
the device, `log show --last 5m --predicate 'eventMessage CONTAINS "file-issue-extension"'` (or
the kernel message buffer through the existing read primitive). One line separates the candidates:
its presence confirms the policy path (not candidate 5, which logs
`forbidden-issue-extension-with-flags` instead); the path it prints settles candidate 4; and the
`deny(1)` reason with the process name confirms the sandbox/profile actually evaluated. Follow it
with two 4-byte reads through the existing primitive: `*(uint32_t *)0xfffffff007e0b91c` (the
kext's slot — compare with the finder's `mac-slot`) and `DAT_fffffff00a6a2c40` (front uid; 0x1f5
expected). If the slot differs from 1, candidate 1 is confirmed; if it is 1 and the front uid is
0x1f5, the cause is candidate 3 and the profile pointer at `*(sb+0x00)` should be dumped next.

## CAUSE

CAUSE: The profile text allows the request — for op 0x0e `(extension …)` prefix-matches the process's file extensions, so `container.sb:602` alternative E is satisfied through `_g15`/`_g14` with `${FRONT_USER_HOME}`/`${HOME}` = /private/var/mobile — and the EPERM therefore means the sandbox the evaluator used at call time was not the dumped two-node set (most likely the MAC slot the kext reads, `*(int *)0xfffffff007e0b91c`, is not the finder's scored slot 1), leaving `(extension "com.apple.sandbox.container")` false and the request falling to the deny at `container.sb:1728` / `baseline.sb:1245`.
