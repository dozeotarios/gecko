# Sandbox write-path — round 7 analysis (GLM)

Status: COMPLETE within the 45-min box, with two items explicitly left open (see §10).
Scope: analysis only. No code edited, nothing written to the device.
Artifacts: `/tmp/sbxfix/sandbox_decomp.c` (decompile, `com.apple.security.sandbox`, exact build; line refs below are `file:line`), `/tmp/sbxfix/kexts2/com.apple.security.sandbox` (binary; addresses unslid base `0xfffffff007004000`), `/tmp/sbxfix/r7/init_dis.txt` (disassembly of `policy_initbsd`), `/tmp/sbxfix/sbdec/container.sb` (decompiled SBPL of the builtin `container` profile, exact build).

Tags: **VERIFIED** = read in decompile/disassembly/binary of the exact build. **SOURCE-VERIFIED** = read in the decompiled SBPL text, not yet walked at binary-node level. **NOT VERIFIED** = stated as such.

---

## 1. Headline

1. **Round 6 §1 was wrong on the one point that mattered.** `profile+0x20` is not a pointer; it is a 64-bit *offset into the profile blob*, and for the builtin `container` profile that blob is `__TEXT,__const`. The u16 op-table entry is in read-only memory. Design A (one u16 write) is not viable. **VERIFIED** (§4, §5).
2. **The op table is not writable, but the profile *struct* is.** `*(sandbox+0x00)` points at a heap object (kalloc_type zone, 0xb8 bytes) shared by every container app since boot. **VERIFIED** (§3).
3. **The extension rewrite of round 5 could never work.** In the `container` profile the class `com.apple.sandbox.container` is *always* conjoined with a path requirement (`(subpath …)` / container regexes). The extension filter is necessary, never sufficient. **SOURCE-VERIFIED** (§6).
4. The persistent fix with kernel r/w only is **Design B** (redirect `*(sandbox+0x00)` to a fake profile for the duration of the `open`, then restore). It needs a decoded builtin-collection table to pick the fake table offset; that decode is the one input not produced in this box (§7, §10).

---

## 2. A1 — which profile object the app gets

**VERIFIED** `sandbox_decomp.c:40416-40480` (`FUN_fffffff009fca574`, `proc_notify_exec_complete` path):

- `:40416-40417` profile name defaults to `"container"` for a containerized app (`uStack_2a8 != 0`, `local_2e0 == 0`).
- `:40460-40476`: `lVar14 = FUN_9fd4080(name)` (builtin lookup by name); then `FUN_9fcd1dc(&sb, lVar14, …)` if containermanagerd supplied nothing, else `FUN_9fccab0(&sb, lVar14, cm_profile)`; then `FUN_9fc7358(lVar14)` (release). In both cases the sandbox's profile pointer is the **builtin `container` object itself**, not a per-process copy. containermanagerd's profile is only the mask parent.
- `FUN_9fd4080` (decompile `:40590+`): walk of the RB tree rooted at `DAT_fffffff007e0e9c8`, keyed by `profile+0xa8` (name); returns the shared object after a retain (`FUN_9fc7198`/`FUN_9fc7234`).
- Builtin objects are created once at boot: `FUN_9fc69c8(&DAT_fffffff007e0e910, "builtin collection", 0xfffffff007791e10, 0xb13f6, FUN_9fd3a7c)` in `policy_initbsd` (`:26233`, disasm `0xfffffff009fbc070-0xffffff009fbc0a4`); per-profile struct allocated by `FUN_9fc768c` with type descriptor `&DAT_fffffff007e0c5d8` and filled by `FUN_9fc6d2c` (`:34950-35010`), which copies `blob` and `size` from the collection header and sets `+0x20 = record+8`.

`struct profile` layout (0xb8), from the kalloc-type encoding string at `0xfffffff0078f6e0c`:
`{profile=^v Q ^{profile_state} ^{profile} Q Q Q Q A I S S S C C C C B B B B ^{variable_info} ^^{__matchExpr} **** Q Q Q * * ^{collection}}`

| off | meaning (as used by the evaluator) |
|---|---|
| +0x00 | blob pointer |
| +0x08 | blob size |
| +0x10 | profile_state |
| +0x18 | parent profile (followed while result is "delegated") |
| +0x20 | **offset** of the u16 op table inside the blob |
| +0x28 | **offset** of the rule base inside the blob |
| +0x30 | **offset** of the node base inside the blob |
| +0x38 | offset of the second op table (mach/syscall path) |
| +0x44 | u16 flags: bit 2 = has `extend`, bit 12 = autobox, bit 13/14 = flag-mask offsets in use |
| +0x48 | u16 op count for the +0x38 table |
| +0x4b/+0x4c | state-flag / profile-flag byte offsets |
| +0x68..+0x80 | 4 masks |
| +0xa8 | name (0 = not builtin) |
| +0xb0 | collection pointer (`&DAT_fffffff007e0e910` = builtin, `&DAT_fffffff007e0ea30` = platform) |

---

## 3. Writability of each object (C1, C2)

| object | where | writable? | evidence |
|---|---|---|---|
| op table of `container` | inside blob `0xfffffff007791e10` (0xb13f6 bytes), `__TEXT,__const` | **no** | section table in `/tmp/sbxfix/sbx_conf.py` output: `__TEXT,__const addr=0xfffffff00776e830 size=0x1874f9` |
| rules / nodes / strings of `container` | same blob | **no** | same |
| `container` profile struct (0xb8) | kalloc_type heap, created at boot | **yes** | `FUN_9fc768c`/`FUN_9fc6d2c`, zone `DAT_fffffff007e0cd58` (`FUN_9fc7234 :37109`) |
| platform profile struct | `&DAT_fffffff007e0ea30`, `__DATA_CONST,__const` | written once at kext start | disasm `0xfffffff009fbc0ac-0xffffff009fbc0f8`; file bytes are zero |
| platform blob | `0xfffffff00776efb0` (0x22e59), `__TEXT,__const` | **no** | `:26235-26236` |
| `struct sandbox` (0x60) per process | zone `sandbox.sandboxes` | **yes** (earlier rounds wrote extension paths in it) | `:25945` |
| extension path buffers | smalloc heap | **yes** (round 3) | `sbx.m` |

- **C1 — VERIFIED**: `*(sandbox+0x00)` is the shared builtin `container` object. It is not per-process and it survives exec and respring; only a reboot recreates it. Any write to it affects every sandboxed app on the system until restored.
- **C2 — VERIFIED**: the op table is read-only. Round 6 §1 row 1 and the Design A write target are invalid.

---

## 4. A5 — re-verification of round 6 §1

| round-6 row | verdict | evidence |
|---|---|---|
| `profile+0x20` is a pointer to the u16 table | **WRONG** | init: `ldr q0,[x8,#0x8d0]; ldr q1,[x8,#0x8e0]; stp q0,q1,[x0,#0x20]` (`0xfffffff009fbc0cc-0xffffff009fbc0dc`) copies four literal u64 **offsets** `0x2e, 0x1b0, 0x13e48, 0x2e` from `0xfffffff00776e8d0` (plain constants in the file, not fixups); `FUN_9fc2bd0` derefs `*param_2 + param_4` (blob + offset) `:33430` |
| node = `*(profile+0x28) + 8*entry` | **VERIFIED** | `FUN_9fc2b20 :33386-33414` (`param_2 + (ulong)local_32 * 8`) |
| bounds: `rulebase <= node < nodebase`, `node < size` | **VERIFIED** (with error strings) | same: `"backward reference"`, `"out-of-range address"` |
| entry read: `u16` at `tableoff + 2*op`, must satisfy `off+1 < size` | **VERIFIED** | `FUN_9fc2ac4 :33340+`; `FUN_9fc0674 :31888-31912` |
| allow when `byte[node]==1`, `(hdr & 0x1401)==0`, `hdr bit 23 == 0`, `byte[node+4]==0` | **VERIFIED** | `FUN_9fc06d0 :32007-32037`: opcode 1 → `hdr = u24(node+1)` (`FUN_9fc3c04`), `result = ((hdr & 0x1401) != 0) \| (hdr << 32)`; `byte[node+4]==0` → return that result immediately |
| table is writable / patch u16 at `+0x3e` | **WRONG** | §3 |
| static base profile `&DAT_fffffff007e0c5f8` is a profile | **WRONG (minor)** | it is the callback's type descriptor; the callback is `FUN_9fbfdf0(sb, profile) → FUN_9fc05e4(sb, profile, op, state)` `:31863` |

**C3 — return encoding (VERIFIED `:32007-32037`, `:31876`, `:31549-31567`)**: low 32 bits are the errno. `0` = allow; `1` = EPERM. Bit 32 = report (`0x100000001`), bit 34 = deny flag (`0x500000001`, returned on lookup failure in `FUN_9fc05e4 :31876` and `FUN_9fc06d0`), bit 42 = delegated (`0x40000000000`). A node allows when its u24 header has bits 0, 10 and 12 clear.

---

## 5. The evaluation path for the create (A3, VERIFIED)

`vnode_check_create` (ops-vector index 220 → `0xfffffff009fb5874`) is a thin wrapper; the real body is `FUN_fffffff009fb319c`:

- `:11042` `FUN_9fbfe04(sb, 0x0f /*file-read-metadata*/, &state)` first.
- `:11109` only if the first returned errno 0: `FUN_9fbfe04(sb, 0x1f /*file-write-create*/, &state)` with callback `{…, FUN_9fbfdf0, …, sb, &state}`.
- `FUN_9fbfe04 :31549-31567`: for non-platform ops the **platform profile is evaluated first** (`cb(&DAT_fffffff007e0ea30)`); only if it yields errno 0 is the process profile evaluated (`:31569+`), following `+0x18` while the result is "delegated".
- No hook is registered for `vnode_check_open` (`sbx_ops.json` entry = 0), so the `open` itself needs nothing beyond `0x0f` and `0x1f`.

Other operations of the flow (op numbers read at the evaluation sites):

| step | op | site | status |
|---|---|---|---|
| `write(2)` on the fd | `0x20` file-write-data | `:10623` (`FUN_9fb2e88`), `:12734` (`FUN_9fb4188`) | **VERIFIED** sites; which MACF wrapper reaches them is **NOT VERIFIED** |
| unlink | `0x1f`, `0x16`, `0x0c` | `:13784-13808` (`FUN_9fb4a14`) | same |
| truncate | `mpo_vnode_check_truncate` is registered (index 247) | — | op number **NOT VERIFIED** |
| setmode / stat / rename | registered (243 / 246 / 95) | — | op numbers **NOT VERIFIED** |

Why this stayed open: several MACF hooks share generic wrappers that take the op number from a table (`DAT_fffffff00776e940`, as in `FUN_9fb015c :4370`), so the ops-vector name does not map one-to-one onto a function; mapping the remaining wrappers did not fit the box.

---

## 6. A2 — why the create is denied (SOURCE-VERIFIED at SBPL level)

From `/tmp/sbxfix/sbdec/container.sb` (decompiled builtin `container` profile, exact build), scanned with `/tmp/sbxfix/sbx_tree.py`:

- `(allow file-write-create …)` is one form whose filter is a `require-any` of **55** branches. The only branch that uses the class `com.apple.sandbox.container` is
  `(require-all (extension "com.apple.sandbox.container") (require-any (require-all (subpath "/private/var") (require-any <container regexes>)) …))`
  The same shape appears for `file-write*` (47 branches), `file-write-data` (48) and `file-write-unlink` (55).
- In every one of those forms the extension filter is conjoined (`require-all`) with a path test on the *request* path. There is **no** allow rule in this profile where the container extension alone suffices. The classes `com.apple.app-sandbox.read-write` and `com.apple.app-sandbox.read` do not appear under any `file-write*` allow form at all.
- A second, **deny** form also references the class: `(deny file-write-create (require-any (literal "${ANY_USER_HOME}/Library/Caches/GeoServices/tguid.bin") (require-all (extension "com.apple.sandbox.container") (require-any …))))`.

Consequence for the flow on `/private/var/mobile/.rooootwashere`: the extension filter can be made true by the round-5 rewrite (path `"/"`, prefix mode), but the sibling `subpath`/regex filters test the request path, which is not under a container directory, so the branch is false, no allow branch matches, and the result is deny → `EPERM`. This matches the device log (`errno 1`) and confirms the operator's C1.

**Binary node walk: NOT DONE.** The node-level trace needs the builtin-collection blob decoded (header per `FUN_9fc69c8 :34805-34870`, per-profile records of 0x188 bytes, table at `record+8`). That decode is static and offline, but did not fit the box (§10).

---

## 7. B — persistent fix with kernel r/w only

### 7.1 Design A (patch the u16 entry) — rejected
Target is in `__TEXT,__const` (§3).

### 7.2 Design A′ (patch the shared struct's `+0x20`) — rejected
One u64 write at `container_profile+0x20` is writable, but it changes the table for **every** container app. `FUN_9fc0674` has no op-count bound (only an overflow check), so for the duration of the window any sandboxed syscall in any app reads `u16` at `blob[T'+2*op]` for arbitrary `op`; an invalid index reaches `FUN_9fc283c`, which for a builtin profile ends in a quoted-format string (`"invalid builtin %s (%s)"`, `:33250`) — the panic path. A kernel panic from another app's syscall is not an acceptable blast radius.

### 7.3 Design B (recommended): fake profile, per process
Kernel writes, in order; no kernel function calls:

1. Suspend Gecko's own non-current threads from **userland** before step 3 (they share the sandbox object and would otherwise evaluate the fake profile too).
2. Create one extension with a **new class name** and a path of at least 0x200 bytes (the existing `extension_add` userland path does this). Its path buffer is a contiguous, writable heap block of `len+1` bytes; an extension of an unused class is never consulted by any rule.
3. Read `P = *(ext+0x40)` (path pointer), `prof = *(sandbox+0x00)`.
4. Write the fake profile at `P`:
   - `P+0x00 = prof+0x00` (the read-only blob pointer; reuse it)
   - `P+0x08 = prof+0x08` (size)
   - `P+0x28 = prof+0x28` (rule base), `P+0x30 = prof+0x30` (node base)
   - `P+0x20 = T'` — chosen so that `u16(blob[T'+0x3e])` is an allow node for op `0x1f`, and so are `T'+0x40` (op `0x20`) and the unlink op
   - `P+0x44 = prof+0x44 & ~((1<<2)|(1<<12))`, `P+0x4b = P+0x4c = 0`
   - `P+0x18 = 0`, `P+0xb0 = &DAT_fffffff007e0e910`, everything else 0
5. `*(sandbox+0x00) = P`.
6. `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)`, then `write`.
7. `*(sandbox+0x00) = prof`; resume threads.

Allow-node test for step 4 (VERIFIED, §4): `byte[node]==1`, `(u24(node+1) & 0x1401)==0`, `bit 23 == 0`, `byte[node+4]==0`, where `node = blob[prof+0x28] + 8*entry` and `entry = u16(blob[T'+2*op])`.

### 7.4 What is still missing for an exact byte-level recipe
- The value of `T'`. It requires decoding the builtin-collection table offline (§10, item 1). Until then the rule is: pick an op whose entry is an allow leaf by the test above (candidates: `0x09` dynamic-code-generation, `0x07` darwin-notification-post, `0x0c` file-clone, which are bare-allowed in `container.sb`) and shift the table so that op `0x1f` lands on that entry, i.e. `T' = T + 2*(allowop - 0x1f)`.
- Safety of every other op while the fake profile is installed: ops other than `0x1f`/`0x20`/unlink must not be exercised by Gecko's own threads (hence step 1), because their entries under `T'` are unverified and an invalid node in a builtin collection is the panic path.

### 7.5 Blast radius
- Design B: Gecko only, for the duration of the `open`+`write`; the shared profile struct and blob are never modified; nothing persists after restore. If the process dies between steps 5 and 7 the fake profile stays for that process only (it dies with the sandbox object at exit).
- Design A′: whole system, kernel-panic risk (§7.2). Rejected.

---

## 8. C4, C5 — remaining questions

- **C4a `MAC_LABEL_NULL_SLOT`**: with `sandbox == 0` the process profile is skipped (`:31567`) and only the platform profile decides — i.e. it *loosens*, it does not deny; it is also blocked because the label slot is in the read-only label zone (round 3). Unchanged from round 6. **VERIFIED** for the skip; the RO-zone fact is from earlier rounds.
- **C4b `FUN_9fcc8a8`** (side effect on every `FUN_9faf8c4` lookup): **NOT VERIFIED** in this round; not on the write path of Design B (the create hook already holds the sandbox pointer).
- **C4c truncate**: `mpo_vnode_check_truncate` is registered; `O_TRUNC` on a new file does not truncate, so it is not on the create path. Op number not read.
- **C5 other layers**: the exec path can hand out *no* sandbox only when the name is `1` or the process is a platform binary / has `i_can_has_debugger` (`:40410-40414`, `:40457-40470`) — not reachable from Gecko. No other deny layer was found between the hook and `FUN_9fbfe04`.

---

## 9. D — device plan (read-only first)

1. Read `sb`, `prof = *(sb+0x00)`, and print `prof+0x00/08/20/28/30/44/48/a8/b0`. Expect `+0xa8` → `"container"`, `+0xb0 == 0xfffffff007e0e910` (slid), `+0x00` inside `__TEXT,__const`. This confirms §2/§3 on the device in one read.
2. Read `u16` at `blob[prof+0x20+0x3e]` and the node it names; apply the allow test. Expect **not** an allow leaf (else the device log would not show errno 1).
3. Only after §10 item 1 is closed: run §7.3 once, with the control `open` afterwards (must fail again with `EPERM`).

---

## 10. Open items (honest list)

1. **Decode the builtin-collection blob offline** (`0xfffffff007791e10`, static in the kext file): header per `FUN_9fc69c8`, find the `container` record, dump its op table and nodes. Produces `T'` and the binary node walk for A2. Est. 30–45 min; all inputs are on disk.
2. **Map the remaining MACF wrappers to evaluation sites** (write/unlink/truncate/setmode/stat/rename): follow `FUN_9fb0238(…, *(u32*)(&DAT_fffffff00776e940 + 4*idx), …)`-style dispatch tables.
3. **Platform-profile deny clauses for the path** (A4 at SBPL level) were not re-read this round; round 5's device log shows the request reaches the process profile (the deny is the container rule shape of §6), which is consistent with the platform profile returning 0 for this op, but this was not confirmed line by line.

## Bottom line (5 lines)

1. **Root cause**: the builtin `container` profile never allows `file-write-create` on the class `com.apple.sandbox.container` alone — every such rule is conjoined with a container path test, so the round-5 extension rewrite could not change the result.
2. **Fix (exact)**: Design B — redirect `*(sandbox+0x00)` to a fake 0xb8 profile built in a ≥0x200-byte extension path buffer (blob/size/rulebase/nodebase copied from the real profile, `+0x20 = T'`), open, restore. The single u16 write of round 6 is impossible: the table is `__TEXT,__const`.
3. **Blast radius**: Gecko only, for the duration of the call, nothing persists; patching the shared struct instead risks a kernel panic from any other app and is rejected.
4. **Confidence**: high on the structure (all read in the exact build's decompile, disassembly and binary); medium on the fix recipe until `T'` is computed from the decoded collection table.
5. **Open**: (1) offline decode of the builtin-collection blob for `T'` and the node-level trace; (2) wrapper→site mapping for write/unlink/truncate; (3) platform-profile deny clauses not re-read.
