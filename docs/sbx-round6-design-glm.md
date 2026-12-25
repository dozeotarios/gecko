# Round 6 design — smallest kernel-r/w-only change so `open("/var/mobile/.rooootwashere", O_WRONLY|O_CREAT|O_TRUNC, 0644)` succeeds

Author: pi (GLM) · 2026-12-24 · time-boxed (20 min) · no code edited

Inputs: `/tmp/sbxfix/sandbox_decomp.c` (iOS 18.1.1 iPhone12,1 `com.apple.security.sandbox`, unslid
base `0xfffffff007004000`; slide for the logged boot `0x14a60000`), `/tmp/sbxfix/sbdec/container.sb`,
`/tmp/sbxfix/diag/sbx_ops.json`, XNU 11215.41.3 sources. Everything marked **verified** was read in
this session; **not verified** items are listed in §7.

---

## 0. Recommendation

- **Smallest: one u16 write** — the op-table entry for operation `0x1f` (`file-write-create`) of the
  process profile, pointed at an existing *allow* decision node of the same profile. It works **only
  if the table is writable kernel memory** (it may live in the kext's read-only blob — check on
  device first, §3 step 2).
- **Fallback that is always writable: one u64 write** — repoint `*(sandbox+0x00)` (process profile
  pointer, heap) to a fake profile built inside the two extension path buffers the current code
  already writes (§4). Scoped to Gecko's sandbox only; restore the pointer after the `open()`.
- Only **one operation** has to pass for the `open()` itself: `0x1f`. The kext registers **no** hook
  for `vnode_check_open` or `vnode_check_lookup`, so `file-write-data` / `file-read-metadata` are
  not evaluated by this `open`. A later `write(2)` needs op `0x20`.
- Nulling the label slot so the sandbox object is 0 **would allow** (process-profile evaluation is
  skipped when `sandbox == 0`), but the label is in the read-only MAC label zone ruled out in
  earlier rounds — see §5.

---

## 1. Verified evaluator facts (line numbers in `sandbox_decomp.c`)

| Fact | Evidence |
|---|---|
| Create hook: VREG → op `0x1f` only; device-node types → `0x12` then `0x1f`; other types deny | `FUN_fffffff009fb3e1c` `:12269`; ops at `:12385-12436`; MACF slot `vnode_check_create` = `0xfffffff009fb5874` (`diag/sbx_ops.json`) |
| Result of an evaluation: low 32 bits = errno (0 = allow) | `:12434-12436` `if ((int)uVar3 == 0) goto …` then return `uVar3`; deny constant everywhere is `0x500000001` (`:31985-31988`) |
| Op lookup | `FUN_fffffff009fc0674` `:31888-31912`; disasm `0xfffffff009fc068c ldr x8,[x0,#0x20]`, `…0690 adds x2, x8, w1, uxtw #1` → **`profile+0x20` is a POINTER to the u16 table**, entry = `*(profile+0x20) + 2*op`. (The decompiler's `CARRY8(...)` is an artifact.) No resolvable entry → `0x500000001` (`FUN_9fc05e4` `:31873-31875`) |
| Entry → node | `FUN_9fc2b20` disasm `…2b64 ldrh w8`, `…2b68 adds x8, x22, x8, lsl #3` → `node = rule_base + 8*entry`; rule_base = `*(profile+0x28)` (`:31904`). Bounds: node must be `> entry address` (`…2b70-74`), `< *(profile+0x08)` (`…2b78-80`); otherwise error → deny |
| Node validity in the evaluator | `FUN_9fc06d0` `:31993-32005`: `node < *(profile+0x28)` → "out-of-range address"; `node >= *(profile+0x08)` → "truncated"; `node >= *(profile+0x30)` (node base) → "out-of-range address" |
| Decision node = composite with 0 children | `:32006-32018`: `blob[node] == 1`; `hdr` = uint24 at node+1 (`FUN_9fc3c04`); `local_c0 = ((hdr & 0xffff) << 32) \| ((hdr & 0x1401) != 0)` (`:32009-32010`); bit 23 clear → explicit list; `blob[node+4] == 0` → decision, result = `local_c0` |
| Encoding of allow vs deny | errno leg = `hdr & 0x1401`: **allow ⇔ `(hdr & 0x1401) == 0`**; flags leg = `hdr & 0xffff` (deny default = `0x500000001` ⇔ hdr `0x000501`) |
| A matching filter never decides | filter tail `:32291-32316` region and `:31985-31988`: next = u16 at node+4 (match) / node+6 (unmatch); a missing edge → `0x500000001` |
| Process-profile pointer | `FUN_9fbfe04` `:31567-31569`: `if ((param_1 != 0) && …) { lVar7 = *param_1; evaluate(lVar7) }` — `*(sandbox+0x00)` is the profile object; parent/delegate at `profile+0x18`, flags u16 at `+0x44` (bit 2) (`:31570-31586`) |

**Correction to the brief:** `+0x5e` is not an offset inside the profile struct. The entry for op
`0x1f` is at `*(u64 *)(profile + 0x20) + 0x3e`.

---

## 2. Address arithmetic (device, with slide added to kext addresses)

```
ucred      = *(proc + 0x20)                    (already resolved by sbx.m)
label      = *(ucred + 0x78)                   (cr_label)
slot       = *(u32 *)(kernel_base + 0xe0791c)  (kext mpc_field_off; expect 1)
sandbox    = decode(label->l_perpolicy[slot])  (= 0xffffffdceed44b20 in the log; already resolved)
profile    = *(u64 *)(sandbox + 0x00)
table      = *(u64 *)(profile + 0x20)
rule_base  = *(u64 *)(profile + 0x28)
node_base  = *(u64 *)(profile + 0x30)
end        = *(u64 *)(profile + 0x08)
entry(op)  = table + 2*op          node(op) = rule_base + 8 * read_u16(entry(op))
```

Allow-node test at address `N`:
`byte[N] == 1` · `hdr = u24(N+1)` · `(hdr & 0x1401) == 0` · `(hdr >> 23) & 1 == 0` · `byte[N+4] == 0`
(and `rule_base <= N < node_base`, `N < end`).

---

## 3. Design A — one u16 write to the op-table entry (preferred if writable)

1. Read `table`, `rule_base`, `node_base`, `end` as above. Record `orig = read_u16(table + 0x3e)`.
2. **Writability check:** `table` inside the kext image (`0xfffffff007004000+slide … +0x1a04000`)
   means the table sits in the kext's read-only blob → do **not** write, go to §4. A heap address
   (`0xffffff…` kalloc/smalloc range) → proceed.
3. **Pick the value (value rule).** Take the entry of an operation that is allowed unconditionally in
   the decompiled profile (`sbdec/container.sb` head): op 9 `dynamic-code-generation`
   (`table+0x12`), op 7 `darwin-notification-post` (`table+0x0e`), op 12 `file-clone`
   (`table+0x18`). For each candidate `v`: verify `node = rule_base + 8*v` against the allow-node
   test. Use the first that passes. Never trust the name alone — verify the bytes.
   Fallback if none passes: scan `k = 0 … (node_base - rule_base)/8`, `N = rule_base + 8k`, apply
   the allow-node test; take `v = k` for the first hit (pure reads; the rule region is a few thousand
   nodes at most).
4. **Write:** `write_u16(table + 0x3e, v)`. **Read back.** Unchanged → memory is read-only → §4.
5. `open()` → expect a fd. Keep the fd: it stays valid after restore.
6. **Restore** `write_u16(table + 0x3e, orig)` immediately (before any other syscall if possible).

Which ops: for the `open()` only `0x1f` (entry `+0x3e`). If a `write(2)` on that fd must also
succeed, patch `0x20` (`file-write-data`, entry `+0x40`) the same way — `write` goes through the
kext's write hook (`vnode_check_write` = `0xfffffff009fb4740`, ops `0x16` for FREAD / `0x20` for
FWRITE) and `container` denies it outside the app container.

Why it works: the evaluator starts at `node(0x1f)`, sees a decision node, returns
`((hdr & 0xffff) << 32) | 0` → errno 0 → `FUN_9fbfe04` returns 0 → hook returns 0.

Blast radius: if `profile` is the builtin `container` object shared by every app, **all** apps get
unrestricted `file-write-create` until the restore. Keep the window to the `open()` call.

---

## 4. Design B — fallback when the table is read-only: fake profile behind `*(sandbox+0)`

Writable memory we already own: the two smalloc path buffers behind the file extensions
(`ext+0x40` → buffer; allocation `pathlen+0x11`): executable ext = 89 usable bytes, container ext =
84 usable bytes. These are exactly the regions the current rewrite writes 32 bytes into.

```
B1 = path buffer of the "com.apple.sandbox.executable" extension   (fake profile struct, 0x38 bytes)
B2 = path buffer of the "com.apple.sandbox.container" extension     (fake table + allow node, 0x50 bytes)

B1+0x08  end        = B2 + 0x50
B1+0x18  delegate   = 0
B1+0x20  table      = B2
B1+0x28  rule_base  = B2
B1+0x30  node_base  = B2 + 0x50
B1+0x44  flags u16  = 0

B2[0x00 .. 0x41)  u16 entries for ops 0 .. 0x20 (33 entries), all = 9
B2+0x48           allow node: 01 00 00 00 00 00 00 00
```

Checks against §1: `node = B2 + 8*9 = B2+0x48` · `>= rule_base` ✓ · `< node_base (B2+0x50)` ✓ ·
`< end` ✓ · `> entry address` ✓ · hdr = 0 → allow, flags 0 (no report path).

Steps: write B2 (0x50 bytes), write B1 (0x38 bytes), save `P = *(sandbox+0)`, write
`*(sandbox+0) = B1`, `open()`, (optional `write(2)`), restore `*(sandbox+0) = P`.

Behaviour during the window: ops `0..0x20` allow; ops `> 0x20` read beyond B2 → garbage index →
out of bounds in `FUN_9fc2b20` (error → `0x500000001`) or, for index ≤ 9, land inside the table and
fail the `blob[node] ∈ {0,1}` opcode check → deny. No panic path in either case (all branches
return before dereferencing beyond bounds-checked reads).

Scope: only Gecko's sandbox object is repointed (advantage over A when the profile is shared).
The extension predicates become garbage (path bytes are now table data) — irrelevant once the
profile is fake. The smalloc header precedes the data and is untouched, so teardown frees normally.

---

## 5. Other routes considered

| Route | Verdict | Evidence |
|---|---|---|
| **Null the label slot → `sandbox == 0`** | **Would ALLOW**, but blocked | `FUN_9fbfe04` `:31567`: process profiles are evaluated only `if (param_1 != 0)`; with `sandbox == 0` only the platform profile (`(allow default)`) decides → 0. In `FUN_9fb3e1c` the `lVar2 == 0` path only suppresses the `forbidden-file-create-*` reports (`:12351`, `:12440`) and passes 0 to the evaluator (`:12435`). Two caveats: (1) the raw slot value must be `MAC_LABEL_NULL_SLOT`, not 0 — `mac_label_slot_decode(0)` returns the sentinel (`security/mac_label.c:167-172`), and `FUN_9fcc8a8` must map it to 0 (not verified); (2) the label is in the read-only MAC label zone that rounds 1–5 ruled out. Collateral: every sandbox check for the process (all threads, shared cred) is off, and the cred-label destroy hook would see a 0 sandbox (not verified). |
| NULL the `mpo_vnode_check_create` entry in the kext ops vector | Blocked | The policy ops vector is kext constant data (`__DATA_CONST,__const`, `0xfffffff007e0b7a8`, size `0x3650`) → read-only at runtime. |
| Set profile flag `disable-enforcement` (baseline: `(allow default (with report) (profile-flag "disable-enforcement"))`) | Not designed | Flag storage/bit position not located in the time-box (`FUN_9fbfe04` `:31577-31583` shows per-profile flag offsets at `+0x4b/+0x4c` and a state offset at `state+0xa6`, nothing more). |
| Extension path rewrite (current) | Insufficient | Diagnosis C1 (`/root/gecko/docs/sbx-diagnosis-glm.md`). |
| Patch the blob (nodes/strings) | Blocked | Builtin blob is kext `__TEXT,__const` → read-only. |

---

## 6. Which operations this `open` needs

| Kernel step | Sandbox hook | Op | Needed? |
|---|---|---|---|
| `vn_authorize_create` → `mac_vnode_check_create` (XNU `bsd/vfs/vfs_subr.c:8296`) | `0xfffffff009fb5874` → `FUN_9fb3e1c` | `0x1f` (`0x12` only for device-node types) | **Yes** |
| `vn_authorize_open_existing` → `mac_vnode_check_open` (`vfs_subr.c:8221`, `vfs_syscalls.c:1483`) | none registered (`vnode_check_open = 0`) | — | Not evaluated; also not the new-file branch |
| namei lookup | none registered (`vnode_check_lookup = 0`) | — | Not evaluated |
| `O_TRUNC` on the just-created (empty) file | no separate sandbox hook in the ops list read | — | Not evaluated |
| later `write(2)` | `0xfffffff009fb4740` → `FUN_9fb2e88` | `0x20` (FWRITE), `0x16` (FREAD) | Only if the probe writes after opening |

The platform profile (`(allow default)`) and the kext's static base profile are evaluated before the
process profile and are not touched by either design.

---

## 7. Risks and not-verified list

- **Read-only table** (A): the builtin `container` profile's table very likely lives in the kext's
  const blob; the earlier rounds found the write primitive cannot write the RO label zone. Treat
  readback as the gate, never assume.
- **Shared profile object** (A): if `profile` is the static builtin, the patch affects every process
  with that profile until restored.
- **Window collateral** (A and B): for microseconds Gecko's other threads see allow-all (B: up to
  op `0x20`) or deny (B: ops `> 0x20`). Restore right after `open()`; with B restore the pointer
  before exit so profile teardown never sees the fake.
- **Ops ≥ 0x21 under B** read adjacent heap for the index; bounded by `FUN_9fc2b20`'s checks → deny.
  Overflow branch target (`b.hs 0x…ba0`) not decoded.
- **Not verified:** (1) whether `*(sandbox+0)` is the static builtin object or a per-process
  instance (decides A's writability and blast radius); (2) the exact return lines of the
  decision branch (the `LAB_…246c` body was not printed; encoding taken from `:32009-32010` and the
  deny constant); (3) `FUN_9fcc8a8` on `MAC_LABEL_NULL_SLOT`; (4) which MACF hook, if any, covers
  truncate; (5) the value of `MAC_LABEL_NULL_SLOT`.

---

## 8. Device sequence (read → decide → write → verify → restore)

1. Resolve `sandbox` (existing code). Read `profile = *(sandbox+0)`, `table`, `rule_base`,
   `node_base`, `end`. Log all five.
2. `table` in kext range → Design B; else Design A.
3. A: verify the allow node for the chosen `v` (bytes as in §2), write u16 at `table+0x3e`,
   read back; unchanged → Design B.
4. B: write B2 then B1, save and repoint `*(sandbox+0)`.
5. `open()`; expect fd ≥ 0. `fstat`/`write` optional (needs `0x20`).
6. Restore (`table+0x3e = orig` or `*(sandbox+0) = P`). Read back the restore.
7. Control: the same `open()` after restore must fail with EPERM again — proves the patch, not
   something else, opened the path.
