# Row 17 — Structural Analysis of `/tmp/sbxfix/sandbox_decomp.c`

## Q1. Every place that WRITES `S[0]` (offset `+0` of a `0x60` sandbox record)

1. **`FUN_fffffff009fccab0` (sandbox constructor)** — `D:41483` (`local_d0 = 0`), `D:41523` (`local_d0 = param_2`), then `D:41586-41587` (`lVar2 = func_0xfffffff007ef8fe4(DAT_fffffff007e0e5b8, 0x8004); func_0xfffffff007ef911c(DAT_fffffff007e0e5b8, lVar2, 0, &local_d0, 0x60);`).
   - Callers (directly or via `FUN_fffffff009fcd1dc` at `D:41863`):
     - `FUN_fffffff009fba830` (`D:25391`, `D:25399`; syscall dispatcher `FUN_fffffff009fb880c` default case `D:22554`): reachable for an **already existing, unsandboxed** process (`lVar1 == 0` at `D:25369-25370`) to allocate a brand-new `S` and attach it via `FUN_fffffff009fafba0` (`D:25408`, `D:3805-3810`). Refuses any **already sandboxed** process with `"forbidden-sandbox-reinit"` (`D:25421`, `D:3834`) and never mutates an existing `S[0]`.
     - `FUN_fffffff009fca574` (`D:40462`, `D:40469`, `D:40486`; `"hook..execve()"`): runs only on `execve` to construct a new `S` (`local_260`) and attach it to the new cred (`D:40540`); does not mutate an existing `S[0]`.
     - `FUN_fffffff009fd6194` (`D:49453`; syscall `D:22367`): constructs an ephemeral, unattached temporary `S` (`local_2a0`) only when PID lookup fails (`lVar8 == 0`, `D:49435-49453`).
2. **`FUN_fffffff009fd6194` (ephemeral temp-sandbox cleanup)** — `D:49492` (`*local_2a0 = 0;` inside `if (local_298 != 0)` right before `FUN_fffffff009fc71e8(local_298, ...)` at `D:49494` and `FUN_fffffff009fcd634(local_2a0)` at `D:49497`).
   - **Not reachable for any already existing process**: `local_298 != 0` only occurs in the `lVar8 == 0` (target PID not found) branch (`D:49435-49453`) for an unattached temporary `S` (and as a plain store to an RO-zone object, this line is a dead/faulting path or decompiler artifact).
3. **Is the constructor the only writer?** **Yes** for every live/attached sandbox `S` and for every `zalloc_ro_mut` write to `S[0]` (`func_0xfffffff007ef911c` on `DAT_fffffff007e0e5b8` only appears at `D:41587` offset `0` and `D:43391` offset `0x10`; `func_0xfffffff007ef92d0` on `DAT_fffffff007e0e5b8` only touches `+0x58` at `D:3687`/`D:3696` and `+0x28` at `D:41996-41997`). There is no "set profile" mutator for an existing `S[0]`.

## Q2. Every place that READS `S[0]` besides the evaluator (`D:31568`)

1. `FUN_fffffff009fafa48` (`D:3729`): `*(undefined8 **)(*plVar2 + 0xb0) == &DAT_fffffff007e0ec58` — checks if `S[0]` is an autobox-collection profile (no zone check).
2. `FUN_fffffff009fafba0` (`D:3816`): `(*(ushort *)(*param_2 + 0x44) | DAT_fffffff007e0ea74) >> 0xd & 1` — reads flags bit `0xd` during initial sandbox apply (no zone check).
3. `FUN_fffffff009fbfe04` (`D:31704`): `*(undefined8 **)(*param_1 + 0xb0) == &DAT_fffffff007e0ec58` — second read of `*param_1` in the evaluator function, gating syscall-mask fast-path caching (no zone check).
4. `FUN_fffffff009fc8be8` (`D:38580`): `*(undefined8 **)(*param_1 + 0xb0) != &DAT_fffffff007e0ec58` — picks `"Protobox"` vs `"Sandbox"` log label (no zone check).
5. `FUN_fffffff009fca574` (`D:40524`, `D:40542`): reads `*(S[0] + 0xb0) != &DAT_fffffff007e0ec58` and `*(ushort *)(S[0] + 0x44) >> 0xd & 1` on newly constructed `local_260` during `execve` (no zone check).
6. **`FUN_fffffff009fcce38` (`D:41621`)** (teardown): `FUN_fffffff009fc72c0(*param_1)` — **assumes `S[0]` is a member of `"sandbox.profiles"` (`DAT_fffffff007e0cd58`)**: `D:37141` calls `func_0xfffffff007ef92d0(DAT_fffffff007e0cd58, p, 0x40, 0x44, -1)` (RO-zone validation + atomic dec), and if `old != 0`, `FUN_fffffff009fc7358` (`D:37148`, `D:37168`) -> `FUN_fffffff009fc7144` (`D:37038-37040`) calls `func_0xfffffff007ef909c(DAT_fffffff007e0cd58, 0xb8, p)` and dereferences companion `*(p + 0x10)`.
7. `FUN_fffffff009fccfbc` (`D:41695`, called during constructor `D:41578-41581` on stack `local_d0`): walks delegation chain (`+0x18`, `+0x44`, `+0x4c`, `+0x90`, `+0xb0`) for profile flags (no zone check).
8. `FUN_fffffff009fcd6f0` (`D:41951`): walks delegation chain (`+0x18`, `+0x44`, `+0x4b`, `+0x88`, `+0xb0`) for state flags (no zone check).
9. `FUN_fffffff009fcd884` (`D:42000`, callback of `FUN_fffffff009fcd6f0` `D:41948`): reads `*(S[0] + 0x4e..0x51)` and `*(S[0] + 0x68..0x80)` to update syscall masks (no zone check).
10. `FUN_fffffff009fcf244` (`D:43377`): `*(undefined8 **)(*param_2 + 0xb0) == &DAT_fffffff007e0ec58` — checks if autobox-collection profile during extension add (no zone check).

- **Summary of assumptions**: Teardown `FUN_fffffff009fcce38` (`D:41621`) is the **only** direct reader of `S[0]` that assumes `"sandbox.profiles"` zone membership (and companion `*(p + 0x10)`). All other direct readers only read struct fields (`+0x44`, `+0x4b..0x51`, `+0x68..0x90`, `+0xb0`), treating `+0xb0 == &DAT_fffffff007e0ec58` as autobox/protobox. (Note: the evaluator at `D:31568-31569` passes `S[0]` to callbacks that branch on `== &DAT_fffffff007e0ea30` at `D:2233`, `D:33241`, `D:34467`, `D:36957`, `D:50032` and check `*(p + 0xb0)` at `D:34565`, `D:49225`, `D:49229`.)

## Q3. Verification of `FUN_fffffff009fcd634` (`D:41869-41902`)

- **Yes.** Exact flow:
  - `D:41881-41884`: `if ((param_1 == 0) || (iVar2 = func_0xfffffff008471518(*(long *)(param_1 + 0x18) + 8, 0), iVar2 != 0)) { return; }`
  - Only when `param_1 != 0` **and** `func_0xfffffff008471518` returns `0` does execution continue past `D:41884` to `lVar3 = FUN_fffffff009fcc854()` (`D:41890`), teardown `FUN_fffffff009fcce38(param_1, lVar3)` (`D:41891`), companion free (`D:41893`), and `zfree_ro` tail-call (`D:41901`).
- Corroboration of `func_0xfffffff008471518` returning the post-decrement count (`0` iff last ref): identical pattern in `FUN_fffffff009fc7358` (`D:37173-37181`, calls profile free `FUN_fffffff009fc7508` iff `iVar2 == 0`), `FUN_fffffff009fce34c` (`D:42507-42510`, `if (iVar2 != 0) return;`), and `FUN_fffffff009fd6958` (`D:49722`), paired with `func_0xfffffff0084713bc(..., 1)` (`D:41509`) and `func_0xfffffff0084713dc` (`D:3686`, `D:3755`).

## Q4. Is `P` (`0xfffffff007e0ea30`) ever written after init?

- **No.** Scanning every reference to `P`'s entire `0xb8`-byte range (`0xfffffff007e0ea30..0xfffffff007e0eae7`):
  - **Init only**: `FUN_fffffff009fbb0b4` (`D:26235-26254`), which writes `DAT_fffffff007e0ea30..ea7c/eab8..eac8` directly (`D:26235-26250`) and initializes derived fields via `FUN_fffffff009fc5b3c`, `FUN_fffffff009fc5d0c`, `FUN_fffffff009fc5fd4`, `FUN_fffffff009fc6124` (`D:26251-26254`). `FUN_fffffff009fbb0b4` has no callers inside `sandbox_decomp.c` (module init entry point).
  - **All other references are strictly read-only**: `D:2155`, `D:2233`, `D:3816`, `D:4745`, `D:4763`, `D:22739`, `D:25105`, `D:26262-26270`, `D:31640`, `D:33241`, `D:34467`, `D:35133`, `D:35319`, `D:36368-36370`, `D:36957`, `D:36961`, `D:40444`, `D:40555`, `D:48153`, `D:48997`, `D:50032`, `D:53709-53710`.

## Q5. Builtin `"baseline"` & boot-compiled builtin names

- **Mechanism in the listing**: At boot, `FUN_fffffff009fbb0b4` (`D:26228-26230`) calls `FUN_fffffff009fc69c8(&DAT_fffffff007e0e910, "builtin collection", &DAT_fffffff007791e10, 0xb13f6, FUN_fffffff009fd3a7c)`. `FUN_fffffff009fc69c8` (`D:36723-36794`) parses the binary blob `&DAT_fffffff007791e10` (`0xb13f6` bytes), reads the profile count `uVar17 = (ushort)param_3[5]` (`D:36723`), extracts each entry's name string from inside the blob (`D:36765-36773`), allocates a `"sandbox.profiles"` (`DAT_fffffff007e0cd58`) object via `FUN_fffffff009fc768c` (`D:36786` -> `D:37483-37484`, callback `FUN_fffffff009fc6d2c` storing the name at `profile+0xa8` at `D:36829`, collection `&DAT_fffffff007e0e910` at `+0xb0` at `D:36830`, persistent count `1` at `+0x40` at `D:36895`), and passes it to `FUN_fffffff009fd3a7c` (`D:36790`), which retains it via `FUN_fffffff009fc7234` (`D:47013`) and inserts it into the RB-tree rooted at `DAT_fffffff007e0e9c8` keyed by `*(char **)(param_1 + 0xa8)` (`D:47009-47256`). (`D:26102-26104` similarly parses `"autobox collection"` `&DAT_fffffff007843260` via `FUN_fffffff009fdaf5c` into `DAT_fffffff007e0ed10`/`DAT_fffffff007e0ed18`, not `DAT_fffffff007e0e9c8`.)
- **Is `"baseline"` compiled at boot / full enumeration of boot-compiled names?** **NOT VERIFIED from `/tmp/sbxfix/sandbox_decomp.c` alone.** The listing contains only decompiled functions (`D:2..54008`), not the raw `0xb13f6`-byte blob at `&DAT_fffffff007791e10`; no builtin names are hardcoded in the boot registration loop, and `"baseline"` has **0 occurrences** in `sandbox_decomp.c`. Enumerating the actual compiled builtin names in `DAT_fffffff007e0e9c8` requires reading the binary blob at `0xfffffff007791e10` outside this listing.
- **Builtin/profile name literals visible in `sandbox_decomp.c` (runtime checks, not the boot table)**:
  - `"protobox"` — compared against `*(profile + 0xa8)` for `&DAT_fffffff007e0e910` builtins (`FUN_fffffff009fafba0`, `D:3824-3825`).
  - Checked in `FUN_fffffff009fca574` (`D:40352-40415`) on `execve` profile name `local_2e0` prior to `FUN_fffffff009fd4080` tree lookup (`D:40460`, `D:40467`): `"background-assets"` (`D:40352`), `"keyboard"` (`D:40355`), `"media-device-discovery-extension"` (`D:40357`), `"message-filter"` (`D:40361`), `"network-filter"` (`D:40364`), `"playground-devtools"` (`D:40366`), `"plugin"` (`D:40369`, `D:40393` -> aliased to `"container"`), `"quicklookd"` (`D:40373`), `"quicklook-preview"` (`D:40376`), `"quicklook-thumbnail"` (`D:40378`), `"sessions-extension"` (`D:40380`), `"container2"` (`D:40390` -> aliased to `"container"`), and `"container"` (`D:40395`, `D:40404`, `D:40414`).

## Q6. (Optional) Is the companion count at `*(S+0x18)+8` read/checked anywhere else?

- **No.** Across the entire listing, `*(uint32_t *)(*(S + 0x18) + 8)` is only touched in 5 places:
  1. `FUN_fffffff009fccab0` (`D:41504`, `D:41509`): zeroed (`plVar1[1] = 0`) and initialized to `1` via `func_0xfffffff0084713bc(plVar1 + 1, 0, 1)`.
  2. `FUN_fffffff009faf90c` (`D:3686`): incremented via `func_0xfffffff0084713dc(*(long *)(param_2 + 0x18) + 8, 0)` on label attach.
  3. `FUN_fffffff009fafac0` (`D:3755`): incremented via `func_0xfffffff0084713dc(*(long *)(lVar1 + 0x18) + 8, 0)` on transient retain.
  4. `FUN_fffffff009fcd634` (`D:41882`): decremented and tested against `0` via `func_0xfffffff008471518(*(long *)(param_1 + 0x18) + 8, 0)`.
- No other function (including all 13 call sites of `FUN_fffffff009fcc854` and teardown `FUN_fffffff009fcce38`, which checks `S + 0x58` at `D:41617`, not `*(S + 0x18) + 8`) reads or checks `*(S + 0x18) + 8`. (The adjacent 32-bit field at `*(S + 0x18) + 0xc`, initialized to `1` at `D:41583` and read at `D:42082`, is a separate field.)
