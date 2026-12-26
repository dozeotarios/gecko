# sbx R20 — profile decision walk for `file-issue-extension` (GLM)

Read-only analysis. Nothing was edited except this file (scratch scripts live in `/tmp/sbxr20glm/`).
Sources: `/tmp/sbxfix/sandbox_decomp.c` (cited `D:<line>`), `/tmp/sbxfix/r20/vm.py`,
`/tmp/sbxfix/sbdec/{container,baseline}.sb`, the kext blob
`/tmp/sbxfix/kexts2/com.apple.security.sandbox`, `docs/sbx-r19-{glm,neon}.md`.

## Verdict

**The container profile itself DENIES the request: terminal `0xa07e` (flags 5 = deny + report).**
Neither allow (`0xa07f`) nor delegate (`0xa080`) is reached. Both prior reviews are wrong on the
mechanism: `sbx-r19-neon.md` (and the vm.py walk) lands on the delegate only because vm.py
evaluates regex nodes as path programs; **my own `sbx-r19-glm.md` verdict ("the profile text does
not deny it") is wrong** — it trusted `sbdec`'s rendering, which prints the rule as part of
`(allow file-issue-extension …)` (`container.sb:602-764`, group `_g15` at `container.sb:307-321`),
while the compiled DAG routes exactly those conditions to the deny node.

Root cause of the EPERM: the compiled container profile contains a deny-with-report rule for
issuing a **read-write** extension over the app container's own top-level directories —
`Documents`, `Documents/Inbox`, `Library`, `Library/Caches`, `Library/Caches/Snapshots`,
`Library/Preferences`, `Library/SyncedPreferences` — when the process holds the container
extension. The request path is exactly `${HOME}/Documents`, so it is denied before any allow rule
is consulted. Paths *inside* those directories are allowed (`0xa07f`): walked
`${HOME}/Documents/x`, `${HOME}/Library/Caches/x`, `${HOME}/tmp` → `0xa07f` for class read-write;
every one of those paths with class `com.apple.app-sandbox.read` → `0xa07f`.

## Q1 — VM semantics vs `FUN_9fc36b4` (`D:34000-34303`)

State (`local_a0`): `u16 limit`, `u16 pos`, `F4` (last test), `F5`, `F6`, `depth` (`D:34075-34076`);
string = `param_5`, code = `*profile + param_4 + 2`, length from the `u16` at the payload
(`D:34033-34039`, "bad string size"). Success is **only** opcode `0x0a` (`D:34240-34242`); any
other loop exit returns "no match" (`D:34281-34294`).

| op | real semantics (line) | vm.py |
|---|---|---|
| `0x80-0xff` | `F4` set → skip 1 byte, else skip `(b&0x7f)+2` (`D:34085-34091`) | ok |
| `0x40-0x7f` | literal, len `(b&0x3f)+1`; helper `FUN_9faecc8` (`D:2975-2990`): in bounds and `memcmp==0` → `F4=1`, `pos+=len`, else `F4=0`; pc += len+1 (`D:34092-34099`) | ok |
| `0x10-0x1f` var | `F4` cleared first (`D:34106`), `FUN_9fc417c(…, idx, s+pos, limit-pos)`; n≠0 → `F4=1`, `pos+=n` (`D:34108-34116`) | **wrong**: on n==0 / unknown idx `F4` is left unchanged (`vm.py:77-81`) |
| `0x00` | `F4 = (pos == limit)` (`D:34127-34130`) | ok |
| `0x01` | same as var with 16-bit index; `pos > limit` → no match, `F4=0` (`D:34131-34154`) | same defect |
| `0x02` | scan to char; found → `pos=i+1, F4=1`, else `F4=0`; pc += 2 (`D:34155-34173`) | ok |
| `0x03` | scan; miss → **`F4=0`**, pc += 2 (`D:34180-34185`, `34196-34198`); hit → `pos=i+1, F4=1`, needs `F5==0 && depth<0x20` (`D:34189-34191`), `stack[depth]=pos`, `local_58[0]=pc`, **`F6=1`, `F5=depth+1`**, `depth+=1` (`D:34192-34195`) | **wrong**: miss leaves `F4` set (`vm.py:117-118`); `F5 = 1; F6 = depth + 1` is swapped (`vm.py:123`) |
| `0x04` | literal, len `code[pc+1]+0x41`; pc += len+2 (`D:34199-34205`) | ok |
| `0x05`/`0x06`/`0x07` | reset pos from stack top (no pop) / push / pop (`D:34206-34227`) | ok |
| `0x08` | `F4` → pc += 3, else pc += `u16 + 0x84` (`D:34228-34234`) | ok |
| `0x09,0x0c,0x0d,0x0e` | no match (`D:34235-34239`) | ok |
| `0x0b` | cnt `(b&0x7f)+1`; non-greedy: helper `FUN_9faed5c` (`D:2999-3027`, sets `F4`), only out-of-bounds fails (`D:34253-34256`); greedy: loop `while F4` (`D:34247-34252`) → ends with **`F4=0`**; pc += 2+2·cnt | **wrong**: greedy sets `F4 = 1` (`vm.py:174`) |
| `0x0f` | `F4` → pc += 1 (`D:34261-34262`); else backtrack via saved pc/pos (`D:34263-34279`) | approximation; the decompile's per-level array is ambiguous, and op `0x03` refuses `F5≠0`, so only level 0 exists |

**Biggest defect is outside the VM, in the walker:** a filter whose type byte has bit 7 set
(`0x81`, `0x95`, …) is a *regex* node, not a path program (see Q2). `vm.py` feeds the regex index
through `payload_bytes` and gets a non-matching program, so every regex node evaluates `False`.
Also `payload_str` cuts at the first NUL, so class programs print truncated (harmless for matching).

None of the VM defects matters for *this* request: the programs on its path use only literal,
var, branch, guard, end-anchor and success (`4c"/private/var/"0f0a`;
`06 10 86 40 2f 80 0a 00 80 0a 05 11 0f 40 2f 80 0a 00 0f 0a` = `(subpath ${HOME}) ∨ (subpath
${FRONT_USER_HOME})`). `FUN_9fc06d0`'s switch (`D:32045`) was checked for the three node types
used here: `0x17` extension prefix match (`D:32291-32330`), `0x18` extension-class = VM over the
requested class string (`D:32434-32436`, `D:32997-33023`), `0x01`/`0x81` path vs regex. Next node
= `u16` at node + (`match ? 4 : 6`) (`D:33206-33215`).

## Q2 — regex nodes (`0x81` at `0x5da8` → index 45, `0x5db6` → index 42)

`D:32038-32039`: `cVar5` is the raw type byte, the switch uses `cVar5 & 0x7f`; `D:33004-33012`:
`(char)cVar5 < 0` → `FUN_9fc2ac4(profile, node+2, &idx)` → `FUN_9fc3610(&result, profile)`.
`FUN_9fc3610` (`D:33965-33978`): `idx < *(u16 *)(profile + 0x46)`, program =
`*(long **)(profile + 0x60)[idx]`, match via `func_0x8f8e7c0` with non-zero match length.

**The table is not in the 0x188-byte record.** `+0x46` / `+0x60` are fields of the in-memory
profile struct, copied from the collection-level struct for every record (`FUN_9fc6d2c`,
`D:36852-36853`) and filled once per collection by `FUN_9fc5fd4` (`D:36218` count, `D:36225`
table, `D:36231-36232` index read at `blob + 0x10 + 2*i`, `D:36250-36255` compile), called with
the header count at `blob+0x0c` (`D:36758`). Record layout: `u16` name index @0, flags @2 (bit 2 =
extends a builtin, bit 3 = builtin, bit 11 = has variables block, whose string index is @6), base
profile name index @4, per-op entry table `u16[op]` from @8 (`D:36841`, `D:36857-36861`,
`D:36885`, `FUN_9fc0674` `D:31894-31902`). Container record `0xbf16`: name `container`, flags
`0x804`, base `baseline`, op `0x0e` → `0x5d7f`.

In the raw blob: count `0xf9` (249) at `0x0c`, `u16` string indices at `0x10`, each entry a
compiled AppleMatch program in the string table (`0x6b200 + idx*8`: `u16 len` + bytes).

| node | idx | string idx | blob off | pattern (decoded; same text as sbdec) | request path |
|---|---|---|---|---|---|
| `0x5da8` | 45 | 8009 | `0x7ac48` (398 B) | `^/private/var/(((mobile\|euser[0-9]+)\|[-0-9A-F]+)\|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Library\|/Library/Caches\|/Library/Caches/Snapshots\|/Library/Preferences\|/Library/SyncedPreferences)$` (`container.sb:331`, `:740`) | **no** |
| `0x5db6` | 42 | 7980 | `0x7ab60` (226 B) | `…/Containers/(Temp/)?Data/[^/]+/[^/]+/Documents/Inbox(/\|$)` (`container.sb:758`) | **no** |
| `0x5dad` | 43 | 8083 | `0x7ae98` (244 B) | `…/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents\|/Documents/Inbox)$` (`container.sb:304`, `:827`) | **MATCH** |
| `0x5dab` | 44 | 8059 | `0x7add8` (187 B) | PersonaVolumes variant of 43 | no |

Decoded with `/tmp/sbxr20glm/rxdec.py`, executed with a backtracking interpreter
(`/tmp/sbxr20glm/r20walk.py`); 12 positive/negative control paths (e.g. `…/DocumentsX`,
`…/Library/Caches` against 43 and 45) all give the expected answers.

## Q3 — walk from `0x5d7f` (container, op `0x0e`)

```
0x5d7f F  entitlement com.apple.private.librarian.container-proxy     (absent)
0x5d80 F  extension com.apple.librarian.ubiquity-container             (absent)
0x5d87 F  class != mediaserverd.read-write        0x5d88 F  class != mediaserverd.read
0x5d89 F  class != quicklook.readonly
0x5d94 T  class == com.apple.app-sandbox.read-write
0x5d9b F  process holds no extension named com.apple.app-sandbox.read-write
0x5da3 T  extension com.apple.sandbox.container   (HOME is a path prefix of HOME/Documents)
0x5da4 T  literal "/private/var/"
0x5da5 F  literal "/private/var/PersonaVolumes/"
0x5da7 T  subpath ${HOME}
0x5da8 F  regex[45]  (Library…)              -> not the deny for this path
0x5da9 T  class == read-write
0x5daa F  literal "/private/var/PersonaVolumes/"
0x5dac T  subpath ${HOME}
0x5dad T  regex[43]  …/Documents(/|$)        -> 0xa07e  DENY, flags 5
```

Evaluation result `0x100000005` (low word 1 = decision, `D:32009-32010`) → `FUN_9fbfe04` takes
flags 5, error 1 (`D:31604-31616`) → report path (`D:31632`) → EPERM. The allow chain for
`(extension container)` (`0x5daf-0x5dcc`, `0x5db7-0x5dcc`, allow `0xa07f` via `0x5dcf regex[38]`
`((/tmp|/Library)|/Documents)(/|$)`) and the default delegate `0xa080` (`0x5de6…0xa07d`) are never
reached because the deny sub-tree `0x5da4-0x5db6` is evaluated first.

## Q4 — `FUN_9fbfe04` (`D:31512-31662`) on a `0x400` (delegate) result

- op ≠ `0xa7`: the platform profile is evaluated first (`D:31640`); a pure delegate there becomes
  `0x500000001` "denying due to unresolved delegation in platform profile" (`D:31641-31644`); if
  the platform did not decide (`low == 0`, `D:31659`) the process chain is evaluated.
- Chain walk (`D:31567-31586`): start at the process profile; **while the answer is exactly
  `0x40000000000`** take `profile+0x18` (base) and evaluate it for the same op; a profile without
  base (`*(u16 *)(profile+0x44) >> 2 & 1) == 0`, `D:31571-31574`) stops the walk with the delegate
  result kept. Flag-mask offsets are accumulated per level (`D:31576-31583`, panic on overflow).
- First non-delegate answer wins (`D:31604-31616`); a leftover delegate is turned into
  **error 1, flags 5** (`(flags & 0x1401) == 0x400`, `D:31609-31612`) → EPERM.
- Had container delegated: baseline's op-`0x0e` tree (root `0x755f`) for these facts reaches
  `0xa07e` (deny) or `0x995c` (allow + report); the allow is reachable only through the
  profile-flag test `0x75ca` = index 0 `disable-enforcement` (`baseline.sb:448-451`). Enforcement
  is on, so the parent would deny as well — but with the container's own deny the chain is never
  walked.

## Method / reproducibility

`python3 /tmp/sbxr20glm/r20walk.py container` prints the trace above (`baseline` for the parent).
Regex results: `RE(i).match(path)`. Raw node bytes: `/tmp/sbxr20glm/dump.py <lo> <hi>`.
Not verified here: that the kernel-built canonical path equals the requested string (the vnode
lookup in `FUN_9fcfdc8`, `sbx-r19-glm.md` §1) and the userspace wrapper; both are unchanged from
R19 and do not affect the profile decision.
