# Row 20 — Compiled `container` Profile Decision Walk (op `0x0e`)

Target request: `sandbox_extension_issue_file("com.apple.app-sandbox.read-write", "/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D/Documents", 0)` against builtin collection `COLL` (`0xfffffff007791e10`, len `0xb13f6` in `/tmp/sbxfix/kexts2/com.apple.security.sandbox`), `container` record at `0xbf16`, op `0x0e` (`file-issue-extension`, `/tmp/sbxfix/ops.txt:15`) root node `0x5d7f`.

## Q1. Verification of `/tmp/sbxfix/r20/vm.py` Against `FUN_9fc36b4` and `FUN_9fc06d0`

**Verified correct in `/tmp/sbxfix/r20/vm.py`**:
- `0x40-0x7f` short literal (`ln = (b & 0x3f) + 1`, `pc += ln + 1`, `D:34092-34098`, `FUN_fffffff009faecc8` `D:2972-2995`), `0x04` long literal (`ln = code[pc+1] + 0x41`, `pc += ln + 2`, `D:34196-34202`), `0x80-0xff` branch (`pc += 1` if `F4` else `(b & 0x7f) + 2`, `D:34085-34090`), `0x08` 16-bit branch (`pc += 3` if `F4` else `u16 + 0x84`, `D:34225-34231`), `0x00` end anchor (`F4 = (pos == limit)`, `D:34127-34131`), `0x0a` accept (`D:34238-34240`), `0x02` char scan (`D:34153-34171`), `0x05/0x06/0x07` stack peek/push/pop (`D:34203-34224`), `0x0f` guard/backtrack (`pc += 1` if `F4`, else pop `saved_pc`/`depth`/`pos` without advancing `pc`, `D:34261-34278`).

**Bugs and omissions in `/tmp/sbxfix/r20/vm.py`**:
1. **Critical DAG bug — `0x18` (`extension-class`) and `0x33` (`signing-identifier`) skip the VM (`/tmp/sbxfix/r20/vm.py:217-220, 224-226`)**: In `FUN_fffffff009fc06d0`, `case 0x18` (`D:32434-32436`) and `case 0x33` (`D:32714-32726`) jump to `joined_r0xfffffff009fc1270` (`D:32997-33022`), which evaluates the payload with `FUN_fffffff009fc36b4` (or `FUN_fffffff009fc3610` if bit 7 is set). `vm.py` instead calls `payload_str(pay)` and compares `cls` against the raw bytecode string (`'_com.apple.app-sandbox.read-write'`, where leading `'_' = 0x5f` is the 32-byte literal-run opcode `0x40|0x1f`). Every `0x18`/`0x33` node therefore evaluated `False` in `vm.py`, causing it to skip `0x5d94` and `0x5da9 -> 0x5daa -> 0x5dac -> 0x5dad` and falsely reach `0x5db6`.
2. **Critical DAG bug — high bit `0x80` regex dispatch ignored (`/tmp/sbxfix/r20/vm.py:208-212, 227-230`)**: At `D:33004-33015`, `(char)cVar5 < '\0'` (`ty & 0x80 != 0`, e.g. `0x81`) interprets `u16 pay` as a regex-table index for `FUN_fffffff009fc3610` (`D:33963`), not a payload offset (`NB + pay*8`) for `FUN_9fc36b4`. Stripping bit 7 caused `vm.py` to pass regex indices (`45`, `43`, `42`) to `payload_bytes()` as bogus bytecode offsets.
3. **VM bug — `0x10-0x1f` and `0x01` var tests do not clear `F4` on miss (`/tmp/sbxfix/r20/vm.py:69-75, 80-88`)**: `D:34106` and `D:34137` run `local_a0._0_5_ = (uint5)(uint)local_a0`, which explicitly zeroes byte 4 (`F4 = 0`) before calling `FUN_fffffff009fc417c` (`D:34573`), setting `F4 = 1` only if `lVar12 != 0` (`D:34112-34115, 34144-34146`). `vm.py` leaves `F4` unchanged on miss. (Also: `idx` indexes the collection's 23-entry variable table at blob `0x202` — `var[0]="HOME"`, `var[1]="FRONT_USER_HOME"`, `var[2]="PROCESS_TEMP_DIR"`, plus dynamic matchers `ANY_USER_HOME`, `ANY_UUID`, `DIGITS`, `ENTITLEMENT:*`, `FUN_fffffff009fc5d0c` `D:36136-36195`; note that in Sandbox.kext `HOME` itself resolves via `ustate(uid)->home` = `"/private/var/mobile"`, `D:34867, 26141`.)
4. **VM bug — `0x03` backtracking char scan does not clear `F4` on miss (`/tmp/sbxfix/r20/vm.py:107-108`)**: `D:34181-34183` sets `F4 = 0` (`local_a0._0_5_ = (uint5)(uint)local_a0`) before `pc += 2` when the char is not found.
5. **VM bug — `0x0b` repeat mode (`b2 & 0x80`) sets inverted `F4` (`/tmp/sbxfix/r20/vm.py:161-164`)**: `D:34245-34252` loops `do { FUN_9faed5c(...); } while (F4 != 0);`; because `FUN_fffffff009faed5c` (`D:3009-3023`) clears `F4 = 0` on entry and sets `F4 = 1` only on a match, the loop exits with `F4 == 0`, not `F4 = 1`.
6. **Minor DAG omissions**: `vm.py:215` (`case 0x17`) uses `path.startswith(p)` without checking the `'/'`/`'\0'` (or `.sb-XXXXXXXX` / `"/"`) boundary in `FUN_fffffff009fcfaf4` (`D:43773-43809`); `vm.py` hardcodes `False` / `UNKNOWN` for `0x5d` (`profile-flag`, `D:33146`), `0x55` (`state-flag`, `D:33034`), `0x1a` (`system-attribute`, `D:32441`), `0x1d` (`vnode-type`, `D:32456`), `0x2b` (`process-attribute`, `D:32632`), `0x56` (`entitlement-is-bool-true`, `D:33046`), and omits the `len < 0x10000` check (`D:34077`).

## Q2. Regex Table Location and Patterns for Indices 45, 42 (and 43)

- **Where the table lives**: **Not** in the `0x188`-byte `container` record at `0xbf16` — that record holds only `{u16 name_pay @ +0 ("container"), u16 flags @ +2 (0x804), u16 parent_pay @ +4 ("baseline"), u16 eflags_pay @ +6 (0x379a), u16 op_nodes[192] @ +8..+0x187}` (`FUN_fffffff009fc6d2c` `D:36829-36875`). The regex table is **shared in the collection header at blob offset `0x10`**: `n_regex = *(u16 *)(blob + 0x0c) = 249` (`FUN_fffffff009fc69c8` `D:36723, 36746`), followed by `u16 regex_pay[249]` at `0x10..0x201` (`FUN_fffffff009fc5fd4` `D:36222-36252`). Each builtin profile copies `count` (`+0x46`) and compiled-regex array pointer (`+0x60`) from the collection (`D:36841-36842`). Index `i` resolves `pay = *(u16 *)(blob + 0x10 + 2*i)` to `NB (0x6b200) + pay*8`, where `{u16 len, bytes[len]}` stores Apple's compiled regex bytecode (`00 00 00 03 <u16 body_len>` + NFA opcodes `0x19` `^`, `0x02` char, `0x2f` split, `0x0a` jmp, `*b` char-class with wrapped `0x30..0x2e` = `[^/]`, `0x29` `$`, `0x15` accept), compiled by `func_0xfffffff008f8fdfc` (`D:36247`).
- **Patterns and match results** against `"/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D/Documents"`:
  - **Index 45 (`0x2d`, node `0x5da8`)** — `pay = 0x1f49`, `blob_off = 0x7ac48`, `len = 398`:
    `^/private/var/(mobile|euser[0-9]+|[-0-9A-F]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Library|/Library/Caches|/Library/Caches/Snapshots|/Library/Preferences|/Library/SyncedPreferences)$`
    -> **False** (does not match).
  - **Index 42 (`0x2a`, node `0x5db6`)** — `pay = 0x1f2c`, `blob_off = 0x7ab60`, `len = 226`:
    `^/private/var/(mobile|euser[0-9]+|[-0-9A-F]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+/Documents/Inbox(/|$)`
    -> **False** (does not match).
  - **Index 43 (`0x2b`, node `0x5dad` — reached once the `0x18` bug is fixed)** — `pay = 0x1f93`, `blob_off = 0x7ae98`, `len = 244`:
    `^/private/var/(mobile|euser[0-9]+|[-0-9A-F]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$`
    -> **True** (**matches** `.../Documents`).

## Q3. Complete Walk from `0x5d7f` (`container`, op `0x0e`)

**Result: reaches terminal `0xa07e` (`DEC flags = 0x5` = `DENY | REPORT`, raw `01 05 00 00 00 00 00 00` at blob `0x6b1e8`)** — an explicit hard **DENY** inside `container` itself (not `0xa07f` allow and not `0xa080` delegate).

Exact node-id path (identical whether `HOME` is `/private/var/mobile` per `D:34867, 26141` or `/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D`):

| Step | Node | Type | Predicate | Result | Next |
|---|---|---|---|---|---|
| 0 | `0x5d7f` | `0x57` | ent `com.apple.private.librarian.container-proxy` | F | `0x5d80` |
| 1 | `0x5d80` | `0x17` | ext `com.apple.librarian.ubiquity-container` | F | `0x5d87` |
| 2 | `0x5d87` | `0x18` | class `com.apple.mediaserverd.read-write` | F | `0x5d88` |
| 3 | `0x5d88` | `0x18` | class `com.apple.mediaserverd.read` | F | `0x5d89` |
| 4 | `0x5d89` | `0x18` | class `com.apple.quicklook.readonly` | F | `0x5d94` |
| 5 | `0x5d94` | `0x18` | class `com.apple.app-sandbox.read-write` (VM `pay=0x3f`) | **T** | `0x5d9b` |
| 6 | `0x5d9b` | `0x17` | ext `com.apple.app-sandbox.read-write` | F | `0x5da3` |
| 7 | `0x5da3` | `0x17` | ext `com.apple.sandbox.container` (prefix matches) | **T** | `0x5da4` |
| 8 | `0x5da4` | `0x01` | path VM `/private/var/` (`pay=0x6e2`) | **T** | `0x5da5` |
| 9 | `0x5da5` | `0x01` | path VM `/private/var/PersonaVolumes/` (`pay=0x1094`) | F | `0x5da7` |
| 10 | `0x5da7` | `0x01` | path VM `subpath(${HOME}) \|\| subpath(${FRONT_USER_HOME})` (`pay=0xc95`) | **T** | `0x5da8` |
| 11 | `0x5da8` | `0x81` | `REGEX[45]` (`.../Library\|.../Library/SyncedPreferences$`) | F | `0x5da9` |
| 12 | `0x5da9` | `0x18` | class `com.apple.app-sandbox.read-write` (VM `pay=0x3f`) | **T** | `0x5daa` |
| 13 | `0x5daa` | `0x01` | path VM `/private/var/PersonaVolumes/` (`pay=0x1094`) | F | `0x5dac` |
| 14 | `0x5dac` | `0x01` | path VM `subpath(${HOME}) \|\| subpath(${FRONT_USER_HOME})` (`pay=0xc95`) | **T** | `0x5dad` |
| 15 | `0x5dad` | `0x81` | `REGEX[43]` (`...(/Documents\|/Documents/Inbox)$`) | **T** | **`0xa07e`** |
| 16 | **`0xa07e`** | `DEC` | **`flags = 0x5` (`DENY \| REPORT`)** -> **`EPERM (1)`** | — | — |

**Resolution of the R19 disagreement**:
- `/root/gecko/docs/sbx-r19-glm.md` was wrong that `container` allows `.../Documents` (it relied on `/tmp/sbxfix/sbdec/container.sb:602` / `_g15`, which `sbdec` inverted from the `0x5dad -> 0xa07e` deny subgraph into `(allow file-issue-extension ...)`).
- `/root/gecko/docs/sbx-r19-neon.md` correctly identified `sbdec`'s inversion of `_g14`/`_g15` on `.../Documents$`, but inferred a `DELEGATE (0x400)` terminal from the text alone; the raw binary DAG proves `0x5dad` jumps directly to **`0xa07e` (`DENY | REPORT`, `0x5`)** inside `container`.
- *(Sanity check for a child path such as `.../Documents/foo`: `0x5dad` (`REGEX[43]`) is `F` -> `0x5db3` (F) -> `0x5db4` (T) -> `0x5db5` (T) -> `0x5db6` (`REGEX[42]` Inbox, F) -> `0x5db7` (`ext container`, T) -> `0x5db8` (`/private/var/`, T) -> `0x5db9` (F) -> `0x5dba` (`cls read-write`, T) -> `0x5dcc` (`PersonaVolumes`, F) -> `0x5dce` (`HOME/FRONT_USER_HOME`, T) -> `0x5dcf` (`REGEX[38]` `.../(/tmp|/Library|/Documents)(/|$)`, T) -> `0xa07f` `ALLOW`.)*

## Q4. `FUN_9fbfe04` Handling of `0x400` (`delegate`) and Parent (`baseline`) Decision

- **How `FUN_fffffff009fbfe04` (`D:31512-31660`) handles `flags = 0x400`**:
  1. After `platform.sb` (`&DAT_fffffff007e0ea30`, `D:31640-31659`) returns a non-denying, non-granting result, it evaluates `lVar7 = *sandbox` (`container`) via the block callback (`D:31568-31569`).
  2. The delegation loop (`D:31570-31586`) tests `(uVar8 & 0x140100000000) == 0x40000000000` (`DELEGATE` bit 10 = `0x400` set, `DENY` bit 0 = `0x1` and `AUTOBOX` bit 12 = `0x1000` clear).
  3. If `(*(ushort *)(lVar7 + 0x44) >> 2 & 1) == 0` (profile does not extend a parent), the loop breaks (`D:31571-31573`), and `D:31609-31611` turns unresolved `0x400` into **`DENY | REPORT` (`iVar6 = 1`, `uVar11 = 5`)** (or panics `"unresolved delegation"` if `iVar6 == 0`, `D:31634`).
  4. When bit 2 is set (`container` flags = `0x804`), `D:31575` advances `lVar14 = *(long *)(lVar7 + 0x18)` — the parent profile linked at load time by `FUN_fffffff009fc5b3c` (`D:36019, 36058`) from `record+0x04` = `"baseline"` (`PROF[0]` at blob `0x2be`, flags `0x1008`). If parent and child belong to different collections, `D:31576-31582` adds flag-mask offsets (skipped here because both share the builtin collection at `profile+0xb0`). It then evaluates the parent (`D:31584`) and loops until a non-delegating decision is returned.
- **What `baseline` decides for op `0x0e` if `container` returned `0x400`**:
  - `baseline`'s op `0x0e` root is node **`0x755f`** (`blob 0x2be + 8 + 2*0x0e`). With `container`'s enabled profile flags (`eflags_pay = 0x379a`, integer bitset `01 00 03 00 fe ff 21` parsed by `FUN_fffffff009fc6808` `D:36590-36622`: `common-rules` = `pflag[8]`, `generic-sandbox-extension-support` = `pflag[7]`, `common-debugging-rules` = `pflag[6]`, `common-exception-entitlement-rules` = `pflag[5]`, etc., and `disable-enforcement` = `pflag[0] = 0`):
    `0x755f (pflag[8]=T) -> 0x7560..0x7562 (read classes=F) -> 0x7568 (path=F) -> 0x756a (pflag[8]=T) -> 0x756b (ext fileprovider=F) -> 0x756e (ext executable=F for Documents) -> 0x7573..0x7574 (ents=F) -> 0x7586 (pflag[8]=T) -> 0x7587 (ext system-group=F) -> 0x759e (cls read-write=T) -> 0x75a1 (pflag[7]=T) -> 0x75a2..0x75a4 (exts read-write/exception=F) -> 0x75a5..0x75a9 (other classes=F) -> 0x75b3 (pflag[6]=T) -> 0x75b4 (internal-build=F) -> 0x75b6 (pflag[5]=T) -> 0x75b7..0x75ba (exception exts=F) -> 0x75bb (cls read=F) -> 0x75ca (pflag[0] disable-enforcement=F)` -> **`0xa07e` (`DEC flags = 0x5`, `DENY | REPORT` -> `EPERM (1)`)**, matching `/tmp/sbxfix/sbdec/baseline.sb:1245` `(deny file-issue-extension)`.
  - Thus `baseline` would also deny (`0xa07e`, `EPERM`), though for `.../Documents` specifically `container` already returns `0xa07e` directly at `0x5dad` and never delegates.
