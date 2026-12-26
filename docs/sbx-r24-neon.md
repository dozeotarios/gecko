# ROW 24 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**Verdict:** Clear to commit -> CI IPA -> device test (**0 BLOCKER, 0 MAJOR, 0 MINOR, 3 NIT**).

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r24.diff`, exit 0). All functional changes since R23 (`if (cres == 0 || created)` unlink + unlink failure logging, `D:` anchors) are functionally sound with no blockers; the new edits introduced 3 minor documentation/logging NITs (one misplaced `C:310` line anchor, one stale parenthetical in the inner comment, and an `ENOENT` edge case in the new unlink error log).

---

## Q1. Compiled Rules Confirmation (`file-issue-extension`)

Confirmed from `/tmp/sbxfix/r20/container_ipsw.sb`, `/tmp/sbxfix/r20/dag.txt`, and `/tmp/sbxfix/platform.sb` for class `com.apple.app-sandbox.read-write` with held extension `com.apple.sandbox.container` (`HOME = FRONT_USER_HOME = /private/var/mobile`):

- **All 5 `(deny file-issue-extension ...)` rules in `container`** (matching all 9 edges to deny terminal `a07e`, `DEC flags=0x5`, in `dag.txt`):
  1. `container_ipsw.sb:9215-9224` (`a07d -> a07e`): `/System/Library/Caches/{apticket.der, com.apple.factorydata, com.apple.kernelcaches}` — no match.
  2. `container_ipsw.sb:9225-9233` (`a07c -> a07e`): `/private/var/hardware/FactoryData`, `/usr/standalone/firmware/apticket.der` — no match.
  3. `container_ipsw.sb:9375-9380` (`_filter7:143-150`, `5ea4 -> a07e`): `${FRONT_USER_HOME}` AppGroup `\.com\.apple\.` — no match.
  4. `container_ipsw.sb:9381-9387` (`5ea1 -> a07e`): `PersonaVolumes` AppGroup `\.com\.apple\.` — no match.
  5. `container_ipsw.sb:9520-9555` (`_filter20:321-350` -> `_filter19:296-320`, `5dab/5dad/5dae/5db3/5db6 -> a07e`):
     - `container_ipsw.sb:310` (`5dad -> a07e`, `...(/Documents|/Documents/Inbox)$`) **denies bare `.../Documents`** and **does not match `.../Documents/.sbx_rw`**.
     - `container_ipsw.sb:303` (PersonaVolumes `(/Documents|/Documents/Inbox)$`), `331`/`9531` (Library exact-dir regexes), and `312`/`_filter17:276-284` (`Documents/Inbox(/|$)`) do not match `.../Documents/.sbx_rw`.
- **Allow rule (`container_ipsw.sb:9406-9519`, `_filter79:2000-2015`):** In `dag.txt:33-72`, the Rule 5 deny subgraph (`5da3..5db6 -> a07e`) runs before the allow subgraph (`5db7..5dcf -> a07f`). `.../Documents/.sbx_rw` falls into `5db7` -> `_filter79` (`C:2011`, `...(/tmp|/Library|/Documents)(/|$)`) -> **ALLOW (`a07f`)**.
- **Platform & baseline:** `platform.sb:10855-10870` denies only `oopjit` / `swift-playgrounds` / `/private/var/OOPJit` -> `allow`. `container` returns a definitive terminal (`a07e`/`a07f`, not `a080` delegate), so `baseline` is not reached. `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are allowed in `container` and `platform`.

---

## Q2. Decompiled Path Resolution & Post-Consume `unlink()` Safety (`sandbox_decomp.c`)

- **Resolved vnode path:** `FUN_fffffff009fcfdc8:44112` (and mac_syscall case 5 at `23409`) calls `FUN_fffffff009faf05c:3240-3321` -> `vnode_lookup` (`func_0xfffffff00800292c:3258`). On first-try lookup success (including `.../Documents/` and existing `.../Documents/.sbx_rw`), `pcVar5` (`tail_name`) is `NULL` (`D:3290`, stored to `*param_3` at `D:3303-3304`) and `*param_4` receives the vnode (`3308`). `FUN_fffffff009fd04a8:44377-44405` places `vnode` at `ctx+0xf0` and `tail_name` at `ctx+0xf8` (`ctx+0x1a8 = 0`). Path filters (`FUN_fffffff009fc06d0:32046-32063`) and extension filters (`32304`) call `FUN_fffffff009fbfa44:31248-31256` -> `FUN_fffffff009faeedc` (`D:31254`) -> `vn_getpath_ext_with_mntlen` (`func_0xfffffff0080046e0:3205`), evaluating the canonical vnode path without a trailing slash (`.../Documents` for `.../Documents/`, hitting `...(/Documents|/Documents/Inbox)$`, and `.../Documents/.sbx_rw` literally for the child, including via the `ENOENT` parent-fallback + `strlcat` path at `3259-3285, 3210-3214`).
- **Post-consume `unlink()` safety:** `case 6` (`23761-23860`) -> `FUN_fffffff009fcef8c` (`43186-43227`) -> `FUN_fffffff009fcf244` (`43348-43555`) stores only a `smalloc`-copied path string (`ext+0x40`), `pathlen` (`ext+0x48`), and scalar IDs (`+0x50..+0x58`), with no vnode reference. `Sandbox.kext` has no unlink-triggered extension revocation hook (`FUN_fffffff009fd1128` is only called on `copyout` failure and explicit release; `FUN_fffffff009fcfd8c` only handles `com.apple.sandbox.pty`; `FUN_fffffff009fce424` only backfills IDs on create). `rewrite_file_ext` (`sbx.m:325-355`) and `FUN_fffffff009fcfaf4` (`43771-43807`) never touch disk.

---

## Q3. Line-by-Line Review of `/tmp/sbxfix/r24.diff` (`sbx.m:490-710, 950-973`)

- **Top comment block & anchors (`sbx.m:494-512`):**
  - `C:2011` (`_filter79` allow regex), `C:9520` (`deny file-issue-extension`), `D:3290`, `D:3303-3304`, and `D:31254` all verified exact against `container_ipsw.sb` and `sandbox_decomp.c`.
  - `C:310` on line `496` is misplaced (it is `_filter19`'s Documents deny regex, not `_filter79`) — see **NIT-1**.
- **`PATH_MAX` / `snprintf` (`sbx.m:652-654`):** `char child[PATH_MAX]` (`1024`, matching kernel `copyinstr` `0x400` limit at `sandbox_decomp.c:23331, 44038`); `cn > 0 && (size_t)cn < sizeof(child)` guards negative returns and truncation; `dir` always ends in `"Documents"`.
- **Create / FD handling (`sbx.m:660-668`):**
  - `open(child, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)` uses standard Darwin `<fcntl.h>` flags, closes `fd` immediately when `fd >= 0` (no FD leak), sets `created = true` only when we created it, logs non-`EEXIST` failures with `errno`, and still attempts `sbx_consume_own_readwrite(child)`.
- **`unlink`-on-success-or-created logic & ordering (`sbx.m:669-682`):**
  - `int cres = sbx_consume_own_readwrite(child);` (`669`) runs first.
  - `if (cres == 0 || created)` (`670`) runs **before** `if (cres == 0) { issued = true; return 0; }` (`679-682`):
    - Cleans up a newly created `.sbx_rw` on both success and failure (including a writable guest Candidate 1 that fails `issue`).
    - Also cleans up a stale `.sbx_rw` left by an aborted earlier run when `cres == 0` (`EEXIST`, `created == false`).
    - Leaves a pre-existing `.sbx_rw` alone when `cres != 0` (`created == false`).
    - Failure of `unlink(child)` is logged with `errno` and does not prevent `issued = true; return 0;` when `cres == 0`.
  - See **NIT-2** (comment on `655-656` still says pre-existing file is left alone) and **NIT-3** (`unlink` logs `ENOENT` if `open` failed non-`EEXIST` yet `cres == 0` via parent-fallback).
- **`errno` handling (`sbx.m:665-667, 674-677, 964-972`):**
  - `errno` is read immediately after failed `open()` (`665-667`) and failed `unlink()` (`674-677`).
  - `sbx_issue_token` resets `errno = 0` before `issue(extension_class, path, 0)` (`964`), preventing stale `errno` from `open()` or `unlink()` leaking into `sbx_consume_own_readwrite`'s log (`569-570`).
  - `errno` is preserved across `free(token)` in both `sbx_issue_token` (`969-971`) and `sbx_consume_own_readwrite` (`582-583`).
- **Candidate dedupe (`sbx.m:644-645`):** Exact for `ncand <= 2`.
- **`issued` flag (`sbx.m:596-597, 680, 685`):** Set only on `cres == 0` or `sbx_consume_own_readwrite(dir) == 0`; never set on failure; short-circuits repeat calls.
- **No FD leak / No UB:** Confirmed; all buffers initialized and bounds-checked, `fd` unconditionally closed on `fd >= 0`, variadic `0600` matches promoted `mode_t`.

---

## Q4. Remaining Findings & Blocker Check

**No BLOCKER, no MAJOR, no MINOR findings.** Safe to commit -> CI IPA -> device test as-is (or fold in the 3 NITs below first).

### BLOCKER
None.

### MAJOR
None.

### MINOR
None.

### NIT
1. **NIT — Misplaced `C:310` anchor on `_filter79` (`sbx.m:496`)**
   - `sbx.m:496` reads `_filter79 = ...(/tmp|/Library|/Documents)(/|$) (C:310, C:2011)`.
   - In `/tmp/sbxfix/r20/container_ipsw.sb`, `C:310` is `_filter19`'s **deny** regex `...(/Documents|/Documents/Inbox)$`, not `_filter79`. `_filter79` is at `C:2000-2015` (regexes at `C:2004`, `C:2011`, referenced by the allow rule at `C:9406`/`C:9424-9425`). Move `C:310` to the deny-regex line (`sbx.m:501`, alongside `C:331` for Library) and cite `(C:2011, C:9406)` for `_filter79`/allow.
2. **NIT — Stale comment clause on pre-existing `.sbx_rw` (`sbx.m:655-656` vs `sbx.m:670-673`)**
   - `sbx.m:655-656` still reads: `"O_EXCL tells us whether we created the file (a pre-existing one is left alone)."`
   - Because line `670` now runs `if (cres == 0 || created) { unlink(child); }` (`"(also clears a .sbx_rw left by an aborted earlier run: the name is ours)"`), a pre-existing `.sbx_rw` is only left alone when `cres != 0`. Clarify line `656` (e.g. `"(so a pre-existing one is left alone if the issue fails)"`) to eliminate the contradiction.
3. **NIT — Suppress `ENOENT` on `unlink(child)` error log (`sbx.m:674-677`)**
   - If `open(child, ...)` fails with a non-`EEXIST` error (e.g. read-only `Documents/` -> `EROFS`/`EACCES`, so `child` does not exist and `created == false`), `sbx_consume_own_readwrite(child)` can still return `cres == 0` via `FUN_fffffff009faf05c:3259-3285`'s parent-lookup fallback. `if (cres == 0 || created)` then calls `unlink(child)` on a non-existent path and logs a spurious `unlink failed ... (errno=2: No such file or directory)`. Changing line `674` to `if (unlink(child) != 0 && errno != ENOENT)` avoids that false error log.
