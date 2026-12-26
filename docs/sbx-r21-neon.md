# ROW 21 Review — `sbx_issue_own_readwrite()` Child-Path Change

**Verdict:** Clear to commit, build, and device-test (**0 BLOCKER, 0 MAJOR, 1 MINOR, 3 NIT**).

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r21.diff` with exit 0).

---

## Q1. Compiled Rules Confirmation (`file-issue-extension`)

Checked every `(deny file-issue-extension ...)` rule in `/tmp/sbxfix/r20/container_ipsw.sb` (5 total), cross-checked against every transition to deny terminal `a07e` (`DEC flags=0x5`) in `/tmp/sbxfix/r20/dag.txt` (9 edges, 1-to-1 with the 5 rules), plus `/tmp/sbxfix/platform.sb` and `baseline` delegation.

### Evaluation target
- Class: `com.apple.app-sandbox.read-write`
- Held extension: `com.apple.sandbox.container` (prefix covering `/private/var/mobile/Containers/Data/Application/<UUID>`)
- Variables: `HOME = FRONT_USER_HOME = /private/var/mobile`
- Paths:
  - Bare dir: `/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D/Documents`
  - Child file: `/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D/Documents/.sbx_rw`

### All 5 `(deny file-issue-extension ...)` rules in `container`

| # | Location (`container_ipsw.sb`) | DAG edge(s) (`dag.txt`) | Predicate summary | Bare `.../Documents` | Child `.../Documents/.sbx_rw` |
|---|---|---|---|---|---|
| 1 | `9215-9224` | `a07d -> a07e` | `!(ext com.apple.app-sandbox.read-write)` AND `/System/Library/Caches/{apticket.der, com.apple.factorydata, com.apple.kernelcaches}` | No match | No match |
| 2 | `9225-9233` | `a07c -> a07e` | `!(ext com.apple.app-sandbox.read-write)` AND (`/private/var/hardware/FactoryData` OR `/usr/standalone/firmware/apticket.der`) | No match | No match |
| 3 | `9375-9380` (`_filter7:143-150`) | `5ea4 -> a07e` | `!(ent com.apple.private.amfi.can-execute-cdhash)` AND `ext com.apple.sandbox.application-group` AND `${FRONT_USER_HOME}` AppGroup `.../Containers/Shared/AppGroup/[^/]+/\.com\.apple\.` | No match | No match |
| 4 | `9381-9387` | `5ea1 -> a07e` | `!(ent com.apple.private.amfi.can-execute-cdhash)` AND `ext com.apple.sandbox.application-group` AND `PersonaVolumes/.../Containers/Shared/AppGroup/[^/]+/\.com\.apple\.` | No match | No match |
| 5 | `9520-9555` (`_filter20:321-350`, `_filter19:296-320`, `_filter18:285-295`, `_filter17:276-284`) | `5dab, 5dad, 5dae, 5db3, 5db6 -> a07e` | `ext com.apple.sandbox.container` AND exact-dir / Inbox deny rules (traced below) | **DENY** | No match |

### Detailed trace of Rule 5 (`container_ipsw.sb:9520-9555`)
1. `(extension "com.apple.sandbox.container")` (`9522`): **TRUE**.
2. `(prefix "/private/var/")` (`9525`): **TRUE** (skips `9550`).
3. `(prefix "/private/var/PersonaVolumes/")` (`9528`): **FALSE** -> enters `(require-not (prefix "/private/var/PersonaVolumes/"))` (`9544`) -> `_filter20` (`321-350`).
4. In `_filter20`:
   - `(require-any (subpath "${HOME}") (subpath "${FRONT_USER_HOME}"))` (`324-326`): **TRUE**.
   - Exact Library directory regex (`330`, `...(/Library|/Library/Caches|/Library/Caches/Snapshots|/Library/Preferences|/Library/SyncedPreferences)$`): **FALSE** for both paths -> enters `require-not` (`337`) -> `_filter19` (`296-320`).
5. In `_filter19`:
   - `(extension-class "com.apple.app-sandbox.read-write")` (`299`): **TRUE** (skips `316`).
   - Inside `(require-any ...)` (`300-313`):
     - `301-304` (PersonaVolumes `(/Documents|/Documents/Inbox)$`): **FALSE**.
     - `305-311` (`HOME|FRONT_USER_HOME` + `#"^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$"`):
       - Bare `.../Documents`: **TRUE** (`$` matches end of string) -> **DENY** (`dag.txt:47`, `5dad -> a07e`).
       - Child `.../Documents/.sbx_rw`: **FALSE** (does not end at `/Documents` or `/Documents/Inbox`).
     - `312` (PersonaVolumes `/Documents/Inbox(/|$)`): **FALSE**.
     - `313` (`_filter17:276-284`, `.../Documents/Inbox(/|$)`): **FALSE** for `.../Documents/.sbx_rw`.
6. Same holds for `PersonaVolumes` containers: bare `.../Documents` hits `_filter19:303` (`5dab -> a07e`, DENY), while `.../Documents/.sbx_rw` misses all branches of Rule 5 and matches `_filter79:2002-2005`.

### Allow rule (`container_ipsw.sb:9406-9519`) and profile layering
- In the compiled DAG (`dag.txt:33-72`), the Rule 5 deny subgraph (`5da3..5db6 -> a07e`) executes **before** the container allow subgraph (`5db7..5dcf -> a07f`), matching SBPL last-rule-wins ordering (`allow` at `9406`, `deny` at `9520`).
- For `.../Documents/.sbx_rw`, evaluation falls out of `5db6` into `5db7` (`container_ipsw.sb:9406-9426`):
  - `(extension "com.apple.sandbox.container")` (`9408, 9411`): **TRUE**
  - `(prefix "/private/var/")` (`9414`): **TRUE**
  - `(extension-class "com.apple.app-sandbox.read-write")` (`9424`): **TRUE**
  - `_filter79` (`2000-2015`): `(subpath HOME|FRONT_USER_HOME)` AND `#"^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/tmp|/Library|/Documents)(/|$)"` -> **TRUE** (matches via `/`) -> **ALLOW** (`dag.txt:72`, `5dcf -> a07f`).
- **Platform profile (`platform.sb:10855-10870`)**: evaluated first (`sandbox_decomp.c:31641`). Its only `(deny file-issue-extension ...)` rule denies only `com.apple.sandbox.oopjit`, `com.apple.swift-playgrounds.executable` (without entitlement), and `(subpath "/private/var/OOPJit")`. Neither path matches; `platform` returns `allow` and proceeds to `container`.
- **Baseline profile**: `container` returns a definitive decision (`a07e` deny or `a07f` allow), not `(delegate ...)` (`a080`, `flags=0x400`), so `baseline` is not reached (`sandbox_decomp.c:31569`).
- **File creation/unlink permission**: verified via `ipsw_parser` that `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are `allow` in `container` (and `platform` only denies `CHARACTER-DEVICE` + `"stockholm"`).

**Q1 Confirmed:** For `com.apple.app-sandbox.read-write`, `.../Documents` is denied (`EPERM`) by Rule 5 while `.../Documents/.sbx_rw` clears all 5 `container` deny rules and `platform` and is allowed by `_filter79`.

---

## Q2. Decompiled Path Resolution Confirmation (`sandbox_decomp.c`)

Traced the complete issue path in `/tmp/sbxfix/sandbox_decomp.c`:

1. **Path lookup (`FUN_fffffff009fcfdc8:44112` / mac_syscall case 5 at `23409` -> `FUN_fffffff009faf05c:3240-3321`):**
   - With `flags == 0`, calls `FUN_fffffff009faf05c(raw_path, &canon_path, &tail_name, &vnode, 0)`.
   - `FUN_fffffff009faf05c:3258` calls `func_0xfffffff00800292c(param_1, param_5, &local_58, vfs_ctx)` (`vnode_lookup`, `xnu-11215.41.3/bsd/vfs/vfs_subr.c:7693`).
   - **Existing target** (`.../Documents`, `.../Documents/`, or created `.../Documents/.sbx_rw`): `vnode_lookup` returns `0` (`namei` resolves `.../Documents/` to the `Documents` directory vnode). The `else` branch (`3289-3290`) sets `pcVar5 = NULL`, so `*param_3 = 0` (`tail_name = NULL`) and `*param_4 = local_58` (`vnode`).
   - **Non-existent target** (`uVar2 == 2` / `ENOENT`, `3259-3285`): scans backwards for the last `'/'`, NUL-terminates it temporarily, looks up the parent directory vnode via `vnode_lookup`, restores `'/'`, and sets `pcVar5` to the leaf component (e.g., `".sbx_rw"`).
2. **Evaluation context setup (`FUN_fffffff009fd04a8:44242-44406`):**
   - Zeroes the context struct at `&local_1f0` (so `ctx+0x110 = 0`, `ctx+0x118 = 0`, `ctx+0x1a8 = 0`, including flag bit 2 = `0`).
   - For file extensions (`param_4 == 0`, `default:` at `44377-44382`):
     - `ctx+0x00` (`local_1f0`) = `1` (file/vnode target), operation `local_1f8 = 0xe` (`file-issue-extension`)
     - `ctx+0xf0` (`local_100`) = `param_6` (`vnode`)
     - `ctx+0xf8` (`uStack_f8`) = `param_7` (`tail_name`: `NULL` on first-try lookup success, leaf name on `ENOENT` parent fallback)
     - `ctx+0x58` (`uStack_198`) = `param_3` (extension class string)
   - Invokes `FUN_fffffff009fbfe04(sandbox, 0xe, &local_1f0, &local_228)` (`44405`), which dispatches into `FUN_fffffff009fc06d0` (`31921`).
3. **Path filter & lazy vnode path reconstruction (`FUN_fffffff009fc06d0:32046-32063, 32997-33022` -> `FUN_fffffff009fbfa44:31227-31295` -> `FUN_fffffff009faeedc:3171-3235`):**
   - In `FUN_fffffff009fc06d0`, `param_4` is `uint32_t *ctx`, so `puVar1 = param_4 + 0x3c` (`ctx+0xf0` = `vnode`), `*(char **)(param_4 + 0x44)` is `ctx+0x110` (path), `*(ulong *)(param_4 + 0x5a)` is `ctx+0x168` (pathlen).
   - Path filters (`uVar18 == 1`, and mount-relative `uVar18 == 2`) hit `switch(uVar18)` `default:` (`32046-32063`) and call `FUN_fffffff009fbfa44(param_4)` (`32048`). Extension filter `case 0x17` (`32304`) also calls `FUN_fffffff009fbfa44(param_4)` before matching via `FUN_fffffff009fcfaf4` (`32324`).
   - In `FUN_fffffff009fbfa44` (`31243-31280`):
     - `pcVar9 = *(char **)(ctx + 0xf8)`. Because `ctx+0x1a8` bit 2 is `0` (and `pcVar9` is `NULL` on first-try hit, or `"..."` not starting with `'/'` on parent fallback), lines `31248-31249` take the `FUN_fffffff009faeedc` branch (`31254-31256`).
     - `FUN_fffffff009faeedc:3205` calls `func_0xfffffff0080046e0(vnode, dvp, buf, &len, &mntlen, 9)` (`vn_getpath_ext_with_mntlen` -> `build_path_with_parent`, `xnu-11215.41.3/bsd/vfs/vfs_subr.c:3668-3683`), reconstructing the canonical VFS path from the vnode with **no trailing slash** (except for `"/"`).
     - When `param_2 == NULL` (first-try lookup success on `.../Documents/` or existing `.../Documents/.sbx_rw`), `FUN_fffffff009faeedc:3210` returns the reconstructed vnode path as-is:
       - `.../Documents/` -> `".../Documents"` (no trailing slash) -> **still hits `...(/Documents|/Documents/Inbox)$`**.
       - Existing `.../Documents/.sbx_rw` -> `".../Documents/.sbx_rw"` literally.
     - Even if `.sbx_rw` did not exist (`param_2 == ".sbx_rw"`, `vnode == Documents`), lines `3210-3214` append `"/"` (when base != `"/"`) and `param_2` via `strlcat` (`func_0xfffffff007f93c44`), still producing `".../Documents/.sbx_rw"` literally.
   - `FUN_fffffff009fbfa44:31278-31280` stores that buffer and its `strlen` into `ctx+0x110` and `ctx+0x168`.
   - `FUN_fffffff009fc06d0:32050-32053 -> 32997-33022` passes `(pcVar14, local_c0)` directly to `FUN_fffffff009fc3610` (`33954-33994`, regex match over `[param_5, param_5 + param_6)`) or `FUN_fffffff009fc36b4` (`34000+`, string/prefix/subpath VM).
4. **Consume & rewrite compatibility (`case 6`, `sandbox_decomp.c:23761-23860`, `FUN_fffffff009fcef8c:43186-43227`):**
   - Consuming the token inserts a standard `EXT_TYPE_FILE` (`type == 0`) entry into class bucket `djb2("com.apple.app-sandbox.read-write") % 9 == 0`, with `smalloc(pathlen + 1)` buffer (`header size = pathlen + 0x11`) and `pathlen` ~100 bytes (`pathlen + 1 >= KRW_LEN`). `rewrite_file_ext` (`sbx.m:325-355`) rewrites `path` to `"/"`, `pathlen` to `1`, and clears `EXT_FLAG_EXACT`, which `FUN_fffffff009fcfaf4` (`43771-43807`) matches as a universal prefix.

**Q2 Confirmed:** Trailing slashes on `.../Documents/` are stripped because evaluation resolves the canonical path of the looked-up vnode (`ctx+0xf8 == NULL`), and `.../Documents/.sbx_rw` is evaluated literally.

---

## Q3. Line-by-Line Review of `/tmp/sbxfix/r21.diff` (`sbx.m:490-690`)

- **Comment block (`sbx.m:494-510`):** Accurate and matches `container_ipsw.sb` (`_filter79`, Rule 5 regexes) and `sandbox_decomp.c` (`ctx+0xf8`, `FUN_9fbfa44 -> FUN_9faeedc`).
- **`PATH_MAX` / `snprintf` truncation (`sbx.m:650-652`):**
  - `char child[PATH_MAX];` (`PATH_MAX = 1024` via `<limits.h>` at `sbx.m:14`, matching the kernel's `0x400` `copyinstr` limit at `sandbox_decomp.c:23331, 44038`).
  - `int cn = snprintf(child, sizeof(child), "%s/.sbx_rw", dir);`
  - `if (cn > 0 && (size_t)cn < sizeof(child))` properly rejects negative return values before the unsigned cast and skips truncated paths without calling `open` or `sbx_consume_own_readwrite`, falling back cleanly to `dir`. Both candidate builders strip trailing slashes and append `Documents`, so `dir` never ends in `/` (no `//`).
- **`open` / `close` (`sbx.m:653-654`):**
  - `<fcntl.h>` and `<unistd.h>` are already included (`sbx.m:9-10`).
  - `if (fd >= 0) close(fd);` prevents FD leaks. Not using `O_TRUNC` or `O_EXCL` keeps repeat runs idempotent if `.sbx_rw` already exists.
  - See **NIT-1** (failed `open` is neither logged nor matches the inline comment) and **NIT-3** (`O_CLOEXEC`/`O_NOFOLLOW`).
- **Candidate dedupe (`sbx.m:642-643`):**
  - `cands` holds at most 2 entries; `if (i > 0 && strcmp(cands[i], cands[i - 1]) == 0) continue;` accurately deduplicates Candidate 1 (`HOME`/`NSHomeDirectory` + `realpath`) against Candidate 2 (`container_path_from_ext_set`). Note `container_path_from_ext_set` (`sbx.m:552`) requires `n2 > 1`, so an already-rewritten `"/"` extension is ignored.
- **`issued` flag (`sbx.m:594-595, 655-663`):**
  - `static bool issued = false;` is only set to `true` immediately before returning `0` after `sbx_consume_own_readwrite(...) == 0` (either `child` at `656` or `dir` at `661`). On failure it remains `false` and returns `-1`. Repeat calls in the same process short-circuit cleanly.
- **`errno` (`sbx.m:566-590, 653-663, 929-948`):**
  - `sbx_escape` (`sbx.m:701-719`) does not depend on `errno` from `sbx_issue_own_readwrite`.
  - Inside `sbx_consume_own_readwrite`, `errno` is reset before `consume(token)` (`580`) and saved across `free(token)` (`582-583`), and `sbx_issue_token` preserves `errno` across `free(token)` (`944-946`). See **NIT-2** for clearing `errno = 0` before `issue()`.
- **Logging (`sbx.m:569-590, 653-667`):**
  - `sbx_consume_own_readwrite` logs `issue failed`, `consume failed`, or `issued+consumed` with the exact `path` (`child` or `dir`) and `errno`.
  - If `open(child, ...)` fails, its failure/errno is not logged (see **NIT-1**).
- **Leaving the child file behind (`sbx.m:653-658`):**
  - See **MINOR-1** below.

---

## Q4. Blocker Check & Classified Findings

**No BLOCKER and no MAJOR findings.** Safe to commit -> build -> device test as-is.

### BLOCKER
None.

### MAJOR
None.

### MINOR
1. **MINOR — `Documents/.sbx_rw` is left on disk permanently (including on a failed Candidate 1) (`sbx.m:653-658`)**
   - `open(child, O_WRONLY | O_CREAT, 0600)` creates a 0-byte `.sbx_rw` file inside `Documents/` and never removes it.
   - Functionally benign for this run and repeat runs (re-opening without `O_EXCL`/`O_TRUNC` succeeds, and `rewrite_file_ext` rewrites the in-kernel extension path to `"/"`). However, `Documents/` is user-data storage backed up to iCloud/iTunes by default, and under guest-container runtimes (e.g. LiveContainer where Candidate 1 points to a writable guest/AppGroup `Documents/` that fails `sandbox_extension_issue_file`), this leaves an orphan `.sbx_rw` file in the guest container before falling through to Candidate 2.
   - Because `sandbox_extension_consume` (`sandbox_decomp.c:23780-23805`, `FUN_fffffff009fcef8c:43186-43227`) stores only the path string and numeric IDs with no open vnode reference, and `container` allows `file-write-unlink` on `.../Documents/.sbx_rw`, unlinking `child` after `sbx_consume_own_readwrite(child)` when newly created (e.g. probe `O_CREAT | O_EXCL` first, or unlink after issue+consume if created) would leave no debris. *(Informational note: `_filter79` also admits `.../tmp`, and Rule 5 does not deny `.../tmp` at all—neither bare nor child.)*

### NIT
1. **NIT — Inline comment / control-flow mismatch and unlogged `open()` failure (`sbx.m:647-655`)**
   - Lines `648-649` state: `"if the create or the child issue fails, fall back to the directory."`
   - Lines `653-655` ignore `fd < 0` (no log) and still call `sbx_consume_own_readwrite(child)` before falling back to `dir`.
   - Continuing to `sbx_consume_own_readwrite(child)` despite `fd < 0` is actually more resilient (works if `.sbx_rw` already exists read-only or as a directory, and `FUN_fffffff009faf05c:3259-3285` can still resolve a missing child via parent `Documents`). Update the comment to reflect "best-effort create; still attempt child issue, fall back to `dir` on issue failure" and optionally log when `fd < 0` (e.g., if `errno != EEXIST`) for clearer device diagnostics.
2. **NIT — Clear `errno = 0` before calling `issue()` (`sbx.m:940`)**
   - `sbx_issue_token` does not reset `errno = 0` prior to `issue(extension_class, path, 0)`. While `__mac_syscall` sets `errno` on kernel failure, resetting `errno = 0` (matching `sbx_consume_own_readwrite:580`) ensures `sbx_log` at `sbx.m:569-570` can never print a stale `errno` left by a failed `open()` on line `653`.
3. **NIT — `O_CLOEXEC | O_NOFOLLOW` on `open(child, ...)` (`sbx.m:653`)**
   - Adding `O_CLOEXEC | O_NOFOLLOW` avoids following a symlink if `.sbx_rw` were somehow replaced with one and is standard FD hygiene (low practical impact in an iOS app container where `fd` is closed immediately on line `654`).
