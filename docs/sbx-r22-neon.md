# ROW 22 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**Verdict:** Clear to commit -> CI IPA -> device test (**0 BLOCKER, 0 MAJOR, 0 MINOR, 1 NIT**).

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r22.diff` with exit 0). All R21 findings (`MINOR-1`, `NIT-1` code/logging, `NIT-2`, `NIT-3`) are addressed cleanly, leaving only one stale comment line (`NIT-1` below).

---

## Q1. Compiled Rules Confirmation (`file-issue-extension`)

Confirmed against `/tmp/sbxfix/r20/container_ipsw.sb`, `/tmp/sbxfix/r20/dag.txt`, and `/tmp/sbxfix/platform.sb` for class `com.apple.app-sandbox.read-write`, held extension `com.apple.sandbox.container`, and `HOME = FRONT_USER_HOME = /private/var/mobile`:

- **All 5 `(deny file-issue-extension ...)` rules in `container`** (matching all 9 transitions to deny terminal `a07e`, `DEC flags=0x5`, in `dag.txt`):
  1. `container_ipsw.sb:9215-9224` (`a07d -> a07e`): `/System/Library/Caches/{apticket.der, com.apple.factorydata, com.apple.kernelcaches}` — no match for either path.
  2. `container_ipsw.sb:9225-9233` (`a07c -> a07e`): `/private/var/hardware/FactoryData` or `/usr/standalone/firmware/apticket.der` — no match for either path.
  3. `container_ipsw.sb:9375-9380` (`_filter7:143-150`, `5ea4 -> a07e`): AppGroup `.../Containers/Shared/AppGroup/[^/]+/\.com\.apple\.` under `${FRONT_USER_HOME}` — no match for either path.
  4. `container_ipsw.sb:9381-9387` (`5ea1 -> a07e`): `PersonaVolumes/.../Containers/Shared/AppGroup/[^/]+/\.com\.apple\.` — no match for either path.
  5. `container_ipsw.sb:9520-9555` (`_filter20:321-350` -> `_filter19:296-320`, `5dab/5dad/5dae/5db3/5db6 -> a07e`): under `(extension "com.apple.sandbox.container")` and `(prefix "/private/var/")`, enters `_filter20` -> `_filter19` (`extension-class "com.apple.app-sandbox.read-write"`):
     - `container_ipsw.sb:305-311` (`5dad -> a07e`): `#"^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/Documents|/Documents/Inbox)$"` — **matches bare `.../Documents` (DENY)**, **does not match `.../Documents/.sbx_rw`**.
     - `container_ipsw.sb:301-304, 312` (PersonaVolumes exact `(/Documents|/Documents/Inbox)$` and `Inbox(/|$)`) and `313` (`_filter17:276-284`, `.../Documents/Inbox(/|$)`): no match for `.../Documents/.sbx_rw`.
     - Same result for `PersonaVolumes` containers (bare `.../Documents` hits `303`/`5dab -> a07e`; `.../Documents/.sbx_rw` clears Rule 5).
- **Allow rule (`container_ipsw.sb:9406-9519`, `_filter79:2000-2015`):** In `dag.txt`, the Rule 5 deny subgraph (`5da3..5db6 -> a07e`) runs before the allow subgraph (`5db7..5dcf -> a07f`). For `.../Documents/.sbx_rw`, evaluation falls through into `5db7` -> `_filter79`, whose regex `...(/tmp|/Library|/Documents)(/|$)` matches via `/` -> **ALLOW (`a07f`)**.
- **Platform & baseline:** `platform.sb:10855-10870` only denies `com.apple.sandbox.oopjit`, `com.apple.swift-playgrounds.executable` (without entitlement), and `/private/var/OOPJit` -> `allow` for `.../Documents/.sbx_rw`. Because `container` returns a definitive terminal (`a07e`/`a07f`, not `a080` delegate), `baseline` is not reached.
- **Create & unlink permissions:** `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are `allow` in `container` (and `platform` only denies `CHARACTER-DEVICE` + `"stockholm"`).

**Q1 Confirmed.**

---

## Q2. Decompiled Path Resolution & Post-Consume `unlink()` Safety (`sandbox_decomp.c`)

1. **Issue-time path is the resolved vnode's canonical path:**
   - `FUN_fffffff009fcfdc8:44112` (inlined in mac_syscall case 5 at `23409`) calls `FUN_fffffff009faf05c(path, &canon_path, &tail_name, &vnode, 0)`.
   - `FUN_fffffff009faf05c:3258` calls `func_0xfffffff00800292c` (`vnode_lookup`, `xnu-11215.41.3/bsd/vfs/vfs_subr.c:7693`). On first-try lookup success (`uVar2 == 0`, including `.../Documents/` and created `.../Documents/.sbx_rw`), `pcVar5` (`tail_name`) is set to `NULL` (`3290`) and `*param_4` receives the resolved vnode (`3308`).
   - `FUN_fffffff009fd04a8:44377-44405` zeroes the evaluation context (`ctx+0x110 = ctx+0x118 = ctx+0x1a8 = 0`), sets `ctx+0xf0 = vnode` (`local_100`) and `ctx+0xf8 = tail_name` (`uStack_f8`), and invokes `FUN_fffffff009fbfe04` -> `FUN_fffffff009fc06d0`.
   - Path filters (`FUN_fffffff009fc06d0:32046-32063`, `uVar18 == 1`) and extension filters (`case 0x17`, `32304`) call `FUN_fffffff009fbfa44(ctx)`. Because `ctx+0x1a8` bit 2 is `0` (and `ctx+0xf8` is `NULL` on first-try hit, or a non-`/` leaf on `ENOENT` parent fallback), `FUN_fffffff009fbfa44:31248-31256` calls `FUN_fffffff009faeedc(vnode, tail_name, ...)`.
   - `FUN_fffffff009faeedc:3205` calls `func_0xfffffff0080046e0` (`vn_getpath_ext_with_mntlen` -> `build_path_with_parent`, `xnu-11215.41.3/bsd/vfs/vfs_subr.c:3668-3683`), reconstructing the canonical vnode path without a trailing slash (`.../Documents` for `.../Documents/`, hitting `...(/Documents|/Documents/Inbox)$`, and `.../Documents/.sbx_rw` literally for the child file). Even if `open()` failed and `.sbx_rw` did not exist, `FUN_fffffff009faf05c:3259-3285` resolves parent `Documents` with `tail_name = ".sbx_rw"` and `FUN_fffffff009faeedc:3210-3214` concatenates `"/"` + `".sbx_rw"`, still evaluating `.../Documents/.sbx_rw` literally.

2. **`unlink(child)` immediately after `sandbox_extension_consume` is safe:**
   - In `case 6` (`sandbox_decomp.c:23761-23860`), consuming a type-0 file token calls `FUN_fffffff009fcef8c` (`extension_create_file`, `43186-43227`), which allocates a `smalloc(pathlen + 1)` copy of the path string at `ext+0x40`, sets `ext+0x48 = pathlen`, and stores only scalar metadata (`has_id` at `+0x50`, `storage_class` at `+0x51`, `fsid` at `+0x54`, `fileid` at `+0x58`). No vnode pointer or open file reference is stored in `_sb_extension`.
   - `FUN_fffffff009fcf244` (`extension_add`, `43348-43555`) links `_sb_extension` into the class bucket (`djb2("com.apple.app-sandbox.read-write") % 9 == 0`) and storage-class bucket without touching the filesystem or any vnode.
   - Checked all callers of extension-set iterators/removers in `sandbox_decomp.c`: `FUN_fffffff009fd1128` (remove) is called only on `copyout` failure (`23860`) and `sandbox_extension_release` (`44863`); `FUN_fffffff009fcfd8c` (`5323`) only revokes `"com.apple.sandbox.pty"` for `/dev/ttys%03d`; `FUN_fffffff009fce424` (`42545`, `6094`) only backfills `has_id`/IDs on file creation. There is **no** unlink-triggered revocation hook in `Sandbox.kext`.
   - Subsequent `rewrite_file_ext` (`sbx.m:325-355`) and runtime matching (`FUN_fffffff009fcfaf4:43771-43807`) inspect only `ext->path`, `ext->pathlen`, and `ext->flags`, never touching disk.

**Q2 Confirmed.**

---

## Q3. Line-by-Line Review of `/tmp/sbxfix/r22.diff` (`sbx.m:490-700, 920-963`)

- **Top comment block (`sbx.m:494-510`):** Accurate and aligned with `container_ipsw.sb` and `sandbox_decomp.c`.
- **`PATH_MAX` / `snprintf` (`sbx.m:650-652`):**
  - `char child[PATH_MAX];` (`PATH_MAX = 1024`, `<limits.h>` at `sbx.m:14`), matching kernel `copyinstr(..., 0x400, ...)` (`sandbox_decomp.c:23331, 44038`).
  - `int cn = snprintf(child, sizeof(child), "%s/.sbx_rw", dir);`
  - `if (cn > 0 && (size_t)cn < sizeof(child))`: short-circuits `cn <= 0` before unsigned cast, prevents truncated child paths from being opened or issued, guarantees NUL-terminated `strlen(child) <= 1023`. `dir` always ends in `"Documents"` (never trailing `/`).
- **`O_EXCL` / `create` / `unlink` & `created` semantics (`sbx.m:658-672`):**
  - Flags `O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW` are all standard Darwin `<fcntl.h>` flags (`sbx.m:9`), mode `0600` (`int`, matching promoted variadic `mode_t`), `close`/`unlink` in `<unistd.h>` (`sbx.m:10`), `EEXIST` in `<errno.h>` (`sbx.m:11`).
  - **Fresh file:** `open` creates regular file and returns `fd >= 0` -> `close(fd)` immediately (no FD leak) -> `created = true` -> `cres = sbx_consume_own_readwrite(child)` -> `unlink(child)` removes it -> returns `0` with `issued = true`.
  - **Pre-existing file, directory, or symlink (live or dangling):** `O_CREAT | O_EXCL | O_NOFOLLOW` fails with `EEXIST` on Darwin without following the final symlink -> silent (no false warning since `errno == EEXIST`), `created` stays `false`, child issue is still attempted, and the pre-existing entry is never unlinked.
  - **Non-`EEXIST` create failure (e.g. `ENOENT`, `EACCES`, `EROFS`):** logged with `child`, `errno`, `strerror(errno)`; `created` stays `false`; child issue is still attempted (handling read-only `Documents` via `FUN_fffffff009faf05c` parent fallback); no bogus `unlink`.
- **Unlink-before-result-check ordering (`sbx.m:667-672`):**
  - `int cres = sbx_consume_own_readwrite(child);`
  - `if (created) unlink(child);`
  - `if (cres == 0) { issued = true; return 0; }`
  - Placing `if (created) unlink(child);` **before** `if (cres == 0)` ensures newly created `.sbx_rw` is removed on **both** success and failure (crucial for LiveContainer Candidate 1 when the guest `Documents/` is writable but `issue` returns `EPERM`), while preserving `cres` across `unlink()`.
- **`errno` handling (`sbx.m:663-665, 954-962`):**
  - `else if (errno != EEXIST)` and `sbx_log(..., errno, strerror(errno))` run immediately after `open() < 0`.
  - `sbx_issue_token` (`sbx.m:954`) clears `errno = 0` right before `issue(extension_class, path, 0)`, so a failed `open()` or `unlink()` can never leak stale `errno` into `sbx_consume_own_readwrite`'s failure log (`sbx.m:569-570`).
  - `sbx_consume_own_readwrite` (`580-583`) and `sbx_issue_token` (`959-961`) preserve `errno` across `free(token)`. `sbx_escape` does not rely on `errno` from `sbx_issue_own_readwrite`.
- **Candidate dedupe (`sbx.m:642-643`):** `ncand <= 2`; `if (i > 0 && strcmp(cands[i], cands[i - 1]) == 0) continue;` is exact.
- **`issued` flag (`sbx.m:594-595, 670, 675`):** Set to `true` only after `cres == 0` (`670`) or `sbx_consume_own_readwrite(dir) == 0` (`675`); remains `false` on failure; short-circuits repeat calls.
- **No FD leak / No UB:** `fd` is closed immediately in the `fd >= 0` branch with no intervening exits; all buffers initialized/bounds-checked; no signed-to-unsigned wraparound, OOB access, or uninitialized reads.

---

## Q4. Remaining Findings & Blocker Check

**No BLOCKER, no MAJOR, no MINOR findings.** Ready for commit -> CI IPA -> device test.

### BLOCKER
None.

### MAJOR
None.

### MINOR
None.

### NIT
1. **NIT — Stale inline comment line contradicts the new comment immediately below it (`sbx.m:649` vs `sbx.m:654-655`)**
   - `sbx.m:648-649` still reads: `"Create the child file first (the app's own container is writable before the escape); if the create or the child issue fails, fall back to the directory."`
   - `sbx.m:654-655` immediately below correctly states: `"The issue is still attempted if the create failed..."`
   - Dropping the stale `"the create or "` clause from `sbx.m:649` (or merging the two adjacent comments) removes the self-contradiction. Non-blocking.
